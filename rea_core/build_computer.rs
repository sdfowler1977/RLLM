//! Lifecycle and action forwarding for build computers.
//!
//! A build computer is a sandbox whose desktop a driver process exposes as MCP
//! tools named `computer_<action>`. This module forwards one action to that
//! driver over the driver's own MCP session and returns the driver's answer;
//! it never drives the host desktop itself.
//!
//! A running computer is found by its id: the driver this server holds for a
//! computer it started, or the record under
//! `<data-dir>/build-computers/<computer_id>.json` that names a computer's
//! driver and its control routes. With neither there is no driver to forward
//! to, and the call is refused for this call alone. Starts retain both the
//! computer helper and any request bundle until verified teardown.

use crate::{field, get, obj, parse, s, Json, Result};
use crate::Json::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{BufRead, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::cmp::Ordering as NumberOrder;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

/// How long one request to a driver or to a computer may take.
const REQUEST_TIMEOUT_MS: u64 = 120_000;
/// How long a reset may wait for the relaunched app to be ready.
const READY_TIMEOUT_MS: u64 = 180_000;
/// How long a waiting call waits before it looks again at the cancellation
/// flag, at the turn it is queued for, and at the request it is waiting for.
const CANCEL_POLL_MS: u64 = 25;
/// The most a driver's or a computer's answer may take.
const RESPONSE_LIMIT: usize = 8 * 1024 * 1024;
/// The most bytes of response headers.
const HEADER_LIMIT: usize = 64 * 1024;
/// The most characters one typed secret holds.
const SECRET_CHARACTERS: usize = 1024;
/// The most bytes one secret file may hold: four bytes for each character,
/// with room for a byte-order mark and a final line break.
const SECRET_BYTES: u64 = SECRET_CHARACTERS as u64 * 4 + 2;
/// The largest withheld file whose base64 form fits a deploy setting.
const MAX_WITHHELD_BYTES: usize = 48 * 1024;
/// The fewest characters one typed secret holds.
const MIN_SECRET_CHARACTERS: usize = 8;
/// The MCP version this build offers a driver.
const DRIVER_PROTOCOL: &str = "2025-06-18";
/// The scheme of the computer's own address, the only kind this build
/// speaks, and the scheme a route that names it is a relative reference to.
const BASE_SCHEME: &str = "http";
/// The Windows flag that opens a reparse point itself, so a link is never
/// followed.
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
/// The Windows flag that opens a folder, so a name that stands for one may
/// be judged as well.
#[cfg(windows)]
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

/// The actions a computer's driver takes.
const ACTIONS: &[&str] = &[
    "screenshot",
    "click",
    "drag",
    "scroll",
    "type",
    "type_secret",
    "key",
    "wait",
    "reset",
];

/// Where a computer's driver listens, and the computer's own control routes.
#[derive(Clone, Debug, Default)]
pub(crate) struct DriverEndpoint {
    /// The driver's MCP URL.
    pub driver_url: String,
    /// The computer's own base URL, for a reset and for its readiness.
    pub base_url: String,
    /// The computer's control token, when it has one.
    pub control_token: Option<String>,
}

impl DriverEndpoint {
    /// Keep this record of a running computer's driver under the data directory.
    pub(crate) fn record(&self, root: &Path, computer_id: &str) -> Result<PathBuf> {
        if !safe_name(computer_id) {
            return Err("A computer's id is not a name a record can hold.".into());
        }
        let path = record_path(root, computer_id);
        let parent = path
            .parent()
            .ok_or("The data directory holds no place for a computer's record.")?
            .to_path_buf();
        std::fs::create_dir_all(&parent).map_err(|error| {
            format!(
                "The computer's record folder {} could not be created: {error}.",
                parent.display()
            )
        })?;
        let mut fields = vec![("driver_url", s(&self.driver_url))];
        if !self.base_url.is_empty() {
            fields.push(("base_url", s(&self.base_url)));
        }
        if let Some(token) = self.control_token.as_ref() {
            fields.push(("control_token", s(token)));
        }
        std::fs::write(&path, obj(fields).string()).map_err(|error| {
            format!(
                "The computer's record {} could not be written: {error}.",
                path.display()
            )
        })?;
        Ok(path)
    }
}

/// The record of a running computer's driver.
fn record_path(root: &Path, computer_id: &str) -> PathBuf {
    root.join("build-computers").join(format!("{computer_id}.json"))
}

/// Whether a name may be one file in a directory.
fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.'))
}

/// The driver of the computer with this id, when one is running.
fn discover(root: &Path, computer_id: &str) -> Option<DriverEndpoint> {
    if let Some(endpoint) = registry()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .get(computer_id)
        .cloned()
    {
        return Some(endpoint);
    }
    if !safe_name(computer_id) {
        return None;
    }
    let text = std::fs::read_to_string(record_path(root, computer_id)).ok()?;
    let value = parse(&text).ok()?;
    let driver_url = field(&value, "driver_url").ok()?.to_owned();
    if driver_url.is_empty() {
        return None;
    }
    Some(DriverEndpoint {
        driver_url,
        base_url: field(&value, "base_url").unwrap_or("").to_owned(),
        control_token: field(&value, "control_token").ok().map(str::to_owned),
    })
}

/// The drivers of the computers this server holds.
fn registry() -> &'static Mutex<BTreeMap<String, DriverEndpoint>> {
    static REGISTRY: OnceLock<Mutex<BTreeMap<String, DriverEndpoint>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// A helper and its private bundle remain owned until the computer is closed.
struct HeldComputer {
    helper: Child,
    sandbox_id: String,
    workspace: Option<PathBuf>,
    docker: Option<PathBuf>,
    /// The helper's first protocol line has not arrived yet. A cancelled start
    /// keeps this reader with the cleanup owner so close can learn the sandbox
    /// id before retrying teardown.
    pending_handshake: Option<mpsc::Receiver<(std::io::Result<usize>, Vec<u8>)>>,
}

fn held_computers() -> &'static Mutex<BTreeMap<String, HeldComputer>> {
    static HELD: OnceLock<Mutex<BTreeMap<String, HeldComputer>>> = OnceLock::new();
    HELD.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Whether this server has used a declared secret or kept withheld bytes.
fn declared_secret_was_used() -> &'static AtomicBool {
    static USED: AtomicBool = AtomicBool::new(false);
    &USED
}

/// Every scannable secret value observed during this server's lifetime.
fn known_secrets() -> &'static Mutex<BTreeMap<String, BTreeSet<String>>> {
    static SECRETS: OnceLock<Mutex<BTreeMap<String, BTreeSet<String>>>> = OnceLock::new();
    SECRETS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn remember_secret(handle: &str, value: &str) {
    declared_secret_was_used().store(true, Ordering::Release);
    if value.chars().count() >= MIN_SECRET_CHARACTERS {
        known_secrets()
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .entry(handle.to_owned())
            .or_default()
            .insert(value.to_owned());
    }
}

/// Persist a computer's endpoint together with request metadata and teardown ownership.
fn write_computer_record(
    root: &Path,
    computer_id: &str,
    endpoint: &DriverEndpoint,
    extra: Vec<(&str, Json)>,
) -> Result<PathBuf> {
    let path = endpoint.record(root, computer_id)?;
    if extra.is_empty() {
        return Ok(path);
    }
    let text = std::fs::read_to_string(&path).map_err(|error| {
        format!(
            "The computer's record {} could not be read back to add its request fields: {error}.",
            path.display()
        )
    })?;
    let mut value = parse(&text).map_err(|error| {
        format!(
            "The computer's record {} could not be read back to add its request fields: {error}.",
            path.display()
        )
    })?;
    let Obj(fields) = &mut value else {
        return Err(format!(
            "The computer's record {} could not be read back to add its request fields.",
            path.display()
        ));
    };
    for (key, item) in extra {
        fields.insert(key.to_owned(), item);
    }
    std::fs::write(&path, value.string()).map_err(|error| {
        format!("The computer's record {} could not be written: {error}.", path.display())
    })?;
    Ok(path)
}

/// Read one persisted computer record without accepting a path supplied by the caller.
fn computer_record(root: &Path, computer_id: &str) -> Result<Json> {
    if !safe_name(computer_id) {
        return Err("No build computer has this id in this REA server; start one with start_build_computer.".into());
    }
    let path = record_path(root, computer_id);
    let text = std::fs::read_to_string(&path).map_err(|_| {
        "No build computer has this id in this REA server; start one with start_build_computer.".to_owned()
    })?;
    parse(&text).map_err(|_| format!("The build computer's record {} is invalid.", path.display()))
}

/// The original request/install metadata for a request-built computer.
pub fn capture_request(path: &Path, id: &str) -> Result<Json> {
    let record = computer_record(path, id)?;
    record
        .get("request")
        .cloned()
        .map_err(|_| "This build computer was started from a bundle, not an app request.".into())
}

/// Whether any declared secret has been typed or retained during this server's lifetime.
pub fn capture_has_declared_secret(path: &Path, id: &str) -> Result<bool> {
    let _ = computer_record(path, id)?;
    Ok(declared_secret_was_used().load(Ordering::Acquire))
}

/// Find every secret the server has observed, including current files that have not been typed.
fn secrets_for_export() -> Result<Vec<(String, String)>> {
    let mut values = known_secrets()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .iter()
        .flat_map(|(handle, values)| values.iter().map(|value| (handle.clone(), value.clone())))
        .collect::<Vec<_>>();
    let directory = secret_directory();
    match std::fs::symlink_metadata(&directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(values),
        Err(error) => return Err(format!("The secrets folder {} could not be inspected: {error}.", directory.display())),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(format!("The secrets folder {} is not a directory of its own.", directory.display()));
        }
        Ok(_) => {}
    }
    let entries = std::fs::read_dir(&directory)
        .map_err(|error| format!("The secrets folder {} could not be listed: {error}.", directory.display()))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("The secrets folder {} could not be listed: {error}.", directory.display()))?;
        let handle = entry.file_name().to_string_lossy().into_owned();
        if !secret_handle(&handle) {
            continue;
        }
        let metadata = std::fs::symlink_metadata(entry.path())
            .map_err(|error| format!("The secret {handle} could not be inspected: {error}."))?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(format!("The secret file {} is not a regular file.", entry.path().display()));
        }
        check_secret_search_owner(&secret_state_of_metadata(&metadata), &entry.path())?;
        if metadata.len() > MAX_PROTECTED_SECRET_FILE_BYTES as u64 {
            return Err(format!("The secret file {} is larger than the export scanner can check.", entry.path().display()));
        }
        let bytes = read_secret_for_export(&entry.path())?;
        let text = String::from_utf8(bytes)
            .map_err(|_| format!("The secret file {} is not UTF-8 text.", entry.path().display()))?;
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        let text = text.strip_suffix("\r\n").or_else(|| text.strip_suffix('\n')).unwrap_or(text);
        remember_secret(&handle, text);
        if text.chars().count() >= MIN_SECRET_CHARACTERS {
            values.push((handle, text.to_owned()));
        }
    }
    values.sort();
    values.dedup();
    Ok(values)
}

fn read_secret_for_export(path: &Path) -> Result<Vec<u8>> {
    let mut file = open_secret_file(path)
        .map_err(|error| format!("The secret file {} could not be opened: {error}.", path.display()))?;
    let before = secret_state_of_handle(&file)
        .map_err(|error| format!("The secret file {} could not be read: {error}.", path.display()))?;
    if before.link || !before.plain_file {
        return Err(format!("The secret file {} is not a regular file.", path.display()));
    }
    check_secret_search_owner(&before, path)?;
    if before.len > MAX_PROTECTED_SECRET_FILE_BYTES as u64 {
        return Err(format!("The secret file {} is larger than the export scanner can check.", path.display()));
    }
    if !crate::host_fs::names_same_file(&file, path).unwrap_or(false) {
        return Err(format!("The secret file {} changed while it was checked.", path.display()));
    }
    let mut bytes = Vec::with_capacity(before.len as usize);
    Read::by_ref(&mut file).take(MAX_PROTECTED_SECRET_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("The secret file {} could not be read: {error}.", path.display()))?;
    let after = secret_state_of_handle(&file)
        .map_err(|error| format!("The secret file {} could not be checked after reading: {error}.", path.display()))?;
    let named = secret_state_of_name(path)
        .map_err(|error| format!("The secret file {} could not be checked after reading: {error}.", path.display()))?;
    if bytes.len() as u64 != before.len || !same_secret_file(&before, &after) || !same_secret_file(&after, &named) {
        return Err(format!("The secret file {} changed while it was checked.", path.display()));
    }
    Ok(bytes)
}

const MAX_SETTING_CHARACTERS: usize = 64 * 1024;
const MAX_PROTECTED_SECRET_FILE_BYTES: usize = MAX_SETTING_CHARACTERS * 4 + 2;

fn secret_handle(handle: &str) -> bool {
    !handle.is_empty()
        && handle.len() <= 63
        && (handle.as_bytes()[0].is_ascii_lowercase() || handle.as_bytes()[0].is_ascii_digit())
        && handle.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-'))
}

fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let a = chunk[0] as u32;
        let b = chunk.get(1).copied().unwrap_or(0) as u32;
        let c = chunk.get(2).copied().unwrap_or(0) as u32;
        let word = (a << 16) | (b << 8) | c;
        out.push(TABLE[((word >> 18) & 63) as usize] as char);
        out.push(TABLE[((word >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((word >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(word & 63) as usize] as char } else { '=' });
    }
    out
}

fn percent_encoded(value: &str, plus_space: bool) -> String {
    let mut result = String::new();
    for byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.!~*'()".contains(byte) {
            result.push(*byte as char);
        } else if *byte == b' ' && plus_space {
            result.push('+');
        } else {
            result.push_str(&format!("%{byte:02X}"));
        }
    }
    result
}

/// Text and byte spellings the original exporter scans, with secret values never returned.
fn secret_spellings(value: &str) -> Vec<Vec<u8>> {
    let mut text = BTreeSet::from([value.to_owned()]);
    let escaped_xml = value.replace('&', "&amp;").replace('<', "&lt;");
    for xml in [escaped_xml.clone(), escaped_xml.replace('>', "&gt;")] {
        text.insert(xml.clone());
        text.insert(xml.replace('"', "&quot;"));
    }
    for item in [percent_encoded(value, false), percent_encoded(value, true)] {
        text.insert(item.clone());
        text.insert(item.to_ascii_lowercase());
    }
    for item in text.iter().cloned().collect::<Vec<_>>() {
        let escaped_json = s(&item).string();
        let escaped_json = escaped_json[1..escaped_json.len() - 1].to_owned();
        text.insert(escaped_json.clone());
        let nested_json = s(&escaped_json).string();
        text.insert(nested_json[1..nested_json.len() - 1].to_owned());
    }
    let mut output = text.iter().map(|item| item.as_bytes().to_vec()).collect::<Vec<_>>();
    output.push(base64(value.as_bytes()).into_bytes());
    output.push(value.as_bytes().iter().map(|byte| format!("{byte:02x}")).collect::<String>().into_bytes());
    output.push(value.as_bytes().iter().map(|byte| format!("{byte:02X}")).collect::<String>().into_bytes());
    let mut little = Vec::with_capacity(value.len() * 2);
    let mut big = Vec::with_capacity(value.len() * 2);
    for unit in value.encode_utf16() {
        little.extend_from_slice(&unit.to_le_bytes());
        big.extend_from_slice(&unit.to_be_bytes());
    }
    output.push(little);
    output.push(big);
    output.retain(|spelling| spelling.len() >= MIN_SECRET_CHARACTERS);
    output.sort();
    output.dedup();
    output
}

fn decode_json_unicode_escapes(bytes: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut output = String::with_capacity(text.len());
    let mut cursor = 0usize;
    while cursor < bytes.len() {
        if bytes.get(cursor..cursor + 2) == Some(b"\\u") && cursor + 6 <= bytes.len() {
            if let Some(first) = std::str::from_utf8(&bytes[cursor + 2..cursor + 6]).ok().and_then(|digits| u16::from_str_radix(digits, 16).ok()) {
                if (0xd800..=0xdbff).contains(&first)
                    && bytes.get(cursor + 6..cursor + 8) == Some(b"\\u")
                    && cursor + 12 <= bytes.len()
                {
                    if let Some(second) = std::str::from_utf8(&bytes[cursor + 8..cursor + 12]).ok().and_then(|digits| u16::from_str_radix(digits, 16).ok()) {
                        if (0xdc00..=0xdfff).contains(&second) {
                            let scalar = 0x1_0000 + (((first as u32 - 0xd800) << 10) | (second as u32 - 0xdc00));
                            if let Some(character) = char::from_u32(scalar) { output.push(character); }
                            cursor += 12;
                            continue;
                        }
                    }
                }
                if !(0xd800..=0xdfff).contains(&first) {
                    if let Some(character) = char::from_u32(first as u32) { output.push(character); }
                    cursor += 6;
                    continue;
                }
            }
        }
        let character = text[cursor..].chars().next()?;
        output.push(character);
        cursor += character.len_utf8();
    }
    Some(output.into_bytes())
}

fn bytes_hold_secret(bytes: &[u8], value: &str) -> bool {
    let spellings = secret_spellings(value);
    if spellings.iter().any(|spelling| bytes.windows(spelling.len()).any(|window| window == spelling)) {
        return true;
    }
    decode_json_unicode_escapes(bytes).is_some_and(|decoded| {
        spellings.iter().any(|spelling| decoded.windows(spelling.len()).any(|window| window == spelling))
    })
}

const GZIP_SCAN_LIMIT: usize = 64 * 1024 * 1024;

struct DeflateBits<'a> {
    input: &'a [u8],
    bit: usize,
}

impl<'a> DeflateBits<'a> {
    fn new(input: &'a [u8]) -> Self { Self { input, bit: 0 } }

    fn read(&mut self, count: usize) -> std::result::Result<u32, ()> {
        if count > 24 || self.bit.checked_add(count).is_none_or(|end| end > self.input.len().saturating_mul(8)) { return Err(()); }
        let mut value = 0u32;
        for shift in 0..count {
            let index = self.bit + shift;
            value |= u32::from((self.input[index / 8] >> (index % 8)) & 1) << shift;
        }
        self.bit += count;
        Ok(value)
    }

    fn align(&mut self) { self.bit = self.bit.saturating_add(7) & !7; }
    fn byte_offset(&self) -> usize { self.bit.saturating_add(7) / 8 }
}

#[derive(Default)]
struct DeflateNode {
    child: [Option<usize>; 2],
    symbol: Option<u16>,
}

struct DeflateTree(Vec<DeflateNode>);

impl DeflateTree {
    fn from_lengths(lengths: &[u8]) -> std::result::Result<Self, ()> {
        let mut counts = [0u16; 16];
        for &length in lengths {
            if length > 15 { return Err(()); }
            if length != 0 { counts[length as usize] += 1; }
        }
        let mut next = [0u16; 16];
        let mut code = 0u16;
        for length in 1..=15 {
            code = (code + counts[length - 1]) << 1;
            if code as u32 + counts[length] as u32 > (1u32 << length) { return Err(()); }
            next[length] = code;
        }
        let mut nodes = vec![DeflateNode::default()];
        for (symbol, &length) in lengths.iter().enumerate() {
            if length == 0 { continue; }
            let value = next[length as usize];
            next[length as usize] = value.checked_add(1).ok_or(())?;
            let mut node = 0usize;
            for shift in (0..length).rev() {
                if nodes[node].symbol.is_some() { return Err(()); }
                let bit = ((value >> shift) & 1) as usize;
                let child = match nodes[node].child[bit] {
                    Some(child) => child,
                    None => {
                        let child = nodes.len();
                        nodes.push(DeflateNode::default());
                        nodes[node].child[bit] = Some(child);
                        child
                    }
                };
                node = child;
            }
            if nodes[node].symbol.is_some() || nodes[node].child.iter().any(Option::is_some) { return Err(()); }
            nodes[node].symbol = Some(u16::try_from(symbol).map_err(|_| ())?);
        }
        if nodes.len() == 1 { return Err(()); }
        Ok(Self(nodes))
    }

    fn decode(&self, bits: &mut DeflateBits<'_>) -> std::result::Result<u16, ()> {
        let mut node = 0usize;
        for _ in 0..15 {
            let bit = bits.read(1)? as usize;
            node = self.0.get(node).and_then(|item| item.child[bit]).ok_or(())?;
            if let Some(symbol) = self.0[node].symbol { return Ok(symbol); }
        }
        Err(())
    }
}

fn fixed_deflate_trees() -> std::result::Result<(DeflateTree, DeflateTree), ()> {
    let mut literals = vec![0u8; 288];
    literals[..144].fill(8);
    literals[144..256].fill(9);
    literals[256..280].fill(7);
    literals[280..].fill(8);
    Ok((DeflateTree::from_lengths(&literals)?, DeflateTree::from_lengths(&[5u8; 32])?))
}

fn dynamic_deflate_trees(bits: &mut DeflateBits<'_>) -> std::result::Result<(DeflateTree, DeflateTree), ()> {
    const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
    let literal_count = bits.read(5)? as usize + 257;
    let distance_count = bits.read(5)? as usize + 1;
    let code_count = bits.read(4)? as usize + 4;
    if literal_count > 286 || distance_count > 32 { return Err(()); }
    let mut code_lengths = [0u8; 19];
    for &slot in &ORDER[..code_count] { code_lengths[slot] = bits.read(3)? as u8; }
    let code_tree = DeflateTree::from_lengths(&code_lengths)?;
    let total = literal_count.checked_add(distance_count).ok_or(())?;
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        match code_tree.decode(bits)? {
            value @ 0..=15 => lengths.push(value as u8),
            16 => {
                let repeat = bits.read(2)? as usize + 3;
                let previous = *lengths.last().ok_or(())?;
                if lengths.len().checked_add(repeat).is_none_or(|end| end > total) { return Err(()); }
                lengths.extend(std::iter::repeat_n(previous, repeat));
            }
            17 => {
                let repeat = bits.read(3)? as usize + 3;
                if lengths.len().checked_add(repeat).is_none_or(|end| end > total) { return Err(()); }
                lengths.extend(std::iter::repeat_n(0, repeat));
            }
            18 => {
                let repeat = bits.read(7)? as usize + 11;
                if lengths.len().checked_add(repeat).is_none_or(|end| end > total) { return Err(()); }
                lengths.extend(std::iter::repeat_n(0, repeat));
            }
            _ => return Err(()),
        }
    }
    let distance_lengths = lengths.split_off(literal_count);
    if lengths.get(256).copied().unwrap_or(0) == 0 { return Err(()); }
    Ok((DeflateTree::from_lengths(&lengths)?, DeflateTree::from_lengths(&distance_lengths)?))
}

fn inflate_codes(bits: &mut DeflateBits<'_>, literal_tree: &DeflateTree, distance_tree: &DeflateTree, output: &mut Vec<u8>, output_limit: usize, over_limit: &mut bool) -> std::result::Result<(), ()> {
    const LENGTH_BASE: [usize; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
    const LENGTH_EXTRA: [usize; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
    const DISTANCE_BASE: [usize; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
    const DISTANCE_EXTRA: [usize; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
    loop {
        match literal_tree.decode(bits)? {
            literal @ 0..=255 => {
                if output.len() >= output_limit { *over_limit = true; return Err(()); }
                output.push(literal as u8);
            }
            256 => return Ok(()),
            code @ 257..=285 => {
                let slot = (code - 257) as usize;
                let length = LENGTH_BASE[slot].checked_add(bits.read(LENGTH_EXTRA[slot])? as usize).ok_or(())?;
                let distance_code = distance_tree.decode(bits)? as usize;
                if distance_code >= DISTANCE_BASE.len() { return Err(()); }
                let distance = DISTANCE_BASE[distance_code].checked_add(bits.read(DISTANCE_EXTRA[distance_code])? as usize).ok_or(())?;
                if distance == 0 || distance > output.len() { return Err(()); }
                if output.len().checked_add(length).is_none_or(|end| end > output_limit) { *over_limit = true; return Err(()); }
                for _ in 0..length {
                    let byte = output[output.len() - distance];
                    output.push(byte);
                }
            }
            _ => return Err(()),
        }
    }
}

fn inflate_gzip_member(bytes: &[u8], output_limit: usize, over_limit: &mut bool) -> std::result::Result<(Vec<u8>, usize), ()> {
    if bytes.len() < 18 || !bytes.starts_with(&[0x1f, 0x8b, 0x08]) { return Err(()); }
    let flags = bytes[3];
    if flags & 0xe0 != 0 { return Err(()); }
    let mut start = 10usize;
    if flags & 0x04 != 0 {
        let end = start.checked_add(2).ok_or(())?;
        let extra = u16::from_le_bytes(bytes.get(start..end).ok_or(())?.try_into().map_err(|_| ())?) as usize;
        start = end.checked_add(extra).ok_or(())?;
        if start > bytes.len() { return Err(()); }
    }
    for flag in [0x08, 0x10] {
        if flags & flag != 0 {
            let remaining = bytes.get(start..).ok_or(())?;
            let end = remaining.iter().position(|byte| *byte == 0).ok_or(())?;
            start = start.checked_add(end + 1).ok_or(())?;
        }
    }
    if flags & 0x02 != 0 { start = start.checked_add(2).ok_or(())?; }
    let body = bytes.get(start..).ok_or(())?;
    let mut bits = DeflateBits::new(body);
    let mut output = Vec::new();
    loop {
        let final_block = bits.read(1)? != 0;
        match bits.read(2)? {
            0 => {
                bits.align();
                let length = bits.read(16)? as usize;
                let inverse = bits.read(16)? as u16;
                if (length as u16) != !inverse { return Err(()); }
                if output.len().checked_add(length).is_none_or(|end| end > output_limit) { *over_limit = true; return Err(()); }
                for _ in 0..length { output.push(bits.read(8)? as u8); }
            }
            block_type @ (1 | 2) => {
                let (literal_tree, distance_tree) = if block_type == 1 { fixed_deflate_trees()? } else { dynamic_deflate_trees(&mut bits)? };
                inflate_codes(&mut bits, &literal_tree, &distance_tree, &mut output, output_limit, over_limit)?;
            }
            _ => return Err(()),
        }
        if final_block { break; }
    }
    let trailer = start.checked_add(bits.byte_offset()).ok_or(())?;
    let trailer_end = trailer.checked_add(8).ok_or(())?;
    let trailer_bytes = bytes.get(trailer..trailer_end).ok_or(())?;
    let expected_crc = u32::from_le_bytes(trailer_bytes[..4].try_into().map_err(|_| ())?);
    let expected_size = u32::from_le_bytes(trailer_bytes[4..].try_into().map_err(|_| ())?);
    if expected_size != output.len() as u32 || expected_crc != crc32(&output) { return Err(()); }
    Ok((output, trailer_end))
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 { crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1)); }
    }
    !crc
}

fn gunzip_for_scan(bytes: &[u8]) -> std::result::Result<Option<Vec<u8>>, ()> {
    if !bytes.starts_with(&[0x1f, 0x8b, 0x08]) { return Ok(None); }
    let mut over_limit = false;
    let mut output = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let remaining = bytes.get(offset..).ok_or(())?;
        let (member, consumed) = inflate_gzip_member(remaining, GZIP_SCAN_LIMIT - output.len(), &mut over_limit)?;
        if consumed == 0 { return Err(()); }
        offset = offset.checked_add(consumed).ok_or(())?;
        output.extend(member);
    }
    Ok(Some(output))
}

fn normalized_export_path(path: &str) -> &str {
    path.strip_prefix("./").unwrap_or(path)
}

/// Recover the export's withheld-file settings and environment variables from
/// the app module and env.toml that the exporter wrote together.
fn withheld_setting_metadata(kept: &BTreeMap<String, Vec<u8>>) -> Result<BTreeMap<String, (String, String)>> {
    let mut variables = BTreeMap::<String, String>::new();
    let mut withheld = BTreeMap::<String, String>::new();
    for (name, bytes) in kept {
        if name.ends_with("env.toml") {
            let text = std::str::from_utf8(bytes)
                .map_err(|_| "The exported env.toml is not UTF-8; withheld settings could not be checked.".to_owned())?;
            let mut in_settings = false;
            for line in text.lines() {
                let line = line.trim();
                if line.starts_with('[') && line.ends_with(']') {
                    in_settings = line == "[settings]";
                    continue;
                }
                if !in_settings || line.is_empty() || line.starts_with('#') { continue; }
                let Some((setting, value)) = line.split_once('=') else { continue; };
                let setting = setting.trim();
                let Ok(value) = parse(value.trim()) else { continue; };
                let Ok(value) = value.text() else { continue; };
                if let Some(variable) = value.strip_prefix("env:") {
                    variables.insert(setting.to_owned(), variable.to_owned());
                }
            }
        }
        if !name.ends_with("env.toml") {
            let Ok(text) = std::str::from_utf8(bytes) else { continue; };
            for line in text.lines() {
                let Some(encoded) = line.trim().strip_prefix("WITHHELD = ") else { continue; };
                let parsed = parse(encoded).map_err(|_| "The exported app metadata is invalid.".to_owned())?;
                let Obj(entries) = parsed else {
                    return Err("The exported app metadata is invalid.".into());
                };
                for (setting, file) in entries {
                    let file = file.text()?.to_owned();
                    withheld.insert(setting, normalized_export_path(&file).to_owned());
                }
            }
        }
    }
    let mut by_file = BTreeMap::new();
    for (setting, file) in withheld {
        let variable = variables.get(&setting).ok_or_else(|| {
            format!("The exported bundle has no environment variable for withheld setting {setting}; no protected file was written.")
        })?.clone();
        let handle = variable.to_ascii_lowercase().replace('_', "-");
        by_file.insert(file, (variable, handle));
    }
    Ok(by_file)
}

fn write_protected_secret(seed: &str, value: &str) -> Result<String> {
    let directory = secret_directory();
    std::fs::create_dir_all(&directory)
        .map_err(|error| format!("The secrets folder {} could not be created: {error}.", directory.display()))?;
    check_secret_folder(&directory)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
            .map_err(|error| format!("The secrets folder {} could not be made private: {error}.", directory.display()))?;
    }
    let expected = value.as_bytes();
    for count in 1..=99 {
        let suffix = if count == 1 { String::new() } else { format!("-{count}") };
        let stem_length = 63usize.saturating_sub(suffix.len());
        let candidate = format!("{}{suffix}", seed.chars().take(stem_length).collect::<String>());
        if !secret_handle(&candidate) { break; }
        let path = directory.join(&candidate);
        if let Ok(metadata) = std::fs::symlink_metadata(&path) {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(format!("The secret file {} is not a regular file.", path.display()));
            }
            let state = secret_state_of_metadata(&metadata);
            check_secret_owner(&state, &path)?;
            if metadata.len() <= MAX_PROTECTED_SECRET_FILE_BYTES as u64
                && std::fs::read(&path).ok().as_deref() == Some(expected)
            {
                remember_secret(&candidate, value);
                return Ok(candidate);
            }
            continue;
        }
        let temporary = directory.join(format!(".{candidate}.{}", new_computer_id()?));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&temporary) {
            Ok(mut file) => {
                if let Err(error) = file.write_all(expected).and_then(|_| file.sync_all()) {
                    let _ = std::fs::remove_file(&temporary);
                    return Err(format!("The protected secret file {} could not be written: {error}.", path.display()));
                }
                drop(file);
                match std::fs::hard_link(&temporary, &path) {
                    Ok(()) => {
                        remember_secret(&candidate, value);
                        std::fs::remove_file(&temporary).map_err(|error| format!("The protected secret {candidate} was saved, but its temporary file {} could not be removed: {error}.", temporary.display()))?;
                        return Ok(candidate);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        let _ = std::fs::remove_file(&temporary);
                        let metadata = std::fs::symlink_metadata(&path)
                            .map_err(|error| format!("The secret file {} could not be inspected: {error}.", path.display()))?;
                        if metadata.file_type().is_symlink() || !metadata.is_file() {
                            return Err(format!("The secret file {} is not a regular file.", path.display()));
                        }
                        check_secret_owner(&secret_state_of_metadata(&metadata), &path)?;
                        if metadata.len() <= MAX_PROTECTED_SECRET_FILE_BYTES as u64
                            && std::fs::read(&path).ok().as_deref() == Some(expected)
                        {
                            remember_secret(&candidate, value);
                            return Ok(candidate);
                        }
                    }
                    Err(error) => {
                        let _ = std::fs::remove_file(&temporary);
                        return Err(format!("The protected secret file {} could not be created: {error}.", path.display()));
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(format!("The protected secret file {} could not be created: {error}.", path.display())),
        }
    }
    Err(format!("REA has no handle free to keep a withheld file as, from {seed} on, in {}.", directory.display()))
}

/// Refuse secret-bearing bundle bytes and retain withheld bytes in owner-only secret files.
pub fn protect_capture_export(
    path: &Path,
    id: &str,
    kept: &BTreeMap<String, Vec<u8>>,
    withheld: &BTreeMap<String, Vec<u8>>,
) -> Result<Json> {
    let _ = computer_record(path, id)?;
    let secrets = secrets_for_export()?;
    let mut held = BTreeMap::<String, BTreeSet<String>>::new();
    let mut unchecked_gzip = Vec::new();
    for (name, bytes) in kept {
        let name_bytes = normalized_export_path(name).as_bytes();
        let inner = if secrets.is_empty() { Ok(None) } else { gunzip_for_scan(bytes) };
        let inner_bytes = match inner {
            Ok(inner) => inner,
            Err(()) => {
                unchecked_gzip.push(name.clone());
                None
            }
        };
        for (handle, secret) in &secrets {
            if bytes_hold_secret(name_bytes, secret)
                || bytes_hold_secret(bytes, secret)
                || inner_bytes.as_deref().is_some_and(|inner| bytes_hold_secret(inner, secret))
            {
                held.entry(handle.clone()).or_default().insert(name.clone());
            }
        }
    }
    if !held.is_empty() {
        let detail = held.iter().map(|(handle, files)| format!("{handle} in {}", files.iter().cloned().collect::<Vec<_>>().join(", "))).collect::<Vec<_>>().join("; ");
        return Err(format!("The export bundle holds a declared secret ({detail}); no bundle file was published."));
    }
    if !unchecked_gzip.is_empty() {
        return Err(format!(
            "REA could not check inside {}: each is a gzip file that expands past 64 MiB or could not be decompressed, so REA wrote none of the bundle.",
            unchecked_gzip.join(", ")
        ));
    }
    let metadata = withheld_setting_metadata(kept)?;
    let mut protected = Vec::new();
    for (file, bytes) in withheld {
        if bytes.len() > MAX_WITHHELD_BYTES {
            return Err(format!("The withheld file {} is larger than 48 KiB and cannot fit a deploy setting; no bundle file was published.", normalized_export_path(file)));
        }
        let (variable, handle_seed) = metadata.get(normalized_export_path(file)).ok_or_else(|| {
            format!("The exported app has no setting for withheld file {}; no protected file was written.", normalized_export_path(file))
        })?;
        let encoded = base64(bytes);
        let handle = write_protected_secret(handle_seed, &encoded)?;
        protected.push(obj(vec![
            ("file", s(normalized_export_path(file))),
            ("variable", s(variable)),
            ("handle", s(&handle)),
        ]));
    }
    Ok(obj(vec![("withheld_files", Arr(protected))]))
}

/// Hold the driver of a computer this server started, so a later action on it
/// reaches that driver.
pub(crate) fn register(computer_id: &str, endpoint: DriverEndpoint) {
    registry()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .insert(computer_id.to_owned(), endpoint);
}

/// One computer's running state: how many actions it has taken, and the lock
/// that keeps them one at a time.
#[derive(Clone, Default)]
struct ComputerState {
    total: Arc<AtomicU64>,
    turn: Arc<Turns>,
    /// The one driver session this computer's actions share.
    session: Arc<Mutex<Option<DriverSession>>>,
    /// Applied action indexes a witness uses to admit the next stage.
    marks: Arc<Mutex<ActionMarks>>,
    /// The actions kept for the witness record, within the original caps.
    log: Arc<Mutex<ActionLog>>,
}

struct ActionMarks {
    last_applied: BTreeMap<String, i64>,
    /// -1 until a reset loses its reply. Zero is a real action index.
    last_unsettled_reset: i64,
}

impl Default for ActionMarks {
    fn default() -> Self {
        Self {
            last_applied: BTreeMap::new(),
            last_unsettled_reset: -1,
        }
    }
}

/// Indexes a witness reads: the next action index, the last applied index of
/// each action, and a reset whose reply was lost. A missing action is -1.
pub(crate) struct WitnessActivity {
    pub total: u64,
    pub last_applied: BTreeMap<String, i64>,
    pub last_unsettled_reset: i64,
}

/// One kept action. `bytes` is JSON.stringify of the entry, in the log's key order.
struct KeptAction {
    index: u64,
    entry: Json,
    bytes: usize,
}

/// The latest actions, oldest first, within 256 entries and 256 KiB.
#[derive(Default)]
struct ActionLog {
    kept: VecDeque<KeptAction>,
    bytes: usize,
    total: u64,
}

const LOGGED_TEXT_BYTES: usize = 1024;
const LOGGED_LIST_ITEMS: usize = 64;
const LOGGED_ACTIONS: usize = 256;
const LOGGED_BYTES: usize = 256 * 1024;

/// The witness's copy of the log, taken once when the record is first saved.
pub(crate) struct LoggedActions {
    pub entries: Json,
    pub dropped: u64,
}

pub(crate) fn logged_actions(computer_id: &str) -> LoggedActions {
    let state = computer_state(computer_id);
    let log = state.log.lock().unwrap_or_else(|poison| poison.into_inner());
    LoggedActions {
        entries: Arr(log.kept.iter().map(|kept| kept.entry.clone()).collect()),
        dropped: log.total.saturating_sub(log.kept.len() as u64),
    }
}

fn iso_now() -> String {
    let Ok(elapsed) = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH) else {
        return "1970-01-01T00:00:00.000Z".into();
    };
    let days = (elapsed.as_secs() / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era = (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    year += if month <= 2 { 1 } else { 0 };
    let seconds = elapsed.as_secs() % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        seconds / 3_600,
        seconds % 3_600 / 60,
        seconds % 60,
        elapsed.subsec_millis()
    )
}

fn redact_text(text: &str) -> String {
    let mut spellings = Vec::new();
    let secrets = known_secrets().lock().unwrap_or_else(|poison| poison.into_inner());
    for (handle, values) in secrets.iter() {
        for value in values {
            if value.chars().count() < MIN_SECRET_CHARACTERS {
                continue;
            }
            for spelling in secret_spellings(value) {
                let Ok(spelling) = String::from_utf8(spelling) else { continue };
                if spelling.chars().count() >= MIN_SECRET_CHARACTERS {
                    spellings.push((spelling, handle.clone()));
                }
            }
        }
    }
    drop(secrets);
    spellings.sort_by(|left, right| right.0.len().cmp(&left.0.len()).then(left.1.cmp(&right.1)));
    let mut out = text.to_owned();
    for (spelling, handle) in spellings {
        if spelling.is_empty() {
            continue;
        }
        out = out.replace(&spelling, &format!("<secret:{handle}>"));
    }
    out
}

/// Keys in the order `Json::string` emits: first insertion, then any key
/// written through the map API.
fn object_key_order(fields: &crate::JsonObject) -> Vec<String> {
    let mut listed = Vec::new();
    for key in &fields.order {
        if fields.map.contains_key(key) && !listed.iter().any(|item: &String| item == key) {
            listed.push(key.clone());
        }
    }
    for key in fields.map.keys() {
        if !listed.iter().any(|item| item == key) {
            listed.push(key.clone());
        }
    }
    listed
}

/// Redact every string the witness record keeps, including object member names.
pub(crate) fn redact_json(value: &Json) -> Json {
    match value {
        Str(text) => s(&redact_text(text)),
        Arr(items) => Arr(items.iter().map(redact_json).collect()),
        Obj(fields) => {
            let mut kept = crate::JsonObject::new();
            for key in object_key_order(fields) {
                if let Some(item) = fields.map.get(&key) {
                    kept.insert(redact_text(&key), redact_json(item));
                }
            }
            Obj(kept)
        }
        other => other.clone(),
    }
}

fn utf8_head(text: &str, maximum: usize) -> (String, bool) {
    if text.len() <= maximum {
        return (text.to_owned(), false);
    }
    let mut end = maximum;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (text[..end].to_owned(), true)
}

/// JSON.stringify's spelling of one JSON number lexeme.
/// A value that is not a finite number is left unchanged, except that a
/// non-finite lexeme becomes null, which is what JSON.stringify emits.
pub(crate) fn json_number(raw: &str) -> String {
    let Ok(value) = raw.parse::<f64>() else {
        return raw.to_owned();
    };
    json_number_value(value)
}

fn json_number_value(value: f64) -> String {
    if !value.is_finite() {
        return "null".into();
    }
    if value == 0.0 {
        return "0".into();
    }
    let raw_short = value.to_string();
    let (mantissa, exponent) = match raw_short.find(['e', 'E']) {
        Some(index) => (
            raw_short[..index].to_owned(),
            raw_short[index + 1..].parse::<i32>().unwrap_or(0),
        ),
        None => (raw_short, 0),
    };
    let negative = mantissa.starts_with('-');
    let unsigned = mantissa.strip_prefix('-').unwrap_or(&mantissa);
    let decimal = unsigned.find('.').unwrap_or(unsigned.len());
    let mut digits: String = unsigned.chars().filter(|character| *character != '.').collect();
    let mut decimal_position = decimal as i32 + exponent;
    let leading = digits.bytes().take_while(|byte| *byte == b'0').count();
    digits.drain(..leading);
    decimal_position -= leading as i32;
    while digits.ends_with('0') && digits.len() > 1 {
        digits.pop();
    }
    if digits.is_empty() {
        return "0".into();
    }
    render_closest(value, &digits, decimal_position, negative)
}

fn render_closest(value: f64, digits: &str, decimal_position: i32, negative: bool) -> String {
    let mut best = spell_json_number(digits, decimal_position, negative);
    let mut best_gap = scaled_gap(value, &best);
    let last = digits.as_bytes().last().copied().unwrap_or(b'0');
    if !(b'0'..=b'9').contains(&last) {
        return best;
    }
    let last = last - b'0';
    for neighbor in [last.wrapping_sub(1), last + 1] {
        if neighbor > 9 || neighbor == 0 && digits.len() == 1 {
            continue;
        }
        let mut alt_digits = digits.to_owned();
        let end = alt_digits.len() - 1;
        alt_digits.replace_range(end.., &neighbor.to_string());
        if alt_digits.ends_with('0') {
            continue;
        }
        let alt = spell_json_number(&alt_digits, decimal_position, negative);
        if alt.parse::<f64>().ok().filter(|parsed| parsed.to_bits() == value.to_bits()).is_none() {
            continue;
        }
        let alt_gap = scaled_gap(value, &alt);
        let (Some(best_gap_value), Some(alt_gap_value)) = (best_gap.clone(), alt_gap) else {
            continue;
        };
        let order = alt_gap_value.cmp_unsigned(&best_gap_value);
        let even_wins = order == NumberOrder::Equal && neighbor % 2 == 0 && last % 2 == 1;
        if order == NumberOrder::Less || even_wins {
            best = alt;
            best_gap = Some(alt_gap_value);
        }
    }
    best
}

fn spell_json_number(digits: &str, decimal_position: i32, negative: bool) -> String {
    let sign = if negative { "-" } else { "" };
    if (-5..=21).contains(&decimal_position) {
        let body = if decimal_position <= 0 {
            format!("0.{}{}", "0".repeat((-decimal_position) as usize), digits)
        } else if decimal_position as usize >= digits.len() {
            format!("{}{}", digits, "0".repeat(decimal_position as usize - digits.len()))
        } else {
            let split = decimal_position as usize;
            format!("{}.{}", &digits[..split], &digits[split..])
        };
        format!("{sign}{body}")
    } else {
        let exponent = decimal_position - 1;
        let fraction = if digits.len() > 1 {
            format!(".{}", &digits[1..])
        } else {
            String::new()
        };
        let exponent_text = if exponent >= 0 {
            format!("+{exponent}")
        } else {
            exponent.to_string()
        };
        format!("{sign}{}{fraction}e{exponent_text}", &digits[..1])
    }
}

#[derive(Clone)]
struct Big {
    limbs: Vec<u32>,
}

impl Big {
    fn from_u64(mut value: u64) -> Self {
        let mut limbs = Vec::new();
        if value == 0 {
            limbs.push(0);
        }
        while value > 0 {
            limbs.push(value as u32);
            value >>= 32;
        }
        Self { limbs }
    }

    fn mul_u32(&mut self, factor: u32) {
        if factor == 0 || self.is_zero() {
            self.limbs.clear();
            self.limbs.push(0);
            return;
        }
        if factor == 1 {
            return;
        }
        let mut carry = 0u64;
        for limb in &mut self.limbs {
            let product = *limb as u64 * factor as u64 + carry;
            *limb = product as u32;
            carry = product >> 32;
        }
        if carry > 0 {
            self.limbs.push(carry as u32);
        }
    }

    fn shl(&mut self, bits: u32) {
        if bits == 0 || self.is_zero() {
            return;
        }
        let words = (bits / 32) as usize;
        let rem = bits % 32;
        if rem > 0 {
            let mut carry = 0u32;
            for limb in &mut self.limbs {
                let next = *limb >> (32 - rem);
                *limb = (*limb << rem) | carry;
                carry = next;
            }
            if carry > 0 {
                self.limbs.push(carry);
            }
        }
        if words > 0 {
            let mut next = vec![0; words];
            next.append(&mut self.limbs);
            self.limbs = next;
        }
    }

    fn is_zero(&self) -> bool {
        self.limbs.iter().all(|limb| *limb == 0)
    }

    fn cmp_unsigned(&self, other: &Self) -> NumberOrder {
        let left = self.significant();
        let right = other.significant();
        match left.cmp(&right) {
            NumberOrder::Equal => {}
            order => return order,
        }
        for index in (0..left).rev() {
            let a = self.limbs[index];
            let b = other.limbs.get(index).copied().unwrap_or(0);
            match a.cmp(&b) {
                NumberOrder::Equal => {}
                order => return order,
            }
        }
        NumberOrder::Equal
    }

    fn significant(&self) -> usize {
        self.limbs.iter().rposition(|limb| *limb != 0).map(|index| index + 1).unwrap_or(0)
    }

    fn sub_unsigned(&self, other: &Self) -> Self {
        let mut limbs = self.limbs.clone();
        let mut borrow = 0i64;
        let width = limbs.len().max(other.limbs.len());
        limbs.resize(width, 0);
        for index in 0..width {
            let rhs = other.limbs.get(index).copied().unwrap_or(0) as i64;
            let current = limbs[index] as i64 - rhs - borrow;
            if current < 0 {
                limbs[index] = (current + (1i64 << 32)) as u32;
                borrow = 1;
            } else {
                limbs[index] = current as u32;
                borrow = 0;
            }
        }
        Self { limbs }
    }
}

fn scaled_gap(value: f64, text: &str) -> Option<Big> {
    let bits = value.to_bits();
    let value_negative = bits >> 63 != 0;
    let biased = ((bits >> 52) & 0x7ff) as i32;
    let mut mantissa = bits & ((1u64 << 52) - 1);
    let power = if biased == 0 {
        if mantissa == 0 {
            return Some(Big::from_u64(0));
        }
        1 - 1023 - 52
    } else {
        mantissa |= 1u64 << 52;
        biased - 1023 - 52
    };
    let text_negative = text.starts_with('-');
    let body = text.trim_start_matches(['+', '-']);
    let (coefficient, tens) = decimal_parts(body)?;
    if value_negative != text_negative && !coefficient.is_zero() && mantissa != 0 {
        return None;
    }
    // value = mantissa * 2^power, text = coefficient * 10^tens.
    let mut exact = Big::from_u64(mantissa);
    let mut decimal = coefficient;
    if power > 0 {
        exact.shl(power as u32);
    } else if power < 0 {
        decimal.shl((-power) as u32);
    }
    if tens > 0 {
        for _ in 0..tens {
            decimal.mul_u32(10);
        }
    } else if tens < 0 {
        for _ in 0..(-tens) {
            exact.mul_u32(10);
        }
    }
    Some(match exact.cmp_unsigned(&decimal) {
        NumberOrder::Less => decimal.sub_unsigned(&exact),
        _ => exact.sub_unsigned(&decimal),
    })
}

fn decimal_parts(body: &str) -> Option<(Big, i32)> {
    let (mantissa, exponent) = match body.find(['e', 'E']) {
        Some(index) => (&body[..index], body[index + 1..].parse::<i32>().ok()?),
        None => (body, 0),
    };
    let (whole, fraction) = match mantissa.split_once('.') {
        Some((whole, fraction)) => (whole, fraction),
        None => (mantissa, ""),
    };
    if whole.is_empty() || !whole.bytes().all(|byte| byte.is_ascii_digit()) || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let mut coefficient = Big::from_u64(0);
    for byte in whole.bytes().chain(fraction.bytes()) {
        coefficient.mul_u32(10);
        add_small(&mut coefficient, (byte - b'0') as u32);
    }
    Some((coefficient, exponent - fraction.len() as i32))
}

fn add_small(value: &mut Big, small: u32) {
    let mut carry = small as u64;
    for limb in &mut value.limbs {
        let sum = *limb as u64 + carry;
        *limb = sum as u32;
        carry = sum >> 32;
        if carry == 0 {
            return;
        }
    }
    if carry > 0 {
        value.limbs.push(carry as u32);
    }
}

fn bound_value(value: &Json) -> (Json, bool) {
    match value {
        Num(text) => (Num(json_number(text)), false),
        Str(text) => {
            let (text, cut) = utf8_head(&redact_text(text), LOGGED_TEXT_BYTES);
            (s(&text), cut)
        }
        Arr(items) => {
            let omitted = items.len() > LOGGED_LIST_ITEMS;
            let mut cut = omitted;
            let kept = items.iter().take(LOGGED_LIST_ITEMS).map(|item| {
                let (value, item_cut) = bound_value(item);
                cut |= item_cut;
                value
            }).collect();
            (Arr(kept), cut)
        }
        Obj(fields) => {
            let mut cut = false;
            let mut kept = crate::JsonObject::new();
            for key in object_key_order(fields) {
                let Some(item) = fields.map.get(&key) else { continue };
                let (value, item_cut) = bound_value(item);
                cut |= item_cut;
                kept.insert(redact_text(&key), value);
            }
            (Obj(kept), cut)
        }
        other => (other.clone(), false),
    }
}

fn action_entry(index: u64, action: &str, tool: &str, arguments: Json, truncated: &[String], started: &str, ended: Option<&str>, outcome: &str) -> Json {
    let mut fields = vec![
        ("index", Num(index.to_string())),
        ("action", s(action)),
        ("tool", s(tool)),
        ("arguments", arguments),
    ];
    if !truncated.is_empty() {
        fields.push(("truncated_arguments", Arr(truncated.iter().map(|name| s(name)).collect())));
    }
    fields.push(("started_at", s(started)));
    fields.push(("ended_at", ended.map(s).unwrap_or(Null)));
    fields.push(("outcome", s(outcome)));
    obj(fields)
}

fn log_begin(state: &ComputerState, index: u64, action: &str, tool: &str, arguments: &Json) {
    let (bounded, _cut) = bound_value(arguments);
    let truncated = if let Obj(fields) = arguments {
        fields.iter().filter_map(|(name, value)| {
            let (_bounded, cut) = bound_value(value);
            cut.then(|| redact_text(name))
        }).collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let entry = action_entry(index, action, tool, bounded, &truncated, &iso_now(), None, "pending");
    let bytes = entry.string().len();
    let mut log = state.log.lock().unwrap_or_else(|poison| poison.into_inner());
    log.total = index + 1;
    log.bytes += bytes;
    log.kept.push_back(KeptAction { index, entry, bytes });
    while log.kept.len() > LOGGED_ACTIONS || log.bytes > LOGGED_BYTES {
        if let Some(oldest) = log.kept.pop_front() {
            log.bytes = log.bytes.saturating_sub(oldest.bytes);
        } else {
            break;
        }
    }
}

fn log_settle(state: &ComputerState, action: &str, index: u64, outcome: &str, unsettled: bool) {
    if outcome == "applied" {
        note_applied(state, action, index);
    }
    if unsettled && action == "reset" {
        state.marks.lock().unwrap_or_else(|poison| poison.into_inner()).last_unsettled_reset = index as i64;
    }
    let ended = iso_now();
    let mut log = state.log.lock().unwrap_or_else(|poison| poison.into_inner());
    let Some(slot) = log.kept.iter().position(|kept| kept.index == index) else { return };
    let mut entry = log.kept[slot].entry.clone();
    if let Obj(fields) = &mut entry {
        fields.insert("outcome".into(), s(outcome));
        fields.insert("ended_at".into(), s(&ended));
    }
    let bytes = entry.string().len();
    log.bytes = log.bytes.saturating_sub(log.kept[slot].bytes).saturating_add(bytes);
    log.kept[slot] = KeptAction { index, entry, bytes };
    while log.kept.len() > LOGGED_ACTIONS || log.bytes > LOGGED_BYTES {
        if let Some(oldest) = log.kept.pop_front() {
            log.bytes = log.bytes.saturating_sub(oldest.bytes);
        } else {
            break;
        }
    }
}

pub(crate) fn witness_activity(computer_id: &str) -> WitnessActivity {
    let state = computer_state(computer_id);
    let marks = state.marks.lock().unwrap_or_else(|poison| poison.into_inner());
    WitnessActivity {
        total: state.total.load(Ordering::SeqCst),
        last_applied: marks.last_applied.clone(),
        last_unsettled_reset: marks.last_unsettled_reset,
    }
}

fn note_applied(state: &ComputerState, action: &str, index: u64) {
    state
        .marks
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .last_applied
        .insert(action.to_owned(), index as i64);
}

/// The turns one computer's calls take: each call waits for the one before
/// it, and a call that is cancelled stops waiting at once.
///
/// The calls are held in the order they arrived, so two overlapping actions
/// run in that order and not in the order the operating system happens to wake
/// their waiters. Each call takes its place in that order as it arrives, and
/// the place is kept even when the call is cancelled before it runs, so the
/// call after it still waits for the one before it.
#[derive(Clone)]
struct Turns {
    inner: Arc<TurnQueue>,
}

/// One computer's queue of waiting calls.
struct TurnQueue {
    /// The calls waiting for their turn, keyed by arrival order. The same lock
    /// owns the active call and close state, so close can cancel every current
    /// call without letting a later call slip in ahead of it.
    state: Mutex<TurnQueueState>,
    /// Woken when a turn ends or a waiting call is cancelled.
    wake: Condvar,
}

/// Queue state held together so close can mark and cancel turns atomically.
struct TurnQueueState {
    waiting: BTreeMap<u64, Arc<AtomicBool>>,
    holder: Option<(u64, Arc<AtomicBool>)>,
    order: u64,
    closing: bool,
    close_turn_pending: bool,
    closed: bool,
}

impl Default for Turns {
    /// A computer that has taken no call yet has its turn free.
    fn default() -> Self {
        Turns {
            inner: Arc::new(TurnQueue {
                state: Mutex::new(TurnQueueState {
                    waiting: BTreeMap::new(),
                    holder: None,
                    order: 0,
                    closing: false,
                    close_turn_pending: false,
                    closed: false,
                }),
                wake: Condvar::new(),
            }),
        }
    }
}

impl Turns {
    /// Wait for this computer's turn, or stop waiting when the call is
    /// cancelled.
    fn take(&self, cancelled: &impl Fn() -> bool) -> Result<TurnGuard> {
        let mut state = self.inner.state.lock().unwrap_or_else(|poison| poison.into_inner());
        if state.closing || state.closed {
            return Err("The build computer is closing or has closed.".into());
        }
        let place = state.order;
        state.order = state.order.wrapping_add(1);
        let cancellation = Arc::new(AtomicBool::new(false));
        state.waiting.insert(place, Arc::clone(&cancellation));
        loop {
            if cancelled() || cancellation.load(Ordering::SeqCst) || state.closing || state.closed {
                state.waiting.remove(&place);
                self.inner.wake.notify_all();
                return Err("Request cancelled".into());
            }
            if state.holder.is_none()
                && state.waiting.first_key_value().is_some_and(|(first, _)| *first == place)
            {
                state.waiting.remove(&place);
                state.holder = Some((place, Arc::clone(&cancellation)));
                return Ok(TurnGuard {
                    queue: Arc::clone(&self.inner),
                    place,
                    cancellation,
                    close_turn: false,
                });
            }
            let (guard, _) = self.inner
                .wake
                .wait_timeout(state, Duration::from_millis(CANCEL_POLL_MS))
                .unwrap_or_else(|poison| poison.into_inner());
            state = guard;
        }
    }

    /// Cancel the active call and every waiter, then take the next turn as the
    /// close owner. A failed teardown leaves admission closed; a later close
    /// may retry after this close turn releases ownership.
    fn begin_close(&self) -> Result<TurnGuard> {
        let mut state = self.inner.state.lock().unwrap_or_else(|poison| poison.into_inner());
        if state.close_turn_pending || state.closed {
            return Err("The build computer is already closing or has closed.".into());
        }
        state.closing = true;
        state.close_turn_pending = true;
        if let Some((_, cancellation)) = &state.holder {
            cancellation.store(true, Ordering::SeqCst);
        }
        for cancellation in state.waiting.values() {
            cancellation.store(true, Ordering::SeqCst);
        }
        let place = state.order;
        state.order = state.order.wrapping_add(1);
        let cancellation = Arc::new(AtomicBool::new(false));
        state.waiting.insert(place, Arc::clone(&cancellation));
        self.inner.wake.notify_all();
        loop {
            if state.holder.is_none()
                && state.waiting.first_key_value().is_some_and(|(first, _)| *first == place)
            {
                state.waiting.remove(&place);
                state.holder = Some((place, Arc::clone(&cancellation)));
                return Ok(TurnGuard {
                    queue: Arc::clone(&self.inner),
                    place,
                    cancellation,
                    close_turn: true,
                });
            }
            let (guard, _) = self.inner
                .wake
                .wait_timeout(state, Duration::from_millis(CANCEL_POLL_MS))
                .unwrap_or_else(|poison| poison.into_inner());
            state = guard;
        }
    }
}

/// The one turn a computer's call holds; it is given back when the call ends.
struct TurnGuard {
    queue: Arc<TurnQueue>,
    place: u64,
    cancellation: Arc<AtomicBool>,
    close_turn: bool,
}

impl TurnGuard {
    fn cancelled(&self) -> bool {
        self.cancellation.load(Ordering::SeqCst)
    }

    fn finish_close(&self) {
        if self.close_turn {
            let mut state = self.queue.state.lock().unwrap_or_else(|poison| poison.into_inner());
            state.closed = true;
            state.closing = false;
            state.close_turn_pending = false;
        }
    }
}

impl Drop for TurnGuard {
    fn drop(&mut self) {
        let mut state = self.queue.state.lock().unwrap_or_else(|poison| poison.into_inner());
        if state.holder.as_ref().is_some_and(|(place, _)| *place == self.place) {
            state.holder = None;
        }
        if self.close_turn {
            state.close_turn_pending = false;
        }
        self.queue.wake.notify_all();
    }
}

/// A per-computer turn shared by UI actions and capture operations.
pub(crate) struct ComputerTurn {
    computer_id: String,
    state: ComputerState,
    _guard: TurnGuard,
}

impl ComputerTurn {
    /// The cancellation flag owned by this turn. Data-plane requests observe
    /// the same flag as UI actions when close aborts the computer's work.
    pub(crate) fn cancellation(&self) -> Arc<AtomicBool> {
        Arc::clone(&self._guard.cancellation)
    }
}

/// Queue one operation on a computer behind its earlier UI actions and steps.
pub(crate) fn take_computer_turn(
    root: &Path,
    computer_id: &str,
    cancelled: &impl Fn() -> bool,
) -> Result<ComputerTurn> {
    if discover(root, computer_id).is_none() {
        return Err("No build computer has this id in this REA server; start one with start_build_computer.".into());
    }
    let state = computer_state(computer_id);
    // The guard owns its queue, so it can outlive this local state clone while
    // the capture module keeps the whole operation in its turn.
    let guard = state.turn.take(cancelled)?;
    Ok(ComputerTurn {
        computer_id: computer_id.to_owned(),
        state,
        _guard: guard,
    })
}

/// The state of one computer, kept for as long as this server runs.
fn computer_state(computer_id: &str) -> ComputerState {
    static STATES: OnceLock<Mutex<BTreeMap<String, ComputerState>>> = OnceLock::new();
    let mut states = STATES
        .get_or_init(|| Mutex::new(BTreeMap::new()))
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    states.entry(computer_id.to_owned()).or_default().clone()
}

/// What one action returned: its value, and the content blocks the driver sent.
pub(crate) struct ActionOutcome {
    pub value: Json,
    pub content: Vec<Json>,
}

/// Forward one action to the driver of a running build computer.
pub(crate) fn act_on(root: &Path, args: &Json, cancelled: &impl Fn() -> bool) -> Result<ActionOutcome> {
    let computer_id = field(args, "computer_id")?.to_owned();
    let action = field(args, "action")?.to_owned();
    let Some(endpoint) = discover(root, &computer_id) else {
        return Err(
            "No build computer has this id in this REA server; start one with start_build_computer.".into(),
        );
    };
    let call = driver_call(&action, args)?;
    let state = computer_state(&computer_id);
    // The call waits for the one before it, and stops waiting as soon as it
    // is cancelled: a cancelled call never takes the turn of the computer.
    let _turn = state.turn.take(cancelled)?;
    let turn_cancelled = || cancelled() || _turn.cancelled();
    if turn_cancelled() {
        return Err("Request cancelled".into());
    }
    let index = state.total.fetch_add(1, Ordering::SeqCst);
    forward(&endpoint, &state, &computer_id, &action, &call, index, &turn_cancelled)
}

/// Forward one action while its caller already owns the computer's shared
/// turn. Capture steps use this for their screenshots without re-queueing and
/// deadlocking behind their own turn.
pub(crate) fn act_on_in_turn(
    root: &Path,
    args: &Json,
    cancelled: &impl Fn() -> bool,
    turn: &ComputerTurn,
) -> Result<ActionOutcome> {
    let computer_id = field(args, "computer_id")?.to_owned();
    if computer_id != turn.computer_id {
        return Err("A computer action cannot use another computer's turn.".into());
    }
    let action = field(args, "action")?.to_owned();
    let Some(endpoint) = discover(root, &computer_id) else {
        return Err(
            "No build computer has this id in this REA server; start one with start_build_computer.".into(),
        );
    };
    let call = driver_call(&action, args)?;
    let turn_cancelled = || cancelled() || turn._guard.cancelled();
    if turn_cancelled() {
        return Err("Request cancelled".into());
    }
    let index = turn.state.total.fetch_add(1, Ordering::SeqCst);
    forward(&endpoint, &turn.state, &computer_id, &action, &call, index, &turn_cancelled)
}

/// Start a build computer from the request object accepted by start_build_computer.
///
/// `args` is the tool's parsed `{source, screenshot?}` object. The helper's
/// process is retained with the returned computer; closing it ends the helper,
/// verifies the sandbox teardown, and removes a request-built private bundle.
pub fn start_from_request(
    root: &Path,
    args: &Json,
    cancelled: &impl Fn() -> bool,
) -> Result<ActionOutcome> {
    only_fields(args, &["source", "screenshot"], "arguments")?;
    let source = args.get("source")?;
    let kind = field(source, "kind")?;
    let screenshot_args = match args.get("screenshot") {
        Ok(value) => value.clone(),
        Err(_) => obj(Vec::new()),
    };
    validate_initial_screenshot(&screenshot_args)?;
    let screenshot_call = driver_call("screenshot", &screenshot_args)?;
    let request = if kind == "request" {
        validate_build_request(source)?;
        Some(source.clone())
    } else if kind == "bundle" {
        // The helper resolves its runner before it reads the bundle folder,
        // so a missing runner is reported even when the folder is absent.
        if let Err(error) = build_programs("start_build_computer") {
            return Err(runner_start_error(error));
        }
        validate_bundle_source(source)?;
        None
    } else {
        return Err("source.kind must be request or bundle.".into());
    };
    let id = new_computer_id()?;
    let computer_root = root.join("build-computers");
    std::fs::create_dir_all(&computer_root).map_err(|error| {
        format!("The build-computer folder {} could not be created: {error}.", computer_root.display())
    })?;
    let workspace = if request.is_some() {
        let path = computer_root.join(format!(".{id}"));
        std::fs::create_dir(&path).map_err(|error| format!("The private build bundle folder {} could not be created: {error}.", path.display()))?;
        Some(path)
    } else {
        None
    };
    let bundle = if let Some(request) = request.as_ref() {
        match render_request_bundle(request, workspace.as_deref().expect("request owns a workspace")) {
            Ok((bundle, name, extra_packages)) => (bundle, name, extra_packages),
            Err(error) => {
                if let Some(workspace) = workspace.as_deref() {
                    let _ = std::fs::remove_dir_all(workspace);
                }
                return Err(error);
            }
        }
    } else {
        let path = PathBuf::from(field(source, "path")?);
        let name = path.to_string_lossy().into_owned();
        (path, name, Vec::new())
    };
    let (runner, docker) = match build_programs("start_build_computer") {
        Ok(programs) => programs,
        Err(error) => {
            if let Some(workspace) = workspace.as_deref() { let _ = std::fs::remove_dir_all(workspace); }
            return Err(runner_start_error(error));
        }
    };
    let mut environment = Vec::new();
    let settings_result = (|| -> Result<()> {
        if let Some(source_settings) = source.get("settings").ok() {
            for (variable, handle_value) in json_object(source_settings, "source.settings")? {
                let handle = handle_value.text()?;
                let secret = read_secret_setting(handle)?;
                remember_secret(handle, &secret);
                environment.push((variable.clone(), secret));
            }
        }
        Ok(())
    })();
    if let Err(error) = settings_result {
        if let Some(workspace) = workspace.as_deref() { let _ = std::fs::remove_dir_all(workspace); }
        return Err(error);
    }
    if cancelled() {
        if let Some(workspace) = workspace.as_deref() {
            let _ = std::fs::remove_dir_all(workspace);
        }
        return Err("Request cancelled".into());
    }
    let helper_script = workspace
        .as_deref()
        .map(|path| path.join("build-runner"))
        .unwrap_or_else(|| computer_root.join(format!(".{id}-build-runner")));
    // The invocation is governed by the REA runner contract
    // (docs/runner-contract.md): run <bundle> --task smoke --keep
    // --env-sandbox local --no-emulate, with the handshake and teardown
    // semantics the contract defines. The runner passed conformance above.
    let mut command = Command::new(&runner);
    command
        .arg("run")
        .arg(&bundle.0)
        .args(["--task", "smoke", "--keep", "--env-sandbox", "local", "--no-emulate"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(docker) = docker.as_deref() {
        command.env("REA_DOCKER_COMMAND", docker);
    }
    for (name, value) in &environment {
        command.env(name, value);
    }
    let mut helper = command.spawn().map_err(|error| {
        remove_start_artifacts(workspace.as_deref(), &helper_script);
        format!("REA's build runner could not be started with {}: {error}.", runner.display())
    })?;
    let stdout = match helper.stdout.take() {
        Some(stdout) => stdout,
        None => {
            kill_helper_tree(&mut helper);
            remove_start_artifacts(workspace.as_deref(), &helper_script);
            return Err("The computer helper's handshake stream could not be opened.".into());
        }
    };
    let stderr = match helper.stderr.take() {
        Some(stderr) => stderr,
        None => {
            kill_helper_tree(&mut helper);
            remove_start_artifacts(workspace.as_deref(), &helper_script);
            return Err("The computer helper's diagnostic stream could not be opened.".into());
        }
    };
    let diagnostics = Arc::new(Mutex::new(Vec::<u8>::new()));
    let (line_sender, line_receiver) = mpsc::channel::<Vec<u8>>();
    spawn_runner_reader(stdout, line_sender.clone(), Arc::clone(&diagnostics));
    spawn_runner_reader(stderr, line_sender.clone(), Arc::clone(&diagnostics));
    drop(line_sender);
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut sandbox_id = String::new();
        let mut mcp_url = String::new();
        for bytes in line_receiver {
            let line = String::from_utf8_lossy(&bytes);
            if sandbox_id.is_empty() { sandbox_id = runner_sandbox_id(&line).unwrap_or_default(); }
            if mcp_url.is_empty() { mcp_url = runner_mcp_url(&line).unwrap_or_default(); }
            if !sandbox_id.is_empty() && !mcp_url.is_empty() {
                let value = obj(vec![
                    ("sandbox_id", s(&sandbox_id)),
                    ("mcp_url", s(&mcp_url)),
                    ("base_url", s(&runner_base_url(&mcp_url))),
                ]).string();
                let bytes = value.into_bytes();
                let read = bytes.len();
                let _ = sender.send((Ok(read), bytes));
                return;
            }
        }
        let _ = sender.send((Ok(0), Vec::new()));
    });
    let handshake = loop {
        if cancelled() {
            return Err(cancelled_start(
                root,
                &id,
                helper,
                receiver,
                workspace,
                helper_script,
                docker,
            ));
        }
        match receiver.recv_timeout(Duration::from_millis(CANCEL_POLL_MS)) {
            Ok((Ok(read), bytes)) if read > 0 && bytes.len() <= HANDSHAKE_LIMIT => {
                let text = match std::str::from_utf8(&bytes) {
                    Ok(text) => text,
                    Err(_) => {
                        kill_helper_tree(&mut helper);
                        remove_start_artifacts(workspace.as_deref(), &helper_script);
                        return Err("The computer helper's handshake is not valid UTF-8.".into());
                    }
                };
                let value = match parse(text.trim()) {
                    Ok(value) => value,
                    Err(_) => {
                        kill_helper_tree(&mut helper);
                        remove_start_artifacts(workspace.as_deref(), &helper_script);
                        return Err("The computer helper returned an invalid handshake.".into());
                    }
                };
                if let Ok(error) = field(&value, "error") {
                    let tail = diagnostics.lock().unwrap_or_else(|poison| poison.into_inner());
                    let details = String::from_utf8_lossy(&tail);
                    let message = if details.trim().is_empty() { error.to_owned() } else { format!("{error}: {}", details.trim()) };
                    drop(tail);
                    let sandbox_id = field(&value, "sandbox_id").unwrap_or("").to_owned();
                    match helper.wait() {
                        Ok(status) if matches!(status.code(), Some(0 | 2)) => {
                            remove_start_artifacts(workspace.as_deref(), &helper_script);
                            return Err(message);
                        }
                        _ => return Err(retain_failed_start(
                            root,
                            &id,
                            helper,
                            sandbox_id,
                            workspace,
                            helper_script,
                            docker,
                            None,
                            message,
                        )),
                    }
                }
                break value;
            }
            Ok((Ok(_), _)) => {
                kill_helper_tree(&mut helper);
                let detail = {
                    let tail = diagnostics.lock().unwrap_or_else(|poison| poison.into_inner());
                    String::from_utf8_lossy(&tail).into_owned()
                };
                remove_start_artifacts(workspace.as_deref(), &helper_script);
                return Err(if detail.trim().is_empty() {
                    "The build runner ended before reporting a kept computer.".into()
                } else {
                    format!("The build runner ended before reporting a kept computer: {}", detail.trim())
                });
            }
            Ok((Err(error), _)) => {
                kill_helper_tree(&mut helper);
                remove_start_artifacts(workspace.as_deref(), &helper_script);
                return Err(format!("The computer helper's handshake could not be read: {error}."));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let status = match helper.try_wait() {
                    Ok(status) => status,
                    Err(error) => {
                        kill_helper_tree(&mut helper);
                        remove_start_artifacts(workspace.as_deref(), &helper_script);
                        return Err(format!("The computer helper could not be checked: {error}."));
                    }
                };
                if let Some(status) = status {
                    let tail = diagnostics.lock().unwrap_or_else(|poison| poison.into_inner());
                    remove_start_artifacts(workspace.as_deref(), &helper_script);
                        return Err(format!("REA's build runner ended before reporting a kept computer (exit {}). {}", status.code().map_or_else(|| "unknown".to_owned(), |code| code.to_string()), String::from_utf8_lossy(&tail).trim()));
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                kill_helper_tree(&mut helper);
                remove_start_artifacts(workspace.as_deref(), &helper_script);
                return Err("The computer helper ended before its handshake arrived.".into());
            }
        }
    };
    let connection = (|| -> Result<(DriverEndpoint, String)> {
        let endpoint = DriverEndpoint {
            driver_url: field(&handshake, "mcp_url")?.to_owned(),
            base_url: field(&handshake, "base_url")?.trim_end_matches('/').to_owned(),
            control_token: match handshake.get("control_token") {
                Ok(Null) | Err(_) => None,
                Ok(value) => Some(value.text()?.to_owned()),
            },
        };
        let sandbox_id = field(&handshake, "sandbox_id")?.to_owned();
        if endpoint.driver_url.is_empty() || endpoint.base_url.is_empty() || sandbox_id.is_empty() {
            return Err("The computer helper's handshake omitted a required computer address or sandbox id.".into());
        }
        Ok((endpoint, sandbox_id))
    })();
    let (endpoint, sandbox_id) = match connection {
        Ok(connection) => connection,
        Err(error) => {
            let sandbox_id = field(&handshake, "sandbox_id").unwrap_or("").to_owned();
            return Err(retain_failed_start(
                root,
                &id,
                helper,
                sandbox_id,
                workspace,
                helper_script,
                docker,
                None,
                error,
            ));
        }
    };
    if let Some(request) = request.as_ref() {
        if cancelled() {
            return Err(retain_failed_start(
                root,
                &id,
                helper,
                sandbox_id,
                workspace,
                helper_script,
                docker,
                Some(endpoint),
                "Request cancelled".into(),
            ));
        }
        if let Err(error) = install_request_in_sandbox(
            docker.as_deref(),
            &sandbox_id,
            &bundle.0,
            &bundle.1,
            request,
        ) {
            return Err(retain_failed_start(
                root,
                &id,
                helper,
                sandbox_id,
                workspace,
                helper_script,
                docker,
                Some(endpoint),
                error,
            ));
        }
    }
    let helper_pid = helper.id();
    let start_result = (|| -> Result<DriverAnswer> {
        wait_ready(&endpoint, cancelled)?;
        let state = computer_state(&id);
        state.call_driver(&endpoint, &screenshot_call.tool, &screenshot_call.arguments, cancelled)
    })();
    let taken = match start_result {
        Ok(result) => result,
        Err(error) => {
            let mut held = HeldComputer { helper, sandbox_id: sandbox_id.clone(), workspace: workspace.clone(), docker: docker.clone(), pending_handshake: None };
            let release = release_computer(&mut held);
            if release.is_ok() {
                if let Some(workspace) = workspace.as_deref() { let _ = std::fs::remove_dir_all(workspace); }
                else { let _ = std::fs::remove_file(&helper_script); }
            } else {
                held_computers().lock().unwrap_or_else(|poison| poison.into_inner()).insert(id.clone(), held);
                let _ = write_computer_record(root, &id, &endpoint, vec![
                    ("sandbox_id", s(&sandbox_id)),
                    ("helper_pid", Num(helper_pid.to_string())),
                    ("workspace", s(workspace.as_deref().unwrap_or(Path::new("")).to_string_lossy().as_ref())),
                    ("helper_script", s(&helper_script.to_string_lossy())),
                ]);
                register(&id, endpoint);
            }
            return Err(error);
        }
    };
    let mut record_fields = vec![
        ("sandbox_id", s(&sandbox_id)),
        ("helper_pid", Num(helper.id().to_string())),
        ("workspace", s(workspace.as_deref().unwrap_or(Path::new("")).to_string_lossy().as_ref())),
        ("helper_script", s(&helper_script.to_string_lossy())),
        ("environment", s(&bundle.1)),
        ("extra_packages", Arr(bundle.2.iter().map(|name| s(name)).collect())),
        ("source", source.clone()),
    ];
    if kind == "request" {
        record_fields.push(("request", source.clone()));
    }
    let record = write_computer_record(root, &id, &endpoint, record_fields);
    if let Err(error) = record {
        let mut held = HeldComputer { helper, sandbox_id: sandbox_id.clone(), workspace: workspace.clone(), docker: docker.clone(), pending_handshake: None };
        if release_computer(&mut held).is_err() {
            held_computers().lock().unwrap_or_else(|poison| poison.into_inner()).insert(id.clone(), held);
            register(&id, endpoint);
            return Err(format!("{error} REA keeps this computer's teardown as {id}; call close_build_computer with that computer_id."));
        }
        if let Some(workspace) = workspace.as_deref() { let _ = std::fs::remove_dir_all(workspace); }
        else { let _ = std::fs::remove_file(&helper_script); }
        return Err(error);
    }
    register(&id, endpoint);
    held_computers().lock().unwrap_or_else(|poison| poison.into_inner()).insert(id.clone(), HeldComputer {
        helper,
        sandbox_id: sandbox_id.clone(),
        workspace,
        docker,
        pending_handshake: None,
    });
    let screenshot = if taken.is_error { Null } else { taken.structured };
    Ok(ActionOutcome {
        value: obj(vec![
            ("computer_id", s(&id)),
            ("sandbox_id", s(&sandbox_id)),
            ("environment", s(&bundle.1)),
            ("extra_packages", Arr(bundle.2.iter().map(|name| s(name)).collect())),
            ("screenshot", screenshot),
        ]),
        content: taken.content,
    })
}

const HANDSHAKE_LIMIT: usize = 64 * 1024;
const DIAGNOSTIC_LIMIT: usize = 16 * 1024;
const HELPER_TEARDOWN: Duration = Duration::from_secs(120);

fn append_diagnostics(tail: &Arc<Mutex<Vec<u8>>>, bytes: &[u8]) {
    let mut output = tail.lock().unwrap_or_else(|poison| poison.into_inner());
    output.extend_from_slice(bytes);
    if output.len() > DIAGNOSTIC_LIMIT {
        let excess = output.len() - DIAGNOSTIC_LIMIT;
        output.drain(..excess);
    }
}

fn spawn_runner_reader<R: Read + Send + 'static>(stream: R, sender: mpsc::Sender<Vec<u8>>, tail: Arc<Mutex<Vec<u8>>>) {
    std::thread::spawn(move || {
        let mut reader = std::io::BufReader::new(stream);
        let mut line = Vec::new();
        loop {
            line.clear();
            match reader.read_until(b'\n', &mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    append_diagnostics(&tail, &line);
                    if sender.send(line.clone()).is_err() { break; }
                }
            }
        }
    });
}

fn strip_terminal_control(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(character) = chars.next() {
        if character == '\u{1b}' {
            if chars.next() == Some('[') {
                for code in chars.by_ref() { if code.is_ascii_alphabetic() { break; } }
            } else if chars.peek().is_some() { chars.next(); }
        } else if !character.is_control() || character == '\t' {
            output.push(character);
        }
    }
    output
}

fn runner_sandbox_id(line: &str) -> Option<String> {
    strip_terminal_control(line).split_whitespace().find_map(|token| {
        let token = token.trim_matches(|character: char| !character.is_ascii_alphanumeric() && !matches!(character, '-' | '_' | '.'));
        if token.starts_with("local-") && safe_name(token) { Some(token.to_owned()) } else { None }
    })
}

fn runner_mcp_url(line: &str) -> Option<String> {
    strip_terminal_control(line).split_whitespace().find_map(|token| {
        let token = token.trim_matches(|character| matches!(character, '\'' | '"' | ',' | ')' | ']' | '}'));
        if !token.starts_with("http://") { return None; }
        let path = token.split(['?', '#']).next().unwrap_or(token);
        if path.ends_with("/mcp") { Some(token.to_owned()) } else { None }
    })
}

fn runner_base_url(url: &str) -> String {
    url.split(['?', '#']).next().unwrap_or(url).strip_suffix("/mcp").unwrap_or(url).to_owned()
}

fn new_computer_id() -> Result<String> {
    let mut bytes = [0u8; 16];
    fill_random(&mut bytes)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(format!("{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]))
}

#[cfg(unix)]
fn fill_random(bytes: &mut [u8]) -> Result<()> {
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(bytes))
        .map_err(|error| format!("REA could not make a random computer id: {error}."))
}

#[cfg(windows)]
fn fill_random(bytes: &mut [u8]) -> Result<()> {
    use std::ffi::c_void;
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(algorithm: *mut c_void, buffer: *mut u8, length: u32, flags: u32) -> i32;
    }
    let length = u32::try_from(bytes.len()).map_err(|_| "REA could not make a random computer id: its length is invalid.")?;
    let status = unsafe { BCryptGenRandom(std::ptr::null_mut(), bytes.as_mut_ptr(), length, 0x0000_0002) };
    if status >= 0 { Ok(()) } else { Err(format!("REA could not make a random computer id: BCryptGenRandom returned {status:#x}.")) }
}

#[cfg(not(any(unix, windows)))]
fn fill_random(_bytes: &mut [u8]) -> Result<()> {
    Err("REA could not make a random computer id: this host has no supported system random source.".into())
}

fn kill_helper_tree(child: &mut Child) {
    #[cfg(windows)]
    {
        let _ = process_tree::terminate(child.id());
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn sandbox_name_filter(sandbox_id: &str) -> bool {
    !sandbox_id.is_empty()
        && sandbox_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

fn sandbox_filters(sandbox_id: &str) -> Vec<String> {
    let mut filters = Vec::new();
    if sandbox_name_filter(sandbox_id) {
        filters.push(format!(
            "name=^agent-{}$",
            sandbox_id.replace('.', "\\.")
        ));
    }
    filters.push(format!("label=agentenv.sandbox={sandbox_id}"));
    filters
}

fn sandbox_manual(filters: &[String]) -> String {
    let listed = filters
        .iter()
        .map(|filter| format!("$(docker ps -aq --filter '{filter}')"))
        .collect::<Vec<_>>()
        .join(" ");
    format!("Run docker rm -f {listed}.")
}

fn remove_sandbox(docker: Option<&Path>, sandbox_id: &str) -> Result<()> {
    let filters = sandbox_filters(sandbox_id);
    let manual = sandbox_manual(&filters);
    let Some(docker) = docker else {
        return Err(format!("the build runner's teardown did not confirm sandbox {sandbox_id} is gone, and REA_DOCKER_COMMAND is not an absolute path to remove its containers. {manual}"));
    };
    let removed = (|| -> Result<()> {
        let mut containers = BTreeSet::new();
        for filter in &filters {
            let output = Command::new(docker)
                .args(["ps", "-aq", "--filter", filter])
                .output()
                .map_err(|error| format!("{error}"))?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(stderr.trim().to_owned());
            }
            containers.extend(
                String::from_utf8_lossy(&output.stdout)
                    .split_whitespace()
                    .map(str::to_owned),
            );
        }
        if containers.is_empty() {
            return Ok(());
        }
        let output = Command::new(docker)
            .arg("rm")
            .arg("-f")
            .args(&containers)
            .output()
            .map_err(|error| format!("{error}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(stderr.trim().to_owned());
        }
        Ok(())
    })();
    match removed {
        Ok(()) => Ok(()),
        Err(error) => Err(format!(
            "Removing sandbox {sandbox_id}'s containers failed: {error}. {manual}"
        )),
    }
}

fn release_computer(held: &mut HeldComputer) -> Result<&'static str> {
    drop(held.helper.stdin.take());
    if held.helper.try_wait().map_err(|error| format!("REA's build runner could not be checked: {error}."))?.is_none() {
        #[cfg(windows)]
        kill_helper_tree(&mut held.helper);
        #[cfg(unix)]
        {
            let _ = process_tree::signal(held.helper.id(), process_tree::SIGINT);
        }
    }
    let deadline = Instant::now() + HELPER_TEARDOWN;
    let status = loop {
        receive_pending_handshake(held, None);
        if let Some(status) = held.helper.try_wait().map_err(|error| format!("REA's build runner could not be checked: {error}."))? {
            break status;
        }
        if Instant::now() >= deadline {
            return Err(format!("REA's build runner process {} has not confirmed teardown; its cleanup owner remains available for another close_build_computer attempt.", held.helper.id()));
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    receive_pending_handshake(held, Some(Duration::from_millis(CANCEL_POLL_MS)));
    if matches!(status.code(), Some(0 | 2)) {
        return Ok("runner");
    }
    if held.sandbox_id.is_empty() {
        return Err("REA's build runner did not report a sandbox id for container cleanup.".into());
    }
    remove_sandbox(held.docker.as_deref(), &held.sandbox_id)?;
    Ok("container_label")
}

/// Read the helper's pending first line while teardown is in progress. The
/// sandbox id is needed if the helper exits without confirming its own cleanup.
fn receive_pending_handshake(held: &mut HeldComputer, wait: Option<Duration>) {
    let received = match held.pending_handshake.as_ref() {
        Some(receiver) => match wait {
            Some(duration) => match receiver.recv_timeout(duration) {
                Ok(value) => Some(Ok(value)),
                Err(mpsc::RecvTimeoutError::Disconnected) => Some(Err(())),
                Err(mpsc::RecvTimeoutError::Timeout) => None,
            },
            None => match receiver.try_recv() {
                Ok(value) => Some(Ok(value)),
                Err(mpsc::TryRecvError::Disconnected) => Some(Err(())),
                Err(mpsc::TryRecvError::Empty) => None,
            },
        },
        None => return,
    };
    let Some(received) = received else { return };
    held.pending_handshake = None;
    let Ok((Ok(read), bytes)) = received else { return };
    if read == 0 || bytes.len() > HANDSHAKE_LIMIT {
        return;
    }
    let Ok(text) = std::str::from_utf8(&bytes) else { return };
    let Ok(handshake) = parse(text.trim()) else { return };
    if let Ok(sandbox_id) = field(&handshake, "sandbox_id") {
        if !sandbox_id.is_empty() {
            held.sandbox_id = sandbox_id.to_owned();
        }
    }
}

/// On cancellation, ask the helper to tear down and keep its reader and
/// process as a retryable cleanup owner unless teardown is confirmed.
fn cancelled_start(
    root: &Path,
    id: &str,
    helper: Child,
    handshake: mpsc::Receiver<(std::io::Result<usize>, Vec<u8>)>,
    workspace: Option<PathBuf>,
    helper_script: PathBuf,
    docker: Option<PathBuf>,
) -> String {
    let helper_pid = helper.id();
    let mut held = HeldComputer {
        helper,
        sandbox_id: String::new(),
        workspace: workspace.clone(),
        docker,
        pending_handshake: Some(handshake),
    };
    match release_computer(&mut held) {
        Ok(_) => {
            remove_start_artifacts(workspace.as_deref(), &helper_script);
            "Request cancelled".into()
        }
        Err(teardown_error) => {
            let endpoint = DriverEndpoint::default();
            let record = write_computer_record(root, id, &endpoint, vec![
                ("sandbox_id", s(&held.sandbox_id)),
                ("helper_pid", Num(helper_pid.to_string())),
                ("workspace", s(workspace.as_deref().unwrap_or(Path::new("")).to_string_lossy().as_ref())),
                ("helper_script", s(&helper_script.to_string_lossy())),
            ]);
            held_computers().lock().unwrap_or_else(|poison| poison.into_inner()).insert(id.to_owned(), held);
            match record {
                Ok(_) => format!("Request cancelled; REA could not confirm teardown ({teardown_error}); call close_build_computer with computer_id {id} to retry."),
                Err(record_error) => format!("Request cancelled; REA could not confirm teardown ({teardown_error}) or record it for retry ({record_error}); the live server retains computer_id {id} until it exits."),
            }
        }
    }
}

/// Keep a failed start reachable when the helper cannot confirm teardown.
fn retain_failed_start(
    root: &Path,
    id: &str,
    helper: Child,
    sandbox_id: String,
    workspace: Option<PathBuf>,
    helper_script: PathBuf,
    docker: Option<PathBuf>,
    endpoint: Option<DriverEndpoint>,
    cause: String,
) -> String {
    let helper_pid = helper.id();
    let mut held = HeldComputer { helper, sandbox_id: sandbox_id.clone(), workspace: workspace.clone(), docker, pending_handshake: None };
    match release_computer(&mut held) {
        Ok(_) => {
            remove_start_artifacts(workspace.as_deref(), &helper_script);
            cause
        }
        Err(teardown_error) => {
            let endpoint = endpoint.unwrap_or_default();
            let record = write_computer_record(root, id, &endpoint, vec![
                ("sandbox_id", s(&sandbox_id)),
                ("helper_pid", Num(helper_pid.to_string())),
                ("workspace", s(workspace.as_deref().unwrap_or(Path::new("")).to_string_lossy().as_ref())),
                ("helper_script", s(&helper_script.to_string_lossy())),
            ]);
            if !endpoint.driver_url.is_empty() { register(id, endpoint); }
            held_computers().lock().unwrap_or_else(|poison| poison.into_inner()).insert(id.to_owned(), held);
            match record {
                Ok(_) => format!("{cause} REA could not confirm teardown ({teardown_error}); call close_build_computer with computer_id {id} to retry."),
                Err(record_error) => format!("{cause} REA could not confirm teardown ({teardown_error}) or record it for retry ({record_error}); the live server retains computer_id {id} until it exits."),
            }
        }
    }
}

/// Bring down a computer and remove its request bundle only after teardown is confirmed.
/// The returned name is what confirmed the computer is gone: `runner` or `container_label`.
pub fn close(path: &Path, id: &str) -> Result<&'static str> {
    if !safe_name(id) {
        return Err("No build computer has this id in this REA server; start one with start_build_computer.".into());
    }
    let record = computer_record(path, id).ok();
    let has_held = held_computers()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .contains_key(id);
    if record.is_none() && !has_held {
        return Err("No build computer has this id in this REA server; start one with start_build_computer.".into());
    }
    let state = computer_state(id);
    let _turn = state.turn.begin_close()?;
    let mut held = held_computers().lock().unwrap_or_else(|poison| poison.into_inner()).remove(id);
    if record.is_none() && held.is_none() {
        return Err("No build computer has this id in this REA server; start one with start_build_computer.".into());
    }
    let workspace = record.as_ref()
        .and_then(|record| field(record, "workspace").ok())
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| held.as_ref().and_then(|computer| computer.workspace.clone()));
    let helper_script = record.as_ref()
        .and_then(|record| field(record, "helper_script").ok())
        .map(PathBuf::from)
        .or_else(|| workspace.as_ref().map(|workspace| workspace.join("build-runner")))
        .or_else(|| Some(path.join("build-computers").join(format!(".{id}-build-runner"))));
    let teardown = if let Some(computer) = held.as_mut() {
        release_computer(computer)
    } else {
        let record = record.as_ref().ok_or("The computer record is missing.")?;
        let sandbox = field(record, "sandbox_id")?;
        let pid = field(record, "helper_pid")?.parse::<u32>().map_err(|_| "The computer record has no valid helper process id.".to_owned())?;
        let _ = stop_recorded_process(pid);
        remove_sandbox(resolve_docker_program().as_deref(), sandbox)?;
        Ok("container_label")
    };
    let method = match teardown {
        Ok(method) => method,
        Err(error) => {
            if let Some(computer) = held {
                let persistence = persist_teardown_owner(path, id, &computer);
                held_computers().lock().unwrap_or_else(|poison| poison.into_inner()).insert(id.to_owned(), computer);
                if let Err(persist_error) = persistence {
                    return Err(format!("{error} The retained cleanup owner's updated sandbox details could not be persisted: {persist_error}"));
                }
            }
            return Err(error);
        }
    };
    if let Some(workspace) = workspace {
        std::fs::remove_dir_all(&workspace).map_err(|error| format!("The request bundle folder {} could not be removed: {error}.", workspace.display()))?;
    }
    if let Some(script) = helper_script {
        if script.exists() {
            std::fs::remove_file(&script).map_err(|error| format!("The computer helper {} could not be removed: {error}.", script.display()))?;
        }
    }
    let record_path = record_path(path, id);
    if record_path.exists() {
        std::fs::remove_file(&record_path).map_err(|error| format!("The computer record {} could not be removed: {error}.", record_path.display()))?;
    }
    registry().lock().unwrap_or_else(|poison| poison.into_inner()).remove(id);
    _turn.finish_close();
    Ok(method)
}

/// Keep newly learned teardown details durable when a retry also fails.
fn persist_teardown_owner(root: &Path, id: &str, held: &HeldComputer) -> Result<()> {
    let path = record_path(root, id);
    let mut record = match std::fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
            let text = std::fs::read_to_string(&path)
                .map_err(|error| format!("The computer record {} could not be read: {error}.", path.display()))?;
            parse(&text).map_err(|_| format!("The computer record {} is invalid.", path.display()))?
        }
        Ok(_) => return Err(format!("The computer record {} is not a plain file.", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => obj(vec![
            ("driver_url", s("")),
        ]),
        Err(error) => return Err(format!("The computer record {} could not be checked: {error}.", path.display())),
    };
    let Obj(fields) = &mut record else {
        return Err(format!("The computer record {} is not an object.", path.display()));
    };
    fields.insert("sandbox_id".into(), s(&held.sandbox_id));
    fields.insert("helper_pid".into(), Num(held.helper.id().to_string()));
    fields.insert("workspace".into(), s(held.workspace.as_deref().unwrap_or(Path::new("")).to_string_lossy().as_ref()));
    let parent = path.parent().ok_or("The computer record has no parent folder.")?;
    std::fs::create_dir_all(parent).map_err(|error| format!("The computer record folder {} could not be created: {error}.", parent.display()))?;
    std::fs::write(&path, format!("{}\n", record.string()))
        .map_err(|error| format!("The computer record {} could not be updated: {error}.", path.display()))
}

fn stop_recorded_process(pid: u32) -> Result<()> {
    #[cfg(windows)]
    process_tree::terminate(pid).map_err(|error| format!("The computer helper process {pid} could not be stopped: {error}"))?;
    #[cfg(unix)]
    process_tree::signal(pid, process_tree::SIGTERM).map_err(|error| format!("The computer helper process {pid} could not be stopped: {error}"))?;
    Ok(())
}

/// Native process control for helper teardown: no taskkill or kill executables.
mod process_tree {
    #[cfg(unix)]
    pub const SIGINT: i32 = 2;
    #[cfg(unix)]
    pub const SIGTERM: i32 = 15;

    #[cfg(unix)]
    unsafe extern "C" {
        fn kill(pid: i32, signal: i32) -> i32;
    }

    /// Sends `signal`; a process that already exited counts as stopped.
    #[cfg(unix)]
    pub fn signal(pid: u32, signal: i32) -> Result<(), String> {
        let pid = i32::try_from(pid).map_err(|_| "the process id is out of range".to_string())?;
        if unsafe { kill(pid, signal) } == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(3) { Ok(()) } else { Err(error.to_string()) }
    }

    #[cfg(windows)]
    #[repr(C)]
    struct ProcessEntry {
        size: u32,
        usage: u32,
        process_id: u32,
        default_heap_id: usize,
        module_id: u32,
        threads: u32,
        parent_process_id: u32,
        priority_base: i32,
        flags: u32,
        exe_file: [u16; 260],
    }

    #[cfg(windows)]
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> isize;
        fn Process32FirstW(snapshot: isize, entry: *mut ProcessEntry) -> i32;
        fn Process32NextW(snapshot: isize, entry: *mut ProcessEntry) -> i32;
        fn OpenProcess(access: u32, inherit: i32, process_id: u32) -> isize;
        fn TerminateProcess(process: isize, exit_code: u32) -> i32;
        fn CloseHandle(handle: isize) -> i32;
    }

    /// Terminates `root` and every descendant, children first (taskkill /T /F semantics).
    #[cfg(windows)]
    pub fn terminate(root: u32) -> Result<(), String> {
        const SNAPPROCESS: u32 = 2;
        const PROCESS_TERMINATE: u32 = 1;
        const INVALID: isize = -1;
        let mut links = Vec::new();
        let snapshot = unsafe { CreateToolhelp32Snapshot(SNAPPROCESS, 0) };
        if snapshot != INVALID {
            let mut entry: ProcessEntry = unsafe { std::mem::zeroed() };
            entry.size = std::mem::size_of::<ProcessEntry>() as u32;
            let mut more = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
            while more {
                links.push((entry.parent_process_id, entry.process_id));
                more = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
            }
            unsafe { CloseHandle(snapshot); }
        }
        let mut order = vec![root];
        let mut index = 0;
        while index < order.len() {
            let parent = order[index];
            for &(owner, child) in &links {
                if owner == parent && child != parent && !order.contains(&child) { order.push(child); }
            }
            index += 1;
        }
        let mut failure = None;
        for pid in order.into_iter().rev() {
            let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
            if handle == 0 {
                continue;
            }
            if unsafe { TerminateProcess(handle, 1) } == 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() != Some(5) || pid == root { failure.get_or_insert(error.to_string()); }
            }
            unsafe { CloseHandle(handle); }
        }
        match failure { Some(error) => Err(error), None => Ok(()) }
    }
}

fn json_object<'a>(value: &'a Json, what: &str) -> Result<&'a BTreeMap<String, Json>> {
    match value {
        Obj(fields) => Ok(fields),
        _ => Err(format!("{what} must be an object.")),
    }
}

fn only_fields(value: &Json, allowed: &[&str], what: &str) -> Result<()> {
    for name in json_object(value, what)?.keys() {
        if !allowed.contains(&name.as_str()) {
            return Err(format!("{what} does not take {name}."));
        }
    }
    Ok(())
}

fn required_text<'a>(value: &'a Json, name: &str) -> Result<&'a str> {
    field(value, name).map_err(|_| format!("{name} is required and must be text."))
}

fn validate_initial_screenshot(value: &Json) -> Result<()> {
    only_fields(value, &["region", "format", "quality"], "screenshot")?;
    if let Ok(region) = value.get("region") {
        let coordinates = region.array()?;
        if coordinates.len() != 4
            || coordinates.iter().any(|coordinate| match coordinate {
                Num(value) => value.parse::<f64>().map_or(true, |number| !number.is_finite()),
                _ => true,
            })
        {
            return Err("screenshot.region must be four finite numbers.".into());
        }
    }
    if let Ok(format) = value.get("format") {
        if !matches!(format.text()?, "png" | "jpeg") {
            return Err("screenshot.format must be png or jpeg.".into());
        }
    }
    if let Ok(quality) = value.get("quality") {
        match quality {
            Num(number) if number.parse::<u64>().is_ok_and(|number| (1..=100).contains(&number)) => {}
            _ => return Err("screenshot.quality must be an integer from 1 through 100.".into()),
        }
    }
    Ok(())
}

fn ascii_name(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'_' || byte == b'-')
}

fn debian_package_name(value: &str) -> bool {
    let first = value.as_bytes().first().copied();
    value.len() >= 2
        && first.is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && value.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'+' | b'.' | b'-'))
}

fn package_array(value: &Json, name: &str, maximum: Option<usize>) -> Result<Vec<String>> {
    let entries = value.get(name).map_err(|_| format!("{name} is missing."))?.array()?;
    if maximum.is_some_and(|maximum| entries.len() > maximum) {
        return Err(format!("{name} may hold at most {} packages.", maximum.unwrap()));
    }
    let mut result = Vec::with_capacity(entries.len());
    for entry in entries {
        let package = entry.text()?;
        if !debian_package_name(package) {
            return Err(format!("{name} contains an invalid Debian package name."));
        }
        result.push(package.to_owned());
    }
    Ok(result)
}

fn download_url(value: &str) -> bool {
    let Some((scheme, rest)) = value.split_once("://") else { return false; };
    if !matches!(scheme, "http" | "https") || rest.is_empty() {
        return false;
    }
    let authority = rest.split(|character| matches!(character, '/' | '?' | '#')).next().unwrap_or("");
    !authority.is_empty() && !authority.contains('@') && !authority.chars().any(char::is_whitespace)
}

fn validate_bundle_source(source: &Json) -> Result<()> {
    only_fields(source, &["kind", "path", "settings"], "source")?;
    let path = PathBuf::from(required_text(source, "path")?);
    if !absolute_path_value(path.as_os_str()) || !path.is_dir() {
        return Err("source.path must be an absolute bundle folder that exists.".into());
    }
    if let Ok(settings) = source.get("settings") {
        for (variable, handle) in json_object(settings, "source.settings")? {
            if !(5..=64).contains(&variable.len()) || !variable.starts_with("REA_")
                || !variable.bytes().all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
                || matches!(variable.as_str(), "REA_BUILD_RUNNER_COMMAND" | "REA_DOCKER_COMMAND" | "REA_BUILD_COMPUTER_SUBJECT_INSPECT_AMD64" | "REA_BUILD_COMPUTER_SUBJECT_INSPECT_ARM64")
            {
                return Err(format!("{variable} is not a bundle setting variable."));
            }
            if !secret_handle(handle.text()?) {
                return Err(format!("{variable} must name a build secret handle."));
            }
        }
    }
    Ok(())
}

fn validate_build_request(source: &Json) -> Result<()> {
    only_fields(source, &["kind", "desktop_entry", "electron", "window_class", "install"], "source")?;
    let entry = required_text(source, "desktop_entry")?;
    if !ascii_name(entry, 255) {
        return Err("desktop_entry must be a desktop-entry id of at most 255 ASCII letters, digits, dots, dashes or underscores.".into());
    }
    if let Ok(electron) = source.get("electron") {
        if !matches!(electron, Bool(_)) { return Err("electron must be a boolean.".into()); }
    }
    if let Ok(window) = source.get("window_class") {
        let window = window.text()?;
        if window.is_empty() || window.chars().count() > 255 { return Err("window_class must hold 1 through 255 characters.".into()); }
    }
    let install = source.get("install")?;
    let kind = required_text(install, "kind")?;
    let (allowed, packages, url_fields): (&[&str], &[&str], &[&str]) = match kind {
        "archive" => (&["kind", "package", "extra_packages"], &["package"], &[]),
        "apt_repository" => (&["kind", "package", "uri", "suite", "components", "key_file"], &["package"], &["uri"]),
        "package_file" => (&["kind", "url", "sha256", "architecture", "dependencies"], &[], &["url"]),
        "appimage" => (&["kind", "url", "sha256", "architecture", "extra_packages"], &[], &["url"]),
        "tarball" => (&["kind", "url", "sha256", "architecture", "program", "name", "extra_packages"], &[], &["url"]),
        _ => return Err("install.kind must be archive, apt_repository, package_file, appimage or tarball.".into()),
    };
    only_fields(install, allowed, "install")?;
    for name in packages {
        if !debian_package_name(required_text(install, name)?) {
            return Err(format!("install.{name} is not a Debian package name."));
        }
    }
    for name in url_fields {
        if !download_url(required_text(install, name)?) {
            return Err(format!("install.{name} must be an http or https URL without user information."));
        }
    }
    if matches!(kind, "archive" | "appimage" | "tarball") && install.get("extra_packages").is_ok() {
        let _ = package_array(install, "extra_packages", Some(16))?;
    }
    if kind == "package_file" && install.get("dependencies").is_ok() {
        let _ = package_array(install, "dependencies", None)?;
    }
    if matches!(kind, "package_file" | "appimage" | "tarball") {
        let digest = required_text(install, "sha256")?;
        if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) {
            return Err("install.sha256 must be 64 lowercase hexadecimal characters.".into());
        }
        if !matches!(required_text(install, "architecture")?, "amd64" | "arm64") {
            return Err("install.architecture must be amd64 or arm64.".into());
        }
    }
    if matches!(kind, "appimage" | "tarball") {
        if !ascii_name(entry, 255) { return Err("desktop_entry is invalid.".into()); }
    }
    if kind == "tarball" {
        let program = required_text(install, "program")?;
        let valid_program_part = |part: &str| {
            !part.is_empty()
                && !part.starts_with('.')
                && part.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'+' | b'@' | b'-' | b'.'))
        };
        if program.len() > 255 || !program.split('/').all(valid_program_part) {
            return Err("install.program must name a file inside the archive.".into());
        }
        if let Ok(name) = install.get("name") {
            let name = name.text()?;
            if name.is_empty() || name.chars().count() > 128 || name.chars().any(|character| character < '\u{20}' || character == '\u{7f}') {
                return Err("install.name must hold 1 through 128 non-control characters.".into());
            }
        }
    }
    if kind == "apt_repository" {
        let suite = required_text(install, "suite")?;
        if suite.is_empty() || !suite.as_bytes()[0].is_ascii_alphanumeric() || !suite.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'/' | b'-')) {
            return Err("install.suite is invalid.".into());
        }
        let key = PathBuf::from(required_text(install, "key_file")?);
        if !absolute_path_value(key.as_os_str()) { return Err("install.key_file must be an absolute path.".into()); }
        if let Ok(components) = install.get("components") {
            let values = components.array()?;
            if values.iter().any(|value| value.text().ok().is_none_or(|text| text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')))) {
                return Err("install.components contains an invalid component.".into());
            }
        }
    }
    Ok(())
}

fn find_program(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let candidates = if Path::new(name).components().count() > 1 || Path::new(name).is_absolute() {
        vec![PathBuf::from(name)]
    } else {
        let extensions = if cfg!(windows) {
            std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into())
                .split(';').filter(|value| !value.is_empty()).map(str::to_owned).collect::<Vec<_>>()
        } else {
            vec![String::new()]
        };
        std::env::split_paths(&path).flat_map(|directory| {
            extensions.iter().map(move |extension| {
                let mut candidate = directory.join(name);
                if !extension.is_empty() && candidate.extension().is_none() {
                    candidate.set_extension(extension.trim_start_matches('.'));
                }
                candidate
            })
        }).collect::<Vec<_>>()
    };
    candidates.into_iter().find(|path| path.is_file()).and_then(|path| std::fs::canonicalize(path).ok())
}

fn resolve_docker_program() -> Option<PathBuf> {
    let configured = std::env::var("REA_DOCKER_COMMAND").ok().filter(|value| !value.is_empty());
    match configured {
        Some(path) if Path::new(&path).is_absolute() => std::fs::canonicalize(path).ok(),
        Some(_) => None,
        None => find_program("docker"),
    }
}

const BUILD_RUNNER_MISSING: &str = "Build computers need REA_BUILD_RUNNER_COMMAND, the absolute path of the REA build runner, or rea-build-runner on PATH.";
pub const RUNNER_REMEDIATION: &str = "Set REA_BUILD_RUNNER_COMMAND to the absolute path of a runner that passes REA's runner-conformance check (docs/runner-contract.md), or put rea-build-runner on PATH, then restart REA. rea doctor --provider desktop_build checks the build host.";

/// Failure sentences on the build path are capability errors. Structured
/// documents (the conformance findings, the missing-runner handoff) pass
/// through unchanged; the missing-runner sentence becomes the build-in-Rust
/// handoff document; every other sentence is returned as that same document.
fn runner_start_error(message: String) -> String {
    if let Ok(parsed) = parse(&message) {
        if parsed.get("error").is_ok() {
            return message;
        }
    }
    if message.starts_with(BUILD_RUNNER_MISSING) {
        return crate::runner_conformance::missing_runner_document("start_build_computer", &message);
    }
    obj(vec![
        ("error", obj(vec![
            ("code", s("capability_unavailable")),
            ("category", s("unsupported_provider")),
            ("message", s(&message)),
            ("retryable", Bool(false)),
            ("remediation", obj(vec![("action", s(RUNNER_REMEDIATION))])),
            ("details", obj(vec![
                ("provider_id", s("rea-build-runner")),
                ("operation", s("start_build_computer")),
                ("reason", s(&message)),
            ])),
        ])),
    ]).string()
}

/// Resolves the build runner and the container runtime, in that order of
/// failure. The runner must pass REA's runner-conformance check before REA
/// launches it; the check's findings document is the error when it does not.
fn build_programs(operation: &str) -> Result<(PathBuf, Option<PathBuf>)> {
    let command = std::env::var("REA_BUILD_RUNNER_COMMAND").ok().filter(|value| !value.is_empty());
    let program = match command {
        Some(value) => {
            let path = PathBuf::from(&value);
            if !absolute_path_value(path.as_os_str()) {
                return Err(BUILD_RUNNER_MISSING.into());
            }
            let canonical = std::fs::canonicalize(&path)
                .map_err(|_| format!("REA_BUILD_RUNNER_COMMAND {value} cannot be read."))?;
            canonical
        }
        None => match find_program("rea-build-runner") {
            Some(path) => path,
            None => return Err(BUILD_RUNNER_MISSING.into()),
        },
    };
    crate::runner_conformance::ensure_conformant(&program, operation)?;
    let docker = match std::env::var("REA_DOCKER_COMMAND").ok().filter(|value| !value.is_empty()) {
        Some(value) if absolute_path_value(std::ffi::OsStr::new(&value)) => std::fs::canonicalize(value).ok(),
        Some(_) => None,
        None => find_program("docker"),
    };
    Ok((program, docker))
}

/// The build-runner program a measure spawns, or the original reason it cannot
/// be used.
pub fn build_runner_program() -> Result<PathBuf> {
    match build_programs("measure_build_task")? {
        (program, _) => Ok(program),
    }
}

fn read_secret_setting(handle: &str) -> Result<String> {
    if !secret_handle(handle) {
        return Err(format!("{handle} is not a secret's handle."));
    }
    let directory = secret_directory();
    check_secret_folder(&directory)?;
    let path = directory.join(handle);
    let metadata = std::fs::symlink_metadata(&path)
        .map_err(|error| format!("The secret {handle} has no file at {}: {error}.", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!("{} is not a regular file.", path.display()));
    }
    check_secret_owner(&secret_state_of_metadata(&metadata), &path)?;
    if metadata.len() > 64 * 1024 * 4 + 2 {
        return Err(format!("{} is larger than a bundle setting secret.", path.display()));
    }
    let bytes = std::fs::read(&path).map_err(|error| format!("{} could not be read: {error}.", path.display()))?;
    let value = String::from_utf8(bytes).map_err(|_| format!("{} is not UTF-8 text.", path.display()))?;
    let value = value.strip_prefix('\u{feff}').unwrap_or(&value);
    let value = value.strip_suffix("\r\n").or_else(|| value.strip_suffix('\n')).unwrap_or(value);
    if value.chars().count() > 64 * 1024 || value.chars().any(char::is_control) {
        return Err(format!("The secret in {} cannot be used as a bundle setting.", path.display()));
    }
    Ok(value.to_owned())
}

fn append_unique(values: &mut Vec<String>, value: impl Into<String>) {
    let value = value.into();
    if !values.contains(&value) { values.push(value); }
}

fn build_environment_name(entry: &str) -> String {
    let entry = entry.strip_suffix(".desktop").unwrap_or(entry);
    let parts = entry.split('.').collect::<Vec<_>>();
    let reverse_dns = parts.len() >= 3
        && parts[0].chars().next().is_some_and(|character| character.is_ascii_alphabetic())
        && parts.iter().all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')));
    let candidate = if reverse_dns {
        parts.last().copied().unwrap_or(entry).to_owned()
    } else {
        let mut text = entry.to_owned();
        if let Some((index, marker)) = text.char_indices().rev().find(|(_, character)| matches!(character, '-' | '_')) {
            let tail = &text[index + marker.len_utf8()..];
            let mut pieces = tail.split('.');
            let first_is_digits = pieces.next().is_some_and(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()));
            let rest_are_digits = pieces.all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()));
            if index > 0 && first_is_digits && rest_are_digits {
                text.truncate(index);
            }
        }
        text
    };
    let mut name = String::new();
    let mut dash = false;
    for character in candidate.chars().flat_map(char::to_lowercase) {
        if character.is_ascii_alphanumeric() {
            if dash && !name.is_empty() { name.push('-'); }
            name.push(character);
            dash = false;
        } else { dash = true; }
        if name.len() >= 48 { break; }
    }
    while name.ends_with('-') { name.pop(); }
    if name.is_empty() { name.push_str("app"); }
    if name == "app" { name.insert_str(0, "app-"); }
    name
}

fn write_bundle_file(bundle: &Path, relative: &str, bytes: &[u8]) -> Result<()> {
    let relative_path = Path::new(relative);
    if relative_path.is_absolute() || relative_path.components().any(|part| matches!(part, std::path::Component::ParentDir | std::path::Component::RootDir | std::path::Component::Prefix(_))) {
        return Err("The generated build bundle contains a non-contained path.".into());
    }
    let target = bundle.join(relative_path);
    let parent = target.parent().ok_or("The generated build bundle file has no parent folder.")?;
    std::fs::create_dir_all(parent).map_err(|error| format!("The bundle folder {} could not be created: {error}.", parent.display()))?;
    std::fs::write(&target, bytes).map_err(|error| format!("The build bundle file {} could not be written: {error}.", target.display()))
}

fn stage_bundle_file(bundle: &Path, relative: &str, source: &Path) -> Result<()> {
    let relative_path = Path::new(relative);
    if relative_path.is_absolute() || relative_path.components().any(|part| matches!(part, std::path::Component::ParentDir | std::path::Component::RootDir | std::path::Component::Prefix(_))) {
        return Err("The generated build bundle contains a non-contained path.".into());
    }
    let target = bundle.join(relative_path);
    let parent = target.parent().ok_or("The generated build bundle file has no parent folder.")?;
    std::fs::create_dir_all(parent).map_err(|error| format!("The bundle folder {} could not be created: {error}.", parent.display()))?;
    std::fs::copy(source, &target).map_err(|error| format!("The native subject-inspect executable {} could not be added to the build bundle: {error}.", source.display()))?;
    Ok(())
}

fn remove_start_artifacts(workspace: Option<&Path>, helper_script: &Path) {
    if let Some(workspace) = workspace {
        let _ = std::fs::remove_dir_all(workspace);
    } else {
        let _ = std::fs::remove_file(helper_script);
    }
}

/// The architecture of a Linux executable that can run in a build-runner computer.
fn linux_executable_architecture(path: &Path) -> Option<&'static str> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut header = [0u8; 20];
    file.read_exact(&mut header).ok()?;
    if &header[..4] != b"\x7fELF" || header[4] != 2 || header[5] != 1 {
        return None;
    }
    match u16::from_le_bytes([header[18], header[19]]) {
        62 => Some("amd64"),
        183 => Some("arm64"),
        _ => None,
    }
}

/// A configured native binary, or this running REA when it is already a Linux build.
fn subject_inspect_binary(architecture: &str) -> Result<Option<PathBuf>> {
    let (environment, expected) = match architecture {
        "amd64" => ("REA_BUILD_COMPUTER_SUBJECT_INSPECT_AMD64", "amd64"),
        "arm64" => ("REA_BUILD_COMPUTER_SUBJECT_INSPECT_ARM64", "arm64"),
        _ => return Err(format!("{architecture} is not a supported build-computer architecture.")),
    };
    if let Some(value) = std::env::var_os(environment).filter(|value| !value.is_empty()) {
        let path = PathBuf::from(value);
        if !absolute_path_value(path.as_os_str()) || !path.is_file() {
            return Err(format!("{environment} must name an absolute Linux subject-inspect executable."));
        }
        let path = std::fs::canonicalize(&path)
            .map_err(|error| format!("The subject-inspect executable {} could not be read: {error}.", path.display()))?;
        match linux_executable_architecture(&path) {
            Some(found) if found == expected => return Ok(Some(path)),
            Some(found) => return Err(format!("The subject-inspect executable {} is for {found}, not {expected}.", path.display())),
            None => return Err(format!("The subject-inspect executable {} is not a 64-bit little-endian Linux ELF binary.", path.display())),
        }
    }
    let Ok(path) = std::env::current_exe() else { return Ok(None) };
    if linux_executable_architecture(&path) == Some(expected) {
        return Ok(std::fs::canonicalize(path).ok());
    }
    Ok(None)
}

fn native_subject_inspect_error(message: &str) -> String {
    let remediation = "Set REA_BUILD_COMPUTER_SUBJECT_INSPECT_AMD64 or REA_BUILD_COMPUTER_SUBJECT_INSPECT_ARM64 to an absolute Linux subject-inspect ELF executable for the requested architecture, or run REA from a matching Linux build.";
    obj(vec![("error", obj(vec![
        ("code", s("capability_unavailable")),
        ("category", s("unsupported_provider")),
        ("message", s(message)),
        ("retryable", Bool(false)),
        ("remediation", obj(vec![("action", s(remediation))])),
        ("details", obj(vec![
            ("provider_id", s("rea-build-runner")),
            ("operation", s("start_build_computer")),
            ("reason", s(message)),
        ])),
    ]))]).string()
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn package_install(packages: &[String]) -> String {
    let list = packages.iter().map(|package| shell_quote(package)).collect::<Vec<_>>().join(" ");
    format!("DEBIAN_FRONTEND=noninteractive apt-get install -y {list}")
}

fn render_request_bundle(request: &Json, workspace: &Path) -> Result<(PathBuf, String, Vec<String>)> {
    let desktop_entry = required_text(request, "desktop_entry")?;
    let entry = desktop_entry.strip_suffix(".desktop").unwrap_or(desktop_entry);
    let name = build_environment_name(entry);
    let install = request.get("install")?;
    let install_kind = required_text(install, "kind")?;
    let bundle = workspace.join("bundle");
    let env = format!("envs/{name}");
    let (architectures, native_binaries): (Vec<String>, Vec<(String, PathBuf)>) =
        if matches!(install_kind, "archive" | "apt_repository") {
            let mut binaries = Vec::with_capacity(2);
            for architecture in ["amd64", "arm64"] {
                let path = subject_inspect_binary(architecture)
                    .map_err(|error| native_subject_inspect_error(&error))?
                    .ok_or_else(|| native_subject_inspect_error(
                        "A request bundle needs both native Rust subject-inspect Linux executables.",
                    ))?;
                binaries.push((architecture.to_owned(), path));
            }
            (vec!["amd64".into(), "arm64".into()], binaries)
        } else {
            let architecture = required_text(install, "architecture")?.to_owned();
            let path = subject_inspect_binary(&architecture)
                .map_err(|error| native_subject_inspect_error(&error))?
                .ok_or_else(|| native_subject_inspect_error(&format!(
                    "A request bundle needs the native Rust subject-inspect Linux executable for {architecture}.",
                )))?;
            (vec![architecture.clone()], vec![(architecture, path)])
        };
    let extra = if matches!(install_kind, "archive" | "appimage" | "tarball") {
        if install.get("extra_packages").is_ok() { package_array(install, "extra_packages", Some(16))? } else { Vec::new() }
    } else if install_kind == "package_file" {
        if install.get("dependencies").is_ok() { package_array(install, "dependencies", None)? } else { Vec::new() }
    } else { Vec::new() };

    let mut files = Vec::<(String, Vec<u8>)>::new();
    let mut install_scripts = Vec::<(String, Vec<u8>)>::new();
    let subject_script = r#"#!/bin/sh
set -eu
architecture=$(dpkg --print-architecture)
case "$architecture" in
  amd64|arm64) ;;
  *) echo "This build computer has unsupported architecture $architecture." >&2; exit 1 ;;
esac
manifest="$PWD/vendor/subject-inspect-architectures.json"
if [ ! -f "$manifest" ] || ! grep -Fq "\"$architecture\"" "$manifest"; then
  echo "The request bundle does not advertise architecture $architecture." >&2
  exit 1
fi
binary="$PWD/vendor/subject-inspect-$architecture"
if [ ! -f "$binary" ]; then echo "The native subject-inspect executable for $architecture is missing from the request bundle." >&2; exit 1; fi
install -m 755 "$binary" /usr/local/bin/subject-inspect
ln -sfn /usr/local/bin/subject-inspect /usr/local/bin/rea
"#;
    install_scripts.push(("install-subject-inspect.sh".into(), subject_script.as_bytes().to_vec()));

    match install_kind {
        "archive" => {
            let mut packages = Vec::new();
            append_unique(&mut packages, required_text(install, "package")?);
            for package in &extra { append_unique(&mut packages, package.clone()); }
            append_unique(&mut packages, "libgtk-3-bin");
            append_unique(&mut packages, "dconf-cli");
            let script = format!(
                "#!/bin/sh\nset -eu\napt-get update\n{}\n",
                package_install(&packages),
            );
            install_scripts.push(("install-app.sh".into(), script.into_bytes()));
        }
        "apt_repository" => {
            let key_path = PathBuf::from(required_text(install, "key_file")?);
            let metadata = std::fs::metadata(&key_path).map_err(|error| {
                format!("The apt key file {} cannot be read: {error}.", key_path.display())
            })?;
            if !metadata.is_file() || metadata.len() > 1024 * 1024 {
                return Err(format!("The apt key file {} is not a regular file of at most 1048576 bytes.", key_path.display()));
            }
            let key = std::fs::read(&key_path).map_err(|error| {
                format!("The apt key file {} cannot be read: {error}.", key_path.display())
            })?;
            let extension = if String::from_utf8_lossy(&key).trim_start().starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----") { "asc" } else { "gpg" };
            let key_name = format!("apt-keys/{name}.{extension}");
            let key_target = format!("/etc/apt/keyrings/{name}.{extension}");
            let components = match install.get("components") {
                Ok(value) => value.array()?.iter().filter_map(|value| value.text().ok()).collect::<Vec<_>>().join(" "),
                Err(_) => String::new(),
            };
            let source = format!(
                "deb [signed-by={key_target}] {} {}{}\n",
                required_text(install, "uri")?,
                required_text(install, "suite")?,
                if components.is_empty() { String::new() } else { format!(" {components}") },
            );
            let mut packages = Vec::new();
            append_unique(&mut packages, required_text(install, "package")?);
            append_unique(&mut packages, "libgtk-3-bin");
            append_unique(&mut packages, "dconf-cli");
            let script = format!(
                "#!/bin/sh\nset -eu\ninstall -d -m 755 /etc/apt/keyrings\ninstall -m 644 \"$PWD/{key_name}\" {}\nprintf '%s\\n' {} > {}\napt-get update\n{}\n",
                shell_quote(&key_target),
                shell_quote(source.trim_end()),
                shell_quote(&format!("/etc/apt/sources.list.d/{name}.list")),
                package_install(&packages),
            );
            files.push((key_name, key));
            install_scripts.push(("install-app.sh".into(), script.into_bytes()));
        }
        "package_file" => {
            let url = shell_quote(required_text(install, "url")?);
            let digest = shell_quote(required_text(install, "sha256")?);
            let mut packages = extra.clone();
            append_unique(&mut packages, "ca-certificates");
            append_unique(&mut packages, "curl");
            append_unique(&mut packages, "libgtk-3-bin");
            append_unique(&mut packages, "dconf-cli");
            let script = format!(
                "#!/bin/sh\nset -eu\nif ! command -v curl >/dev/null 2>&1; then apt-get update; {} ; fi\nmkdir -p vendor /opt/rea\ncurl -fL --retry 3 --output vendor/package.deb {url}\nprintf '%s  %s\\n' {digest} vendor/package.deb | sha256sum -c -\ncp vendor/package.deb /opt/rea/package.deb\napt-get update\n{}\nif ! dpkg -i vendor/package.deb; then apt-get -f install -y; dpkg -i vendor/package.deb; fi\nrm -f vendor/package.deb\n",
                package_install(&packages),
                if packages.is_empty() { "true".into() } else { package_install(&packages) },
            );
            install_scripts.push(("install-package.sh".into(), script.into_bytes()));
        }
        "appimage" | "tarball" => {
            let url = shell_quote(required_text(install, "url")?);
            let digest = shell_quote(required_text(install, "sha256")?);
            let download_name = if install_kind == "appimage" { "vendor/app.AppImage" } else { "vendor/app.tar" };
            let prefix = format!("/opt/rea-apps/{entry}");
            let mut packages = extra.clone();
            append_unique(&mut packages, "ca-certificates");
            append_unique(&mut packages, "curl");
            append_unique(&mut packages, "libgtk-3-bin");
            append_unique(&mut packages, "dconf-cli");
            let package_step = if packages.is_empty() { String::new() } else { format!("apt-get update\n{}\n", package_install(&packages)) };
            let script = if install_kind == "appimage" {
                format!(
                    "#!/bin/sh\nset -eu\nif ! command -v curl >/dev/null 2>&1; then apt-get update; {} ; fi\n{package_step}mkdir -p vendor\ndownload=\"$PWD/{download_name}\"\ncurl -fL --retry 3 --output \"$download\" {url}\nprintf '%s  %s\\n' {digest} \"$download\" | sha256sum -c -\nprefix={prefix}\nentry={entry}\nrm -rf \"$prefix\"\nmkdir -p \"$prefix/squashfs-root\" /usr/local/share/applications\ncd \"$prefix\"\n[ -x \"$download\" ] || chmod 755 \"$download\"\n\"$download\" --appimage-extract >/dev/null\nrm -f \"$download\"\nif [ ! -f \"squashfs-root/$entry.desktop\" ]; then echo \"The AppImage has no desktop entry $entry.desktop at its top.\" >&2; exit 1; fi\nchmod -R a+rX \"$prefix\"\nprintf '[Desktop Entry]\\nType=Application\\nName=%s\\nExec=%s %%F\\nTerminal=false\\n' \"$entry\" \"$prefix/squashfs-root/AppRun\" > \"/usr/local/share/applications/$entry.desktop\"\n",
                    package_install(&packages),
                    download_name = download_name,
                    prefix = shell_quote(&prefix),
                    entry = shell_quote(entry),
                )
            } else {
                let program = required_text(install, "program")?;
                let display_name = install.get("name").and_then(Json::text).unwrap_or_else(|_| entry.rsplit('.').next().unwrap_or("app"));
                let desktop = format!(
                    "[Desktop Entry]\nType=Application\nName={}\nExec={}/{} %F\nTerminal=false\n\n",
                    display_name.replace('\\', "\\\\"),
                    prefix,
                    program,
                );
                files.push((format!("applications/{entry}.desktop"), desktop.into_bytes()));
                format!(
                    "#!/bin/sh\nset -eu\nif ! command -v curl >/dev/null 2>&1; then apt-get update; {} ; fi\n{package_step}mkdir -p vendor\ndownload=\"$PWD/{download_name}\"\ncurl -fL --retry 3 --output \"$download\" {url}\nprintf '%s  %s\\n' {digest} \"$download\" | sha256sum -c -\nprefix={prefix}\nprogram={program}\nrm -rf \"$prefix\"\nmkdir -p \"$prefix\" /usr/local/share/applications\ntar -xf \"$download\" -C \"$prefix\" --no-same-owner --no-same-permissions\nrm -f \"$download\"\nif [ ! -f \"$prefix/$program\" ] || [ ! -x \"$prefix/$program\" ]; then echo \"The archive has no executable $program.\" >&2; exit 1; fi\nchmod -R a+rX \"$prefix\"\ncp \"$PWD/applications/{entry}.desktop\" \"/usr/local/share/applications/{entry}.desktop\"\nchmod 644 \"/usr/local/share/applications/{entry}.desktop\"\n",
                    package_install(&packages),
                    download_name = download_name,
                    prefix = shell_quote(&prefix),
                    program = shell_quote(program),
                )
            };
            install_scripts.push(("install-download.sh".into(), script.into_bytes()));
        }
        _ => return Err(format!("Unsupported install kind {install_kind}.")),
    }

    if matches!(request.get("electron"), Ok(Bool(true))) {
        let script = format!(r#"#!/bin/sh
set -eu
desktop=
for dir in ${{XDG_DATA_DIRS:-/usr/local/share:/usr/share}}; do
  if [ -f "$dir/applications/{entry}.desktop" ]; then desktop="$dir/applications/{entry}.desktop"; break; fi
done
if [ -z "$desktop" ]; then echo "No installed desktop entry {entry}.desktop was found." >&2; exit 1; fi
awk '
BEGIN {{ in_main = 0; found = 0 }}
/^\[/ {{ in_main = ($0 == "[Desktop Entry]") }}
in_main && /^Exec=/ {{
  if (index($0, "--no-sandbox") == 0) $0 = $0 " --no-sandbox"
  found = 1
}}
{{ print }}
END {{ if (!found) exit 2 }}
' "$desktop" > "$desktop.tmp" || {{ rm -f "$desktop.tmp"; echo "Cannot safely update desktop Exec." >&2; exit 1; }}
mv "$desktop.tmp" "$desktop"
"#);
        install_scripts.push(("prepare-electron-launch.sh".into(), script.into_bytes()));
    }

    let env_toml = "type = \"computer\"\ncomputer = \"ubuntu-24.04\"\ndriver = \"reference\"\n";
    write_bundle_file(&bundle, &format!("{env}/env.toml"), env_toml.as_bytes())?;
    for (path, bytes) in files { write_bundle_file(&bundle, &format!("{env}/{path}"), &bytes)?; }
    for (path, bytes) in install_scripts { write_bundle_file(&bundle, &format!("{env}/{path}"), &bytes)?; }
    for (architecture, path) in native_binaries {
        stage_bundle_file(&bundle, &format!("{env}/vendor/subject-inspect-{architecture}"), &path)?;
    }
    write_bundle_file(
        &bundle,
        &format!("{env}/vendor/subject-inspect-architectures.json"),
        format!("{}\n", Arr(architectures.iter().map(|architecture| s(architecture)).collect()).string()).as_bytes(),
    )?;
    write_bundle_file(
        &bundle,
        "tasks/smoke.json",
        format!("[\n  {{\n    \"id\": \"env\",\n    \"type\": \"deploy_env\",\n    \"env_id\": {}\n  }}\n]\n", s(&name).string()).as_bytes(),
    )?;
    Ok((bundle, name, extra))
}

fn checked_command(mut command: Command, operation: &str) -> Result<std::process::Output> {
    let output = command.output().map_err(|error| format!("{operation} could not start: {error}."))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        let status = output.status.code().map_or_else(|| "unknown".to_owned(), |code| code.to_string());
        return Err(format!("{operation} failed with exit {status}: {}", detail.trim()));
    }
    Ok(output)
}

fn sandbox_container(docker: &Path, sandbox_id: &str) -> Result<String> {
    if !sandbox_name_filter(sandbox_id) {
        return Err("The build runner reported an invalid sandbox id.".into());
    }
    let mut containers = Vec::new();
    for filter in sandbox_filters(sandbox_id) {
        let mut command = Command::new(docker);
        command.args(["ps", "-aq", "--filter", &filter]);
        let output = checked_command(
            command,
            "Finding the build computer container",
        )?;
        for id in String::from_utf8_lossy(&output.stdout).split_whitespace() {
            if !containers.iter().any(|existing| existing == id) { containers.push(id.to_owned()); }
        }
    }
    containers.into_iter().next().ok_or_else(|| format!("No Docker container carries the runner's sandbox id {sandbox_id}."))
}

fn install_request_in_sandbox(
    docker: Option<&Path>,
    sandbox_id: &str,
    bundle: &Path,
    environment: &str,
    request: &Json,
) -> Result<()> {
    let docker = docker.ok_or("Docker is required to install the request into the local build computer.")?;
    let container = sandbox_container(docker, sandbox_id)?;
    let target = format!("/tmp/rea-build-computer-{sandbox_id}");
    let env_dir = format!("{target}/envs/{environment}");
    let mut prepare = Command::new(docker);
    prepare.args(["exec", "--user", "0"]).arg(&container).args(["mkdir", "-p"]).arg(&target);
    checked_command(prepare, "Preparing the build computer bundle folder")?;
    let source = bundle.join(".");
    let mut copy = Command::new(docker);
    copy.arg("cp").arg(source).arg(format!("{container}:{target}/"));
    checked_command(
        copy,
        "Copying the request bundle into the build computer",
    )?;
    let install_kind = required_text(request.get("install")?, "kind")?;
    let mut scripts = vec!["install-subject-inspect.sh"];
    match install_kind {
        "archive" | "apt_repository" => scripts.push("install-app.sh"),
        "package_file" => scripts.push("install-package.sh"),
        "appimage" | "tarball" => scripts.push("install-download.sh"),
        _ => return Err(format!("Unsupported install kind {install_kind}.")),
    }
    if matches!(request.get("electron"), Ok(Bool(true))) { scripts.push("prepare-electron-launch.sh"); }
    for script in scripts {
        let host_script = bundle.join("envs").join(environment).join(script);
        if !host_script.is_file() { continue; }
        let container_script = format!("{env_dir}/{script}");
        let mut run = Command::new(docker);
        run.args(["exec", "--user", "0", "--workdir", &env_dir]).arg(&container).args(["sh", &container_script]);
        checked_command(run, &format!("Installing the requested application with {script}"))?;
    }
    let desktop_entry = required_text(request, "desktop_entry")?;
    let entry = desktop_entry.strip_suffix(".desktop").unwrap_or(desktop_entry);
    let mut launch = Command::new(docker);
    launch.args([
        "exec", "--detach", "--user", "1000", "--workdir", "/home/user",
        "--env", "DISPLAY=:0",
        "--env", "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
    ]).arg(&container).args(["gtk-launch", entry]);
    checked_command(launch, "Opening the requested application in the build computer")?;
    Ok(())
}

/// The driver's tool and arguments for one action.
struct DriverCall {
    tool: String,
    arguments: Json,
    /// The handle of the secret a `type_secret` types.
    handle: String,
}

/// Argument names in the order the action schema parses them. `computer_id`
/// and `action` come before these and are not forwarded.
const ARGUMENT_ORDER: &[&str] = &[
    "x",
    "y",
    "frame_id",
    "space",
    "norm_scale",
    "button",
    "count",
    "modifiers",
    "path",
    "duration_ms",
    "direction",
    "amount",
    "text",
    "secret",
    "keys",
    "repeat",
    "ms",
    "region",
    "format",
    "quality",
    "screenshot",
];

/// The tool and arguments one action forwards, or why the action refuses them.
fn driver_call(action: &str, args: &Json) -> Result<DriverCall> {
    if !ACTIONS.contains(&action) {
        return Err(format!("{action} is not an action a build computer takes."));
    }
    let accepted = accepted_fields(action);
    let mut given = Vec::new();
    if let Obj(fields) = args {
        // Schema order, not map order: a scroll is x, y, direction, amount.
        for name in ARGUMENT_ORDER {
            let Some(value) = fields.get(*name) else { continue };
            if !accepted.contains(name) {
                return Err(format!(
                    "{action} does not take {name}; it takes {}.",
                    accepted.join(", ")
                ));
            }
            given.push(((*name).to_owned(), value.clone()));
        }
        for name in object_key_order(fields) {
            if name == "computer_id" || name == "action" || ARGUMENT_ORDER.contains(&name.as_str()) {
                continue;
            }
            if !accepted.contains(&name.as_str()) {
                return Err(format!(
                    "{action} does not take {name}; it takes {}.",
                    accepted.join(", ")
                ));
            }
            let Some(value) = fields.get(&name) else { continue };
            given.push((name, value.clone()));
        }
    }
    let handle = given
        .iter()
        .find(|(name, _)| name == "secret")
        .and_then(|(_, value)| value.text().ok())
        .unwrap_or("")
        .to_owned();
    if action == "type_secret" && handle.is_empty() {
        return Err("type_secret needs secret.".into());
    }
    let arguments = given
        .into_iter()
        .map(|(name, value)| {
            let value = if name == "keys" || name == "modifiers" {
                translate_keys(&value)
            } else {
                value
            };
            (name, value)
        })
        .collect();
    Ok(DriverCall {
        tool: tool_for(action),
        arguments: Obj(arguments),
        handle,
    })
}

/// The argument names one action takes, from its driver's tool schema.
fn accepted_fields(action: &str) -> Vec<&'static str> {
    const POINTER: &[&str] = &["frame_id", "space", "norm_scale"];
    let fields: &[&str] = match action {
        "screenshot" => &["region", "format", "quality"],
        "click" => &["x", "y", "button", "count", "modifiers", "screenshot"],
        "drag" => &["path", "button", "duration_ms", "modifiers", "screenshot"],
        "scroll" => &["direction", "x", "y", "amount", "modifiers", "screenshot"],
        "type" => &["text", "screenshot"],
        "type_secret" => &["secret"],
        "key" => &["keys", "repeat", "screenshot"],
        "wait" => &["ms", "screenshot"],
        _ => &["screenshot"],
    };
    if matches!(action, "screenshot" | "click" | "drag" | "scroll") {
        fields.iter().chain(POINTER.iter()).copied().collect()
    } else {
        fields.to_vec()
    }
}

/// The driver's tool for one action.
fn tool_for(action: &str) -> String {
    match action {
        "reset" => "data/reset".to_owned(),
        "type_secret" => "computer_type".to_owned(),
        other => format!("computer_{other}"),
    }
}

/// The W3C names of a chord's keys, from W3C names or model spellings.
fn translate_keys(value: &Json) -> Json {
    let Arr(items) = value else { return value.clone() };
    let mut keys = Vec::new();
    for item in items {
        let Some(text) = item.text().ok() else { continue };
        for part in chord_parts(text) {
            keys.push(s(&w3c_name(&part)));
        }
    }
    Arr(keys)
}

/// A chord's parts: `ctrl+s` names two keys, and a trailing `+` names none.
fn chord_parts(key: &str) -> Vec<String> {
    if key.chars().count() == 1 {
        return vec![key.to_owned()];
    }
    let bytes = key.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b'+' && index + 1 < bytes.len() {
            parts.push(key[start..index].to_owned());
            start = index + 1;
        }
    }
    parts.push(key[start..].to_owned());
    parts
}

/// One key's W3C name: a character as given, a known spelling translated, any
/// other name left for the driver to judge.
fn w3c_name(spelling: &str) -> String {
    if spelling.chars().count() == 1 {
        return spelling.to_owned();
    }
    let lower = spelling.to_ascii_lowercase();
    if let Some(name) = key_name(&lower) {
        return name.to_owned();
    }
    if is_function_key(&lower) {
        return lower.to_ascii_uppercase();
    }
    spelling.to_owned()
}

/// The W3C name of a key's model or X11 spelling.
fn key_name(spelling: &str) -> Option<&'static str> {
    Some(match spelling {
        "ctrl" | "control" => "Control",
        "alt" | "option" => "Alt",
        "shift" => "Shift",
        "cmd" | "command" | "meta" | "super" | "win" => "Meta",
        "enter" | "return" => "Enter",
        "esc" | "escape" => "Escape",
        "tab" => "Tab",
        "space" => " ",
        "backspace" => "Backspace",
        "delete" | "del" => "Delete",
        "insert" => "Insert",
        "home" => "Home",
        "end" => "End",
        "pageup" | "page_up" | "pgup" => "PageUp",
        "pagedown" | "page_down" | "pgdn" => "PageDown",
        "up" => "ArrowUp",
        "down" => "ArrowDown",
        "left" => "ArrowLeft",
        "right" => "ArrowRight",
        _ => return None,
    })
}

/// Whether a name is a function key, `F1` through `F24`.
fn is_function_key(spelling: &str) -> bool {
    let Some(digits) = spelling.strip_prefix('f') else { return false };
    match digits.len() {
        1 => digits
            .chars()
            .next()
            .is_some_and(|digit| digit.is_ascii_digit() && digit != '0'),
        2 => match digits.parse::<u32>() {
            Ok(number) => (10..=24).contains(&number),
            Err(_) => false,
        },
        _ => false,
    }
}

/// The text of a driver's answer, such as a refusal's message.
fn driver_message(content: &[Json]) -> String {
    content
        .iter()
        .filter_map(|block| block.text().ok())
        .collect::<Vec<&str>>()
        .join(" ")
}

/// Send one action to the driver and report what it answered.
fn forward(
    endpoint: &DriverEndpoint,
    state: &ComputerState,
    computer_id: &str,
    action: &str,
    call: &DriverCall,
    index: u64,
    cancelled: &impl Fn() -> bool,
) -> Result<ActionOutcome> {
    log_begin(state, index, action, &call.tool, &call.arguments);
    if action == "type_secret" {
        return match type_secret(endpoint, state, computer_id, call, index, cancelled) {
            Ok(outcome) => {
                log_settle(state, action, index, "applied", false);
                Ok(outcome)
            }
            Err(error) => {
                log_settle(state, action, index, "failed", false);
                Err(error)
            }
        };
    }
    if action == "reset" {
        return settle_reset(state, index, reset(endpoint, state, computer_id, call, index, cancelled));
    }
    if cancelled() {
        log_settle(state, action, index, "failed", false);
        return Err("Request cancelled".into());
    }
    let answer = match state.call_driver(endpoint, &call.tool, &call.arguments, cancelled) {
        Ok(answer) => answer,
        Err(error) => {
            log_settle(state, action, index, "failed", false);
            return Err(error);
        }
    };
    if answer.is_error {
        log_settle(state, action, index, "refused", false);
        return Err(format!(
            "The computer refused the {action}: {}",
            driver_message(&answer.content)
        ));
    }
    log_settle(state, action, index, "applied", false);
    Ok(ActionOutcome {
        value: obj(vec![
            ("computer_id", s(computer_id)),
            ("action", s(action)),
            ("action_index", Num(index.to_string())),
            ("result", answer.structured),
        ]),
        content: answer.content,
    })
}

/// Type the value a secret's handle names into the focused field. Only the
/// handle is recorded; the value reaches the computer and nothing else.
fn type_secret(
    endpoint: &DriverEndpoint,
    state: &ComputerState,
    computer_id: &str,
    call: &DriverCall,
    index: u64,
    cancelled: &impl Fn() -> bool,
) -> Result<ActionOutcome> {
    let handle = call.handle.clone();
    let value = read_secret(&handle, cancelled)
        .map_err(|reason| format!("The secret {handle} was not typed: {reason}"))?;
    remember_secret(&handle, &value);
    if cancelled() {
        return Err("Request cancelled".into());
    }
    let arguments = obj(vec![("text", s(&value))]);
    // The driver's own answer is never shown, because it can quote the secret.
    let answer = match state.call_driver(endpoint, "computer_type", &arguments, cancelled) {
        Ok(answer) => answer,
        Err(_) => {
            return Err(if cancelled() {
                "Request cancelled".into()
            } else {
                not_typed(&handle)
            })
        }
    };
    if answer.is_error {
        return Err(if cancelled() {
            "Request cancelled".into()
        } else {
            not_typed(&handle)
        });
    }
    let mut result = crate::JsonObject::new();
    result.insert("summary".to_owned(), s(&format!("Typed the secret {handle}")));
    for name in ["applied", "delivery", "others_since_frame"] {
        let value = get(&answer.structured, name);
        if value != &Null {
            result.insert(name.to_owned(), value.clone());
        }
    }
    note_applied(state, "type_secret", index);
    Ok(ActionOutcome {
        value: obj(vec![
            ("computer_id", s(computer_id)),
            ("action", s("type_secret")),
            ("action_index", Num(index.to_string())),
            ("result", Obj(result)),
        ]),
        content: vec![obj(vec![
            ("type", s("text")),
            ("text", s(&format!("Typed the secret {handle}."))),
        ])],
    })
}

/// The message a failed typing of a secret gives. The driver's own answer is
/// left out, because it can quote the secret.
fn not_typed(handle: &str) -> String {
    format!(
        "The computer did not type the secret {handle}; REA does not show its answer, which could quote the secret."
    )
}

/// How `data/reset` ended, before the action log records it.
enum ResetEnd {
    /// The seed restore itself failed. `refusal` is an app error with a message.
    Unfinished { message: String, refusal: bool },
    /// The seed restore succeeded and a later readiness check failed.
    Interrupted(String),
    /// The seed restore succeeded and the app became ready.
    Done(ActionOutcome),
}

/// Record a reset the way the original does after `reset()` returns.
/// A known app refusal is failed and settled. Any other lost reply stays
/// unsettled. A restore that succeeded is applied even when readiness fails,
/// and a finished reset is applied again so its end time follows the wait.
fn settle_reset(state: &ComputerState, index: u64, end: ResetEnd) -> Result<ActionOutcome> {
    match end {
        ResetEnd::Unfinished { message, refusal } => {
            log_settle(state, "reset", index, "failed", !refusal);
            Err(message)
        }
        ResetEnd::Interrupted(message) => {
            log_settle(state, "reset", index, "applied", false);
            Err(message)
        }
        ResetEnd::Done(outcome) => {
            log_settle(state, "reset", index, "applied", false);
            log_settle(state, "reset", index, "applied", false);
            Ok(outcome)
        }
    }
}

/// Restore the app's data to its seed and wait for the relaunched app.
fn reset(
    endpoint: &DriverEndpoint,
    state: &ComputerState,
    computer_id: &str,
    call: &DriverCall,
    index: u64,
    cancelled: &impl Fn() -> bool,
) -> ResetEnd {
    let started = Instant::now();
    if let Err(error) = restore_data(endpoint, cancelled) {
        return ResetEnd::Unfinished {
            message: error.message,
            refusal: error.refusal,
        };
    }
    if let Err(error) = wait_ready(endpoint, cancelled) {
        return ResetEnd::Interrupted(error);
    }
    let mut result = crate::JsonObject::new();
    result.insert("reset".to_owned(), Bool(true));
    result.insert(
        "ready_ms".to_owned(),
        Num(started.elapsed().as_millis().to_string()),
    );
    let mut content = Vec::new();
    if get(&call.arguments, "screenshot") == &Bool(true) {
        match state.call_driver(endpoint, "computer_screenshot", &obj(vec![]), cancelled) {
            Ok(answer) if !answer.is_error => {
                result.insert("frame".to_owned(), answer.structured);
                content = answer.content;
            }
            Ok(answer) => {
                result.insert("screenshot_error".to_owned(), s(&driver_message(&answer.content)));
            }
            Err(error) => {
                result.insert("screenshot_error".to_owned(), s(&error));
            }
        }
    }
    ResetEnd::Done(ActionOutcome {
        value: obj(vec![
            ("computer_id", s(computer_id)),
            ("action", s("reset")),
            ("action_index", Num(index.to_string())),
            ("result", Obj(result)),
        ]),
        content,
    })
}

/// The secret a handle names, read from the folder of secret files.
fn read_secret(handle: &str, cancelled: &impl Fn() -> bool) -> Result<String> {
    let directory = secret_directory();
    check_secret_folder(&directory)?;
    let path = directory.join(handle);
    let metadata = std::fs::symlink_metadata(&path)
        .map_err(|error| format!("The secret {handle} has no file at {}: {error}.", path.display()))?;
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "{} is a symbolic link; write the secret in the file itself.",
            path.display()
        ));
    }
    if !metadata.is_file() {
        return Err(format!("{} is not a regular file.", path.display()));
    }
    check_secret_owner(&secret_state_of_metadata(&metadata), &path)?;
    // The size is judged before the file is read, so a file far larger than one
    // secret is refused without ever being held in memory.
    if metadata.len() > SECRET_BYTES {
        return Err(format!("{} is larger than one secret.", path.display()));
    }
    let bytes = read_secret_file(&path, cancelled)?;
    let text =
        String::from_utf8(bytes).map_err(|_| format!("{} is not UTF-8 text.", path.display()))?;
    let value = text.strip_prefix('\u{feff}').unwrap_or(&text);
    // One final line break is taken off, and a carriage return that stands on
    // its own stays, because it is a control character the check below
    // refuses.
    let value = value
        .strip_suffix("\r\n")
        .or_else(|| value.strip_suffix('\n'))
        .unwrap_or(value);
    let characters = value.chars().count();
    if characters < MIN_SECRET_CHARACTERS {
        return Err(format!(
            "The secret in {} holds fewer than {MIN_SECRET_CHARACTERS} characters, too few to tell it from ordinary text.",
            path.display()
        ));
    }
    if characters > SECRET_CHARACTERS {
        return Err(format!(
            "The secret in {} holds more than {SECRET_CHARACTERS} characters.",
            path.display()
        ));
    }
    if value.chars().any(|character| character.is_control()) {
        return Err(format!(
            "The secret in {} holds a control character, such as a line break inside it, which a keyboard does not type.",
            path.display()
        ));
    }
    Ok(value.to_owned())
}

/// The folder of secret files must be a folder of its own, and not a link to
/// somewhere else.
fn check_secret_folder(directory: &Path) -> Result<()> {
    let metadata = match std::fs::symlink_metadata(directory) {
        Ok(metadata) => metadata,
        // A folder that is not there is reported by the file that is missing.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(format!(
                "The folder of secret files {} could not be read: {error}.",
                directory.display()
            ))
        }
    };
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "The folder of secret files {} is a symbolic link; keep the secrets in a folder of their own.",
            directory.display()
        ));
    }
    if !metadata.is_dir() {
        return Err(format!(
            "The folder of secret files {} is not a folder.",
            directory.display()
        ));
    }
    Ok(())
}

/// On Unix the secret must belong to the user who runs this program, and to
/// nobody else.
#[cfg(unix)]
fn check_secret_owner(state: &SecretState, path: &Path) -> Result<()> {
    if state.mode.unwrap_or(0) & 0o077 != 0 {
        return Err(format!(
            "{} holds group or other permissions; keep the secret to its owner alone.",
            path.display()
        ));
    }
    if let (Some(owner), Some(uid)) = (state.owner, current_uid()) {
        if owner != uid {
            return Err(format!(
                "{} belongs to another user; keep the secret in a file of your own.",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Other systems hold no owner to check.
#[cfg(not(unix))]
fn check_secret_owner(_state: &SecretState, _path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn check_secret_search_owner(state: &SecretState, path: &Path) -> Result<()> {
    if let (Some(owner), Some(uid)) = (state.owner, current_uid()) {
        if owner != uid {
            return Err(format!("{} belongs to another user; keep the secret in a file of your own.", path.display()));
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_secret_search_owner(_state: &SecretState, _path: &Path) -> Result<()> {
    Ok(())
}

/// The user this program runs as, where the system can say.
#[cfg(unix)]
fn current_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    if let Some(real) = rest.split_whitespace().next() {
                        if let Ok(uid) = real.parse::<u32>() {
                            return Some(uid);
                        }
                    }
                }
            }
        }
        if let Ok(metadata) = std::fs::metadata("/proc/self") {
            return Some(metadata.uid());
        }
    }
    // Where the system keeps no account file, the home folder of this user
    // names the owner.
    std::fs::metadata(home_directory())
        .ok()
        .map(|metadata| metadata.uid())
}

/// Read a secret file without following a link, and only when it is still the
/// file that was inspected: its size is judged before the read, a short or a
/// grown read is refused, and the opened file and the selected name are
/// judged again after it.
fn read_secret_file(path: &Path, cancelled: &impl Fn() -> bool) -> Result<Vec<u8>> {
    let mut file = open_secret_file(path)
        .map_err(|error| format!("{} could not be opened: {error}.", path.display()))?;
    let before = secret_state_of_handle(&file)
        .map_err(|error| format!("{} could not be read: {error}.", path.display()))?;
    if before.link {
        return Err(format!(
            "{} is a symbolic link; write the secret in the file itself.",
            path.display()
        ));
    }
    // The opened handle itself must be a regular file, so a pipe or a device
    // that took the name in between is refused.
    if !before.plain_file {
        return Err(format!("{} is not a regular file.", path.display()));
    }
    // The file that is read is judged again, and the name must still stand for
    // it, so a file swapped in between is not typed.
    check_secret_owner(&before, path)?;
    if !crate::host_fs::names_same_file(&file, path).unwrap_or(false) {
        return Err(format!(
            "{} was changed while it was read; the secret was not typed.",
            path.display()
        ));
    }
    // The size is judged on the opened file, so a file that grew in between is
    // never held whole.
    if before.len > SECRET_BYTES {
        return Err(format!("{} is larger than one secret.", path.display()));
    }
    if cancelled() {
        return Err("Request cancelled".into());
    }
    // The read takes exactly the bytes the file held, so a file that shrank
    // in between is refused as a file that changed.
    let mut bytes = vec![0u8; before.len as usize];
    match file.read_exact(&mut bytes) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(format!(
                "{} changed while REA read it; the secret was not typed.",
                path.display()
            ))
        }
        Err(error) => {
            return Err(format!("{} could not be read: {error}.", path.display()))
        }
    }
    // One byte more is looked for: a file that grew in between is refused as a
    // file that changed.
    let mut extra = [0u8; 1];
    match file.read(&mut extra) {
        Ok(0) => {}
        Ok(_) => {
            return Err(format!(
                "{} changed while REA read it; the secret was not typed.",
                path.display()
            ))
        }
        Err(error) => {
            return Err(format!("{} could not be read: {error}.", path.display()))
        }
    }
    // The opened file is judged again, so a file that changed while it was
    // read is refused as a file that changed.
    let after = secret_state_of_handle(&file)
        .map_err(|error| format!("{} could not be read: {error}.", path.display()))?;
    if !same_secret_file(&before, &after) {
        return Err(format!(
            "{} changed while REA read it; the secret was not typed.",
            path.display()
        ));
    }
    // The selected name is judged again, so a file that was replaced in
    // between is refused as a file that changed.
    let selected = secret_state_of_name(path)
        .map_err(|error| format!("{} could not be read: {error}.", path.display()))?;
    if !same_secret_file(&before, &selected) {
        return Err(format!(
            "{} changed while REA read it; the secret was not typed.",
            path.display()
        ));
    }
    if !crate::host_fs::names_same_file(&file, path).unwrap_or(false) {
        return Err(format!(
            "{} changed while REA read it; the secret was not typed.",
            path.display()
        ));
    }
    Ok(bytes)
}

/// The facts one observation of a file gives, as the original's own regular
/// file state compares them: whether the name stands for a plain file, the
/// file's extent, its mode, its identity, and the times it was last written
/// and last changed.
#[derive(Clone, PartialEq, Eq)]
struct SecretState {
    /// Whether the name stands for a link, which is never followed.
    link: bool,
    /// Whether the name stands for a plain file and not for a link or a
    /// folder.
    plain_file: bool,
    /// The file's extent in bytes.
    len: u64,
    /// The time the file was last written.
    modified: Option<SystemTime>,
    /// The time the file's own record was last changed.
    changed: Option<SystemTime>,
    /// The mode the file carries, as the original's own file state reads it.
    mode: Option<u32>,
    /// The owner of the file, where the system keeps one.
    owner: Option<u32>,
    /// The device the file is on and its record inside that device.
    identity: Option<(u64, u64)>,
}

/// Whether two observations of one file agree: whether it is a plain file,
/// its identity, its extent, its mode, and the times it was last written and
/// last changed.
///
/// This is the same comparison the original's own regular-file state makes:
/// the device and the file record, the extent, the mode, the time of the last
/// write and the time of the last change. A file that was rewritten in place
/// and had its written time put back keeps its extent and its written time,
/// but its change time moves, so it is refused as a file that changed.
fn same_secret_file(before: &SecretState, after: &SecretState) -> bool {
    if !after.plain_file {
        return false;
    }
    if before.len != after.len {
        return false;
    }
    if before.modified != after.modified {
        return false;
    }
    if before.changed != after.changed {
        return false;
    }
    if before.mode != after.mode {
        return false;
    }
    if before.identity != after.identity {
        return false;
    }
    true
}

/// The facts the opened file gives.
#[cfg(unix)]
fn secret_state_of_handle(file: &std::fs::File) -> std::io::Result<SecretState> {
    Ok(secret_state_of_metadata(&file.metadata()?))
}

/// The facts the opened file gives.
#[cfg(windows)]
fn secret_state_of_handle(file: &std::fs::File) -> std::io::Result<SecretState> {
    file_record::state_of(file)
}

/// The facts the opened file gives.
#[cfg(not(any(unix, windows)))]
fn secret_state_of_handle(file: &std::fs::File) -> std::io::Result<SecretState> {
    Ok(secret_state_of_metadata(&file.metadata()?))
}

/// The facts the selected name gives.
#[cfg(unix)]
fn secret_state_of_name(path: &Path) -> std::io::Result<SecretState> {
    Ok(secret_state_of_metadata(&std::fs::symlink_metadata(path)?))
}

/// The facts the selected name gives.
#[cfg(windows)]
fn secret_state_of_name(path: &Path) -> std::io::Result<SecretState> {
    // The name is opened as it stands, so a link is judged and not followed.
    let file = open_named_secret(path)?;
    secret_state_of_handle(&file)
}

/// The facts the selected name gives.
#[cfg(not(any(unix, windows)))]
fn secret_state_of_name(path: &Path) -> std::io::Result<SecretState> {
    Ok(secret_state_of_metadata(&std::fs::symlink_metadata(path)?))
}

/// The facts the metadata gives.
#[cfg(unix)]
fn secret_state_of_metadata(metadata: &std::fs::Metadata) -> SecretState {
    use std::os::unix::fs::MetadataExt;
    SecretState {
        link: metadata.file_type().is_symlink(),
        plain_file: metadata.is_file(),
        len: metadata.len(),
        modified: Some(std::time::UNIX_EPOCH + std::time::Duration::new(
            metadata.mtime() as u64,
            metadata.mtime_nsec() as u32,
        )),
        changed: Some(std::time::UNIX_EPOCH + std::time::Duration::new(
            metadata.ctime() as u64,
            metadata.ctime_nsec() as u32,
        )),
        mode: Some(metadata.mode()),
        owner: Some(metadata.uid()),
        identity: Some((metadata.dev(), metadata.ino())),
    }
}

/// The facts the metadata gives, where the system says less about a file.
#[cfg(not(unix))]
fn secret_state_of_metadata(metadata: &std::fs::Metadata) -> SecretState {
    SecretState {
        link: metadata.file_type().is_symlink(),
        plain_file: metadata.is_file(),
        len: metadata.len(),
        modified: metadata.modified().ok(),
        changed: None,
        mode: None,
        owner: None,
        identity: None,
    }
}

/// The system's own record of one open file, read the way the original's own
/// file state reads it on this host.
///
/// The original's own file state reads the change time a stat gives. On this
/// host that is the time the file's own record was last changed, and not the
/// time the file was created and not the time it was written. A file that is
/// only read keeps that time, so an unchanged secret is not refused, and a
/// file that was rewritten in place has that time moved even when its written
/// time was put back.
#[cfg(windows)]
mod file_record {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use super::SecretState;

    /// The kind of file a plain file carries in its mode.
    const S_IFREG: u32 = 0o100_000;
    /// The permissions a file that anyone may write carries.
    const SHARED_RW: u32 = 0o666;
    /// The permissions a file that only its owner may write carries.
    const OWNER_RW: u32 = 0o444;
    /// The attribute that marks a file as one only its owner may write.
    const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
    /// The attribute that marks a name as a folder.
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    /// The attribute that marks a name as a link.
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    /// The class of the basic information of a file.
    const FILE_BASIC_INFO: i32 = 0;
    /// The number of hundred-nanosecond ticks between 1601-01-01 and
    /// 1970-01-01.
    const TICKS_TO_UNIX: i64 = 116_444_736_000_000_000;

    /// A time the system keeps in hundred-nanosecond ticks.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    /// The record the system keeps for one open file.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_time: FileTime,
        access_time: FileTime,
        write_time: FileTime,
        volume_serial_number: u32,
        size_high: u32,
        size_low: u32,
        links: u32,
        index_high: u32,
        index_low: u32,
    }

    /// The basic information of one open file, which holds its change time.
    #[repr(C, align(8))]
    #[derive(Clone, Copy, Default)]
    struct BasicInfo {
        creation: FileTime,
        access: FileTime,
        write: FileTime,
        change: FileTime,
        file_attributes: u32,
        reserved: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandle(
            handle: *mut c_void,
            info: *mut ByHandleFileInformation,
        ) -> i32;
        fn GetFileInformationByHandleEx(
            handle: *mut c_void,
            class: i32,
            info: *mut u8,
            size: u32,
        ) -> i32;
    }

    /// The time the system keeps, as a time of day.
    fn to_system(time: FileTime) -> Option<SystemTime> {
        let ticks = (((time.high as u64) << 32) | time.low as u64) as i64;
        let unix = ticks.checked_sub(TICKS_TO_UNIX)?;
        if unix < 0 {
            return None;
        }
        Some(UNIX_EPOCH + Duration::from_nanos(unix as u64 * 100))
    }

    /// The mode the file carries, as the original's own file state reads it on
    /// this host: a plain file, and the permissions its read-only attribute
    /// allows.
    fn mode_of(attributes: u32) -> u32 {
        let permissions = if attributes & FILE_ATTRIBUTE_READONLY != 0 {
            OWNER_RW
        } else {
            SHARED_RW
        };
        S_IFREG | permissions
    }

    /// The facts the opened file gives.
    ///
    /// The change time is the time the file's own record was last changed,
    /// and not the time the file was created and not the time it was written.
    /// A file that is only read keeps that time, so an unchanged secret is not
    /// refused, and a file that was rewritten in place has that time moved
    /// even when its written time was put back.
    pub(super) fn state_of(file: &File) -> io::Result<SecretState> {
        let handle = file.as_raw_handle() as *mut c_void;
        let mut info = ByHandleFileInformation::default();
        let ok = unsafe {
            GetFileInformationByHandle(handle, &mut info as *mut ByHandleFileInformation)
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut basic = BasicInfo::default();
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FILE_BASIC_INFO,
                &mut basic as *mut BasicInfo as *mut u8,
                std::mem::size_of::<BasicInfo>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(SecretState {
            link: info.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0,
            plain_file: info.file_attributes
                & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)
                == 0,
            len: ((info.size_high as u64) << 32) | info.size_low as u64,
            modified: to_system(info.write_time),
            changed: to_system(basic.change),
            mode: Some(mode_of(info.file_attributes)),
            owner: None,
            identity: Some((
                info.volume_serial_number as u64,
                ((info.index_high as u64) << 32) | info.index_low as u64,
            )),
        })
    }
}

/// Open a secret file without following a link to somewhere else.
#[cfg(windows)]
fn open_secret_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    // The reparse point itself is opened, so a link is never followed.
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    options.open(path)
}

/// Open a name as it stands, so a link is judged and not followed.
#[cfg(windows)]
fn open_named_secret(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    // The reparse point itself is opened, so a link is judged and not
    // followed, and a folder may be named as well.
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS);
    options.open(path)
}

/// Open a secret file without following a link to somewhere else.
#[cfg(unix)]
fn open_secret_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    if let Some(flag) = no_follow_flag() {
        options.custom_flags(flag);
    }
    options.open(path)
}

/// The flag that opens a file without following a link and without waiting for
/// a pipe that took its name, where the platform has them.
#[cfg(unix)]
fn no_follow_flag() -> Option<i32> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // O_NOFOLLOW | O_NONBLOCK
        return Some(0o400_000 | 0o4000);
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        // O_NOFOLLOW | O_NONBLOCK
        return Some(0x100 | 0x0004);
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )))]
    None
}

/// The folder of secret files on this host.
fn secret_directory() -> PathBuf {
    let root = match std::env::var_os("XDG_CONFIG_HOME") {
        // The XDG Base Directory Specification says these variables name
        // absolute paths, and that a relative one is ignored: a relative value
        // must not redirect a lookup under the working directory.
        Some(base) if !base.is_empty() && absolute_path_value(&base) => PathBuf::from(base),
        _ => home_directory().join(".config"),
    };
    root.join("rea").join("build-secrets")
}

/// Whether a path names an absolute place, as this host reads one.
///
/// This is the same rule the original's own path module applies on this
/// host: a path that opens with a separator is absolute, whether it is a
/// rooted path or a share named by two of them, and a path that names a
/// device root is absolute only when a drive letter is followed by its colon
/// and then by a separator. A path that names a drive without a separator,
/// such as `C:cfg`, names a place relative to that drive's own working
/// folder, and so is not absolute.
#[cfg(windows)]
fn absolute_path_value(path: &std::ffi::OsStr) -> bool {
    let text = path.to_string_lossy();
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    // A path that opens with a separator is absolute: a rooted path, and a
    // share named by two of them.
    if matches!(bytes[0], b'/' | b'\\') {
        return true;
    }
    // A device root: a drive letter, its colon, and a separator.
    bytes.len() > 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'/' | b'\\')
}

/// Whether a path names an absolute place, as this host reads one.
#[cfg(not(windows))]
fn absolute_path_value(path: &std::ffi::OsStr) -> bool {
    path.to_string_lossy().starts_with('/')
}

/// The home directory of this user.
fn home_directory() -> PathBuf {
    for name in ["HOME", "USERPROFILE"] {
        if let Some(value) = std::env::var_os(name) {
            if !value.is_empty() {
                return PathBuf::from(value);
            }
        }
    }
    PathBuf::from(".")
}

/// What a driver answered one tool call with.
struct DriverAnswer {
    is_error: bool,
    content: Vec<Json>,
    structured: Json,
}

/// Why one call to a driver did not answer.
enum DriverError {
    /// The driver answered, and the answer was a refusal or a failure.
    Refused(String),
    /// The driver's session is gone, and a new one has to be opened.
    SessionGone(String),
}

impl DriverError {
    /// The message the caller sees.
    fn message(&self) -> &str {
        match self {
            DriverError::Refused(text) | DriverError::SessionGone(text) => text,
        }
    }
}

/// Whether a driver's error says its session is gone.
fn session_is_gone(error: &Json) -> bool {
    if get(error, "code") == &Num("-32001".to_owned()) {
        return true;
    }
    let text = field(error, "message").unwrap_or("").to_ascii_lowercase();
    text.contains("session")
        && (text.contains("not found")
            || text.contains("expired")
            || text.contains("unknown")
            || text.contains("invalid")
            || text.contains("gone"))
}

/// A session with one computer's driver.
struct Driver {
    target: Target,
    session: Option<String>,
    /// The protocol version the driver and this client agreed on.
    protocol: Option<String>,
    next_id: i64,
}

impl Driver {
    /// Open a session with the driver and complete its handshake.
    fn open(endpoint: &DriverEndpoint, cancelled: &impl Fn() -> bool) -> Result<Self> {
        let target = parse_target(&endpoint.driver_url)?;
        let mut driver = Driver {
            target,
            session: None,
            protocol: None,
            next_id: 1,
        };
        let initialize = obj(vec![
            ("jsonrpc", s("2.0")),
            ("id", Num(driver.next_id.to_string())),
            ("method", s("initialize")),
            (
                "params",
                obj(vec![
                    ("protocolVersion", s(DRIVER_PROTOCOL)),
                    ("capabilities", obj(vec![])),
                    (
                        "clientInfo",
                        obj(vec![("name", s("subject-inspect")), ("version", s("0.1.0"))]),
                    ),
                ]),
            ),
        ]);
        let reply = driver.post(&initialize, cancelled)?;
        if !(200..=299).contains(&reply.status) {
            return Err(format!(
                "The driver refused the session with HTTP {}.",
                reply.status
            ));
        }
        driver.session = reply.headers.get("mcp-session-id").cloned();
        driver.next_id += 1;
        // The driver names the version it will speak; every request after this
        // one carries it.
        driver.protocol = Some(
            message_of(&reply, 1)
                .ok()
                .and_then(|message| {
                    let result = get(&message, "result");
                    result
                        .get("protocolVersion")
                        .ok()?
                        .text()
                        .ok()
                        .map(str::to_owned)
                })
                .filter(|version| !version.is_empty())
                .unwrap_or_else(|| DRIVER_PROTOCOL.to_owned()),
        );
        let initialized = obj(vec![
            ("jsonrpc", s("2.0")),
            ("method", s("notifications/initialized")),
        ]);
        let _ = driver.post(&initialized, cancelled);
        Ok(driver)
    }

    /// Call one of the driver's tools.
    fn call_tool(
        &mut self,
        name: &str,
        arguments: &Json,
        cancelled: &impl Fn() -> bool,
    ) -> std::result::Result<DriverAnswer, DriverError> {
        let id = self.next_id;
        self.next_id += 1;
        let body = obj(vec![
            ("jsonrpc", s("2.0")),
            ("id", Num(id.to_string())),
            ("method", s("tools/call")),
            (
                "params",
                obj(vec![("name", s(name)), ("arguments", arguments.clone())]),
            ),
        ]);
        let reply = self.post(&body, cancelled).map_err(DriverError::Refused)?;
        if !(200..=299).contains(&reply.status) {
            let text = format!("The driver answered the {name} call with HTTP {}.", reply.status);
            return Err(if reply.status == 404 {
                DriverError::SessionGone(text)
            } else {
                DriverError::Refused(text)
            });
        }
        let message = message_of(&reply, id).map_err(DriverError::Refused)?;
        if let Ok(error) = message.get("error") {
            let text = format!(
                "The driver refused the {name} call: {}",
                field(error, "message").unwrap_or("it gave no message")
            );
            return Err(if session_is_gone(error) {
                DriverError::SessionGone(text)
            } else {
                DriverError::Refused(text)
            });
        }
        let result = get(&message, "result");
        let is_error = get(result, "isError") == &Bool(true);
        let content = get(result, "content").array().cloned().unwrap_or_default();
        let structured = match get(result, "structuredContent") {
            value @ Obj(_) => value.clone(),
            _ => Null,
        };
        Ok(DriverAnswer {
            is_error,
            content,
            structured,
        })
    }

    /// Send one JSON-RPC message to the driver.
    fn post(&mut self, body: &Json, cancelled: &impl Fn() -> bool) -> Result<Reply> {
        let payload = body.string();
        let mut headers = vec![
            ("Host".to_owned(), self.target.host_header()),
            ("Content-Type".to_owned(), "application/json".to_owned()),
            (
                "Accept".to_owned(),
                "application/json, text/event-stream".to_owned(),
            ),
            ("Content-Length".to_owned(), payload.len().to_string()),
            ("Connection".to_owned(), "close".to_owned()),
        ];
        if let Some(session) = self.session.as_ref() {
            headers.push(("Mcp-Session-Id".to_owned(), session.clone()));
        }
        if let Some(protocol) = self.protocol.as_ref() {
            headers.push(("MCP-Protocol-Version".to_owned(), protocol.clone()));
        }
        let mut request = format!("POST {} HTTP/1.1\r\n", self.target.path);
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
        request.push_str(&payload);
        send(&self.target, request.as_bytes(), REQUEST_TIMEOUT_MS, cancelled)
    }
}

/// The one driver session a computer's actions share.
struct DriverSession {
    /// The driver's address this session was opened with.
    url: String,
    /// The session itself.
    driver: Driver,
}

impl ComputerState {
    /// Call one of the driver's tools over this computer's own session. The
    /// session is opened with the first action and kept for the next ones; it
    /// is opened again only when the driver says it is gone.
    fn call_driver(
        &self,
        endpoint: &DriverEndpoint,
        tool: &str,
        arguments: &Json,
        cancelled: &impl Fn() -> bool,
    ) -> Result<DriverAnswer> {
        let mut slot = self
            .session
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if slot
            .as_ref()
            .map(|session| session.url != endpoint.driver_url)
            .unwrap_or(true)
        {
            *slot = Some(DriverSession {
                url: endpoint.driver_url.clone(),
                driver: Driver::open(endpoint, cancelled)?,
            });
        }
        let session = slot.as_mut().expect("the session was just opened");
        match session.driver.call_tool(tool, arguments, cancelled) {
            Ok(answer) => Ok(answer),
            Err(DriverError::Refused(error)) => Err(error),
            Err(DriverError::SessionGone(_)) => {
                // The driver lost the session: a new one is opened and the
                // call is made again over it.
                *slot = Some(DriverSession {
                    url: endpoint.driver_url.clone(),
                    driver: Driver::open(endpoint, cancelled)?,
                });
                let session = slot.as_mut().expect("the session was just opened");
                session
                    .driver
                    .call_tool(tool, arguments, cancelled)
                    .map_err(|error| error.message().to_owned())
            }
        }
    }
}

/// `data/reset` failed. `refusal` is set only for an app error that carries a
/// message. Every other failure, including one whose text starts with
/// `data/reset failed:`, is a lost reply.
struct DataResetError {
    message: String,
    refusal: bool,
}

impl DataResetError {
    fn lost(message: impl Into<String>) -> Self {
        Self { message: message.into(), refusal: false }
    }

    fn refusal(message: impl Into<String>) -> Self {
        Self { message: message.into(), refusal: true }
    }
}

/// Restore the app's data to its seed with `data/reset`, which relaunches it.
fn restore_data(endpoint: &DriverEndpoint, cancelled: &impl Fn() -> bool) -> std::result::Result<(), DataResetError> {
    // The original keeps the computer's base URL without a trailing slash,
    // and a route below it resolves against the path that is left.
    let base = endpoint.base_url.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err(DataResetError::lost(
            "This computer has no control route recorded, so its data cannot be restored.",
        ));
    }
    let target = parse_target(base).map_err(DataResetError::lost)?;
    let card = get_bytes(
        &target,
        "/.well-known/agent-env.json",
        endpoint.control_token.as_deref(),
        cancelled,
    )
    .map_err(DataResetError::lost)?;
    if !(200..=299).contains(&card.status) {
        return Err(DataResetError::lost(format!(
            "The computer answered its discovery route with HTTP {}.",
            card.status
        )));
    }
    let value = parse_json(&card.body).map_err(DataResetError::lost)?;
    // A computer that lists no apps is one that lists none, as the original
    // reads its answer.
    let children: Vec<Json> = match get(&value, "children_environments") {
        Null => Vec::new(),
        listed => listed
            .array()
            .map(|items| items.clone())
            .map_err(|_| DataResetError::lost("The computer's discovery answer does not list its apps."))?,
    };
    // Exactly one app is restored: with none there is nothing to restore, and
    // with several it is not clear which app's data was meant.
    if children.len() != 1 {
        return Err(DataResetError::lost(format!(
            "The computer lists {} apps; REA reads a computer with one app.",
            children.len()
        )));
    }
    let app = children[0].clone();
    let name = field(&app, "name").unwrap_or("app");
    let route = match field(&app, "url") {
        Ok(url) => url.to_owned(),
        Err(_) => format!("/svc/{name}/agentenv"),
    };
    let path = resolve_app_path(&target.path, &route).map_err(DataResetError::lost)?;
    let body = obj(vec![
        ("jsonrpc", s("2.0")),
        ("id", Num("1".to_owned())),
        ("method", s("data/reset")),
        ("params", obj(vec![])),
    ]);
    let reply = post_json(
        &target,
        &path,
        &body,
        endpoint.control_token.as_deref(),
        cancelled,
    )
    .map_err(DataResetError::lost)?;
    if !(200..=299).contains(&reply.status) {
        return Err(DataResetError::lost(format!(
            "The computer answered the data reset with HTTP {}.",
            reply.status
        )));
    }
    let message = parse_json(&reply.body).map_err(DataResetError::lost)?;
    classify_reset_body(&message)
}

/// A JSON-RPC body from `data/reset`. A result object wins over an error.
/// An error object with a message is the app's refusal. Anything else is a
/// lost reply, and its text is not treated as a refusal.
fn classify_reset_body(message: &Json) -> std::result::Result<(), DataResetError> {
    match message {
        Obj(fields) => {
            if fields
                .get("result")
                .is_some_and(|result| matches!(result, Obj(_)))
            {
                return Ok(());
            }
            if let Some(text) = fields.get("error").and_then(error_message) {
                return Err(DataResetError::refusal(format!("data/reset failed: {text}")));
            }
            Err(DataResetError::lost(
                "data/reset failed: the app answered with neither a result object nor an error with a message.",
            ))
        }
        _ => Err(DataResetError::lost(
            "data/reset failed: the app answered with neither a result nor an error.",
        )),
    }
}

/// The message an error object carries, when it carries one.
fn error_message(error: &Json) -> Option<String> {
    let Obj(fields) = error else {
        return None;
    };
    fields.get("message")?.text().ok().map(str::to_owned)
}

/// The path of an app's route, resolved against the computer's base URL, as
/// the original's `new URL(app.url, baseUrl)` resolves it.
fn resolve_app_path(base_path: &str, route: &str) -> Result<String> {
    let route = prepare_input(route);
    if route.is_empty() {
        return Err("The computer's app route is empty.".into());
    }
    // A route that names a scheme of its own.
    if let Some((scheme, rest)) = split_scheme(&route) {
        return route_with_scheme(base_path, &scheme, rest);
    }
    // A route that names an authority of its own.
    if let Some(rest) = route.strip_prefix("//") {
        return authority_path(rest, true);
    }
    // A route from the root of the computer.
    if route.starts_with('/') {
        return Ok(absolute_path(&route, true));
    }
    // A route below the base URL's own path.
    Ok(relative_path(base_path, &route))
}

/// A route as a URL reads it: its tabs and line breaks taken out, and its
/// leading and trailing control characters and spaces taken off.
fn prepare_input(input: &str) -> String {
    let text: String = input
        .chars()
        .filter(|character| !matches!(*character, '\t' | '\n' | '\r'))
        .collect();
    text.trim_matches(|character: char| character <= ' ').to_owned()
}

/// A route's own scheme, and the rest of the route, when the route names a
/// scheme of its own.
fn split_scheme(route: &str) -> Option<(String, &str)> {
    let index = route.find(':')?;
    let scheme = &route[..index];
    let mut characters = scheme.chars();
    // A scheme starts with a letter and holds only letters, digits, a plus,
    // a dash and a dot, so a route that names a port or a path in front of
    // its colon names no scheme.
    if !characters.next()?.is_ascii_alphabetic() {
        return None;
    }
    if !characters.all(|character| {
        character.is_ascii_alphanumeric() || matches!(character, '+' | '-' | '.')
    }) {
        return None;
    }
    Some((scheme.to_ascii_lowercase(), &route[index + 1..]))
}

/// Whether a scheme is one a URL reads with a backslash as a path
/// separator, as the special schemes are.
fn is_special_scheme(scheme: &str) -> bool {
    matches!(scheme, "ftp" | "file" | "http" | "https" | "ws" | "wss")
}

/// The path of a route that names a scheme of its own.
fn route_with_scheme(base_path: &str, scheme: &str, rest: &str) -> Result<String> {
    let special = is_special_scheme(scheme);
    if scheme == BASE_SCHEME {
        // A route that names the computer's own scheme is a relative
        // reference, as a URL resolves it.
        if let Some(after) = rest.strip_prefix("//") {
            return authority_path(after, special);
        }
        if rest.starts_with('/') {
            return Ok(absolute_path(rest, special));
        }
        return Ok(relative_path(base_path, rest));
    }
    if scheme == "file" {
        // The file scheme's path is always from the root, and its host may
        // be empty.
        let path = match rest.strip_prefix("//") {
            Some(after) => path_after_host(after, special),
            None => rest,
        };
        return Ok(absolute_path(path, special));
    }
    if special {
        // A special scheme of its own names an authority.
        return authority_path(rest.strip_prefix("//").unwrap_or(rest), special);
    }
    // A scheme that is not special names an authority when it is followed by
    // two slashes, and gives a path of its own otherwise, whose parts are
    // not read as path parts.
    if let Some(after) = rest.strip_prefix("//") {
        return authority_path(after, special);
    }
    Ok(opaque_path(rest))
}

/// The path of a route that names an authority of its own.
fn authority_path(after: &str, special: bool) -> Result<String> {
    let text = pathname(after);
    // The authority runs to the first path separator.
    let end = text
        .find(|character| character == '/' || (special && character == '\\'))
        .unwrap_or(text.len());
    let host = &text[..end];
    let path = &text[end..];
    // A special URL names a host, and it names one that can be used.
    if special && host.is_empty() {
        return Err("The computer's app route names no host.".into());
    }
    if forbidden_host(host) {
        return Err("The computer's app route names a host that cannot be used.".into());
    }
    if path.is_empty() {
        // A special URL always has a path, even when it is only its root.
        return Ok(if special { "/".to_owned() } else { String::new() });
    }
    Ok(absolute_path(path, special))
}

/// The path that follows the host of a route.
fn path_after_host(text: &str, special: bool) -> &str {
    let text = pathname(text);
    match text.find(|character| character == '/' || (special && character == '\\')) {
        Some(index) => &text[index..],
        None => "",
    }
}

/// Whether a host holds a code point a host may not hold.
fn forbidden_host(host: &str) -> bool {
    // A host written as an IPv6 address holds the brackets and the colons
    // that a written name may not.
    if host.starts_with('[') && host.ends_with(']') {
        return false;
    }
    host.chars().any(|character| {
        matches!(
            character,
            '\0' | '\t' | '\n' | '\r' | ' ' | '#' | '/' | ':' | '<' | '>' | '?' | '@' | '[' | '\\'
                | ']' | '^' | '|'
        )
    })
}

/// The path of an address, without its query or its fragment.
fn pathname(path: &str) -> &str {
    match path.find(|character| character == '?' || character == '#') {
        Some(index) => &path[..index],
        None => path,
    }
}

/// The path a route gives from the root of the computer. Only the path of the
/// route is taken, as a URL's own pathname is: a query or a fragment of the
/// route names no path.
fn absolute_path(path: &str, special: bool) -> String {
    join_parts(&path_parts(pathname(path), special))
}

/// The path a route below the base path resolves to, as a URL resolves it.
fn relative_path(base_path: &str, route: &str) -> String {
    // Only the route's own path is resolved: a query or a fragment of the
    // route names no path, so it is left out of the request path, as the
    // original's `pathname` leaves it out.
    let route_path = pathname(route);
    if route_path.is_empty() {
        // A route that names only a query or a fragment keeps the base path.
        return normalize_path(base_path);
    }
    let mut parts = path_parts(pathname(base_path), true);
    // The base path's last part gives way to the route.
    parts.pop();
    if parts.is_empty() {
        parts.push(String::new());
    }
    let route_parts: Vec<&str> = split_parts(route_path, true);
    apply_parts(&mut parts, &route_parts);
    join_parts(&parts)
}

/// A path with its `.` and `..` parts resolved, as a URL resolves them, and
/// its empty parts kept, as a URL keeps them.
fn normalize_path(path: &str) -> String {
    join_parts(&path_parts(path, true))
}

/// The parts of a path, as a URL parses them: the root, then the parts
/// between the separators, with a `.` or `..` part resolved and an empty
/// part kept, as a URL keeps it.
fn path_parts(path: &str, special: bool) -> Vec<String> {
    let raw: Vec<&str> = split_parts(path, special);
    let mut parts: Vec<String> = vec![String::new()];
    // A path that opens with a separator starts at the root, which is the
    // first part already.
    let first = if path.starts_with('/') || (special && path.starts_with('\\')) {
        1
    } else {
        0
    };
    apply_parts(&mut parts, &raw[first..]);
    parts
}

/// The parts a path holds between its separators.
fn split_parts(path: &str, special: bool) -> Vec<&str> {
    path.split(|character: char| character == '/' || (special && character == '\\'))
        .collect()
}

/// The parts a list of path parts gives, as a URL resolves them.
fn apply_parts(parts: &mut Vec<String>, raw: &[&str]) {
    // A `.` or `..` part names the part itself or the part above it. What it
    // does is held back until the part that follows it is known, because a
    // dot part that ends the path keeps the slash that follows it.
    let mut dot: Option<Dot> = None;
    for part in raw {
        let named = if is_double_dot(part) {
            Some(Dot::Double)
        } else if is_single_dot(part) {
            Some(Dot::Single)
        } else {
            None
        };
        if let Some(pending) = dot.take() {
            apply_dot(parts, pending, false);
        }
        match named {
            Some(dot_part) => dot = Some(dot_part),
            None => parts.push(encode_part(part)),
        }
    }
    if let Some(pending) = dot.take() {
        apply_dot(parts, pending, true);
    }
}

/// What a dot part does to the parts of a path: a `..` part takes the part
/// above it away, and a path that ends in a dot part keeps the slash that
/// follows it.
fn apply_dot(parts: &mut Vec<String>, dot: Dot, ends_path: bool) {
    if matches!(dot, Dot::Double) && parts.len() > 1 {
        parts.pop();
    }
    if ends_path {
        parts.push(String::new());
    }
}

/// A path written out of its parts: the root, then every part between the
/// slashes.
fn join_parts(parts: &[String]) -> String {
    let mut out = String::from("/");
    out.push_str(&parts[1..].join("/"));
    out
}

/// A path part's characters, percent-encoded as a URL encodes a path.
fn encode_part(part: &str) -> String {
    let mut out = String::new();
    for character in part.chars() {
        if path_encoded(character) {
            out.push_str(&percent_encode(character));
        } else {
            out.push(character);
        }
    }
    out
}

/// Whether a character is one the URL Standard's path percent-encode set
/// holds.
fn path_encoded(character: char) -> bool {
    let code = character as u32;
    code <= 0x20
        || matches!(character, '"' | '<' | '>' | '^' | '`' | '{' | '}')
        || code >= 0x7f
}

/// A path a scheme that is not special gives: a path of its own, whose
/// characters are percent-encoded with the C0 control set and whose dot
/// parts are not resolved.
fn opaque_path(text: &str) -> String {
    let mut out = String::new();
    for character in pathname(text).chars() {
        let code = character as u32;
        if code <= 0x1f || code >= 0x7f {
            out.push_str(&percent_encode(character));
        } else {
            out.push(character);
        }
    }
    out
}

/// A character's bytes, percent-encoded as a URL encodes them.
fn percent_encode(character: char) -> String {
    let mut bytes = [0u8; 4];
    let text = character.encode_utf8(&mut bytes);
    let mut out = String::new();
    for byte in text.as_bytes() {
        out.push('%');
        out.push_str(&format!("{byte:02X}"));
    }
    out
}

/// Whether a path part names the part itself, as the URL Standard reads it.
fn is_single_dot(part: &str) -> bool {
    part == "." || part.eq_ignore_ascii_case("%2e")
}

/// Whether a path part names the part above it, as the URL Standard reads it.
fn is_double_dot(part: &str) -> bool {
    part.eq_ignore_ascii_case("..")
        || part.eq_ignore_ascii_case(".%2e")
        || part.eq_ignore_ascii_case("%2e.")
        || part.eq_ignore_ascii_case("%2e%2e")
}

/// What a `.` or `..` part of a path names.
enum Dot {
    /// The part itself.
    Single,
    /// The part above it.
    Double,
}

/// One readiness check of a computer: its name, what it says, and whether it
/// will not pass.
struct ReadinessCheck {
    name: String,
    detail: Option<String>,
    is_final: bool,
}

/// The readiness answer of a computer: whether it is ready, and the checks it
/// is still waiting on, as the original's own schema reads them.
fn readiness(value: &Json) -> Result<(bool, Vec<ReadinessCheck>)> {
    let ready = match get(value, "ready") {
        Bool(ready) => *ready,
        _ => {
            return Err(
                "The computer's readiness answer does not say whether it is ready.".into(),
            )
        }
    };
    let mut waiting = Vec::new();
    if get(value, "checks") != &Null {
        let Some(checks) = get(value, "checks").array().ok() else {
            return Err("The computer's readiness answer does not list its checks.".into());
        };
        for check in checks {
            if !matches!(check, Obj(_)) {
                return Err(
                    "The computer's readiness answer holds a check that is not a check.".into(),
                );
            }
            let Some(name) = field(check, "name").ok() else {
                return Err(
                    "The computer's readiness answer holds a check without a name.".into(),
                );
            };
            let ok = match get(check, "ok") {
                Bool(ok) => *ok,
                _ => {
                    return Err(format!(
                        "The computer's {name} check does not say whether it passed."
                    ))
                }
            };
            if ok {
                continue;
            }
            let detail = match get(check, "detail") {
                Null => None,
                detail => Some(
                    detail
                        .text()
                        .map_err(|_| {
                            format!("The computer's {name} check has a detail that is not text.")
                        })?
                        .to_owned(),
                ),
            };
            let is_final = match get(check, "final") {
                Null => false,
                Bool(is_final) => *is_final,
                _ => {
                    return Err(format!(
                        "The computer's {name} check does not say whether it is final."
                    ))
                }
            };
            waiting.push(ReadinessCheck {
                name: name.to_owned(),
                detail,
                is_final,
            });
        }
    }
    Ok((ready, waiting))
}

/// Wait until the computer reports itself ready, as after a reset.
fn wait_ready(endpoint: &DriverEndpoint, cancelled: &impl Fn() -> bool) -> Result<()> {
    let base = endpoint.base_url.trim();
    if base.is_empty() {
        return Err(
            "This computer has no control route recorded, so its readiness cannot be read.".into(),
        );
    }
    let target = parse_target(base)?;
    let deadline = Instant::now() + Duration::from_millis(READY_TIMEOUT_MS);
    loop {
        let reply = get_bytes(
            &target,
            "/agentenv/ext/computer-ready/status",
            endpoint.control_token.as_deref(),
            cancelled,
        )?;
        if !(200..=299).contains(&reply.status) {
            return Err(format!(
                "The computer answered its readiness route with HTTP {}.",
                reply.status
            ));
        }
        let value = parse_json(&reply.body)?;
        let (ready, waiting) = readiness(&value)?;
        if ready {
            return Ok(());
        }
        // A check that will not pass ends the wait at once: the computer has
        // said that it cannot become ready, and waiting for it longer says
        // nothing more.
        if let Some(failed) = waiting.iter().find(|check| check.is_final) {
            return Err(format!(
                "The computer's {} check failed: {}.",
                failed.name,
                failed.detail.as_deref().unwrap_or("no detail")
            ));
        }
        if cancelled() {
            return Err("Request cancelled".into());
        }
        if Instant::now() >= deadline {
            let names: Vec<&str> = waiting.iter().map(|check| check.name.as_str()).collect();
            return Err(format!(
                "The computer was not ready within {} s; waiting on {}.",
                READY_TIMEOUT_MS / 1000,
                if names.is_empty() {
                    "no checks".to_owned()
                } else {
                    names.join(", ")
                }
            ));
        }
        // The wait between checks is short enough that a cancelled call stops
        // waiting at once.
        let mut left = Duration::from_millis(500);
        while !left.is_zero() {
            if cancelled() {
                return Err("Request cancelled".into());
            }
            let step = left.min(Duration::from_millis(CANCEL_POLL_MS));
            std::thread::sleep(step);
            left -= step;
        }
    }
}

/// An address a driver or a computer is reached at.
#[derive(Clone)]
struct Target {
    host: String,
    port: u16,
    path: String,
    address: SocketAddr,
}

impl Target {
    /// The `Host` header of a request to this address.
    fn host_header(&self) -> String {
        if self.port == 80 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// The address of an http URL.
fn parse_target(url: &str) -> Result<Target> {
    let trimmed = url.trim();
    let rest = trimmed.strip_prefix("http://").ok_or_else(|| {
        format!("{trimmed} is not an http address; this build reaches a driver over http.")
    })?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], rest[index..].to_owned()),
        None => (rest, "/".to_owned()),
    };
    if authority.is_empty() {
        return Err(format!("{trimmed} names no host."));
    }
    let (host, port) = if let Some(end) = authority.strip_prefix('[').and_then(|rest| rest.find(']')) {
        let host = authority[..=end].to_owned();
        let port = match authority[end + 1..].strip_prefix(':') {
            Some(text) => text
                .parse::<u16>()
                .map_err(|_| format!("{trimmed} has a port that is not a number."))?,
            None => 80,
        };
        (host, port)
    } else {
        match authority.rfind(':') {
            Some(index) if index + 1 < authority.len() => {
                let port = authority[index + 1..]
                    .parse::<u16>()
                    .map_err(|_| format!("{trimmed} has a port that is not a number."))?;
                (authority[..index].to_owned(), port)
            }
            _ => (authority.to_owned(), 80),
        }
    };
    if host.is_empty() || port == 0 {
        return Err(format!("{trimmed} names no host and port."));
    }
    let address = resolve(&host, port)?;
    Ok(Target {
        host,
        port,
        path,
        address,
    })
}

/// The address of a host and port.
fn resolve(host: &str, port: u16) -> Result<SocketAddr> {
    let mut addresses = (host, port)
        .to_socket_addrs()
        .map_err(|error| format!("The host {host} did not resolve: {error}."))?;
    addresses
        .next()
        .ok_or_else(|| format!("The host {host} did not resolve."))
}

/// One HTTP reply: its status, its headers and its body.
struct Reply {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

/// The time a connect waits between its looks at the abort flag.
const CONNECT_POLL_MS: i32 = 10;
/// The time a cancelled call waits for its request to end before it gives up
/// on the answer nobody waits for.
const END_WAIT_MS: u64 = 500;

/// The connect to an address, made so that a cancelled call can end it
/// before it is made.
///
/// The socket is the program's own, and it is watched while the connect is
/// still going, so a cancelled call closes it at once instead of leaving the
/// connect to finish on its own and reach the target afterwards. This is
/// what the original's abortable wait and its signal do to the request they
/// hold.
#[cfg(unix)]
mod connect_socket {
    use std::io;
    use std::net::{SocketAddr, TcpStream};
    use std::os::fd::{FromRawFd, RawFd};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    use super::CONNECT_POLL_MS;

    /// The address family of an internet address.
    const AF_INET: i32 = 2;
    /// The address family of an internet address of the newer kind.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const AF_INET6: i32 = 10;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const AF_INET6: i32 = 30;
    /// The kind of socket that carries a stream of bytes.
    const SOCK_STREAM: i32 = 1;
    /// The command that reads a file's flags.
    const F_GETFL: i32 = 3;
    /// The command that sets a file's flags.
    const F_SETFL: i32 = 4;
    /// The flag that keeps a file from waiting.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const O_NONBLOCK: i32 = 0o4000;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const O_NONBLOCK: i32 = 0x0004;
    /// The level of a socket's own options.
    const SOL_SOCKET: i32 = 1;
    /// The option that holds a socket's last error.
    const SO_ERROR: i32 = 1;
    /// The event that says a socket may be written.
    const POLLOUT: i16 = 0x004;
    /// The event that says a socket has failed.
    const POLLERR: i16 = 0x008;
    /// The event that says a socket is gone.
    const POLLHUP: i16 = 0x010;
    /// The error that says a connect is still going.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const EINPROGRESS: i32 = 115;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const EINPROGRESS: i32 = 36;
    /// The number of sockets a poll watches, in the way the host counts them.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    type PollCount = usize;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    type PollCount = u32;

    /// One socket and the events to watch for it.
    #[repr(C)]
    struct PollFd {
        fd: RawFd,
        events: i16,
        revents: i16,
    }

    unsafe extern "C" {
        fn socket(domain: i32, kind: i32, protocol: i32) -> RawFd;
        #[link_name = "connect"]
        fn sys_connect(fd: RawFd, address: *const u8, length: u32) -> i32;
        fn fcntl(fd: RawFd, command: i32, argument: i32) -> i32;
        fn poll(fds: *mut PollFd, count: PollCount, timeout: i32) -> i32;
        fn close(fd: RawFd) -> i32;
        fn getsockopt(
            fd: RawFd,
            level: i32,
            name: i32,
            value: *mut i32,
            length: *mut u32,
        ) -> i32;
    }

    /// A descriptor the program owns and closes when it lets it go.
    struct Owned(Option<RawFd>);

    impl Owned {
        /// The descriptor itself.
        fn raw(&self) -> RawFd {
            self.0.expect("the descriptor is open")
        }

        /// Give the descriptor away, so it is not closed.
        fn into_raw(mut self) -> RawFd {
            self.0.take().expect("the descriptor is open")
        }
    }

    impl Drop for Owned {
        fn drop(&mut self) {
            if let Some(fd) = self.0.take() {
                unsafe { close(fd) };
            }
        }
    }

    /// The address of a socket, as a connect takes it: the bytes of the
    /// system's own address, with the fields it reads in its own order.
    fn socket_address(address: &SocketAddr) -> (Vec<u8>, u32) {
        match address {
            SocketAddr::V4(v4) => {
                let mut bytes = Vec::with_capacity(16);
                bytes.extend_from_slice(&(AF_INET as u16).to_ne_bytes());
                bytes.extend_from_slice(&v4.port().to_be_bytes());
                bytes.extend_from_slice(&v4.ip().octets());
                bytes.extend_from_slice(&[0u8; 8]);
                (bytes, 16)
            }
            SocketAddr::V6(v6) => {
                let mut bytes = Vec::with_capacity(28);
                bytes.extend_from_slice(&(AF_INET6 as u16).to_ne_bytes());
                bytes.extend_from_slice(&v6.port().to_be_bytes());
                bytes.extend_from_slice(&v6.flowinfo().to_ne_bytes());
                bytes.extend_from_slice(&v6.ip().octets());
                bytes.extend_from_slice(&v6.scope_id().to_ne_bytes());
                (bytes, 28)
            }
        }
    }

    /// Open a connection to an address, and end it at once when the call is
    /// cancelled before the connect is made.
    pub(super) fn connect(
        address: SocketAddr,
        deadline: Instant,
        aborted: &AtomicBool,
    ) -> io::Result<TcpStream> {
        let family = if address.is_ipv6() { AF_INET6 } else { AF_INET };
        let fd = unsafe { socket(family, SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = Owned(Some(fd));
        // The socket works without waiting, so the connect can be watched
        // while it is still going.
        let flags = unsafe { fcntl(owned.raw(), F_GETFL, 0) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { fcntl(owned.raw(), F_SETFL, flags | O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let (raw, length) = socket_address(&address);
        let started = unsafe { sys_connect(owned.raw(), raw.as_ptr(), length) };
        if started < 0 {
            let error = io::Error::last_os_error();
            // The system says so when the connect is still going.
            if error.raw_os_error() != Some(EINPROGRESS) {
                return Err(error);
            }
        }
        let mut event = PollFd {
            fd: owned.raw(),
            events: POLLOUT,
            revents: 0,
        };
        loop {
            if aborted.load(Ordering::Acquire) {
                // The connect is ended here, and the socket is closed with it,
                // so the call reaches its target no more.
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "the request was cancelled",
                ));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the connect did not finish in time",
                ));
            }
            let wait = left.as_millis().min(CONNECT_POLL_MS as u128) as i32;
            let ready = unsafe { poll(&mut event, 1, wait) };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if ready == 0 {
                continue;
            }
            // The connect has ended: the system holds the reason it ended.
            let mut code: i32 = 0;
            let mut size = std::mem::size_of::<i32>() as u32;
            let got = unsafe { getsockopt(owned.raw(), SOL_SOCKET, SO_ERROR, &mut code, &mut size) };
            if got < 0 {
                return Err(io::Error::last_os_error());
            }
            if code != 0 {
                return Err(io::Error::from_raw_os_error(code));
            }
            let _ = (POLLERR, POLLHUP);
            break;
        }
        let fd = owned.into_raw();
        let stream = unsafe { TcpStream::from_raw_fd(fd) };
        // The socket waits again, as the rest of the request needs it to.
        stream.set_nonblocking(false)?;
        Ok(stream)
    }
}

/// The connect to an address, made so that a cancelled call can end it
/// before it is made.
#[cfg(windows)]
mod connect_socket {
    use std::io;
    use std::net::{SocketAddr, TcpStream};
    use std::os::windows::io::{FromRawSocket, RawSocket};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Once;
    use std::time::Instant;

    use super::CONNECT_POLL_MS;

    /// A socket of the system.
    type Socket = usize;

    /// The address family of an internet address.
    const AF_INET: i32 = 2;
    /// The address family of an internet address of the newer kind.
    const AF_INET6: i32 = 23;
    /// The kind of socket that carries a stream of bytes.
    const SOCK_STREAM: i32 = 1;
    /// The value a failed socket call gives.
    const INVALID_SOCKET: Socket = usize::MAX;
    /// The protocol a stream of bytes is carried by.
    const IPPROTO_TCP: i32 = 6;
    /// The command that keeps a socket from waiting.
    const FIONBIO: i32 = 0x8004_667Eu32 as i32;
    /// The level of a socket's own options.
    const SOL_SOCKET: i32 = 0xffff;
    /// The option that holds a socket's last error. This host numbers the
    /// socket-level options the way its own headers do, so the number is the
    /// one the system reads, and not the number another system uses for a
    /// different option.
    const SO_ERROR: i32 = 0x1007;
    /// The event that says a socket may be written. On this host a write is
    /// ready in the normal sense.
    const POLLOUT: i16 = 0x0010;
    /// The event that says a socket has failed.
    const POLLERR: i16 = 0x0001;
    /// The event that says a socket is gone.
    const POLLHUP: i16 = 0x0002;
    /// The error that says a socket would wait.
    const WSAEWOULDBLOCK: i32 = 10035;
    /// The error that says a connect is still going.
    const WSAEINPROGRESS: i32 = 10036;
    /// The error that says a connect is already going.
    const WSAEALREADY: i32 = 10037;

    /// One socket and the events to watch for it.
    #[repr(C)]
    struct PollFd {
        fd: Socket,
        events: i16,
        revents: i16,
    }

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn socket(domain: i32, kind: i32, protocol: i32) -> Socket;
        #[link_name = "connect"]
        fn sys_connect(socket: Socket, name: *const u8, length: i32) -> i32;
        fn ioctlsocket(socket: Socket, command: i32, argument: *mut u32) -> i32;
        fn WSAPoll(fds: *mut PollFd, count: u32, timeout: i32) -> i32;
        fn closesocket(socket: Socket) -> i32;
        fn getsockopt(
            socket: Socket,
            level: i32,
            name: i32,
            value: *mut i32,
            length: *mut i32,
        ) -> i32;
    }

    /// A socket the program owns and closes when it lets it go.
    struct Owned(Option<Socket>);

    impl Owned {
        /// The socket itself.
        fn raw(&self) -> Socket {
            self.0.expect("the socket is open")
        }

        /// Give the socket away, so it is not closed.
        fn into_raw(mut self) -> Socket {
            self.0.take().expect("the socket is open")
        }
    }

    impl Drop for Owned {
        fn drop(&mut self) {
            if let Some(socket) = self.0.take() {
                unsafe { closesocket(socket) };
            }
        }
    }

    /// The system's sockets are started by the program's own sockets, so a
    /// socket of this program's making is made only once they are running.
    fn ensure_started() {
        static STARTED: Once = Once::new();
        STARTED.call_once(|| {
            let _ = std::net::UdpSocket::bind("127.0.0.1:0");
        });
    }

    /// The address of a socket, as a connect takes it: the bytes of the
    /// system's own address, with the fields it reads in its own order.
    fn socket_address(address: &SocketAddr) -> (Vec<u8>, i32) {
        match address {
            SocketAddr::V4(v4) => {
                let mut bytes = Vec::with_capacity(16);
                bytes.extend_from_slice(&(AF_INET as u16).to_ne_bytes());
                bytes.extend_from_slice(&v4.port().to_be_bytes());
                bytes.extend_from_slice(&v4.ip().octets());
                bytes.extend_from_slice(&[0u8; 8]);
                (bytes, 16)
            }
            SocketAddr::V6(v6) => {
                let mut bytes = Vec::with_capacity(28);
                bytes.extend_from_slice(&(AF_INET6 as u16).to_ne_bytes());
                bytes.extend_from_slice(&v6.port().to_be_bytes());
                bytes.extend_from_slice(&v6.flowinfo().to_ne_bytes());
                bytes.extend_from_slice(&v6.ip().octets());
                bytes.extend_from_slice(&v6.scope_id().to_ne_bytes());
                (bytes, 28)
            }
        }
    }

    /// Open a connection to an address, and end it at once when the call is
    /// cancelled before the connect is made.
    pub(super) fn connect(
        address: SocketAddr,
        deadline: Instant,
        aborted: &AtomicBool,
    ) -> io::Result<TcpStream> {
        ensure_started();
        let family = if address.is_ipv6() { AF_INET6 } else { AF_INET };
        let socket = unsafe { socket(family, SOCK_STREAM, IPPROTO_TCP) };
        if socket == INVALID_SOCKET {
            return Err(io::Error::last_os_error());
        }
        let owned = Owned(Some(socket));
        // The socket works without waiting, so the connect can be watched
        // while it is still going.
        let mut waiting = 1u32;
        if unsafe { ioctlsocket(owned.raw(), FIONBIO, &mut waiting) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let (raw, length) = socket_address(&address);
        let started = unsafe { sys_connect(owned.raw(), raw.as_ptr(), length) };
        // The reason for a failed connect is read at once, before anything
        // else can change it.
        let failure = io::Error::last_os_error();
        if started != 0 {
            let error = failure;
            let code = error.raw_os_error().unwrap_or(0);
            // The system says so when the connect is still going.
            if code != WSAEWOULDBLOCK && code != WSAEINPROGRESS && code != WSAEALREADY {
                return Err(error);
            }
        }
        let mut event = PollFd {
            fd: owned.raw(),
            events: POLLOUT,
            revents: 0,
        };
        loop {
            if aborted.load(Ordering::Acquire) {
                // The connect is ended here, and the socket is closed with it,
                // so the call reaches its target no more.
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "the request was cancelled",
                ));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the connect did not finish in time",
                ));
            }
            let wait = left.as_millis().min(CONNECT_POLL_MS as u128) as i32;
            let ready = unsafe { WSAPoll(&mut event, 1, wait) };
            if ready == usize::MAX as i32 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(10038) {
                    // The wait was interrupted; it is begun again.
                    continue;
                }
                return Err(error);
            }
            if ready == 0 {
                continue;
            }
            // The connect has ended: the system holds the reason it ended.
            let mut code: i32 = 0;
            let mut size = std::mem::size_of::<i32>() as i32;
            let got = unsafe {
                getsockopt(
                    owned.raw(),
                    SOL_SOCKET,
                    SO_ERROR,
                    &mut code as *mut i32,
                    &mut size as *mut i32,
                )
            };
            if got != 0 {
                return Err(io::Error::last_os_error());
            }
            if code != 0 {
                return Err(io::Error::from_raw_os_error(code));
            }
            let _ = (POLLERR, POLLHUP);
            break;
        }
        let socket = owned.into_raw();
        let stream = unsafe { TcpStream::from_raw_socket(socket as RawSocket) };
        // The socket waits again, as the rest of the request needs it to.
        stream.set_nonblocking(false)?;
        Ok(stream)
    }
}

/// The connect to an address, on a host whose sockets this build does not
/// open itself. The connect is made with the system's own waiting, and a
/// cancelled call never writes its request.
#[cfg(not(any(unix, windows)))]
mod connect_socket {
    use std::io;
    use std::net::{SocketAddr, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    /// Open a connection to an address, and end it at once when the call is
    /// cancelled before the connect is made.
    pub(super) fn connect(
        address: SocketAddr,
        deadline: Instant,
        aborted: &AtomicBool,
    ) -> io::Result<TcpStream> {
        if aborted.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "the request was cancelled",
            ));
        }
        let left = deadline.saturating_duration_since(Instant::now());
        let stream = TcpStream::connect_timeout(&address, left.max(Duration::from_millis(1)))?;
        if aborted.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "the request was cancelled",
            ));
        }
        Ok(stream)
    }
}

/// Send a request and read its reply. The exchange runs on its own thread, so
/// a cancelled call stops waiting for it at once and ends the request it
/// made, as the original's abortable wait and its signal do.
fn send(
    target: &Target,
    request: &[u8],
    timeout_ms: u64,
    cancelled: &impl Fn() -> bool,
) -> Result<Reply> {
    let (sender, receiver) = mpsc::channel();
    let socket = Arc::new(Mutex::new(None));
    // The flag that ends a connect that is still going.
    let aborted = Arc::new(AtomicBool::new(false));
    let worker_socket = Arc::clone(&socket);
    let worker_aborted = Arc::clone(&aborted);
    let worker_target = target.clone();
    let worker_request = request.to_vec();
    std::thread::spawn(move || {
        let _ = sender.send(exchange(
            &worker_target,
            &worker_request,
            timeout_ms,
            &worker_socket,
            &worker_aborted,
        ));
    });
    loop {
        match receiver.recv_timeout(Duration::from_millis(CANCEL_POLL_MS)) {
            Ok(reply) => return reply,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if cancelled() {
                    // The request is ended: the connect that is still going is
                    // closed, the socket that is open is shut down, and the
                    // thread that made it ends with the answer nobody waits
                    // for. The call waits for that end, so a cancelled call
                    // leaves no request running behind it.
                    aborted.store(true, Ordering::Release);
                    abandon(&socket);
                    let _ = receiver.recv_timeout(Duration::from_millis(END_WAIT_MS));
                    return Err("Request cancelled".into());
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err("The answer did not arrive.".into());
            }
        }
    }
}

/// One request to a driver or to a computer, and the answer it gives.
fn exchange(
    target: &Target,
    request: &[u8],
    timeout_ms: u64,
    socket: &Arc<Mutex<Option<TcpStream>>>,
    aborted: &AtomicBool,
) -> Result<Reply> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1));
    let mut stream = connect_socket::connect(target.address, deadline, aborted).map_err(|error| {
        format!(
            "The driver at {} did not answer: {error}.",
            target.host_header()
        )
    })?;
    // The socket is published as soon as it is open, so a cancelled call can
    // shut the request down instead of waiting for it.
    if let Ok(clone) = stream.try_clone() {
        let mut slot = socket.lock().unwrap_or_else(|poison| poison.into_inner());
        *slot = Some(clone);
    }
    // A call that was cancelled while the connect was going reaches its
    // target no more: its request is never written.
    if aborted.load(Ordering::Acquire) {
        return Err("Request cancelled".into());
    }
    stream.set_nodelay(true).ok();
    let remain = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(1));
    stream.set_read_timeout(Some(remain)).ok();
    stream.set_write_timeout(Some(remain)).ok();
    stream
        .write_all(request)
        .map_err(|error| format!("The driver's request could not be sent: {error}."))?;
    stream.flush().ok();
    read_reply(&mut stream, deadline)
}

/// Shut a request's socket down, so a cancelled call's request ends at once.
fn abandon(socket: &Arc<Mutex<Option<TcpStream>>>) {
    let mut slot = socket.lock().unwrap_or_else(|poison| poison.into_inner());
    if let Some(stream) = slot.take() {
        let _ = stream.shutdown(Shutdown::Both);
    }
}

/// Read one HTTP reply from a stream.
fn read_reply(stream: &mut TcpStream, deadline: Instant) -> Result<Reply> {
    let mut raw = Vec::new();
    let mut buffer = [0u8; 8192];
    let head_end = loop {
        if let Some(index) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            break index + 4;
        }
        if raw.len() > HEADER_LIMIT {
            return Err("The answer's headers are too large.".into());
        }
        let read = read_some(stream, &mut buffer, deadline)?;
        if read == 0 {
            return Err("The answer ended before its headers.".into());
        }
        raw.extend_from_slice(&buffer[..read]);
    };
    let head = String::from_utf8_lossy(&raw[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| format!("The answer has no status line: {status_line}."))?;
    let mut headers = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some(index) = line.find(':') {
            headers.insert(
                line[..index].trim().to_ascii_lowercase(),
                line[index + 1..].trim().to_owned(),
            );
        }
    }
    let mut pending = raw[head_end..].to_vec();
    let chunked = headers
        .get("transfer-encoding")
        .map(|value| value.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    let body = if chunked {
        read_chunked(stream, &mut buffer, deadline, &mut pending)?
    } else if let Some(length) = headers
        .get("content-length")
        .and_then(|value| value.parse::<usize>().ok())
    {
        while pending.len() < length {
            let read = read_some(stream, &mut buffer, deadline)?;
            if read == 0 {
                return Err("The answer's body ended early.".into());
            }
            pending.extend_from_slice(&buffer[..read]);
        }
        pending.truncate(length);
        pending
    } else {
        loop {
            let read = read_some(stream, &mut buffer, deadline)?;
            if read == 0 {
                break;
            }
            pending.extend_from_slice(&buffer[..read]);
            if pending.len() > RESPONSE_LIMIT {
                return Err("The answer is larger than this build reads.".into());
            }
        }
        pending
    };
    if body.len() > RESPONSE_LIMIT {
        return Err("The answer is larger than this build reads.".into());
    }
    Ok(Reply {
        status,
        headers,
        body,
    })
}

/// Read the body of a chunked answer.
fn read_chunked(
    stream: &mut TcpStream,
    buffer: &mut [u8; 8192],
    deadline: Instant,
    pending: &mut Vec<u8>,
) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line = read_line(stream, buffer, deadline, pending)?;
        let size_text = line.trim().split(';').next().unwrap_or("0").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| "The answer's chunk size is not a number.".to_string())?;
        if size == 0 {
            return Ok(body);
        }
        while pending.len() < size + 2 {
            let read = read_some(stream, buffer, deadline)?;
            if read == 0 {
                return Err("The answer's body ended early.".into());
            }
            pending.extend_from_slice(&buffer[..read]);
        }
        body.extend_from_slice(&pending[..size]);
        pending.drain(..size + 2);
        if body.len() > RESPONSE_LIMIT {
            return Err("The answer is larger than this build reads.".into());
        }
    }
}

/// Read one line of a chunked answer's head.
fn read_line(
    stream: &mut TcpStream,
    buffer: &mut [u8; 8192],
    deadline: Instant,
    pending: &mut Vec<u8>,
) -> Result<String> {
    loop {
        if let Some(index) = pending.windows(2).position(|window| window == b"\r\n") {
            let line = String::from_utf8_lossy(&pending[..index]).to_string();
            pending.drain(..index + 2);
            return Ok(line);
        }
        let read = read_some(stream, buffer, deadline)?;
        if read == 0 {
            return Err("The answer's body ended early.".into());
        }
        pending.extend_from_slice(&buffer[..read]);
    }
}

/// Read what a stream has to give, within the deadline.
fn read_some(stream: &mut TcpStream, buffer: &mut [u8; 8192], deadline: Instant) -> Result<usize> {
    if Instant::now() >= deadline {
        return Err("The answer did not arrive in time.".into());
    }
    match stream.read(buffer) {
        Ok(0) => Ok(0),
        Ok(read) => Ok(read),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ) =>
        {
            Err("The answer did not arrive in time.".into())
        }
        Err(error) => Err(format!("The answer could not be read: {error}.")),
    }
}

/// Read a document from a computer's own routes.
fn get_bytes(
    target: &Target,
    path: &str,
    token: Option<&str>,
    cancelled: &impl Fn() -> bool,
) -> Result<Reply> {
    let mut request = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\n",
        target.host_header()
    );
    if let Some(token) = token {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    request.push_str("\r\n");
    send(target, request.as_bytes(), REQUEST_TIMEOUT_MS, cancelled)
}

/// Send a JSON-RPC message to a computer's own routes.
fn post_json(
    target: &Target,
    path: &str,
    body: &Json,
    token: Option<&str>,
    cancelled: &impl Fn() -> bool,
) -> Result<Reply> {
    let payload = body.string();
    let mut request = format!(
        "POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        target.host_header(),
        payload.len()
    );
    if let Some(token) = token {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(&payload);
    send(target, request.as_bytes(), REQUEST_TIMEOUT_MS, cancelled)
}

/// The JSON-RPC message in a reply: its body, or the answer in an event stream.
fn message_of(reply: &Reply, id: i64) -> Result<Json> {
    let content_type = reply
        .headers
        .get("content-type")
        .cloned()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if content_type.contains("text/event-stream") {
        for line in String::from_utf8_lossy(&reply.body).lines() {
            let Some(data) = line.strip_prefix("data:") else {
                continue;
            };
            let data = data.trim();
            if data.is_empty() {
                continue;
            }
            let Ok(value) = parse(data) else { continue };
            if get(&value, "id") == &Num(id.to_string()) {
                return Ok(value);
            }
        }
        return Err("The driver's event stream held no answer to the request.".into());
    }
    parse_json(&reply.body)
}

/// The JSON value in an answer's body.
fn parse_json(body: &[u8]) -> Result<Json> {
    parse(&String::from_utf8_lossy(body)).map_err(|error| format!("The answer is not JSON: {error}."))
}
