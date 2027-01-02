//! decompile_jvm_artifact / inspect_jvm_decompiler — ports upstream
//! src/jvm/VineflowerConfiguration.ts (command resolution, version probe),
//! src/jvm/VineflowerProvider.ts (the decompile pipeline and
//! JAVA_VIEW_OPTIONS), src/jvm/VineflowerFiles.ts (snapshots, archive
//! validation, source publication, manifest), src/jvm/VineflowerEvidence.ts
//! (limitations and result assembly), src/jvm/VineflowerFailure.ts
//! (deadlines) and src/domain/jvm/jvmAnalysis.ts (the schemas).
//!
//! Both tools drive a caller-supplied Vineflower launcher: REA bundles
//! neither Vineflower nor Java. The launcher is REA_VINEFLOWER_COMMAND
//! (absolute executable) or vineflower on PATH. The target is never
//! executed; sources are recovered into the caller-selected absent output
//! directory together with a manifest that carries every file hash and the
//! captured diagnostics.
//!
//! Documented deviations from upstream, all internal resource management:
//! - the private workspace is created under the product data root instead
//!   of the system temporary directory, and is always removed afterwards;
//! - the JVM inventory metadata budget is a fixed 64 MiB instead of one
//!   thirty-second of the V8 heap, which pure std does not observe;
//! - artifact files are read whole under a 1 GiB ceiling instead of
//!   streamed, and the changed-while-reading check compares file size and
//!   modification time instead of the full stat record.

use super::{n_u64, obj, s, strings, Out};
use crate::Json;
use crate::Json::Arr;
use crate::plist;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// The environment variable naming the absolute Vineflower executable.
const VINEFLOWER_COMMAND_ENV: &str = "REA_VINEFLOWER_COMMAND";
/// VERSION_PROBE_MS: the fixed deadline of the --help version probe.
const VERSION_PROBE_MS: u64 = 20_000;
/// TIMEOUT_MS: the fixed deadline of the decompilation command.
const TIMEOUT_MS: u64 = 600_000;
/// DIAGNOSTIC_BYTES: the retained-output budget per stream.
const DIAGNOSTIC_BYTES: usize = 4 * 1024 * 1024;
/// JVM_METADATA_BYTES: the fixed stand-in for upstream's heap-derived
/// inventory budget (see the module header).
const JVM_METADATA_BYTES: usize = 64 * 1024 * 1024;
/// The whole-file ceiling this port reads artifacts under.
const ARTIFACT_FILE_BYTES: usize = 1024 * 1024 * 1024;

/// JAVA_VIEW_OPTIONS: the fixed option set every decompilation carries.
const JAVA_VIEW_OPTIONS: [&str; 8] = [
    "--include-runtime=current",
    "--include-classpath=0",
    "--kt-enable=0",
    "--remove-synthetic=0",
    "--decompile-inner=0",
    "--skip-extra-files=1",
    "--bytecode-source-mapping=1",
    "--log-level=warn",
];

/// The four limitation statements every export carries
/// (VineflowerEvidence.ts LIMITATIONS), in upstream order.
const LIMITATIONS: [&str; 4] = [
    "The Java view is inferred from JVM bytecode. Original source text, names, comments and build configuration may be missing.",
    "The source inventory covers emitted .java files only. Exit status and file count do not establish complete class or method reconstruction; review diagnostics and source-level decompiler failure comments.",
    "Generated sources were not compiled or executed. Runtime equivalence is unknown; no target bytecode is executed by REA.",
    "Dependency resolution uses the explicitly selected classpath and the local decompiler runtime. Missing dependencies can limit reconstruction.",
];

// ---------------------------------------------------------------------------
// Command resolution (VineflowerConfiguration.ts).
// ---------------------------------------------------------------------------

struct VineflowerCommand {
    command: String,
    command_source: &'static str,
}

/// A regular file carrying at least one execute bit. Upstream probes this
/// with access(X_OK); the port reads the permission bits, which is the same
/// question for the launcher this tool selects.
fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn resolve_vineflower_command() -> Result<VineflowerCommand, String> {
    if let Ok(configured) = std::env::var(VINEFLOWER_COMMAND_ENV) {
        if !configured.trim().is_empty() {
            if !configured.starts_with('/') {
                return Err(format!(
                    "{VINEFLOWER_COMMAND_ENV} must name an absolute executable path"
                ));
            }
            if !is_executable_file(Path::new(&configured)) {
                return Err(format!(
                    "Selected Vineflower executable is unavailable: {configured}"
                ));
            }
            return Ok(VineflowerCommand {
                command: configured,
                command_source: "environment",
            });
        }
    }
    let path_var = std::env::var("PATH").unwrap_or_default();
    let cwd = std::env::current_dir().ok();
    for entry in path_var.split(':') {
        if entry.is_empty() {
            continue;
        }
        let candidate = if entry.starts_with('/') {
            PathBuf::from(entry).join("vineflower")
        } else {
            match &cwd {
                Some(dir) => dir.join(entry).join("vineflower"),
                None => continue,
            }
        };
        if is_executable_file(&candidate) {
            return Ok(VineflowerCommand {
                command: candidate.to_string_lossy().into_owned(),
                command_source: "path",
            });
        }
    }
    Err(format!(
        "Vineflower was not found on PATH. Install a local launcher and set \
         {VINEFLOWER_COMMAND_ENV} to its absolute path"
    ))
}

// ---------------------------------------------------------------------------
// The version probe (parseVineflowerVersion). Upstream matches
// /(?:^|\n)[^\r\n]*\bVineflower\s+(?:Decompiler\s+)?(\d+\.\d+(?:\.\d+)?
// (?:[-+][A-Za-z0-9._-]+)?)(?:\s|$)/iu over stdout+stderr. Pure std carries
// no regex engine, so the matcher is written out by hand with the same
// backtracking order: every "Vineflower" occurrence on every line, the
// optional Decompiler word, the dotted version with its optional patch and
// pre-release run, and the whitespace-or-end terminator.
// ---------------------------------------------------------------------------

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn is_cbor_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

fn is_pre_release_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

fn equals_ignore_case(slice: &[u8], word: &[u8]) -> bool {
    slice.len() == word.len()
        && slice
            .iter()
            .zip(word)
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
}

/// The terminator `(?:\s|$)`: whitespace or the end of the stream.
fn is_terminator(bytes: &[u8], at: usize) -> bool {
    at >= bytes.len() || is_cbor_space(bytes[at])
}

fn scan_digits(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    let mut at = start;
    while at < bytes.len() && bytes[at].is_ascii_digit() {
        at += 1;
    }
    if at == start {
        return None;
    }
    Some((
        String::from_utf8_lossy(&bytes[start..at]).into_owned(),
        at,
    ))
}

/// The pre-release group `([-+][A-Za-z0-9._-]+)?` followed by the
/// terminator. The run is taken greedily and cut back until a terminator
/// follows, exactly as the regex backtracks.
fn try_pre_release(bytes: &[u8], at: usize) -> Option<(String, usize)> {
    let sign = *bytes.get(at)?;
    if sign != b'-' && sign != b'+' {
        return None;
    }
    let mut end = at + 1;
    while end < bytes.len() && is_pre_release_byte(bytes[end]) {
        end += 1;
    }
    if end == at + 1 {
        return None;
    }
    let mut cut = end;
    while cut > at + 1 {
        if is_terminator(bytes, cut) {
            return Some((String::from_utf8_lossy(&bytes[at..cut]).into_owned(), cut));
        }
        cut -= 1;
    }
    None
}

/// `\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9._-]+)?` with the regex's
/// prefer-present-then-backtrack order for both optional groups.
fn scan_version(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    let (first, at) = scan_digits(bytes, start)?;
    if bytes.get(at) != Some(&b'.') {
        return None;
    }
    let (second, at) = scan_digits(bytes, at + 1)?;
    let base_end = at;
    let mut version = format!("{first}.{second}");
    if bytes.get(at) == Some(&b'.') {
        if let Some((patch, patch_end)) = scan_digits(bytes, at + 1) {
            if let Some((pre, end)) = try_pre_release(bytes, patch_end) {
                version.push('.');
                version.push_str(&patch);
                version.push_str(&pre);
                return Some((version, end));
            }
            if is_terminator(bytes, patch_end) {
                version.push('.');
                version.push_str(&patch);
                return Some((version, patch_end));
            }
        }
    }
    if let Some((pre, end)) = try_pre_release(bytes, base_end) {
        version.push_str(&pre);
        return Some((version, end));
    }
    if is_terminator(bytes, base_end) {
        return Some((version, base_end));
    }
    None
}

/// One "Vineflower" occurrence: the whitespace run, the optional Decompiler
/// word, then the version. Returns the captured version string.
fn try_version_after(bytes: &[u8], at: usize) -> Option<String> {
    let mut cursor = at;
    while cursor < bytes.len() && is_cbor_space(bytes[cursor]) {
        cursor += 1;
    }
    if cursor == at {
        return None;
    }
    if cursor + 10 <= bytes.len() && equals_ignore_case(&bytes[cursor..cursor + 10], b"decompiler")
    {
        let mut after = cursor + 10;
        let mut whitespace = 0usize;
        while after < bytes.len() && is_cbor_space(bytes[after]) {
            after += 1;
            whitespace += 1;
        }
        if whitespace == 0 {
            // "Decompiler" with no following whitespace: the optional group
            // cannot match, and the version cannot start with the word, so
            // this occurrence fails outright.
            return None;
        }
        cursor = after;
    }
    scan_version(bytes, cursor).map(|(version, _)| version)
}

fn parse_vineflower_version(stdout: &str, stderr: &str) -> Result<String, String> {
    let combined = format!("{stdout}\n{stderr}");
    let bytes = combined.as_bytes();
    let mut line_starts = vec![0usize];
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b'\n' {
            line_starts.push(index + 1);
        }
    }
    for start in line_starts {
        let mut at = start;
        while at < bytes.len() {
            let byte = bytes[at];
            if byte == b'\r' || byte == b'\n' {
                break;
            }
            if (byte | 0x20) == b'v'
                && at + 10 <= bytes.len()
                && equals_ignore_case(&bytes[at..at + 10], b"vineflower")
            {
                let before_is_word = at > 0 && is_word_byte(bytes[at - 1]);
                if !before_is_word {
                    if let Some(version) = try_version_after(bytes, at + 10) {
                        return Ok(version);
                    }
                }
            }
            at += 1;
        }
    }
    Err(
        "The selected launcher did not report a Vineflower version in --help output".into(),
    )
}

// ---------------------------------------------------------------------------
// Process capture (runOwnedCommand + capturedProviderOutput).
// ---------------------------------------------------------------------------

struct CapturedOutput {
    stdout: String,
    stderr: String,
    exit_code: i64,
    truncated: bool,
}

/// Read a pipe up to the retained budget; bytes past the budget are drained
/// but not retained, and the stream reads as truncated.
fn read_capped(mut pipe: impl Read, cap: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    let mut truncated = false;
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => break,
            Ok(count) => {
                if out.len() < cap {
                    let room = cap - out.len();
                    let take = count.min(room);
                    out.extend_from_slice(&buf[..take]);
                    if take < count {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    (out, truncated)
}

fn timeout_message(label: &str, timeout_ms: u64) -> String {
    format!(
        "The Vineflower {label} reached its fixed {timeout_ms} ms deadline \
         (no runtime override). Check the selected launcher and Java \
         installation.{}",
        if label == "decompilation command" {
            " For decompilation, select a smaller complete artifact if it \
             answers the same question."
        } else {
            ""
        }
    )
}

fn run_captured(
    command: &str,
    arguments: &[String],
    cwd: &Path,
    timeout_ms: u64,
    label: &str,
) -> Result<CapturedOutput, String> {
    let mut child = Command::new(command)
        .args(arguments)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("The Vineflower {label} could not start: {error}"))?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_handle = std::thread::spawn(move || match stdout_pipe {
        Some(pipe) => read_capped(pipe, DIAGNOSTIC_BYTES),
        None => (Vec::new(), false),
    });
    let stderr_handle = std::thread::spawn(move || match stderr_pipe {
        Some(pipe) => read_capped(pipe, DIAGNOSTIC_BYTES),
        None => (Vec::new(), false),
    });
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let status = loop {
        if let Ok(Some(status)) = child.try_wait() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(timeout_message(label, timeout_ms));
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let (stdout, stdout_truncated) =
        stdout_handle.join().unwrap_or_else(|_| (Vec::new(), true));
    let (stderr, stderr_truncated) =
        stderr_handle.join().unwrap_or_else(|_| (Vec::new(), true));
    Ok(CapturedOutput {
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        exit_code: status.code().unwrap_or(0) as i64,
        truncated: stdout_truncated || stderr_truncated,
    })
}

// ---------------------------------------------------------------------------
// File snapshots (VineflowerFiles.ts).
// ---------------------------------------------------------------------------

/// A file's identity as the result schema records it.
#[derive(Clone)]
struct FileIdentity {
    path: String,
    sha256: String,
    bytes: u64,
}

/// The regular-file state the port compares across a read.
#[derive(Clone, PartialEq)]
struct FileState {
    size: u64,
    mtime: i64,
}

fn state_of(meta: &std::fs::Metadata) -> FileState {
    let mtime = meta
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0);
    FileState {
        size: meta.len(),
        mtime,
    }
}

fn fingerprint(path: &str) -> Result<(FileIdentity, Vec<u8>, FileState), String> {
    let before =
        std::fs::metadata(path).map_err(|error| format!("{path}: {error}"))?;
    if !before.is_file() {
        return Err(format!("{path} is not a regular file"));
    }
    let bytes = plist::read_bytes(path, ARTIFACT_FILE_BYTES)?;
    let after =
        std::fs::metadata(path).map_err(|error| format!("{path}: {error}"))?;
    if state_of(&before) != state_of(&after) {
        return Err(format!(
            "File identity or content changed while reading: {path}"
        ));
    }
    Ok((
        FileIdentity {
            path: path.to_string(),
            sha256: plist::sha256(&bytes),
            bytes: bytes.len() as u64,
        },
        bytes,
        state_of(&before),
    ))
}

/// extname with Node's semantics: the suffix from the last dot of the
/// basename, empty when the basename carries no extension.
fn extname(path: &str) -> String {
    let name = path.rsplit('/').next().unwrap_or("");
    match name.rfind('.') {
        Some(dot) if dot > 0 => name[dot..].to_lowercase(),
        _ => String::new(),
    }
}

fn has_zip_signature(bytes: &[u8]) -> bool {
    bytes.len() >= 4
        && matches!(
            &bytes[0..4],
            b"PK\x03\x04" | b"PK\x05\x06" | b"PK\x06\x06" | b"PK\x07\x08"
        )
}

/// hasJvmClassHeader: the CAFEBABE magic with a readable version the
/// upstream reader accepts (major at least 45; the minor bound above 55).
fn has_jvm_class_header(bytes: &[u8]) -> bool {
    if bytes.len() < 10 {
        return false;
    }
    if u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) != 0xCAFE_BABE {
        return false;
    }
    let minor = u16::from_be_bytes([bytes[4], bytes[5]]);
    let major = u16::from_be_bytes([bytes[6], bytes[7]]);
    major >= 45 && (major < 56 || minor == 0 || minor == 65535)
}

struct JvmSnapshot {
    has_dex_entries: bool,
    original: FileIdentity,
    original_state: FileState,
    snapshot: FileIdentity,
}

/// The inventory metadata budget: every path charged at 512 plus six bytes
/// per character, against the fixed ceiling (see the module header).
struct MetadataBudget {
    used: usize,
}

impl MetadataBudget {
    fn new() -> Self {
        MetadataBudget { used: 0 }
    }

    fn add(&mut self, values: &[&str]) -> Result<(), String> {
        let amount = 512 + values.iter().map(|value| value.len() * 6).sum::<usize>();
        self.used += amount;
        if self.used > JVM_METADATA_BYTES {
            return Err(
                "JVM inventory exceeds its heap-derived metadata budget".into(),
            );
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// The ZIP reader. The central directory is parsed directly, stored members
// are copied out, and deflated members are inflated with the tree's own
// bounded DEFLATE decoder. Entry kinds follow the upstream reader: a
// trailing slash is a directory, the external-mode bits decide a symlink,
// and flag bit zero marks encryption.
// ---------------------------------------------------------------------------

const ZIP_END_OF_CENTRAL_DIRECTORY: u32 = 0x0605_4b50;
const ZIP_CENTRAL_FILE_HEADER: u32 = 0x0201_4b50;
const ZIP_LOCAL_FILE_HEADER: u32 = 0x0403_4b50;

struct ZipMember {
    name: String,
    flags: u16,
    method: u16,
    compressed_size: usize,
    uncompressed_size: usize,
    local_offset: usize,
    external_attributes: u32,
}

impl ZipMember {
    fn encrypted(&self) -> bool {
        self.flags & 0x0001 != 0
    }

    fn is_directory(&self) -> bool {
        self.name.ends_with('/')
    }

    fn is_symlink(&self) -> bool {
        !self.is_directory()
            && (self.external_attributes >> 16) & 0xF000 == 0xA000
    }
}

fn zip_read_u16(bytes: &[u8], at: usize) -> Result<u16, String> {
    let slice = bytes.get(at..at + 2).ok_or("Archive is truncated.")?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn zip_read_u32(bytes: &[u8], at: usize) -> Result<u32, String> {
    let slice = bytes.get(at..at + 4).ok_or("Archive is truncated.")?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn find_end_of_central_directory(bytes: &[u8]) -> Result<usize, String> {
    if bytes.len() < 22 {
        return Err("Archive is too short to hold a central directory.".into());
    }
    let earliest = bytes.len().saturating_sub(22 + 65_535);
    let mut at = bytes.len() - 22;
    loop {
        if zip_read_u32(bytes, at)? == ZIP_END_OF_CENTRAL_DIRECTORY {
            let comment_length = zip_read_u16(bytes, at + 20)? as usize;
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

/// The ZIP64 extra field overrides for one central-directory record.
struct Zip64Override {
    uncompressed: Option<u64>,
    compressed: Option<u64>,
    local_offset: Option<u64>,
}

fn zip64_override(extra: &[u8]) -> Zip64Override {
    let mut override_ = Zip64Override {
        uncompressed: None,
        compressed: None,
        local_offset: None,
    };
    let mut at = 0usize;
    while at + 4 <= extra.len() {
        let header = u16::from_le_bytes([extra[at], extra[at + 1]]);
        let size = u16::from_le_bytes([extra[at + 2], extra[at + 3]]) as usize;
        let body_end = at + 4 + size;
        if body_end > extra.len() {
            break;
        }
        if header == 0x0001 {
            let body = &extra[at + 4..body_end];
            // The ZIP64 field carries only the values the record sentinels
            // left at 0xFFFF_FFFF, in the order uncompressed, compressed,
            // local offset.
            let mut cursor = 0usize;
            if cursor < body.len() {
                let take = 8usize.min(body.len() - cursor);
                override_.uncompressed = Some(u64::from_le_bytes(
                    body[cursor..cursor + take].try_into().unwrap_or([0; 8]),
                ));
                cursor += take;
            }
            if cursor < body.len() {
                let take = 8usize.min(body.len() - cursor);
                override_.compressed = Some(u64::from_le_bytes(
                    body[cursor..cursor + take].try_into().unwrap_or([0; 8]),
                ));
                cursor += take;
            }
            if cursor < body.len() {
                let take = 8usize.min(body.len() - cursor);
                override_.local_offset = Some(u64::from_le_bytes(
                    body[cursor..cursor + take].try_into().unwrap_or([0; 8]),
                ));
            }
        }
        at = body_end;
    }
    override_
}

fn parse_central_directory(bytes: &[u8]) -> Result<Vec<ZipMember>, String> {
    let end = find_end_of_central_directory(bytes)?;
    let total = zip_read_u16(bytes, end + 10)? as usize;
    let directory_offset = zip_read_u32(bytes, end + 16)? as usize;
    if total > 1_000_000 {
        return Err("Archive holds more members than the reader bound.".into());
    }
    let mut members = Vec::with_capacity(total);
    let mut at = directory_offset;
    for _ in 0..total {
        if zip_read_u32(bytes, at)? != ZIP_CENTRAL_FILE_HEADER {
            return Err("Archive central directory is malformed.".into());
        }
        let flags = zip_read_u16(bytes, at + 8)?;
        let method = zip_read_u16(bytes, at + 10)?;
        let external_attributes = zip_read_u32(bytes, at + 38)?;
        let compressed = zip_read_u32(bytes, at + 20)? as usize;
        let uncompressed = zip_read_u32(bytes, at + 24)? as usize;
        let name_length = zip_read_u16(bytes, at + 28)? as usize;
        let extra_length = zip_read_u16(bytes, at + 30)? as usize;
        let comment_length = zip_read_u16(bytes, at + 32)? as usize;
        let local_offset = zip_read_u32(bytes, at + 42)? as usize;
        let name_start = at + 46;
        let name_bytes = bytes
            .get(name_start..name_start + name_length)
            .ok_or("Archive central directory is truncated.")?;
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        let extra = bytes
            .get(name_start + name_length..name_start + name_length + extra_length)
            .unwrap_or(&[]);
        let zip64 = zip64_override(extra);
        let resolve = |sentinel: usize, wide: Option<u64>| -> Result<usize, String> {
            if sentinel != 0xFFFF_FFFF {
                return Ok(sentinel);
            }
            match wide {
                Some(value) => Ok(value as usize),
                None => Err(format!(
                    "Archive member {name} uses the ZIP64 extension without a 64-bit field."
                )),
            }
        };
        let compressed_size = resolve(compressed, zip64.compressed)?;
        let uncompressed_size = resolve(uncompressed, zip64.uncompressed)?;
        let local_offset_resolved = resolve(local_offset, zip64.local_offset)?;
        members.push(ZipMember {
            name,
            flags,
            method,
            compressed_size,
            uncompressed_size,
            local_offset: local_offset_resolved,
            external_attributes,
        });
        at = name_start + name_length + extra_length + comment_length;
    }
    Ok(members)
}

/// The bytes of one member: stored members are copied, deflated members are
/// inflated to their declared size by the tree's bounded decoder.
fn read_member_content(zip: &[u8], member: &ZipMember) -> Result<Vec<u8>, String> {
    if zip_read_u32(zip, member.local_offset)? != ZIP_LOCAL_FILE_HEADER {
        return Err(format!(
            "Archive member {} has a malformed local header.",
            member.name
        ));
    }
    let name_length = zip_read_u16(zip, member.local_offset + 26)? as usize;
    let extra_length = zip_read_u16(zip, member.local_offset + 28)? as usize;
    let data_start = member.local_offset + 30 + name_length + extra_length;
    let data_end = data_start
        .checked_add(member.compressed_size)
        .ok_or("Archive member offset overflow.")?;
    let data = zip
        .get(data_start..data_end)
        .ok_or_else(|| format!("Archive member {} is truncated.", member.name))?;
    match member.method {
        0 => {
            if data.len() != member.uncompressed_size {
                return Err(format!(
                    "Archive entry size changed: {}",
                    member.name
                ));
            }
            Ok(data.to_vec())
        }
        8 => crate::application::compression::inflate_capped(
            data,
            member.uncompressed_size,
            member.uncompressed_size,
            data.len(),
        )
        .map_err(|error| {
            format!("Archive member {} could not be inflated: {error}", member.name)
        }),
        other => Err(format!(
            "Archive member {} uses compression method {other}, which this reader does not decode.",
            member.name
        )),
    }
}

/// validateArchive: every entry of the target archive is read to completion.
/// Symlinks and encrypted entries are unsupported; entry sizes must match
/// their declarations. Returns whether the archive lists .dex entries.
fn validate_archive(archive_path: &Path, original_path: &str) -> Result<bool, String> {
    let bytes =
        plist::read_bytes(&archive_path.to_string_lossy(), ARTIFACT_FILE_BYTES)?;
    let members = parse_central_directory(&bytes)?;
    let mut budget = MetadataBudget::new();
    let mut has_class_entries = false;
    let mut has_dex_entries = false;
    for member in &members {
        budget.add(&[member.name.as_str()])?;
        if member.is_symlink() || member.encrypted() {
            return Err(format!(
                "JVM archive contains an unsupported symlink or encrypted entry: {}",
                member.name
            ));
        }
        if member.is_directory() {
            continue;
        }
        if member.name.ends_with(".class") {
            has_class_entries = true;
        }
        if member.name.ends_with(".dex") {
            has_dex_entries = true;
        }
        let content = read_member_content(&bytes, member)?;
        if content.len() != member.uncompressed_size {
            return Err(format!("Archive entry size changed: {}", member.name));
        }
    }
    if has_dex_entries && !has_class_entries {
        return Err(format!(
            "The archive lists .dex entries and no direct .class entries. \
             Use the Android tools with JADX for DEX, or select a nested \
             JAR first. ({original_path})"
        ));
    }
    Ok(has_dex_entries)
}

// ---------------------------------------------------------------------------
// The decompile pipeline (VineflowerProvider.#decompile).
// ---------------------------------------------------------------------------

/// The private workspace under the product data root. The name carries the
/// process id and a process-wide counter so two calls never collide.
fn create_workspace() -> Result<PathBuf, String> {
    let base = crate::access_engine::knowledge::data_root();
    std::fs::create_dir_all(&base)
        .map_err(|error| format!("The data root {} could not be created: {error}", base.display()))?;
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let root = base.join(format!(
        "vineflower-workspace-{}-{sequence}",
        std::process::id()
    ));
    std::fs::create_dir_all(&root)
        .map_err(|error| format!("The private workspace could not be created: {error}"))?;
    Ok(root)
}

struct Selection {
    path: String,
    dependency_index: Option<usize>,
}

fn snapshot_jvm_file(inputs_root: &Path, selection: &Selection) -> Result<JvmSnapshot, String> {
    let path = &selection.path;
    let dependency = selection.dependency_index.is_some();
    if !path.starts_with('/') {
        return Err(format!("Select an absolute regular JVM file: {path}"));
    }
    let extension = extname(path);
    let allowed: &[&str] = if dependency {
        &[".jar", ".class"]
    } else {
        &[".jar", ".zip", ".class"]
    };
    if !allowed.contains(&extension.as_str()) {
        return Err(if dependency {
            format!("Classpath entries must be JAR or class files: {path}")
        } else {
            format!(
                "Select a .class, .jar, or .zip file. For DEX bytecode use \
                 the Android tools with JADX. ({path})"
            )
        });
    }
    let (original, bytes, original_state) = fingerprint(path).map_err(|error| {
        format!(
            "{} {} could not be read: {error}",
            if dependency { "JVM dependency" } else { "JVM artifact" },
            path
        )
    })?;
    let prefix = &bytes[..bytes.len().min(10)];
    let class_header = prefix.len() >= 10
        && has_jvm_class_header(prefix)
        && u16::from_be_bytes([prefix[8], prefix[9]]) > 0;
    let header_matches = if extension == ".class" {
        class_header
    } else {
        has_zip_signature(prefix)
    };
    if !header_matches {
        return Err(format!(
            "The file header does not match the selected JVM format: {path}"
        ));
    }
    let name = match selection.dependency_index {
        Some(index) => format!("dependency-{index}"),
        None => "target".to_string(),
    };
    let snapshot_name = format!("{name}{extension}");
    let snapshot_path = inputs_root.join(&snapshot_name);
    std::fs::write(&snapshot_path, &bytes)
        .map_err(|error| format!("The snapshot could not be written: {error}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&snapshot_path, std::fs::Permissions::from_mode(0o400));
    }
    let has_dex_entries = if extension != ".class" {
        validate_archive(&snapshot_path, path)?
    } else {
        false
    };
    let snapshot = FileIdentity {
        path: snapshot_path.to_string_lossy().into_owned(),
        sha256: original.sha256.clone(),
        bytes: original.bytes,
    };
    Ok(JvmSnapshot {
        has_dex_entries,
        original,
        original_state,
        snapshot,
    })
}

/// verifyJvmSnapshots: the originals and the snapshots are read again after
/// the decompiler ran; any change refuses the result.
fn verify_snapshots(files: &[&JvmSnapshot]) -> Result<(), String> {
    for file in files {
        let (original, _, original_state) = fingerprint(&file.original.path)?;
        let (snapshot, _, _) = fingerprint(&file.snapshot.path)?;
        if original_state != file.original_state
            || original.sha256 != file.original.sha256
            || snapshot.sha256 != file.snapshot.sha256
        {
            return Err(format!(
                "Original input or immutable snapshot changed during decompilation: {}",
                file.original.path
            ));
        }
    }
    Ok(())
}

/// normalizeArtifactPath: NUL and absolute paths are unsafe; the normalized
/// form drops trailing slashes and must carry no empty, "." or ".." segment.
fn normalize_artifact_path(name: &str) -> Result<String, String> {
    if name.contains('\0') || name.starts_with('/') {
        return Err(format!("Artifact path is absolute or unsafe: {name}"));
    }
    let normalized = name.trim_end_matches('/');
    for segment in normalized.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(format!("Artifact path is not normalized: {name}"));
        }
    }
    Ok(normalized.to_string())
}

struct PublishedSource {
    path: String,
    relative_path: String,
    sha256: String,
    bytes: u64,
}

/// publishJvmSources from a ZIP staging archive.
fn publish_sources_zip(
    staging: &Path,
    output_root: &Path,
) -> Result<Vec<PublishedSource>, String> {
    let bytes =
        plist::read_bytes(&staging.to_string_lossy(), ARTIFACT_FILE_BYTES)?;
    let members = parse_central_directory(&bytes)?;
    let mut budget = MetadataBudget::new();
    let mut sources = Vec::new();
    let root_text = output_root.to_string_lossy();
    for member in &members {
        budget.add(&[member.name.as_str(), &*root_text])?;
        if member.name.contains('\0') {
            return Err(format!("Vineflower output path changes during normalization: {}", member.name));
        }
        let normalized = normalize_artifact_path(&member.name)?;
        // Upstream refuses any normalization that does more than drop one
        // trailing slash; two or more trailing slashes change the path.
        if normalized != member.name.strip_suffix('/').unwrap_or(&member.name) {
            return Err(format!(
                "Vineflower output path changes during normalization: {}",
                member.name
            ));
        }
        if member.is_symlink() {
            return Err(format!(
                "Vineflower produced a symlink or special entry: {}",
                member.name
            ));
        }
        if member.encrypted() {
            return Err(format!(
                "Vineflower produced an encrypted entry: {}",
                member.name
            ));
        }
        if member.is_directory() {
            continue;
        }
        if !member.name.ends_with(".java") {
            continue;
        }
        let content = read_member_content(&bytes, member)?;
        let destination = output_root.join("sources").join(&normalized);
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| format!("The source directory could not be created: {error}"))?;
        }
        std::fs::write(&destination, &content)
            .map_err(|error| format!("The source file could not be written: {error}"))?;
        sources.push(PublishedSource {
            path: destination.to_string_lossy().into_owned(),
            relative_path: format!("sources/{normalized}"),
            sha256: plist::sha256(&content),
            bytes: content.len() as u64,
        });
    }
    Ok(sources)
}

/// publishJvmSources from a staging directory.
fn publish_sources_directory(
    staging: &Path,
    output_root: &Path,
) -> Result<Vec<PublishedSource>, String> {
    let mut budget = MetadataBudget::new();
    let mut sources = Vec::new();
    let root_text = output_root.to_string_lossy();
    let mut stack = vec![(staging.to_path_buf(), String::new())];
    while let Some((directory, prefix)) = stack.pop() {
        let entries = std::fs::read_dir(&directory)
            .map_err(|error| format!("The Vineflower output could not be listed: {error}"))?;
        let mut rows: Vec<_> = entries.flatten().collect();
        rows.sort_by_key(|entry| entry.file_name());
        for entry in rows {
            let name = entry.file_name().to_string_lossy().into_owned();
            let relative = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Vineflower produced a symlink or special entry: {relative}"
                ));
            }
            if meta.is_dir() {
                stack.push((path, relative));
                continue;
            }
            if !meta.is_file() {
                return Err(format!(
                    "Vineflower produced a symlink or special entry: {relative}"
                ));
            }
            budget.add(&[relative.as_str(), &*root_text])?;
            if !relative.ends_with(".java") {
                continue;
            }
            let content = std::fs::read(&path)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            let destination = output_root.join("sources").join(&relative);
            if let Some(parent) = destination.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|error| format!("The source directory could not be created: {error}"))?;
            }
            std::fs::write(&destination, &content)
                .map_err(|error| format!("The source file could not be written: {error}"))?;
            sources.push(PublishedSource {
                path: destination.to_string_lossy().into_owned(),
                relative_path: format!("sources/{relative}"),
                sha256: plist::sha256(&content),
                bytes: content.len() as u64,
            });
        }
    }
    Ok(sources)
}

fn sort_sources(sources: &mut [PublishedSource]) {
    sources.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
}

// ---------------------------------------------------------------------------
// The manifest (writeJvmManifest): pretty JSON, two-space indent, one
// trailing newline, hashed and recorded like every published file.
// ---------------------------------------------------------------------------

fn json_quote(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The 2-space pretty printer JSON.stringify(details, null, 2) emits. The
/// key walk mirrors Json::string: recorded order first, then any remaining
/// key in sorted order.
fn pretty_json(value: &Json, depth: usize) -> String {
    let mut out = String::new();
    let pad = " ".repeat(depth * 2);
    let inner = " ".repeat((depth + 1) * 2);
    match value {
        Json::Null => out.push_str("null"),
        Json::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
        Json::Num(raw) => out.push_str(raw),
        Json::Str(text) => out.push_str(&json_quote(text)),
        Json::Arr(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return out;
            }
            out.push_str("[\n");
            for (index, item) in items.iter().enumerate() {
                out.push_str(&inner);
                out.push_str(&pretty_json(item, depth + 1));
                if index + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&pad);
            out.push(']');
        }
        Json::Obj(fields) => {
            if fields.map.is_empty() {
                out.push_str("{}");
                return out;
            }
            out.push_str("{\n");
            let mut listed: Vec<&str> = Vec::new();
            for key in &fields.order {
                if fields.map.contains_key(key.as_str()) && !listed.contains(&key.as_str()) {
                    listed.push(key.as_str());
                }
            }
            for key in fields.map.keys() {
                if !listed.contains(&key.as_str()) {
                    listed.push(key.as_str());
                }
            }
            for (index, key) in listed.iter().enumerate() {
                out.push_str(&inner);
                out.push_str(&json_quote(key));
                out.push_str(": ");
                out.push_str(&pretty_json(&fields.map[*key], depth + 1));
                if index + 1 < listed.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&pad);
            out.push('}');
        }
    }
    out
}

fn file_identity_json(file: &FileIdentity) -> Json {
    obj(vec![
        ("path", s(&file.path)),
        ("sha256", s(&file.sha256)),
        ("bytes", n_u64(file.bytes)),
    ])
}

// ---------------------------------------------------------------------------
// inspect_jvm_decompiler (decompiler_client).
// ---------------------------------------------------------------------------

pub fn decompiler_client() -> Out {
    let command = resolve_vineflower_command()?;
    let probe = run_captured(
        &command.command,
        &["--help".to_string()],
        Path::new("."),
        VERSION_PROBE_MS,
        "version probe",
    )?;
    let version = parse_vineflower_version(&probe.stdout, &probe.stderr)?;
    Ok(obj(vec![(
        "client",
        obj(vec![
            ("command", s(&command.command)),
            ("command_source", s(command.command_source)),
            ("version", s(&version)),
        ]),
    )]))
}

// ---------------------------------------------------------------------------
// decompile_jvm_artifact.
// ---------------------------------------------------------------------------

/// The class_prefix bound upstream's regex enforces: a JVM slash-name
/// prefix whose first character is not a dot, slash, backslash, NUL or
/// whitespace, and whose remaining characters are not dots, backslashes,
/// NUL or whitespace.
fn valid_class_prefix(prefix: &str) -> bool {
    let mut chars = prefix.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    let bad_first =
        matches!(first, '.' | '\0' | '/' | '\\') || first.is_whitespace();
    let bad_rest =
        |c: char| matches!(c, '.' | '\0' | '\\') || c.is_whitespace();
    !bad_first && prefix.chars().skip(1).all(|c| !bad_rest(c))
}

fn client_json(command: &VineflowerCommand, version: &str) -> Json {
    obj(vec![
        ("command", s(&command.command)),
        ("command_source", s(command.command_source)),
        ("version", s(version)),
    ])
}

pub fn run(args: &Json) -> Out {
    let path = super::require_text(args, "path")?;
    if !path.starts_with('/') {
        return Err(format!("Select an absolute regular JVM file: {path}"));
    }
    let output_directory = super::require_text(args, "output_directory")?;
    if !output_directory.starts_with('/') {
        return Err(format!(
            "output_directory must name an absolute absent destination: {output_directory}"
        ));
    }
    let classpath = super::opt_text_array(args, "classpath", &[])?;
    for (index, entry) in classpath.iter().enumerate() {
        if !entry.starts_with('/') {
            return Err(format!(
                "Select an absolute regular JVM file for classpath[{index}]: {entry}"
            ));
        }
    }
    let class_prefix = match super::opt_text(args, "class_prefix")? {
        Some(prefix) if !prefix.is_empty() => {
            if !valid_class_prefix(&prefix) {
                return Err(
                    "class_prefix: Use a JVM slash-name prefix, for example org/example/Widget"
                        .into(),
                );
            }
            Some(prefix)
        }
        _ => None,
    };

    // The absent output destination is reserved first, exactly as upstream
    // reserves it before the command is resolved.
    let output = PathBuf::from(&output_directory);
    std::fs::create_dir(&output).map_err(|error| {
        format!(
            "Cannot create the requested absent output directory: {output_directory}: {error}"
        )
    })?;

    let result = decompile(path, &classpath, class_prefix.as_deref(), &output);
    match result {
        Ok(result) => Ok(result),
        Err(error) => {
            // SafeOutputTree rollback: a failed run leaves the absent
            // destination absent.
            let _ = std::fs::remove_dir_all(&output);
            Err(error)
        }
    }
}

fn decompile(
    path: String,
    classpath: &[String],
    class_prefix: Option<&str>,
    output: &Path,
) -> Out {
    let command = resolve_vineflower_command()?;
    let probe = run_captured(
        &command.command,
        &["--help".to_string()],
        Path::new("."),
        VERSION_PROBE_MS,
        "version probe",
    )?;
    let version = parse_vineflower_version(&probe.stdout, &probe.stderr)?;
    let client = client_json(&command, &version);

    let workspace = create_workspace()?;
    let outcome =
        decompile_in_workspace(&workspace, &path, classpath, class_prefix, &client, output);
    let _ = std::fs::remove_dir_all(&workspace);
    outcome
}

fn decompile_in_workspace(
    workspace: &Path,
    path: &str,
    classpath: &[String],
    class_prefix: Option<&str>,
    client: &Json,
    output: &Path,
) -> Out {
    let inputs = workspace.join("inputs");
    std::fs::create_dir_all(&inputs)
        .map_err(|error| format!("The snapshot directory could not be created: {error}"))?;

    // The output mode follows the target extension: an archive is decompiled
    // to a ZIP, a single class to a directory.
    let target_extension = extname(path);
    let archive_output = target_extension != ".class";
    let output_name = if archive_output { "generated.zip" } else { "generated" };
    let staging = workspace.join(output_name);
    if !archive_output {
        std::fs::create_dir(&staging)
            .map_err(|error| format!("The staging directory could not be created: {error}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o700));
        }
    }

    let target = snapshot_jvm_file(&inputs, &Selection {
        path: path.to_string(),
        dependency_index: None,
    })?;
    let mut dependencies: Vec<JvmSnapshot> = Vec::with_capacity(classpath.len());
    let mut budget = MetadataBudget::new();
    for (index, entry) in classpath.iter().enumerate() {
        budget.add(&[entry.as_str()])?;
        dependencies.push(snapshot_jvm_file(&inputs, &Selection {
            path: entry.clone(),
            dependency_index: Some(index),
        })?);
    }

    let relative_to_workspace = |file: &FileIdentity| -> String {
        Path::new(&file.path)
            .strip_prefix(workspace)
            .map(|relative| relative.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| file.path.clone())
    };
    let mut arguments: Vec<String> = Vec::new();
    arguments.push(if archive_output { "--file" } else { "--folder" }.to_string());
    for option in JAVA_VIEW_OPTIONS {
        arguments.push(option.to_string());
    }
    if let Some(prefix) = class_prefix {
        arguments.push(format!("--only={prefix}"));
    }
    for dependency in &dependencies {
        arguments.push(format!(
            "--add-external={}",
            relative_to_workspace(&dependency.snapshot)
        ));
    }
    arguments.push(relative_to_workspace(&target.snapshot));
    arguments.push(output_name.to_string());

    let captured =
        run_captured(&command_of(client), &arguments, workspace, TIMEOUT_MS, "decompilation command")?;

    let mut watched: Vec<&JvmSnapshot> = Vec::with_capacity(dependencies.len() + 1);
    watched.push(&target);
    watched.extend(dependencies.iter());
    verify_snapshots(&watched)?;

    let mut sources = if archive_output {
        publish_sources_zip(&staging, output)?
    } else {
        publish_sources_directory(&staging, output)?
    };
    sort_sources(&mut sources);

    // The manifest carries the full details minus the manifest itself, in
    // upstream's key order, and is hashed like every published file.
    let mut budget2 = MetadataBudget::new();
    budget2.add(&[
        captured.stdout.as_str(),
        captured.stderr.as_str(),
        target.original.path.as_str(),
        command_of(client).as_str(),
    ])?;
    for source in &sources {
        budget2.add(&[source.path.as_str(), source.relative_path.as_str()])?;
    }
    for dependency in &dependencies {
        budget2.add(&[dependency.original.path.as_str()])?;
    }

    let source_rows: Vec<Json> = sources
        .iter()
        .map(|source| {
            obj(vec![
                ("path", s(&source.path)),
                ("sha256", s(&source.sha256)),
                ("bytes", n_u64(source.bytes)),
                ("relative_path", s(&source.relative_path)),
            ])
        })
        .collect();
    let dependency_rows: Vec<Json> = dependencies
        .iter()
        .map(|dependency| file_identity_json(&dependency.original))
        .collect();
    let mut limitations: Vec<String> = LIMITATIONS.iter().map(|item| (*item).to_string()).collect();
    if target.has_dex_entries {
        limitations.push(
            "The archive also lists .dex entries. This export covers JVM classes only. Use the Android tools with JADX for DEX.".to_string(),
        );
    }
    if sources.is_empty() {
        limitations.push(
            "Vineflower emitted no Java source files for this selection.".to_string(),
        );
    }

    // The details object as writeJvmManifest serializes it: diagnostics in
    // the spread order (stdout, stderr, truncated, exit_code).
    let details = obj(vec![
        ("client", client.clone()),
        ("target", file_identity_json(&target.original)),
        ("dependencies", Arr(dependency_rows.clone())),
        (
            "class_prefix",
            match class_prefix {
                Some(prefix) => s(prefix),
                None => Json::Null,
            },
        ),
        ("sources", Arr(source_rows.clone())),
        (
            "diagnostics",
            obj(vec![
                ("stdout", s(&captured.stdout)),
                ("stderr", s(&captured.stderr)),
                ("truncated", Json::Bool(captured.truncated)),
                ("exit_code", n_u64(captured.exit_code.unsigned_abs())),
            ]),
        ),
        ("source_inventory_complete", Json::Bool(true)),
        ("source_confidence", s("inferred")),
        ("compilation_status", s("not_attempted")),
        ("runtime_equivalence", s("unknown")),
        ("limitations", strings(&limitations)),
    ]);
    let manifest_bytes = format!("{}\n", pretty_json(&details, 0));
    let manifest_sha = plist::sha256(manifest_bytes.as_bytes());
    let manifest_path = output.join("manifest.json");
    std::fs::write(&manifest_path, manifest_bytes.as_bytes())
        .map_err(|error| format!("The manifest could not be written: {error}"))?;
    let manifest = obj(vec![
        ("path", s(&manifest_path.to_string_lossy())),
        ("sha256", s(&manifest_sha)),
        ("bytes", n_u64(manifest_bytes.len() as u64)),
    ]);

    // The result as the schema parses it: manifest after sources, diagnostics
    // with exit_code before truncated.
    Ok(obj(vec![
        ("client", client.clone()),
        ("target", file_identity_json(&target.original)),
        ("dependencies", Arr(dependency_rows)),
        (
            "class_prefix",
            match class_prefix {
                Some(prefix) => s(prefix),
                None => Json::Null,
            },
        ),
        ("sources", Arr(source_rows)),
        ("manifest", manifest),
        (
            "diagnostics",
            obj(vec![
                ("stdout", s(&captured.stdout)),
                ("stderr", s(&captured.stderr)),
                ("exit_code", n_u64(captured.exit_code.unsigned_abs())),
                ("truncated", Json::Bool(captured.truncated)),
            ]),
        ),
        ("source_inventory_complete", Json::Bool(true)),
        ("source_confidence", s("inferred")),
        ("compilation_status", s("not_attempted")),
        ("runtime_equivalence", s("unknown")),
        ("limitations", strings(&limitations)),
    ]))
}

/// The resolved command text carried on the client object.
fn command_of(client: &Json) -> String {
    match client.get("command") {
        Ok(Json::Str(text)) => text.clone(),
        _ => String::new(),
    }
}