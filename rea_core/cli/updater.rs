use crate::{Json, JsonObject};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

const MAX_UPDATE_BYTES: u64 = 536_870_912;
const MAX_UPDATE_METADATA_BYTES: u64 = 16_384;
const UPDATE_PUBLISHER_RSA_MODULUS: Option<&str> = option_env!("REA_UPDATE_PUBLISHER_RSA_N");

pub fn update() -> Result<Json, String> {
    let source = std::env::var("REA_UPDATE_URL").map_err(|_| {
        "Native updater is ready, but REA_UPDATE_URL is not configured. Set it to an HTTPS URL or local path for a compatible REA executable.".to_owned()
    })?;
    let bytes = if source.starts_with("https://") {
        download_https(&source)?
    } else if source.starts_with("http://") {
        return Err("The native updater refuses an unencrypted HTTP package source.".into());
    } else {
        let path = PathBuf::from(&source);
        let metadata = fs::metadata(&path).map_err(|error| format!("Cannot inspect update package {}: {error}", path.display()))?;
        if !metadata.is_file() { return Err(format!("Update package source is not a regular file: {}", path.display())); }
        if metadata.len() > MAX_UPDATE_BYTES { return Err("Update package exceeds the 512 MiB safety limit.".into()); }
        fs::read(&path).map_err(|error| format!("Cannot acquire update package {}: {error}", path.display()))?
    };
    if bytes.is_empty() { return Err("Update package is empty.".into()); }
    if bytes.len() as u64 > MAX_UPDATE_BYTES { return Err("Update package exceeds the 512 MiB safety limit.".into()); }
    let sha256_digest = sha256(&bytes);
    let metadata_source = std::env::var("REA_UPDATE_METADATA_URL").map_err(|_| {
        "REA_UPDATE_METADATA_URL is required; it must identify the publisher-signed update manifest for REA_UPDATE_URL.".to_owned()
    })?;
    let metadata_bytes = acquire_update_metadata(&metadata_source)?;
    let metadata = parse_update_metadata(&metadata_bytes)?;
    let target_identity = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
    if metadata.size != bytes.len() as u64 {
        return Err(format!("Signed update metadata declares {} bytes, but the acquired package contains {} bytes.", metadata.size, bytes.len()));
    }
    if metadata.sha256 != sha256_digest {
        return Err(format!("Signed update metadata SHA-256 {} does not match the acquired package {}.", metadata.sha256, sha256_digest));
    }
    if metadata.target != target_identity {
        return Err(format!("Signed update target {} does not match this {} host.", metadata.target, target_identity));
    }
    verify_update_publisher_signature(&metadata)?;
    validate_binary(&bytes)?;
    let target = std::env::current_exe().map_err(|error| format!("Cannot resolve the running executable for replacement: {error}"))?;
    let target = fs::canonicalize(&target).map_err(|error| format!("Cannot resolve the running executable {}: {error}", target.display()))?;
    let current = fs::read(&target).map_err(|error| format!("Cannot read the current executable {}: {error}", target.display()))?;
    if sha256(&current) == sha256_digest {
        return Ok(object(vec![
            ("status", Json::Str("current".into())),
            ("path", Json::Str(target.to_string_lossy().into_owned())),
            ("sha256", Json::Str(sha256_digest)),
            ("bytes", Json::Num(bytes.len().to_string())),
            ("version", Json::Str(metadata.version)),
        ]));
    }
    let parent = target.parent().ok_or("The running executable has no parent directory.")?;
    let name = target.file_name().and_then(|value| value.to_str()).unwrap_or("rea");
    let staged = parent.join(format!(".{name}.rea-update-{}-{}.new", std::process::id(), &sha256_digest[..12]));
    let mut file = OpenOptions::new().write(true).create_new(true).open(&staged)
        .map_err(|error| format!("Cannot stage the acquired update at {}: {error}", staged.display()))?;
    let stage_result = file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|error| format!("Cannot flush staged update {}: {error}", staged.display()));
    drop(file);
    if let Err(error) = stage_result { let _ = fs::remove_file(&staged); return Err(error); }
    if let Err(error) = preserve_executable_permissions(&target, &staged) {
        let _ = fs::remove_file(&staged);
        return Err(error);
    }
    if let Err(error) = replace(&staged, &target) {
        return Err(format!("Package acquisition and verification succeeded ({} bytes, SHA-256 {sha256_digest}), but replacement of {} failed: {error}. The verified package remains staged at {}.", bytes.len(), target.display(), staged.display()));
    }
    Ok(object(vec![
        ("status", Json::Str("updated".into())),
        ("path", Json::Str(target.to_string_lossy().into_owned())),
        ("sha256", Json::Str(sha256_digest)),
        ("bytes", Json::Num(bytes.len().to_string())),
        ("version", Json::Str(metadata.version)),
    ]))
}

struct UpdateMetadata {
    version: String,
    sha256: String,
    size: u64,
    target: String,
    signature: String,
}

impl UpdateMetadata {
    fn signing_bytes(&self) -> Vec<u8> {
        format!(
            "REA-UPDATE-METADATA-V1\nversion={}\nsha256={}\nsize={}\ntarget={}\n",
            self.version, self.sha256, self.size, self.target,
        ).into_bytes()
    }
}

fn acquire_update_metadata(source: &str) -> Result<Vec<u8>, String> {
    if source.starts_with("https://") {
        return download_https_bounded(source, MAX_UPDATE_METADATA_BYTES, 10_000, 30_000);
    }
    if source.starts_with("http://") {
        return Err("The native updater refuses an unencrypted HTTP update manifest.".into());
    }
    let path = PathBuf::from(source);
    let metadata = fs::metadata(&path).map_err(|error| format!("Cannot inspect signed update manifest {}: {error}", path.display()))?;
    if !metadata.is_file() { return Err(format!("Signed update manifest is not a regular file: {}", path.display())); }
    if metadata.len() > MAX_UPDATE_METADATA_BYTES { return Err("Signed update manifest exceeds the 16 KiB safety limit.".into()); }
    fs::read(&path).map_err(|error| format!("Cannot read signed update manifest {}: {error}", path.display()))
}

fn parse_update_metadata(bytes: &[u8]) -> Result<UpdateMetadata, String> {
    if bytes.len() as u64 > MAX_UPDATE_METADATA_BYTES {
        return Err("Signed update manifest exceeds the 16 KiB safety limit.".into());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "Signed update manifest is not UTF-8.")?;
    let lines = text.lines().collect::<Vec<_>>();
    if lines.len() != 6 || lines[0] != "REA-UPDATE-METADATA-V1" {
        return Err("Signed update manifest must contain the REA-UPDATE-METADATA-V1 header and exactly five ordered fields.".into());
    }
    let version = metadata_field(lines[1], "version=")?.to_owned();
    if version.is_empty() || version.len() > 128
        || !version.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'+' | b'-' | b'_')) {
        return Err("Signed update manifest version contains invalid characters or exceeds 128 bytes.".into());
    }
    let sha256 = metadata_field(lines[2], "sha256=")?.to_ascii_lowercase();
    if sha256.len() != 64 || !sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("Signed update manifest sha256 must contain exactly 64 hexadecimal characters.".into());
    }
    let size = metadata_field(lines[3], "size=")?.parse::<u64>().map_err(|_| "Signed update manifest size must be an unsigned decimal integer.")?;
    if size == 0 || size > MAX_UPDATE_BYTES { return Err("Signed update manifest size is outside the 512 MiB update bound.".into()); }
    let target = metadata_field(lines[4], "target=")?.to_owned();
    let signature = metadata_field(lines[5], "signature=")?.to_owned();
    if signature.len() < 512 || signature.len() > 1024 || signature.len() % 2 != 0
        || !signature.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("Signed update manifest signature must be hexadecimal RSA signature material from 2048 through 4096 bits.".into());
    }
    Ok(UpdateMetadata { version, sha256, size, target, signature })
}

fn metadata_field<'a>(line: &'a str, name: &str) -> Result<&'a str, String> {
    line.strip_prefix(name).ok_or_else(|| format!("Signed update manifest omitted the ordered {name} field."))
}

fn verify_update_publisher_signature(metadata: &UpdateMetadata) -> Result<(), String> {
    let modulus_hex = UPDATE_PUBLISHER_RSA_MODULUS.ok_or(
        "This build has no publisher RSA trust pin. Rebuild it with REA_UPDATE_PUBLISHER_RSA_N set to the publisher's 2048-4096 bit RSA modulus in hexadecimal.",
    )?;
    let modulus = decode_hex(modulus_hex).map_err(|_| "The build-time publisher RSA trust pin is not valid hexadecimal.")?;
    if !(256..=512).contains(&modulus.len()) || modulus.len() % 4 != 0
        || modulus.first().is_none_or(|byte| byte & 0x80 == 0)
        || modulus.last().is_none_or(|byte| byte & 1 == 0) {
        return Err("The build-time publisher RSA trust pin must be an odd 2048-4096 bit modulus.".into());
    }
    let signature = decode_hex(&metadata.signature).map_err(|_| "Signed update manifest signature is not valid hexadecimal.")?;
    if signature.len() != modulus.len() {
        return Err("Signed update manifest signature length does not match the pinned publisher RSA key.".into());
    }
    let modulus_words = big_endian_bytes_to_words(&modulus);
    let signature_words = big_endian_bytes_to_words(&signature);
    if compare_words(&signature_words, &modulus_words) != std::cmp::Ordering::Less {
        return Err("Signed update manifest signature integer is outside the pinned RSA modulus.".into());
    }
    let mut decoded = signature_words.clone();
    for _ in 0..16 { decoded = modular_multiply(&decoded, &decoded, &modulus_words); }
    decoded = modular_multiply(&decoded, &signature_words, &modulus_words);
    let recovered = words_to_big_endian_bytes(&decoded);
    let digest_hex = sha256(&metadata.signing_bytes());
    let digest = decode_hex(&digest_hex).map_err(|_| "Internal SHA-256 formatting error while verifying update metadata.")?;
    let digest_info_prefix = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
    ];
    let padding_size = modulus.len().checked_sub(3 + digest_info_prefix.len() + digest.len())
        .ok_or("The pinned publisher RSA modulus is too short for a SHA-256 signature.")?;
    if padding_size < 8 { return Err("The pinned publisher RSA modulus is too short for a standards-compliant SHA-256 signature.".into()); }
    let mut expected = Vec::with_capacity(modulus.len());
    expected.extend_from_slice(&[0x00, 0x01]);
    expected.resize(expected.len() + padding_size, 0xff);
    expected.push(0x00);
    expected.extend_from_slice(&digest_info_prefix);
    expected.extend_from_slice(&digest);
    if recovered != expected {
        return Err("Signed update manifest publisher signature did not verify.".into());
    }
    Ok(())
}

fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    if value.len() % 2 != 0 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("hex data has invalid length or characters".into());
    }
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let high = hex_nibble(pair[0]).ok_or("hex data has an invalid high nibble")?;
        let low = hex_nibble(pair[1]).ok_or("hex data has an invalid low nibble")?;
        output.push((high << 4) | low);
    }
    Ok(output)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn big_endian_bytes_to_words(bytes: &[u8]) -> Vec<u32> {
    let mut words = vec![0u32; bytes.len() / 4];
    for (index, byte) in bytes.iter().rev().enumerate() {
        words[index / 4] |= u32::from(*byte) << ((index % 4) * 8);
    }
    words
}

fn words_to_big_endian_bytes(words: &[u32]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(words.len() * 4);
    for word in words.iter().rev() { bytes.extend_from_slice(&word.to_be_bytes()); }
    bytes
}

fn compare_words(left: &[u32], right: &[u32]) -> std::cmp::Ordering {
    for (a, b) in left.iter().rev().zip(right.iter().rev()) {
        match a.cmp(b) {
            std::cmp::Ordering::Equal => continue,
            other => return other,
        }
    }
    left.len().cmp(&right.len())
}

fn add_mod(left: &[u32], right: &[u32], modulus: &[u32]) -> Vec<u32> {
    let mut sum = vec![0u32; modulus.len() + 1];
    let mut carry = 0u64;
    for index in 0..modulus.len() {
        let value = u64::from(left[index]) + u64::from(right[index]) + carry;
        sum[index] = value as u32;
        carry = value >> 32;
    }
    sum[modulus.len()] = carry as u32;
    if sum[modulus.len()] != 0 || compare_words(&sum[..modulus.len()], modulus) != std::cmp::Ordering::Less {
        let mut borrow = 0u64;
        for index in 0..modulus.len() {
            let minuend = u64::from(sum[index]);
            let subtrahend = u64::from(modulus[index]) + borrow;
            sum[index] = minuend.wrapping_sub(subtrahend) as u32;
            borrow = u64::from(minuend < subtrahend);
        }
        sum[modulus.len()] = sum[modulus.len()].wrapping_sub(borrow as u32);
    }
    sum.truncate(modulus.len());
    sum
}

fn modular_multiply(left: &[u32], right: &[u32], modulus: &[u32]) -> Vec<u32> {
    let mut result = vec![0u32; modulus.len()];
    let mut addend = left.to_vec();
    for word in right {
        let mut bits = *word;
        for _ in 0..32 {
            if bits & 1 != 0 { result = add_mod(&result, &addend, modulus); }
            bits >>= 1;
            addend = add_mod(&addend, &addend, modulus);
        }
    }
    result
}

#[cfg(unix)]
fn preserve_executable_permissions(target: &Path, staged: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(target).map_err(|error| format!("Cannot inspect running executable permissions: {error}"))?.permissions().mode();
    fs::set_permissions(staged, fs::Permissions::from_mode(mode)).map_err(|error| format!("Cannot preserve running executable permissions on staged update {}: {error}", staged.display()))
}

#[cfg(not(unix))]
fn preserve_executable_permissions(_target: &Path, _staged: &Path) -> Result<(), String> { Ok(()) }

fn validate_binary(bytes: &[u8]) -> Result<(), String> {
    #[cfg(windows)]
    {
        if bytes.len() < 256 || &bytes[..2] != b"MZ" { return Err("The acquired package is not a PE executable.".into()); }
        let offset = u32::from_le_bytes(bytes.get(0x3c..0x40).ok_or("The PE header is truncated.")?.try_into().map_err(|_| "The PE header is truncated.")?) as usize;
        if offset.checked_add(6).is_none_or(|end| end > bytes.len()) || &bytes[offset..offset + 4] != b"PE\0\0" { return Err("The acquired package has an invalid PE header.".into()); }
        let machine = u16::from_le_bytes([bytes[offset + 4], bytes[offset + 5]]);
        let expected = if std::env::consts::ARCH == "aarch64" { 0xaa64 } else { 0x8664 };
        if machine != expected { return Err(format!("The PE package machine 0x{machine:04x} does not match this {} host.", std::env::consts::ARCH)); }
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        if bytes.len() < 20 || &bytes[..4] != b"\x7fELF" { return Err("The acquired package is not an ELF executable.".into()); }
        let machine = u16::from_le_bytes([bytes[18], bytes[19]]);
        let expected = match std::env::consts::ARCH { "x86_64" => 62, "aarch64" => 183, "x86" => 3, _ => 0 };
        if expected != 0 && machine != expected { return Err(format!("The ELF package machine {machine} does not match this {} host.", std::env::consts::ARCH)); }
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    {
        if bytes.len() < 16 { return Err("The acquired package is too short to be a Mach-O executable.".into()); }
        let magic = u32::from_be_bytes(bytes[..4].try_into().map_err(|_| "The Mach-O header is truncated.")?);
        if !matches!(magic, 0xfeedface | 0xfeedfacf | 0xcafebabe | 0xcafebabf) { return Err("The acquired package is not a Mach-O executable.".into()); }
        return Ok(());
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = bytes;
        Err("Native package validation is not implemented for this operating system.".into())
    }
}

fn replace(staged: &Path, target: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn MoveFileExW(existing: *const u16, replacement: *const u16, flags: u32) -> i32;
        }
        let parent = target.parent().ok_or("The running executable has no parent directory.")?;
        let name = target.file_name().and_then(|value| value.to_str()).unwrap_or("rea.exe");
        let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default().as_nanos();
        let aside = parent.join(format!(".{name}.rea-running-{}-{nonce}.old", std::process::id()));
        let wide = |path: &Path| path.as_os_str().encode_wide().chain(Some(0)).collect::<Vec<_>>();
        let target_w = wide(target);
        let aside_w = wide(&aside);
        let staged_w = wide(staged);
        if unsafe { MoveFileExW(target_w.as_ptr(), aside_w.as_ptr(), 0x8) } == 0 {
            return Err(format!("Cannot move the running image aside: {}", std::io::Error::last_os_error()));
        }
        if unsafe { MoveFileExW(staged_w.as_ptr(), target_w.as_ptr(), 0x8) } == 0 {
            let publish_error = std::io::Error::last_os_error();
            let restored = unsafe { MoveFileExW(aside_w.as_ptr(), target_w.as_ptr(), 0x8) } != 0;
            return if restored {
                Err(format!("Cannot publish the verified update after moving the running image aside: {publish_error}. The previous image was restored."))
            } else {
                Err(format!("Cannot publish the verified update after moving the running image to {}: {publish_error}. Restoring the previous image also failed: {}.", aside.display(), std::io::Error::last_os_error()))
            };
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        fs::rename(staged, target).map_err(|error| error.to_string())
    }
}

#[cfg(windows)]
fn download_https(url: &str) -> Result<Vec<u8>, String> {
    use std::ffi::c_void;
    type Handle = *mut c_void;
    #[link(name = "winhttp")]
    unsafe extern "system" {
        fn WinHttpOpen(agent: *const u16, access: u32, proxy: *const u16, bypass: *const u16, flags: u32) -> Handle;
        fn WinHttpConnect(session: Handle, server: *const u16, port: u16, reserved: u32) -> Handle;
        fn WinHttpOpenRequest(connection: Handle, verb: *const u16, path: *const u16, version: *const u16, referer: *const u16, accept: *const *const u16, flags: u32) -> Handle;
        fn WinHttpSendRequest(request: Handle, headers: *const u16, header_len: u32, optional: *mut c_void, optional_len: u32, total_len: u32, context: usize) -> i32;
        fn WinHttpReceiveResponse(request: Handle, reserved: *mut c_void) -> i32;
        fn WinHttpQueryHeaders(request: Handle, level: u32, name: *const u16, buffer: *mut c_void, size: *mut u32, index: *mut u32) -> i32;
        fn WinHttpQueryDataAvailable(request: Handle, available: *mut u32) -> i32;
        fn WinHttpReadData(request: Handle, buffer: *mut c_void, size: u32, read: *mut u32) -> i32;
        fn WinHttpCloseHandle(handle: Handle) -> i32;
    }
    if !url.starts_with("https://") { return Err("The native downloader accepts HTTPS sources only.".into()); }
    let remainder = &url[8..];
    let split = remainder.find('/').unwrap_or(remainder.len());
    let authority = &remainder[..split];
    let request_path = if split == remainder.len() { "/" } else { &remainder[split..] };
    if authority.is_empty() || authority.contains('@') || authority.contains('#') { return Err("REA_UPDATE_URL must be an HTTPS URL without credentials or fragments.".into()); }
    let (host, port) = if let Some((host, port)) = authority.rsplit_once(':') {
        if host.contains(']') { (authority, 443) } else { (host, port.parse::<u16>().map_err(|_| "REA_UPDATE_URL contains an invalid port.")?) }
    } else { (authority, 443) };
    let wide = |value: &str| value.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    let agent = wide("subject-inspect native updater");
    let host_w = wide(host);
    let path_w = wide(request_path);
    let get = wide("GET");
    let null_wide: *const u16 = std::ptr::null();
    let null_accept: *const *const u16 = std::ptr::null();
    let mut handles = Vec::<Handle>::new();
    let result = unsafe {
        let session = WinHttpOpen(agent.as_ptr(), 4, null_wide, null_wide, 0);
        if session.is_null() { return Err(format!("WinHttpOpen failed: {}", std::io::Error::last_os_error())); }
        handles.push(session);
        let connection = WinHttpConnect(session, host_w.as_ptr(), port, 0);
        if connection.is_null() { Err(format!("Cannot connect to update host {host}: {}", std::io::Error::last_os_error())) }
        else {
            handles.push(connection);
            let request = WinHttpOpenRequest(connection, get.as_ptr(), path_w.as_ptr(), null_wide, null_wide, null_accept, 0x00800000);
            if request.is_null() { Err(format!("Cannot create HTTPS update request: {}", std::io::Error::last_os_error())) }
            else {
                handles.push(request);
                if WinHttpSendRequest(request, null_wide, 0, std::ptr::null_mut(), 0, 0, 0) == 0 || WinHttpReceiveResponse(request, std::ptr::null_mut()) == 0 {
                    Err(format!("HTTPS update request failed: {}", std::io::Error::last_os_error()))
                } else {
                    let mut status = 0u32;
                    let mut status_size = std::mem::size_of::<u32>() as u32;
                    let status_ok = WinHttpQueryHeaders(request, 19 | 0x20000000, null_wide, (&mut status as *mut u32).cast(), &mut status_size, std::ptr::null_mut()) != 0;
                    if !status_ok || status != 200 { Err(format!("Update server returned HTTP status {}.", if status_ok { status } else { 0 })) }
                    else {
                        let mut bytes = Vec::new();
                        loop {
                            let mut available = 0u32;
                            if WinHttpQueryDataAvailable(request, &mut available) == 0 { break; }
                            if available == 0 { break; }
                            if bytes.len() as u64 + available as u64 > MAX_UPDATE_BYTES { return Err("Downloaded update exceeds the 512 MiB safety limit.".into()); }
                            let start = bytes.len();
                            bytes.resize(start + available as usize, 0);
                            let mut read = 0u32;
                            if WinHttpReadData(request, bytes[start..].as_mut_ptr().cast(), available, &mut read) == 0 { return Err(format!("Cannot read downloaded update: {}", std::io::Error::last_os_error())); }
                            bytes.truncate(start + read as usize);
                            if read == 0 { break; }
                        }
                        Ok(bytes)
                    }
                }
            }
        }
    };
    for handle in handles.into_iter().rev() { unsafe { WinHttpCloseHandle(handle); } }
    result
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn download_https(url: &str) -> Result<Vec<u8>, String> {
    download_https_bounded(url, MAX_UPDATE_BYTES, 15_000, 300_000)
}

pub(super) fn download_https_bounded(url: &str, max_bytes: u64, connect_timeout_ms: u64, total_timeout_ms: u64) -> Result<Vec<u8>, String> {
    if max_bytes == 0 || connect_timeout_ms == 0 || total_timeout_ms == 0 {
        return Err("Native HTTPS transfer limits must be positive.".into());
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    { return download_https_native(url, max_bytes, connect_timeout_ms, total_timeout_ms); }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    { let _ = (url, max_bytes, connect_timeout_ms, total_timeout_ms); Err("Native bounded HTTPS acquisition is available only on macOS and Linux.".into()) }
}

/// The agent name the updater sends with its requests.
#[cfg(any(target_os = "linux", target_os = "macos"))]
const UPDATE_AGENT: &str = "rea native updater";

/// Acquire a URL over the product's own TLS client.
///
/// The connection timeout bounds the TCP connection and the total timeout
/// bounds the whole transfer. The body is never read past `max_bytes`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn download_https_native(url: &str, max_bytes: u64, connect_timeout_ms: u64, total_timeout_ms: u64) -> Result<Vec<u8>, String> {
    if !url.starts_with("https://") || url.contains('\0') {
        return Err("The native updater accepts HTTPS sources only.".into());
    }
    let deadline = std::time::Instant::now()
        .checked_add(std::time::Duration::from_millis(total_timeout_ms))
        .ok_or_else(|| "The update transfer budget is too large.".to_owned())?;
    let response = crate::tls_client::fetch_https(
        url,
        max_bytes,
        UPDATE_AGENT,
        Some(std::time::Duration::from_millis(connect_timeout_ms)),
        Some(deadline),
    )
    .map_err(|error| format!("HTTPS update request failed: {error}"))?;
    if response.status != 200 {
        return Err(format!("Update server returned HTTP status {}.", response.status));
    }
    Ok(response.body)
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn download_https(_url: &str) -> Result<Vec<u8>, String> {
    Err("Native HTTPS acquisition is not supported on this operating system.".into())
}

fn sha256(bytes: &[u8]) -> String {
    let mut digest = super::digest::Digest::new();
    let _ = digest.update(bytes);
    digest.finish()
}

fn object(fields: Vec<(&str, Json)>) -> Json {
    let mut object = JsonObject::new();
    for (key, value) in fields { object.insert(key.into(), value); }
    Json::Obj(object)
}
