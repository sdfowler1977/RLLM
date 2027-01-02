//! Multi-platform release completeness, Android signature-block, and SHA-256 verifier.
//! Refuses any release staging directory missing Windows, Linux (x86_64 & aarch64),
//! or a signed Android Lab APK so a release can never publish partial or unsigned artifacts.

use std::{
    collections::BTreeMap,
    env,
    fs,
    io::Read,
    path::{Path, PathBuf},
    process,
};

const REQUIRED_WINDOWS_ASSETS: &[&str] = &[
    "RLLM-Setup.exe",
    "RLLM-Setup-x64.exe",
    "RLLM-Windows-x64.zip",
    "RLLM-Desktop-arm64.exe",
    "RLLM-Desktop-x64.exe",
    "RLLM.cer",
];

const REQUIRED_LINUX_ASSETS: &[&str] = &[
    "RLLM-Desktop-linux-x86_64",
    "RLLM-Desktop-linux-aarch64",
    "RLLM-Launcher-linux-x86_64",
    "RLLM-Launcher-linux-aarch64",
];

const APK_SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";

const SHA_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256 {
    state: [u32; 8],
    pending: [u8; 64],
    pending_len: usize,
    total_len: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            pending: [0; 64],
            pending_len: 0,
            total_len: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut v = *state;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ ((!v[4]) & v[6]);
            let t1 = v[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA_K[i])
                .wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v[7] = v[6];
            v[6] = v[5];
            v[5] = v[4];
            v[4] = v[3].wrapping_add(t1);
            v[3] = v[2];
            v[2] = v[1];
            v[1] = v[0];
            v[0] = t1.wrapping_add(t2);
        }
        for i in 0..8 {
            state[i] = state[i].wrapping_add(v[i]);
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.pending_len > 0 {
            let take = (64 - self.pending_len).min(data.len());
            self.pending[self.pending_len..self.pending_len + take].copy_from_slice(&data[..take]);
            self.pending_len += take;
            data = &data[take..];
            if self.pending_len == 64 {
                let block = self.pending;
                Self::compress(&mut self.state, &block);
                self.pending_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            Self::compress(&mut self.state, &block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.pending[..data.len()].copy_from_slice(data);
            self.pending_len = data.len();
        }
    }

    fn finish(mut self) -> String {
        let bit_len = self.total_len.wrapping_mul(8);
        self.pending[self.pending_len] = 0x80;
        self.pending_len += 1;
        if self.pending_len > 56 {
            for b in &mut self.pending[self.pending_len..64] {
                *b = 0;
            }
            let block = self.pending;
            Self::compress(&mut self.state, &block);
            self.pending_len = 0;
        }
        for b in &mut self.pending[self.pending_len..56] {
            *b = 0;
        }
        self.pending[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.pending;
        Self::compress(&mut self.state, &block);
        let mut hex = String::with_capacity(64);
        for word in self.state {
            hex.push_str(&format!("{word:08x}"));
        }
        hex
    }
}

fn sha256_file(path: &Path) -> Result<(String, u64), String> {
    let mut file = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|e| format!("{}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hasher.finish(), total))
}

fn valid_release_tag(tag: &str) -> bool {
    let Some(stamp) = tag.strip_prefix("RLLM__") else {
        return false;
    };
    let pattern = b"0000-00-00__00-00-00Z";
    stamp.len() == pattern.len()
        && stamp.bytes().zip(pattern).all(|(a, &b)| {
            if b == b'0' {
                a.is_ascii_digit()
            } else {
                a == b
            }
        })
}

fn is_signed_android_lab_apk_name(name: &str) -> Option<&str> {
    let digits = name
        .strip_prefix("RLLM-Lab-")
        .and_then(|s| s.strip_suffix(".apk"))?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(digits)
}

fn has_apk_signature_block(path: &Path) -> Result<bool, String> {
    let mut file = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut header = [0u8; 4];
    let read = file.read(&mut header).map_err(|e| format!("{}: {e}", path.display()))?;
    if read < 4 || &header != b"PK\x03\x04" {
        return Err(format!("{}: not a valid ZIP/APK file", path.display()));
    }
    // Stream through the file with 15-byte overlap to find the APK Signature Scheme v2/v3
    // signing block magic ("APK Sig Block 42") without buffering the entire APK in memory.
    let mut tail = Vec::new();
    let mut chunk = [0u8; 65536];
    loop {
        let n = file.read(&mut chunk).map_err(|e| format!("{}: {e}", path.display()))?;
        if n == 0 {
            return Ok(false);
        }
        let mut window = Vec::with_capacity(tail.len() + n);
        window.extend_from_slice(&tail);
        window.extend_from_slice(&chunk[..n]);
        if window
            .windows(APK_SIG_BLOCK_MAGIC.len())
            .any(|w| w == APK_SIG_BLOCK_MAGIC)
        {
            return Ok(true);
        }
        let keep = (APK_SIG_BLOCK_MAGIC.len() - 1).min(window.len());
        tail.clear();
        tail.extend_from_slice(&window[window.len() - keep..]);
    }
}

fn verify_sidecar_sha256(asset_path: &Path, expected_hex: &str) -> Result<(), String> {
    let sidecar = PathBuf::from(format!("{}.sha256", asset_path.display()));
    if !sidecar.is_file() {
        return Ok(());
    }
    let content = fs::read_to_string(&sidecar)
        .map_err(|e| format!("Could not read {}: {e}", sidecar.display()))?;
    let recorded = content
        .split_whitespace()
        .next()
        .ok_or_else(|| format!("Empty checksum sidecar {}", sidecar.display()))?;
    if !recorded.eq_ignore_ascii_case(expected_hex) {
        return Err(format!(
            "SHA-256 mismatch in {}: recorded {recorded}, actual {expected_hex}",
            sidecar.display()
        ));
    }
    Ok(())
}

fn verify_release(
    dir: &Path,
    tag: &str,
    expected_android_version: Option<&str>,
    write_checksums: Option<&Path>,
) -> Result<BTreeMap<String, (String, u64)>, String> {
    if !valid_release_tag(tag) {
        return Err(format!(
            "Invalid release tag {tag:?}: expected RLLM__YYYY-MM-DD__HH-MM-SSZ"
        ));
    }
    if !dir.is_dir() {
        return Err(format!("Release staging directory does not exist: {}", dir.display()));
    }

    let mut entries = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        if entry.file_type().map_err(|e| e.to_string())?.is_file() {
            if let Some(name) = entry.file_name().to_str() {
                entries.push(name.to_owned());
            }
        }
    }
    entries.sort();

    let mut errors = Vec::new();

    // Reject any unsigned Android APK anywhere in the release directory.
    for name in &entries {
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".apk") && lower.contains("unsigned") {
            errors.push(format!(
                "Unsigned Android APK present ({name}); release builds require signed APKs from CI secrets"
            ));
        }
    }

    let mut verified_files = Vec::new();
    for required in REQUIRED_WINDOWS_ASSETS {
        let path = dir.join(required);
        if !path.is_file() {
            errors.push(format!("Missing required Windows release asset: {required}"));
        } else {
            verified_files.push((*required).to_owned());
        }
    }
    for required in REQUIRED_LINUX_ASSETS {
        let path = dir.join(required);
        if !path.is_file() {
            errors.push(format!("Missing required Linux release asset: {required}"));
        } else {
            verified_files.push((*required).to_owned());
        }
    }

    let android_apks: Vec<(String, String)> = entries
        .iter()
        .filter_map(|name| {
            is_signed_android_lab_apk_name(name).map(|ver| (name.clone(), ver.to_owned()))
        })
        .collect();

    match expected_android_version {
        Some(want) => {
            let expected_name = format!("RLLM-Lab-{want}.apk");
            if !dir.join(&expected_name).is_file() {
                errors.push(format!(
                    "Missing required signed Android Lab APK: {expected_name}"
                ));
            } else {
                verified_files.push(expected_name);
            }
        }
        None => {
            if android_apks.is_empty() {
                errors.push(
                    "Missing required signed Android Lab APK (expected RLLM-Lab-<versionCode>.apk)"
                        .to_owned(),
                );
            } else {
                for (name, _) in &android_apks {
                    verified_files.push(name.clone());
                }
            }
        }
    }

    if !errors.is_empty() {
        return Err(format!(
            "Refusing to publish incomplete or unsigned release {tag}:\n- {}",
            errors.join("\n- ")
        ));
    }

    let mut digests = BTreeMap::new();
    for name in verified_files {
        let path = dir.join(&name);
        let (digest, bytes) = sha256_file(&path)?;
        if bytes == 0 {
            return Err(format!("Refusing empty release asset: {name}"));
        }
        if name.ends_with(".apk") && !has_apk_signature_block(&path)? {
            return Err(format!(
                "Refusing Android APK without v2/v3 APK Signature Block: {name}"
            ));
        }
        verify_sidecar_sha256(&path, &digest)?;
        digests.insert(name, (digest, bytes));
    }

    // If SHA256SUMS.txt already exists and we are not regenerating it, verify every required entry matches.
    let existing_sums = dir.join("SHA256SUMS.txt");
    if write_checksums.is_none() && existing_sums.is_file() {
        let text = fs::read_to_string(&existing_sums)
            .map_err(|e| format!("Could not read {}: {e}", existing_sums.display()))?;
        let mut recorded = BTreeMap::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let mut parts = line.split_whitespace();
            let Some(hex) = parts.next() else { continue };
            let Some(file) = parts.next() else { continue };
            let clean = file.trim_start_matches('*');
            recorded.insert(clean.to_owned(), hex.to_ascii_lowercase());
        }
        for (name, (actual, _)) in &digests {
            match recorded.get(name) {
                Some(hex) if hex == actual => {}
                Some(hex) => {
                    return Err(format!(
                        "SHA256SUMS.txt mismatch for {name}: recorded {hex}, actual {actual}"
                    ));
                }
                None => {
                    return Err(format!("SHA256SUMS.txt is missing required asset {name}"));
                }
            }
        }
    }

    if let Some(dest) = write_checksums {
        let mut out = String::new();
        for (name, (digest, _)) in &digests {
            out.push_str(&format!("{digest}  {name}\n"));
        }
        fs::write(dest, out).map_err(|e| format!("Could not write {}: {e}", dest.display()))?;
    }

    Ok(digests)
}

fn main() {
    let mut args = env::args().skip(1);
    let mut dir: Option<PathBuf> = None;
    let mut tag: Option<String> = None;
    let mut android_version: Option<String> = None;
    let mut write_checksums: Option<PathBuf> = None;

    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--dir" => dir = args.next().map(PathBuf::from),
            "--tag" => tag = args.next(),
            "--android-version" => android_version = args.next(),
            "--write-checksums" => write_checksums = args.next().map(PathBuf::from),
            other => {
                eprintln!("Unknown argument: {other}");
                process::exit(2);
            }
        }
    }

    let (Some(dir), Some(tag)) = (dir, tag) else {
        eprintln!("Usage: release_verify --dir <DIR> --tag <RLLM__YYYY-MM-DD__HH-MM-SSZ> [--android-version <CODE>] [--write-checksums <FILE>]");
        process::exit(2);
    };

    match verify_release(
        &dir,
        &tag,
        android_version.as_deref(),
        write_checksums.as_deref(),
    ) {
        Ok(digests) => {
            println!(
                "Release {tag} verified: {} required assets across Windows, Linux (x86_64/aarch64), and signed Android Lab APK.",
                digests.len()
            );
            for (name, (digest, bytes)) in digests {
                println!("  {digest}  {bytes:>12}  {name}");
            }
        }
        Err(error) => {
            eprintln!("{error}");
            process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_stage(label: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!(
            "rllm-release-verify-{label}-{}-{}",
            process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_windows_assets(dir: &Path) {
        for name in REQUIRED_WINDOWS_ASSETS {
            fs::write(dir.join(name), format!("windows-fixture-{name}")).unwrap();
        }
    }

    fn write_linux_assets(dir: &Path) {
        for name in REQUIRED_LINUX_ASSETS {
            fs::write(dir.join(name), format!("linux-fixture-{name}")).unwrap();
        }
    }

    fn write_signed_apk(dir: &Path, name: &str) {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"PK\x03\x04");
        bytes.extend_from_slice(b"fixture-apk-entries");
        bytes.extend_from_slice(APK_SIG_BLOCK_MAGIC);
        bytes.extend_from_slice(b"PK\x05\x06");
        fs::write(dir.join(name), bytes).unwrap();
    }

    #[test]
    fn refuses_windows_only_release() {
        let dir = temp_stage("win-only");
        write_windows_assets(&dir);
        let err = verify_release(&dir, "RLLM__2027-01-02__07-58-16Z", None, None).unwrap_err();
        assert!(err.contains("RLLM-Desktop-linux-x86_64"), "{err}");
        assert!(err.contains("RLLM-Desktop-linux-aarch64"), "{err}");
        assert!(err.contains("Android Lab APK"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn refuses_missing_linux_arm64_or_android() {
        let dir = temp_stage("missing-arm64");
        write_windows_assets(&dir);
        fs::write(dir.join("RLLM-Desktop-linux-x86_64"), b"elf-x64").unwrap();
        fs::write(dir.join("RLLM-Launcher-linux-x86_64"), b"elf-x64").unwrap();
        fs::write(dir.join("RLLM-Launcher-linux-aarch64"), b"elf-arm64").unwrap();
        write_signed_apk(&dir, "RLLM-Lab-2027010202.apk");
        let err = verify_release(&dir, "RLLM__2027-01-02__07-58-16Z", None, None).unwrap_err();
        assert!(err.contains("RLLM-Desktop-linux-aarch64"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn refuses_unsigned_android_apk_by_name_and_by_missing_signature_block() {
        let dir = temp_stage("unsigned-name");
        write_windows_assets(&dir);
        write_linux_assets(&dir);
        fs::write(dir.join("RLLM-unsigned.apk"), b"PK\x03\x04unsigned").unwrap();
        let err = verify_release(&dir, "RLLM__2027-01-02__07-58-16Z", None, None).unwrap_err();
        assert!(err.contains("Unsigned Android APK"), "{err}");
        let _ = fs::remove_dir_all(&dir);

        let dir2 = temp_stage("unsigned-renamed");
        write_windows_assets(&dir2);
        write_linux_assets(&dir2);
        fs::write(dir2.join("RLLM-Lab-2027010202.apk"), b"PK\x03\x04no-sig-block").unwrap();
        let err2 = verify_release(&dir2, "RLLM__2027-01-02__07-58-16Z", Some("2027010202"), None).unwrap_err();
        assert!(err2.contains("without v2/v3 APK Signature Block"), "{err2}");
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn refuses_invalid_tag_and_checksum_mismatch() {
        let dir = temp_stage("bad-tag-and-hash");
        write_windows_assets(&dir);
        write_linux_assets(&dir);
        write_signed_apk(&dir, "RLLM-Lab-2027010202.apk");
        assert!(verify_release(&dir, "v1.0.0", None, None).is_err());

        fs::write(
            dir.join("RLLM-Setup.exe.sha256"),
            "0000000000000000000000000000000000000000000000000000000000000000  RLLM-Setup.exe\n",
        )
        .unwrap();
        let err = verify_release(&dir, "RLLM__2027-01-02__07-58-16Z", Some("2027010202"), None).unwrap_err();
        assert!(err.contains("SHA-256 mismatch"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn accepts_complete_multiplatform_release_and_writes_verifiable_checksums() {
        let dir = temp_stage("complete");
        write_windows_assets(&dir);
        write_linux_assets(&dir);
        write_signed_apk(&dir, "RLLM-Lab-2027010202.apk");
        let sums = dir.join("SHA256SUMS.txt");
        let digests = verify_release(
            &dir,
            "RLLM__2027-01-02__07-58-16Z",
            Some("2027010202"),
            Some(&sums),
        )
        .unwrap();
        assert_eq!(
            digests.len(),
            REQUIRED_WINDOWS_ASSETS.len() + REQUIRED_LINUX_ASSETS.len() + 1
        );
        assert!(sums.is_file());
        // Re-verify reading the generated SHA256SUMS.txt back.
        verify_release(&dir, "RLLM__2027-01-02__07-58-16Z", Some("2027010202"), None).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
