//! Source-tree ingestion: recursive walk, language routing, declared caps,
//! and the tree digest. Every skip is recorded with a reason; nothing is
//! dropped silently.
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub const DEFAULT_MAX_FILES: u64 = 50_000;
pub const DEFAULT_MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_FILES_CEILING: u64 = 200_000;
pub const MAX_FILE_BYTES_CEILING: u64 = 64 * 1024 * 1024;

/// Directory names never descended into.
const SKIP_DIRECTORIES: &[&str] = &[
    "target", "build", "dist", "node_modules", "__pycache__", ".gradle", ".idea", ".vscode", "out",
];

pub struct Ingested {
    /// (relative path, language, bytes) in sorted-path order.
    pub files: Vec<(String, String, Vec<u8>)>,
    pub skipped: Vec<(String, String)>,
    pub root_digest: String,
    pub truncated: bool,
}

pub fn language_for(path: &str) -> Option<&'static str> {
    let extension = path.rsplit_once('.').map(|(_, extension)| extension)?;
    Some(match extension {
        "rs" => "rust",
        "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hxx" | "c++" | "h++" => "c-family",
        "java" | "kt" | "kts" => "jvm-source",
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" => "javascript-family",
        "py" => "python",
        "go" => "go",
        "rb" => "ruby",
        "php" => "php",
        "cs" => "c-sharp",
        "swift" => "swift",
        "m" | "mm" => "objective-c",
        _ => return None,
    })
}

pub fn ingest(root: &Path, max_files: u64, max_file_bytes: u64) -> Result<Ingested, String> {
    let meta = std::fs::metadata(root).map_err(|error| format!("root {root:?} cannot be read: {error}"))?;
    if !meta.is_dir() {
        return Err(format!("root {root:?} is not a directory"));
    }
    let mut files: Vec<(String, String, Vec<u8>)> = Vec::new();
    let mut skipped: Vec<(String, String)> = Vec::new();
    let mut truncated = false;
    let skip_names = skip_directory_names();
    let mut queue: Vec<PathBuf> = vec![root.to_path_buf()];
    // Deterministic order: each directory's entries are visited sorted, and
    // the walk is depth-first over a stack rebuilt sorted at every step.
    while let Some(directory) = queue.pop() {
        let entries = match std::fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) => {
                skipped.push((directory.to_string_lossy().into_owned(), format!("directory-read-failed: {error}")));
                continue;
            }
        };
        let mut listed: Vec<std::fs::DirEntry> = Vec::new();
        for entry in entries {
            match entry {
                Ok(entry) => listed.push(entry),
                Err(error) => skipped.push((
                    directory.to_string_lossy().into_owned(),
                    format!("entry-read-failed: {error}"),
                )),
            }
        }
        listed.sort_by_key(|entry| entry.file_name());
        for entry in listed {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let relative = relative_path(root, &path);
            let entry_type = match entry.file_type() {
                Ok(value) => value,
                Err(error) => {
                    skipped.push((relative, format!("entry-type-failed: {error}")));
                    continue;
                }
            };
            if entry_type.is_symlink() {
                skipped.push((relative, "symlink-not-followed".into()));
                continue;
            }
            if entry_type.is_dir() {
                if name.starts_with('.') || skip_names.iter().any(|item| item == &name) {
                    skipped.push((relative, "directory-skipped".into()));
                    continue;
                }
                queue.push(path);
                continue;
            }
            if !entry_type.is_file() {
                skipped.push((relative, "not-a-regular-file".into()));
                continue;
            }
            if name.starts_with('.') {
                skipped.push((relative, "hidden-file".into()));
                continue;
            }
            let Some(language) = language_for(&name) else {
                skipped.push((relative, "extension-not-supported".into()));
                continue;
            };
            let size = match std::fs::metadata(&path) {
                Ok(meta) => meta.len(),
                Err(error) => {
                    skipped.push((relative, format!("stat-failed: {error}")));
                    continue;
                }
            };
            if size > max_file_bytes {
                skipped.push((relative, format!("larger-than-max-file-bytes:{size}")));
                continue;
            }
            if files.len() as u64 >= max_files {
                truncated = true;
                skipped.push((relative, "file-budget-exhausted".into()));
                continue;
            }
            let bytes = match std::fs::read(&path) {
                Ok(bytes) => bytes,
                Err(error) => {
                    skipped.push((relative, format!("read-failed: {error}")));
                    continue;
                }
            };
            match String::from_utf8(bytes.clone()) {
                Ok(_) => files.push((relative, language.to_owned(), bytes)),
                Err(_) => skipped.push((relative, "not-utf8".into())),
            }
        }
        // Children of this directory must be visited before the next sibling
        // directory so the walk stays deterministic; sorting the queue keeps
        // pop() order stable without recursion depth concerns.
        queue.sort_by_key(|path| path_components(&path.to_string_lossy()));
    }
    files.sort_by(|left, right| left.0.cmp(&right.0));
    skipped.sort_by(|left, right| left.0.cmp(&right.0));
    let root_digest = tree_digest(&files);
    Ok(Ingested { files, skipped, root_digest, truncated })
}

fn path_components(text: &str) -> Vec<String> {
    text.split('/').map(str::to_owned).collect()
}

fn relative_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned()
}

/// The tree fingerprint: sha256 over sorted "relpath:filesha256\n" records.
pub fn tree_digest(files: &[(String, String, Vec<u8>)]) -> String {
    let mut material = String::new();
    for (path, _, bytes) in files {
        material.push_str(path);
        material.push(':');
        material.push_str(&sha256_hex(bytes));
        material.push('\n');
    }
    sha256_hex(material.as_bytes())
}

pub fn sha256_hex(input: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
        0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
        0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
        0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
        0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa,
        0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut state = [
        0x6a09e667u32, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut data = input.to_vec();
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_be_bytes());
    for block in data.chunks_exact(64) {
        let mut words = [0u32; 64];
        for (index, word) in words[..16].iter_mut().enumerate() {
            *word = u32::from_be_bytes(block[index * 4..index * 4 + 4].try_into().unwrap());
        }
        for index in 16..64 {
            let x = words[index - 15];
            let y = words[index - 2];
            let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
            let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
            words[index] = words[index - 16]
                .wrapping_add(s0)
                .wrapping_add(words[index - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for index in 0..64 {
            let upper_e = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choice = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(upper_e)
                .wrapping_add(choice)
                .wrapping_add(K[index])
                .wrapping_add(words[index]);
            let upper_a = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let t2 = upper_a.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(value);
        }
    }
    state.iter().map(|value| format!("{value:08x}")).collect()
}

/// Directories a walk may prune, exported for the schema report.
pub fn skip_directory_names() -> Vec<String> {
    SKIP_DIRECTORIES.iter().map(|name| (*name).to_string()).collect()
}

/// Sorted set of language names this build routes, for the schema report.
pub fn supported_languages() -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for extension in [
        "rs", "c", "h", "cc", "cpp", "cxx", "hpp", "hxx", "c++", "h++", "java", "kt", "kts", "js",
        "jsx", "mjs", "cjs", "ts", "tsx", "py", "go", "rb", "php", "cs", "swift", "m", "mm",
    ] {
        if let Some(language) = language_for(&format!("x.{extension}")) {
            out.insert(language.to_owned());
        }
    }
    out
}