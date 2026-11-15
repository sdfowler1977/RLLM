mod twin;

use std::path::{Path, PathBuf};
use std::process::Command;

use twin::{obj, s, Value};

const SCOPE: &str = "Measured release numbering: the compiled android:versionCode of every retained signed and unsigned APK in this tree, the distributed baseline the publication record carries, the release route's own refusal of a code at or below that floor, and the documented release command that takes the number from the recorded baseline rather than the wall clock. The group reads the tree, the record, the route and the documentation; it writes no record, signs no APK and claims no device install.";

const ANDROID_RES_NAMESPACE: &str = "http://schemas.android.com/apk/res/android";
const RES_XML_TYPE: u16 = 0x0003;
const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const RES_STRING_POOL_UTF8_FLAG: u32 = 1 << 8;
const ATTRIBUTE_TYPE_INT_DEC: u8 = 0x10;
const ATTRIBUTE_TYPE_INT_HEX: u8 = 0x11;
const NO_ENTRY: u32 = 0xFFFF_FFFF;

fn u16_le(bytes: &[u8], at: usize) -> Option<u16> {
    let slice = bytes.get(at..at + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn u32_le(bytes: &[u8], at: usize) -> Option<u32> {
    let slice = bytes.get(at..at + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_length_u8(bytes: &[u8], at: usize) -> Option<(u32, usize)> {
    let first = *bytes.get(at)?;
    if first & 0x80 == 0 {
        return Some((first as u32, at + 1));
    }
    let second = *bytes.get(at + 1)?;
    Some(((((first & 0x7f) as u32) << 8) | second as u32, at + 2))
}

fn read_length_u16(bytes: &[u8], at: usize) -> Option<(u32, usize)> {
    let first = u16_le(bytes, at)?;
    if first & 0x8000 == 0 {
        return Some((first as u32, at + 2));
    }
    let second = u16_le(bytes, at + 2)?;
    Some(((((first & 0x7fff) as u32) << 16) | second as u32, at + 4))
}

struct AxmlPool {
    strings_start: usize,
    offsets: Vec<u32>,
    utf8: bool,
}

impl AxmlPool {
    fn parse(bytes: &[u8], chunk: usize, header: usize) -> Option<AxmlPool> {
        let count = u32_le(bytes, chunk + 8)? as usize;
        let flags = u32_le(bytes, chunk + 16)?;
        let strings_start = u32_le(bytes, chunk + 20)? as usize;
        let mut offsets = Vec::with_capacity(count);
        for index in 0..count {
            offsets.push(u32_le(bytes, chunk + header + index * 4)?);
        }
        Some(AxmlPool {
            strings_start: chunk + strings_start,
            offsets,
            utf8: flags & RES_STRING_POOL_UTF8_FLAG != 0,
        })
    }

    fn string(&self, bytes: &[u8], index: u32) -> Option<String> {
        if index == NO_ENTRY {
            return None;
        }
        let offset = *self.offsets.get(index as usize)? as usize;
        let at = self.strings_start + offset;
        if self.utf8 {
            let (_, cursor) = read_length_u8(bytes, at)?;
            let (length, cursor) = read_length_u8(bytes, cursor)?;
            let slice = bytes.get(cursor..cursor + length as usize)?;
            Some(String::from_utf8_lossy(slice).to_string())
        } else {
            let (length, mut cursor) = read_length_u16(bytes, at)?;
            let mut units = Vec::with_capacity(length as usize);
            for _ in 0..length {
                units.push(u16_le(bytes, cursor)?);
                cursor += 2;
            }
            Some(String::from_utf16_lossy(&units))
        }
    }
}

// The android:versionCode of a compiled binary manifest, read from the
// attribute table of the manifest element. None means the manifest carries no
// integer version code, which is the case for a resource-only package.
fn axml_version_code(bytes: &[u8]) -> Option<u64> {
    if u16_le(bytes, 0)? != RES_XML_TYPE {
        return None;
    }
    let header = u16_le(bytes, 2)? as usize;
    let declared = u32_le(bytes, 4)? as usize;
    let end = if declared == 0 { bytes.len() } else { declared.min(bytes.len()) };
    let mut cursor = header;
    let mut pool: Option<AxmlPool> = None;
    while cursor + 8 <= end {
        let chunk_type = u16_le(bytes, cursor)?;
        let chunk_header = u16_le(bytes, cursor + 2)? as usize;
        let chunk_size = u32_le(bytes, cursor + 4)? as usize;
        if chunk_size < 8 {
            return None;
        }
        let chunk_end = cursor + chunk_size;
        if chunk_end > end {
            return None;
        }
        match chunk_type {
            RES_STRING_POOL_TYPE => pool = AxmlPool::parse(bytes, cursor, chunk_header),
            RES_XML_START_ELEMENT_TYPE => {
                let pool = pool.as_ref()?;
                let attributes = cursor + 16;
                let attribute_start = u16_le(bytes, attributes + 8)? as usize;
                let attribute_size = u16_le(bytes, attributes + 10)? as usize;
                let attribute_count = u16_le(bytes, attributes + 12)? as usize;
                if attribute_size < 20 {
                    return None;
                }
                for index in 0..attribute_count {
                    let at = attributes + attribute_start + index * attribute_size;
                    let namespace = u32_le(bytes, at)?;
                    let name = u32_le(bytes, at + 4)?;
                    let data_type = *bytes.get(at + 15)?;
                    let data = u32_le(bytes, at + 16)?;
                    if pool.string(bytes, name).as_deref() != Some("versionCode") {
                        continue;
                    }
                    if namespace != NO_ENTRY {
                        let resolved = pool.string(bytes, namespace).unwrap_or_default();
                        if resolved != ANDROID_RES_NAMESPACE {
                            continue;
                        }
                    }
                    return match data_type {
                        ATTRIBUTE_TYPE_INT_DEC | ATTRIBUTE_TYPE_INT_HEX => Some(data as u64),
                        _ => None,
                    };
                }
            }
            _ => {}
        }
        cursor = chunk_end;
    }
    None
}

struct Artifact {
    name: String,
    signed: bool,
    code: Option<u64>,
}

struct Route {
    success: bool,
    stdout: String,
    stderr: String,
}

fn main() {
    let project = std::env::current_dir().unwrap_or_else(|error| panic!("cwd: {error}"));
    let record_text = std::fs::read_to_string(project.join("PUBLICATION-MANIFEST.json"))
        .unwrap_or_else(|error| panic!("could not read PUBLICATION-MANIFEST.json: {error}"));
    let record = Value::parse(&record_text);
    let baseline = number(record.get("distributed_baseline"));
    let version = number(record.get("version"));
    let mut passed: Vec<String> = Vec::new();

    check(
        &mut passed,
        "the publication record carries a distributed baseline the release floor is derived from",
        baseline.is_some_and(|value| value >= 1),
    );
    check(
        &mut passed,
        "the publication record names the version it published last",
        version.is_some_and(|value| value >= 1),
    );

    let retained = retained_apks(&project);
    check(
        &mut passed,
        "the tree retains APKs, so the floor is measured against real artifacts",
        !retained.is_empty(),
    );
    check(
        &mut passed,
        "every retained APK carries a compiled version code in its own manifest",
        retained.iter().all(|artifact| artifact.code.is_some()),
    );

    let floor = baseline.unwrap_or(0);
    let highest = retained.iter().filter_map(|artifact| artifact.code).max().unwrap_or(0);
    check(
        &mut passed,
        "the distributed baseline is not lower than the compiled version code of any retained signed or unsigned APK",
        retained
            .iter()
            .all(|artifact| artifact.code.is_none_or(|code| code <= floor)),
    );
    check(
        &mut passed,
        "the version the record published last is below the version code of a retained artifact, so the measured floor is a real advance",
        version.is_some_and(|value| value < highest),
    );

    let named = record
        .get("signed_apk")
        .and_then(|value| value.get("path"))
        .and_then(|value| match value {
            Value::Str(text) => Some(text.clone()),
            _ => None,
        });
    let named_artifact = named
        .as_deref()
        .and_then(|name| retained.iter().find(|artifact| artifact.name == name));
    check(
        &mut passed,
        "the APK the publication record names is retained in this tree",
        named_artifact.is_some(),
    );
    check(
        &mut passed,
        "the compiled version code of the APK the record names equals the version the record published",
        named_artifact.and_then(|artifact| artifact.code) == version,
    );

    let mut signed: Vec<&Artifact> = retained.iter().filter(|artifact| artifact.signed).collect();
    signed.sort_by_key(|artifact| publication_stamp(&artifact.name));
    check(
        &mut passed,
        "every retained signed APK carries a version code strictly above the release number distributed before it",
        signed.len() >= 2
            && signed
                .windows(2)
                .all(|pair| pair[0].code.is_some() && pair[1].code.is_some() && pair[0].code < pair[1].code),
    );

    let below = floor.saturating_sub(1);
    let lab_below = route(&project, "lab", below, false);
    check(
        &mut passed,
        "the release route refuses a version code below the distributed baseline and names both the code and the baseline",
        !lab_below.success
            && lab_below.stderr.contains(&below.to_string())
            && lab_below.stderr.contains(&floor.to_string()),
    );
    let lab_at = route(&project, "lab", floor, false);
    check(
        &mut passed,
        "the release route refuses a version code equal to the distributed baseline",
        !lab_at.success && lab_at.stderr.contains("distributed baseline"),
    );
    let main_at = route(&project, "main", floor, false);
    check(
        &mut passed,
        "the release route refuses a version code at the distributed baseline for the main variant as well",
        !main_at.success && main_at.stderr.contains(&floor.to_string()),
    );
    let accepted = route(&project, "lab", floor + 1, true);
    check(
        &mut passed,
        "the release route accepts the first version code above the distributed baseline",
        accepted.success && accepted.stdout.contains(&floor.to_string()),
    );

    let source_manifest = std::fs::read_to_string(project.join("AndroidManifest.xml"))
        .unwrap_or_else(|error| panic!("could not read AndroidManifest.xml: {error}"));
    let rendered_main = render_manifest(&project, "main", floor + 1);
    check(
        &mut passed,
        "the main variant ships the substituted release number and keeps its package identity",
        rendered_main.contains(&format!("android:versionCode=\"{}\"", floor + 1))
            && rendered_main.contains("package=\"com.local.client\"")
            && !rendered_main.contains("android:versionCode=\"1\""),
    );
    check(
        &mut passed,
        "the main variant keeps the class names of the shipped manifest",
        names_of(&rendered_main) == names_of(&source_manifest),
    );
    let rendered_lab = render_manifest(&project, "lab", floor + 1);
    check(
        &mut passed,
        "the lab variant ships the substituted release number under its own package identity",
        rendered_lab.contains(&format!("android:versionCode=\"{}\"", floor + 1))
            && rendered_lab.contains("package=\"com.local.client.lab\""),
    );
    let relative = names_of(&source_manifest)
        .iter()
        .filter(|name| name.starts_with('.'))
        .count();
    let qualified = names_of(&rendered_lab)
        .iter()
        .filter(|name| name.starts_with("com.local.client."))
        .count();
    check(
        &mut passed,
        "the lab variant names its own classes under its own package",
        relative > 0 && relative == qualified,
    );

    // The release number must come from the recorded baseline, not from the
    // wall clock. The runner reads a group's source to decide which
    // development inputs that group needs, so the allocator is named by its
    // own flag here: this check compares documentation text and opens no tool.
    let build_doc = read_text(&project.join("docs/BUILD.md"));
    let audit_doc = read_text(&project.join("docs/AUDIT.md"));
    check(
        &mut passed,
        "the documented release command takes the release number from the recorded baseline, not from the wall clock",
        documented_release(&build_doc) && documented_release(&audit_doc),
    );

    let report = obj(vec![
        ("passed".into(), twin::n(&passed.len().to_string())),
        (
            "checks".into(),
            Value::Arr(passed.iter().map(|name| s(name)).collect()),
        ),
        ("scope".into(), s(SCOPE)),
    ]);
    twin::report_value("release_numbering", &report, true);
    println!("{}", twin::pretty(&report));
}

fn retained_apks(project: &Path) -> Vec<Artifact> {
    let mut found: Vec<(PathBuf, bool)> = Vec::new();
    for (directory, signed) in [("APK", true), ("output", false)] {
        let root = project.join(directory);
        if root.is_dir() {
            collect_apks(&root, signed, &mut found);
        }
    }
    found.sort();
    found
        .into_iter()
        .map(|(path, signed)| {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_else(|| panic!("APK path has no file name: {}", path.display()))
                .to_string();
            let code = version_code(&path);
            Artifact { name, signed, code }
        })
        .collect()
}

fn collect_apks(directory: &Path, signed: bool, out: &mut Vec<(PathBuf, bool)>) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(directory)
        .unwrap_or_else(|error| panic!("could not read {}: {error}", directory.display()))
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_apks(&path, signed, out);
            continue;
        }
        if path
            .extension()
            .is_some_and(|extension| extension == "apk")
        {
            out.push((path, signed));
        }
    }
}

// The compiled manifest inside a signed or unsigned APK.
fn version_code(apk: &Path) -> Option<u64> {
    let names = twin::zip_names(apk);
    if !names.iter().any(|name| name == "AndroidManifest.xml") {
        return None;
    }
    let bytes = twin::zip_read(apk, "AndroidManifest.xml");
    axml_version_code(&bytes)
}

// The publication stamp an artifact carries in its name, which is the order
// the releases were published in.
fn publication_stamp(name: &str) -> String {
    let bytes = name.as_bytes();
    let mut index = 0usize;
    while index + 23 <= bytes.len() {
        if &bytes[index..index + 2] == b"__"
            && digits(&bytes[index + 2..index + 6])
            && bytes[index + 6] == b'-'
            && digits(&bytes[index + 7..index + 9])
            && bytes[index + 9] == b'-'
            && digits(&bytes[index + 10..index + 12])
            && &bytes[index + 12..index + 14] == b"__"
            && digits(&bytes[index + 14..index + 16])
            && bytes[index + 16] == b'-'
            && digits(&bytes[index + 17..index + 19])
            && bytes[index + 19] == b'-'
            && digits(&bytes[index + 20..index + 22])
            && bytes[index + 22] == b'Z'
        {
            return name[index + 2..index + 22].to_string();
        }
        index += 1;
    }
    name.to_string()
}

fn digits(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| byte.is_ascii_digit())
}

fn names_of(manifest: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut rest = manifest;
    while let Some(at) = rest.find("android:name=\"") {
        let after = &rest[at + "android:name=\"".len()..];
        let end = after
            .find('"')
            .unwrap_or_else(|| panic!("unterminated android:name in the manifest"));
        names.push(after[..end].to_string());
        rest = &after[end + 1..];
    }
    names
}

fn route(project: &Path, variant: &str, code: u64, bounded: bool) -> Route {
    let mut command = Command::new("bash");
    command.arg("package.sh");
    if bounded {
        command.arg("--check-version-code");
    }
    let output = command
        .env("CLIENT_VARIANT", variant)
        .env("CLIENT_VERSION_CODE", code.to_string())
        .current_dir(project)
        .output()
        .unwrap_or_else(|error| panic!("could not run package.sh: {error}"));
    Route {
        success: output.status.success(),
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
    }
}

fn render_manifest(project: &Path, variant: &str, code: u64) -> String {
    let output = Command::new("bash")
        .arg("package.sh")
        .arg("--render-manifest")
        .env("CLIENT_VARIANT", variant)
        .env("CLIENT_VERSION_CODE", code.to_string())
        .current_dir(project)
        .output()
        .unwrap_or_else(|error| panic!("could not run package.sh: {error}"));
    if !output.status.success() {
        panic!(
            "package.sh --render-manifest refused: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn number(value: Option<&Value>) -> Option<u64> {
    match value {
        Some(Value::Num(token)) => token.parse::<u64>().ok(),
        _ => None,
    }
}

// A document names the release number as a command substitution that calls the
// product allocator, and never as a wall-clock reading.
fn documented_release(document: &str) -> bool {
    document.contains("CLIENT_VERSION_CODE=$(")
        && document.contains("--next-version-code")
        && !document.contains("$(date +%s)")
}

fn read_text(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("could not read {}: {error}", path.display()))
}

fn check(passed: &mut Vec<String>, name: &str, value: bool) {
    if !value {
        panic!("{name}");
    }
    passed.push(name.to_string());
}
