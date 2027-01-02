use super::run;
use crate::{parse, Json};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

unsafe extern "C" {
    fn dup(fd: i32) -> i32;
    fn dup2(oldfd: i32, newfd: i32) -> i32;
    fn close(fd: i32) -> i32;
}

/// Process-wide stdout capture and REA_DATA_DIR switches must not overlap:
/// `dup2` on fd 1 is process-wide, and concurrent seven_command tests corrupt
/// each other's restore and swallow harness output.
static CAPTURE_GATE: Mutex<()> = Mutex::new(());

struct StdoutGuard {
    saved: i32,
}

impl Drop for StdoutGuard {
    fn drop(&mut self) {
        if self.saved >= 0 {
            unsafe {
                dup2(self.saved, 1);
                close(self.saved);
            }
            self.saved = -1;
        }
    }
}

struct EnvGuard {
    key: &'static str,
    previous: Option<std::ffi::OsString>,
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        match self.previous.take() {
            Some(value) => std::env::set_var(self.key, value),
            None => std::env::remove_var(self.key),
        }
    }
}

fn capture(action: impl FnOnce() -> i32) -> (i32, String) {
    let dir = crate::root_hygiene::test_fixture_root("cli-seven-capture");
    let path = dir.join("stdout.txt");
    let _ = std::io::stdout().flush();
    let file = std::fs::File::create(&path).expect("capture file");
    let saved = unsafe { dup(1) };
    assert!(saved >= 0, "dup stdout");
    let guard = StdoutGuard { saved };
    let redirected = unsafe { dup2(file.as_raw_fd(), 1) };
    assert!(redirected >= 0, "dup2 stdout");
    drop(file);
    let status = action();
    let _ = std::io::stdout().flush();
    drop(guard);
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    (status, text)
}

/// The CLI dispatch goes through the process-wide mcp_server session host,
/// and these tests switch the process-wide REA_DATA_DIR. Both leak across
/// threads, so a parallel test that uses another data root between this
/// command's open_binary and its operation loses the open app. Run each
/// dispatching test body in a child copy of the test binary so its process
/// state is private.
fn run_in_child_process() -> bool {
    const CHILD: &str = "REA_CLI_SEVEN_CHILD";
    if std::env::var_os(CHILD).is_some() {
        return false;
    }
    let name = std::thread::current()
        .name()
        .expect("libtest names the test thread")
        .to_string();
    let exe = std::env::current_exe().expect("test binary path");
    let output = std::process::Command::new(exe)
        .args(["--exact", &name, "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .output()
        .expect("the child test binary ran");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{name} failed in its child process:\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

fn with_data_dir(body: impl FnOnce()) {
    if run_in_child_process() {
        return;
    }
    let _gate = CAPTURE_GATE
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    let dir = crate::root_hygiene::test_fixture_root("cli-seven-data");
    let guard = EnvGuard {
        key: "REA_DATA_DIR",
        previous: std::env::var_os("REA_DATA_DIR"),
    };
    std::env::set_var("REA_DATA_DIR", &dir);
    body();
    drop(guard);
    let _ = std::fs::remove_dir_all(&dir);
}

fn scratch(tag: &str) -> PathBuf {
    crate::root_hygiene::test_fixture_root(&format!("cli-seven-{tag}"))
}

fn write_file(dir: &Path, name: &str, bytes: &[u8]) -> String {
    let path = dir.join(name);
    std::fs::write(&path, bytes).expect("write fixture");
    path.to_str().expect("utf8 path").to_string()
}

fn pe_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x200];
    bytes[0] = b'M';
    bytes[1] = b'Z';
    bytes[0x3c] = 0x40;
    bytes[0x40] = b'P';
    bytes[0x41] = b'E';
    bytes[0x44] = 0x64;
    bytes[0x45] = 0x86;
    bytes[0x54] = 96;
    bytes[0x58] = 0x0b;
    bytes[0x59] = 0x01;
    bytes[0x79] = 0x10;
    bytes[0x7d] = 0x02;
    bytes[0x95] = 0x02;
    bytes
}

fn macho_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; 32];
    bytes[0] = 0xcf;
    bytes[1] = 0xfa;
    bytes[2] = 0xed;
    bytes[3] = 0xfe;
    bytes
}

fn vector_bytes() -> Vec<u8> {
    let mut bytes = Vec::with_capacity(22 * 4);
    bytes.extend_from_slice(&0x2002_0000u32.to_le_bytes());
    for _ in 1..22 {
        bytes.extend_from_slice(&0u32.to_le_bytes());
    }
    bytes
}

fn oci_layout(dir: &Path) -> String {
    std::fs::write(dir.join("oci-layout"), b"{\"imageLayoutVersion\":\"1.0.0\"}").expect("oci-layout");
    std::fs::write(
        dir.join("index.json"),
        b"{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.index.v1+json\",\"manifests\":[]}",
    )
    .expect("index.json");
    dir.to_str().expect("utf8 path").to_string()
}

/// The harness writes "test <name> ... " without a newline, so output this
/// process writes to fd 1 from another test thread can land on the same line
/// as the captured text. Match the message wherever it sits on a line.
fn missing_argument_line(text: &str) -> bool {
    text.lines()
        .any(|line| line.contains("Missing required argument: path"))
}

/// Every complete top-level JSON object in the capture, in order, even when
/// harness lines share the line or follow the object.
fn json_objects(text: &str) -> Vec<Json> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] != b'{' {
            index += 1;
            continue;
        }
        let mut depth = 0usize;
        let mut in_string = false;
        let mut escaped = false;
        let mut end = None;
        for cursor in index..bytes.len() {
            let byte = bytes[cursor];
            if in_string {
                if escaped {
                    escaped = false;
                } else if byte == b'\\' {
                    escaped = true;
                } else if byte == b'"' {
                    in_string = false;
                }
                continue;
            }
            match byte {
                b'"' => in_string = true,
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(cursor);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(end) = end else {
            break;
        };
        if let Ok(slice) = std::str::from_utf8(&bytes[index..=end]) {
            if let Ok(value) = parse(slice) {
                out.push(value);
                index = end + 1;
                continue;
            }
        }
        index += 1;
    }
    out
}

fn envelope_for_command(text: &str, name: &str) -> Json {
    for value in json_objects(text) {
        let Ok(meta) = value.get("meta") else {
            continue;
        };
        if meta.get("command").and_then(Json::text).unwrap_or("") == name {
            return value;
        }
    }
    panic!("{name} envelope line was not found in capture:\n{text}");
}

fn assert_parses_dispatches_and_returns_envelope(name: &str, operation: &str, args: &[String]) {
    let (status, text) = capture(|| run(vec![name.to_string()]));
    assert_eq!(status, 1, "{name} rejected a present command: {text}");
    assert!(
        missing_argument_line(&text),
        "{name} did not parse the registered name: {text}"
    );

    let mut argv = vec![name.to_string(), "--json".into(), "--full-output".into()];
    argv.extend(args.iter().cloned());
    let (status, text) = capture(|| run(argv));
    assert_eq!(status, 0, "{name} dispatch failed:\n{text}");
    let value = envelope_for_command(&text, name);
    assert!(
        matches!(value.get("ok"), Ok(Json::Bool(true))),
        "{name} envelope was not ok: {}",
        value.string()
    );
    let meta = value.get("meta").unwrap_or_else(|_| panic!("{name} envelope has no meta: {}", value.string()));
    assert_eq!(meta.get("command").and_then(Json::text).unwrap_or(""), name);
    let duration = meta.get("duration").and_then(Json::text).unwrap_or("");
    assert!(duration.ends_with("ms"), "{name} duration {duration}");
    let result = value.get("result").unwrap_or_else(|_| panic!("{name} envelope has no result: {}", value.string()));
    assert_eq!(
        result.get("operation").and_then(Json::text).unwrap_or(""),
        operation,
        "{name} dispatched a different operation: {}",
        result.string()
    );
    let evidence_id = result.get("evidence_id").and_then(Json::text).unwrap_or("");
    assert!(
        evidence_id.starts_with("ev_") && evidence_id.len() == 67,
        "{name} evidence id {evidence_id}"
    );
}

#[test]
fn define_native_data_types_parses_dispatches_and_returns_envelope() {
    with_data_dir(|| {
        let dir = scratch("define");
        let path = write_file(&dir, "session.pe", &pe_bytes());
        assert_parses_dispatches_and_returns_envelope(
            "define-native-data-types",
            "define_native_data_types",
            &[path, "struct session { int id; };".into(), "--declarations-max-utf16".into(), "128".into()],
        );
    });
}

#[test]
fn inspect_esp_nvs_parses_dispatches_and_returns_envelope() {
    with_data_dir(|| {
        let dir = scratch("nvs");
        let path = write_file(&dir, "nvs.bin", &vec![0xff; 4096]);
        assert_parses_dispatches_and_returns_envelope(
            "inspect-esp-nvs",
            "inspect_esp_nvs",
            &[path, "--max-file-bytes".into(), "4096".into()],
        );
    });
}

#[test]
fn inspect_firmware_vector_table_parses_dispatches_and_returns_envelope() {
    with_data_dir(|| {
        let dir = scratch("vectors");
        let path = write_file(&dir, "fw_vectors.bin", &vector_bytes());
        assert_parses_dispatches_and_returns_envelope(
            "inspect-firmware-vector-table",
            "inspect_firmware_vector_table",
            &[
                path,
                "armv7-m".into(),
                "0x08000000".into(),
                "--max-entries".into(),
                "32".into(),
            ],
        );
    });
}

#[test]
fn inspect_macho_function_starts_parses_dispatches_and_returns_envelope() {
    with_data_dir(|| {
        let dir = scratch("macho");
        let path = write_file(&dir, "function-starts.macho", &macho_bytes());
        assert_parses_dispatches_and_returns_envelope(
            "inspect-macho-function-starts",
            "inspect_macho_function_starts",
            &[path, "--limit".into(), "8".into()],
        );
    });
}

#[test]
fn inspect_oci_image_layout_parses_dispatches_and_returns_envelope() {
    with_data_dir(|| {
        let dir = scratch("oci");
        let path = oci_layout(&dir);
        assert_parses_dispatches_and_returns_envelope(
            "inspect-oci-image-layout",
            "inspect_oci_image_layout",
            &[path, "--max-entries".into(), "16".into()],
        );
    });
}

#[test]
fn inspect_pe_overlay_parses_dispatches_and_returns_envelope() {
    with_data_dir(|| {
        let dir = scratch("overlay");
        let path = write_file(&dir, "overlay.pe", &pe_bytes());
        assert_parses_dispatches_and_returns_envelope(
            "inspect-pe-overlay",
            "inspect_pe_overlay",
            &[path, "--max-file-bytes".into(), "1048576".into()],
        );
    });
}

#[test]
fn inspect_pe_unwind_ranges_parses_dispatches_and_returns_envelope() {
    with_data_dir(|| {
        let dir = scratch("unwind");
        let path = write_file(&dir, "unwind.pe", &pe_bytes());
        assert_parses_dispatches_and_returns_envelope(
            "inspect-pe-unwind-ranges",
            "inspect_pe_unwind_ranges",
            &[path, "--max-entries".into(), "16".into()],
        );
    });
}

#[test]
fn family_table_carries_the_seven_command_names_exactly_once() {
    let expected = [
        ("define-native-data-types", "define_native_data_types"),
        ("inspect-esp-nvs", "inspect_esp_nvs"),
        ("inspect-firmware-vector-table", "inspect_firmware_vector_table"),
        ("inspect-macho-function-starts", "inspect_macho_function_starts"),
        ("inspect-oci-image-layout", "inspect_oci_image_layout"),
        ("inspect-pe-overlay", "inspect_pe_overlay"),
        ("inspect-pe-unwind-ranges", "inspect_pe_unwind_ranges"),
    ];
    let listed = super::commands();
    for (name, operation) in expected {
        let found: Vec<_> = listed.iter().filter(|command| command.name == name).collect();
        assert_eq!(found.len(), 1, "{name} is carried {} times", found.len());
        assert_eq!(found[0].operation, operation);
        assert!(super::is_command(name), "{name} is not recognised");
        parse(found[0].schema).unwrap_or_else(|error| panic!("{name} schema did not parse: {error}"));
    }
}
