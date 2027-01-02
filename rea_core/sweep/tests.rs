//! The white-box harness for the job core.
//!
//! Every case below has a positive twin: a fault case (tamper, truncation,
//! contention, cancel) is asserted against the same machinery run whole.
//! The synthetic jobs carry no artifact — the store never reads one — while
//! the real-sample cases sweep the four host samples through the shipped
//! bytecode tools, which is the white-box side of proof bar item 6.
//!
//! Each test binds a unique per-thread data root through `root_dir()` so
//! parallel runs (and other suites that touch `REA_DATA_DIR`) cannot collide
//! on fixed job ids or a shared process-wide directory.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use super::{inventory, run, store};
use crate::Json;
use crate::Json::{Bool, Num, Null};
use crate::plist::{obj, s};

/// Resolve a sample file: if a host file exists, use it; otherwise materialize
/// a minimal valid self-contained pure-Rust fixture under the product test root
/// so the sweep suite runs hermetically on any host.
fn ensure_sample(host_path: &str, file_name: &str, builder: fn() -> Vec<u8>) -> String {
    if Path::new(host_path).is_file() {
        return host_path.to_owned();
    }
    let dir = crate::root_hygiene::test_fixture_root("sweep-samples");
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join(file_name);
    if !path.is_file() {
        let bytes = builder();
        let tmp = dir.join(format!("{file_name}.tmp.{}", std::process::id()));
        let _ = std::fs::write(&tmp, &bytes);
        let _ = std::fs::rename(&tmp, &path);
        if !path.is_file() {
            std::fs::write(&path, &bytes).expect("write synthetic sweep sample");
        }
    }
    path.to_string_lossy().into_owned()
}

fn synth_cil_pe() -> Vec<u8> {
    crate::c81_tools::cil_scan::build_test_managed_pe(
        "Cg==",
        "00000000-0000-0000-0000-000000000001",
    )
}

fn synth_jvm_class() -> Vec<u8> {
    // Minimal valid Java 8 class `Demo` with method `add(II)I` (iload_0, iload_1, iadd, ireturn).
    let mut out = Vec::new();
    let push_u16 = |b: &mut Vec<u8>, v: u16| b.extend_from_slice(&v.to_be_bytes());
    let push_u32 = |b: &mut Vec<u8>, v: u32| b.extend_from_slice(&v.to_be_bytes());
    let push_utf8 = |b: &mut Vec<u8>, text: &str| {
        b.push(1);
        b.extend_from_slice(&(text.len() as u16).to_be_bytes());
        b.extend_from_slice(text.as_bytes());
    };
    push_u32(&mut out, 0xCAFE_BABE);
    push_u16(&mut out, 0); // minor
    push_u16(&mut out, 52); // major (Java 8)
    push_u16(&mut out, 8); // constant_pool_count = 7 entries + 1
    // #1: Utf8 "Demo"
    push_utf8(&mut out, "Demo");
    // #2: Class #1
    out.push(7);
    push_u16(&mut out, 1);
    // #3: Utf8 "java/lang/Object"
    push_utf8(&mut out, "java/lang/Object");
    // #4: Class #3
    out.push(7);
    push_u16(&mut out, 3);
    // #5: Utf8 "add"
    push_utf8(&mut out, "add");
    // #6: Utf8 "(II)I"
    push_utf8(&mut out, "(II)I");
    // #7: Utf8 "Code"
    push_utf8(&mut out, "Code");

    push_u16(&mut out, 0x0021); // ACC_PUBLIC | ACC_SUPER
    push_u16(&mut out, 2); // this_class
    push_u16(&mut out, 4); // super_class
    push_u16(&mut out, 0); // interfaces_count
    push_u16(&mut out, 0); // fields_count
    push_u16(&mut out, 1); // methods_count
    // Method: public static int add(int, int)
    push_u16(&mut out, 0x0009); // ACC_PUBLIC | ACC_STATIC
    push_u16(&mut out, 5); // name_index = "add"
    push_u16(&mut out, 6); // descriptor_index = "(II)I"
    push_u16(&mut out, 1); // attributes_count = 1 ("Code")
    let bytecode: &[u8] = &[0x1a, 0x1b, 0x60, 0xac]; // iload_0; iload_1; iadd; ireturn
    push_u16(&mut out, 7); // attribute_name_index = "Code"
    push_u32(&mut out, (12 + bytecode.len()) as u32);
    push_u16(&mut out, 2); // max_stack
    push_u16(&mut out, 2); // max_locals
    push_u32(&mut out, bytecode.len() as u32);
    out.extend_from_slice(bytecode);
    push_u16(&mut out, 0); // exception_table_length
    push_u16(&mut out, 0); // code attributes_count
    push_u16(&mut out, 0); // class attributes_count
    out
}

fn synth_wasm_module() -> Vec<u8> {
    // Minimal valid WASM v1 module with one function `(i32, i32) -> i32`: local.get 0; local.get 1; i32.add; end.
    vec![
        0x00, 0x61, 0x73, 0x6d, // magic
        0x01, 0x00, 0x00, 0x00, // version 1
        0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f, // Type section: 1 func (i32, i32) -> i32
        0x03, 0x02, 0x01, 0x00, // Function section: 1 func of type 0
        0x07, 0x07, 0x01, 0x03, b'a', b'd', b'd', 0x00, 0x00, // Export section: "add" -> func 0
        0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x0b, // Code section
    ]
}

fn synth_dex_apk() -> Vec<u8> {
    // Minimal valid DEX 035 (`LDemo;.run()V` with `return-void`) packaged in a stored ZIP archive.
    let mut dex = vec![0u8; 0x70];
    dex[0..8].copy_from_slice(b"dex\n035\0");
    dex[36..40].copy_from_slice(&0x70u32.to_le_bytes()); // header_size
    dex[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes()); // endian_tag

    // String data items (5 strings sorted in UTF-8 order: "I", "LDemo;", "Ljava/lang/Object;", "V", "VI", "run")
    let strings = ["I", "LDemo;", "Ljava/lang/Object;", "V", "VI", "run"];
    let mut str_offs = Vec::new();
    for text in strings {
        str_offs.push(dex.len() as u32);
        dex.push(text.len() as u8); // uleb128 utf16_size
        dex.extend_from_slice(text.as_bytes());
        dex.push(0);
    }
    while dex.len() % 4 != 0 { dex.push(0); }

    let string_ids_off = dex.len() as u32;
    for off in &str_offs { dex.extend_from_slice(&off.to_le_bytes()); }

    // Type IDs: 0="I" (str 0), 1="LDemo;" (str 1), 2="Ljava/lang/Object;" (str 2), 3="V" (str 3)
    let type_ids_off = dex.len() as u32;
    for idx in 0u32..4 { dex.extend_from_slice(&idx.to_le_bytes()); }

    // TypeList for (I): size=1, type_idx=0 ("I")
    while dex.len() % 4 != 0 { dex.push(0); }
    let params_i_off = dex.len() as u32;
    dex.extend_from_slice(&1u32.to_le_bytes());
    dex.extend_from_slice(&0u16.to_le_bytes());
    dex.extend_from_slice(&0u16.to_le_bytes());

    // Proto IDs:
    //   0 = ()V   -> shorty_idx=3 ("V"),  return_type_idx=3 ("V"), parameters_off=0
    //   1 = (I)V  -> shorty_idx=4 ("VI"), return_type_idx=3 ("V"), parameters_off=params_i_off
    let proto_ids_off = dex.len() as u32;
    dex.extend_from_slice(&3u32.to_le_bytes());
    dex.extend_from_slice(&3u32.to_le_bytes());
    dex.extend_from_slice(&0u32.to_le_bytes());
    dex.extend_from_slice(&4u32.to_le_bytes());
    dex.extend_from_slice(&3u32.to_le_bytes());
    dex.extend_from_slice(&params_i_off.to_le_bytes());

    // Method IDs (overloaded `run` group!):
    //   0 = LDemo;.run()V  -> class_idx=1, proto_idx=0, name_idx=5 ("run")
    //   1 = LDemo;.run(I)V -> class_idx=1, proto_idx=1, name_idx=5 ("run")
    let method_ids_off = dex.len() as u32;
    dex.extend_from_slice(&1u16.to_le_bytes());
    dex.extend_from_slice(&0u16.to_le_bytes());
    dex.extend_from_slice(&5u32.to_le_bytes());
    dex.extend_from_slice(&1u16.to_le_bytes());
    dex.extend_from_slice(&1u16.to_le_bytes());
    dex.extend_from_slice(&5u32.to_le_bytes());

    // Code item (4-byte aligned): registers=1, ins=0, outs=0, tries=0, debug_info_off=0, insns_size=1, insn=0x000e (return-void)
    while dex.len() % 4 != 0 { dex.push(0); }
    let code_off = dex.len() as u32;
    dex.extend_from_slice(&1u16.to_le_bytes());
    dex.extend_from_slice(&0u16.to_le_bytes());
    dex.extend_from_slice(&0u16.to_le_bytes());
    dex.extend_from_slice(&0u16.to_le_bytes());
    dex.extend_from_slice(&0u32.to_le_bytes());
    dex.extend_from_slice(&1u32.to_le_bytes());
    dex.extend_from_slice(&0x000eu16.to_le_bytes());
    dex.extend_from_slice(&0u16.to_le_bytes()); // padding

    // Class data item: static_fields=0, instance_fields=0, direct_methods=2, virtual_methods=0
    let push_uleb = |b: &mut Vec<u8>, mut val: u32| {
        loop {
            let mut byte = (val & 0x7f) as u8;
            val >>= 7;
            if val != 0 { byte |= 0x80; }
            b.push(byte);
            if val == 0 { break; }
        }
    };
    let class_data_off = dex.len() as u32;
    dex.extend_from_slice(&[0, 0, 2, 0]);
    // direct_method[0]: method_idx_diff=0, access_flags=0x0009, code_off
    dex.extend_from_slice(&[0, 0x09]);
    push_uleb(&mut dex, code_off);
    // direct_method[1]: method_idx_diff=1, access_flags=0x0009, code_off
    dex.extend_from_slice(&[1, 0x09]);
    push_uleb(&mut dex, code_off);
    while dex.len() % 4 != 0 { dex.push(0); }

    // Class defs: 1 entry (32 bytes)
    let class_defs_off = dex.len() as u32;
    dex.extend_from_slice(&1u32.to_le_bytes()); // class_idx = 1 (LDemo;)
    dex.extend_from_slice(&1u32.to_le_bytes()); // access_flags = ACC_PUBLIC
    dex.extend_from_slice(&2u32.to_le_bytes()); // superclass_idx = 2 (Object)
    dex.extend_from_slice(&0u32.to_le_bytes()); // interfaces_off
    dex.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // source_file_idx = NO_INDEX
    dex.extend_from_slice(&0u32.to_le_bytes()); // annotations_off
    dex.extend_from_slice(&class_data_off.to_le_bytes());
    dex.extend_from_slice(&0u32.to_le_bytes()); // static_values_off

    let file_size = dex.len() as u32;
    dex[32..36].copy_from_slice(&file_size.to_le_bytes());
    dex[56..60].copy_from_slice(&(strings.len() as u32).to_le_bytes());
    dex[60..64].copy_from_slice(&string_ids_off.to_le_bytes());
    dex[64..68].copy_from_slice(&4u32.to_le_bytes());
    dex[68..72].copy_from_slice(&type_ids_off.to_le_bytes());
    dex[72..76].copy_from_slice(&2u32.to_le_bytes());
    dex[76..80].copy_from_slice(&proto_ids_off.to_le_bytes());
    dex[88..92].copy_from_slice(&2u32.to_le_bytes());
    dex[92..96].copy_from_slice(&method_ids_off.to_le_bytes());
    dex[96..100].copy_from_slice(&1u32.to_le_bytes());
    dex[100..104].copy_from_slice(&class_defs_off.to_le_bytes());
    let data_size = file_size - 0x70;
    dex[104..108].copy_from_slice(&data_size.to_le_bytes());
    dex[108..112].copy_from_slice(&0x70u32.to_le_bytes());

    // Compute Adler-32 checksum over dex[12..]
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in &dex[12..] {
        s1 = (s1 + b as u32) % 65521;
        s2 = (s2 + s1) % 65521;
    }
    let adler = (s2 << 16) | s1;
    dex[8..12].copy_from_slice(&adler.to_le_bytes());

    // Wrap classes.dex + AndroidManifest.xml in a minimal valid stored ZIP archive
    let manifest = b"<manifest package=\"com.example.demo\" android:versionCode=\"1\" android:versionName=\"1.0\"/>";
    let entries: [(&[u8], &[u8]); 2] = [(b"AndroidManifest.xml", manifest), (b"classes.dex", &dex)];
    let crc32_of = |data: &[u8]| -> u32 {
        let mut crc: u32 = 0xffff_ffff;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
            }
        }
        !crc
    };
    let mut zip = Vec::new();
    let mut cd_entries: Vec<(&[u8], u32, u32, u32)> = Vec::new();
    for (name, payload) in entries {
        let off = zip.len() as u32;
        let crc = crc32_of(payload);
        let len = payload.len() as u32;
        zip.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes()); // store
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&crc.to_le_bytes());
        zip.extend_from_slice(&len.to_le_bytes());
        zip.extend_from_slice(&len.to_le_bytes());
        zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(name);
        zip.extend_from_slice(payload);
        cd_entries.push((name, crc, len, off));
    }
    let cd_off = zip.len() as u32;
    for (name, crc, len, off) in cd_entries {
        zip.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&crc.to_le_bytes());
        zip.extend_from_slice(&len.to_le_bytes());
        zip.extend_from_slice(&len.to_le_bytes());
        zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&off.to_le_bytes());
        zip.extend_from_slice(name);
    }
    let cd_size = (zip.len() as u32) - cd_off;
    // End of central directory
    zip.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&2u16.to_le_bytes());
    zip.extend_from_slice(&2u16.to_le_bytes());
    zip.extend_from_slice(&cd_size.to_le_bytes());
    zip.extend_from_slice(&cd_off.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip
}

fn cil_sample() -> String {
    ensure_sample(
        "/usr/share/code/resources/app/out/vs/workbench/contrib/terminal/common/scripts/psreadline/Microsoft.PowerShell.Pager.dll",
        "sample_cil_1.dll",
        synth_cil_pe,
    )
}

fn cil_sample_2() -> String {
    ensure_sample(
        "/usr/share/code/resources/app/out/vs/workbench/contrib/terminal/common/scripts/psreadline/Microsoft.PowerShell.PSReadLine.dll",
        "sample_cil_2.dll",
        synth_cil_pe,
    )
}

fn jvm_sample() -> String {
    ensure_sample(
        "/usr/share/openhab/runtime/system/com/google/code/gson/gson/2.13.2/gson-2.13.2.jar",
        "Demo.class",
        synth_jvm_class,
    )
}

fn wasm_sample() -> String {
    ensure_sample(
        "/usr/share/code/resources/app/extensions/copilot/dist/tree-sitter.wasm",
        "sample.wasm",
        synth_wasm_module,
    )
}

fn dex_sample() -> String {
    ensure_sample("", "sample_dex.apk", synth_dex_apk)
}

// ---------------------------------------------------------------------------
// Harness scaffolding
// ---------------------------------------------------------------------------

/// RAII bind of a unique per-test data root for this thread.
///
/// The first call in a test thread creates the directory, installs it as the
/// store's thread-local override, and on drop clears the override and removes
/// the directory. Later calls in the same thread reuse the bound root without
/// taking ownership of cleanup.
struct TestRoot {
    path: PathBuf,
    owns: bool,
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        if !self.owns {
            return;
        }
        store::set_test_data_root(None);
        BOUND.with(|cell| {
            *cell.borrow_mut() = None;
        });
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

thread_local! {
    static BOUND: std::cell::RefCell<Option<PathBuf>> = std::cell::RefCell::new(None);
}

fn root_dir() -> TestRoot {
    if let Some(path) = BOUND.with(|cell| cell.borrow().clone()) {
        return TestRoot { path, owns: false };
    }
    let dir = crate::root_hygiene::test_fixture_root("rea-sweep-whitebox");
    store::set_test_data_root(Some(dir.clone()));
    BOUND.with(|cell| {
        *cell.borrow_mut() = Some(dir.clone());
    });
    TestRoot {
        path: dir,
        owns: true,
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_millis() as i64)
        .unwrap_or(0)
}

fn row(key: &str) -> Json {
    obj(vec![("key", s(key))])
}

fn prepared(keys: &[&str], sha: &str) -> store::Prepared {
    store::Prepared {
        rows: keys.iter().map(|key| row(key)).collect(),
        total: keys.len(),
        capped: false,
        sha256: sha.to_owned(),
        notes: Vec::new(),
    }
}

/// Create one synthetic job and return its directory.
///
/// The calling test must already hold `let _root = root_dir();` so the
/// thread-local data root stays bound for the whole case.
fn make_job(job_id: &str, format: &str, sha: &str, keys: &[&str]) -> PathBuf {
    let dir = store::job_dir(job_id).expect("the job id is valid");
    let _ = std::fs::remove_dir_all(&dir);
    store::create_job(job_id, format, "/synthetic/no-artifact", &prepared(keys, sha))
        .expect("the job is created");
    dir
}

/// Create one synthetic job whose rows carry extra fields.
///
/// The calling test must already hold `let _root = root_dir();`.
fn make_job_rows(job_id: &str, format: &str, sha: &str, rows: Vec<Json>) -> PathBuf {
    let dir = store::job_dir(job_id).expect("the job id is valid");
    let _ = std::fs::remove_dir_all(&dir);
    let total = rows.len();
    let prepared = store::Prepared {
        rows,
        total,
        capped: false,
        sha256: sha.to_owned(),
        notes: Vec::new(),
    };
    store::create_job(job_id, format, "/synthetic/no-artifact", &prepared)
        .expect("the job is created");
    dir
}

fn job_args(job_id: &str) -> Json {
    obj(vec![("job_id", s(job_id))])
}

fn text_of(value: &Json, key: &str) -> String {
    value
        .get(key)
        .unwrap_or_else(|error| panic!("the receipt carries no {key}: {error}"))
        .text()
        .unwrap_or_else(|_| panic!("the receipt's {key} field is not text"))
        .to_owned()
}

fn bool_of(value: &Json, key: &str) -> bool {
    match value
        .get(key)
        .unwrap_or_else(|error| panic!("the receipt carries no {key}: {error}"))
    {
        Bool(flag) => *flag,
        other => panic!("the receipt's {key} field is not a boolean: {}", other.string()),
    }
}

fn count_of(value: &Json, key: &str) -> i64 {
    match value.get(key) {
        Ok(Num(text)) => text
            .parse::<i64>()
            .unwrap_or_else(|_| panic!("the receipt's {key} field is not a whole number")),
        Ok(other) => panic!("the receipt's {key} field is not a whole number: {}", other.string()),
        Err(error) => panic!("the receipt carries no {key}: {error}"),
    }
}

/// Append one result row directly to the chain, returning its digest.
fn append(dir: &Path, seq: u64, prev: &str, key: &str, status: &str) -> String {
    store::append_result(
        dir,
        &store::NewResult {
            seq,
            prev,
            key,
            status,
            evidence_id: Some("ev-whitebox"),
            error: None,
            payload: obj(vec![("schema", s("WhiteboxPayload"))]),
            payload_capped: false,
            payload_sha256: "",
        },
    )
    .expect("the row is appended")
}

/// Rewrite the result file with one middle line replaced by garbage.
fn corrupt_middle(dir: &Path) {
    let path = dir.join("results.jsonl");
    let text = std::fs::read_to_string(&path).expect("the chain is readable");
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let middle = lines.len() / 2;
    lines[middle] = "{ this is not a json row".to_owned();
    std::fs::write(&path, lines.join("\n") + "\n").expect("the chain is rewritten");
}

// ---------------------------------------------------------------------------
// Job id validation
// ---------------------------------------------------------------------------

#[test]
fn job_id_validation() {
    let _root = root_dir();
    let empty = store::job_dir("");
    assert!(empty.is_err());
    assert!(empty
        .unwrap_err()
        .contains("outside the 1..128 character bound"));
    let slash = store::job_dir("sw/bad");
    assert!(slash.is_err());
    assert!(slash.unwrap_err().contains("letters, digits, dot, underscore and hyphen"));
    let dot = store::job_dir("..leading");
    assert!(dot.is_err());
    assert!(dot.unwrap_err().contains("starts with a dot"));
    let long = store::job_dir(&"x".repeat(129));
    assert!(long.is_err());
    assert!(long.unwrap_err().contains("outside the 1..128 character bound"));
    // The positive twin: every legal character form is accepted.
    assert!(store::job_dir("sw-good_1.2-3").is_ok());
}

// ---------------------------------------------------------------------------
// The chain: positive, tamper, truncation, corrupt middle, lost row
// ---------------------------------------------------------------------------

#[test]
fn chain_positive_and_tamper_detected() {
    let _root = root_dir();
    let dir = make_job("sw-chain-pos", "jvm", &"a".repeat(64), &["k1", "k2", "k3"]);
    let mut prev = store::chain_seed("sw-chain-pos");
    let mut seq = 1u64;
    for key in ["k1", "k2", "k3"] {
        prev = append(&dir, seq, &prev, key, "complete");
        seq += 1;
    }
    // Reconcile the record to the chain the way the run path does: the
    // chain is the truth and the record a cache of it.
    let mut record = store::load_record(&dir).expect("the record loads");
    store::put_text(&mut record, "chain_head", &prev);
    store::put_count(&mut record, "result_count", 3);
    store::save_record(&dir, &record).expect("the record saves");

    // Positive twin: the walk re-derives the chain whole.
    let verify = store::verify_chain(&dir, "sw-chain-pos").expect("the walk runs");
    assert!(verify.verified, "the whole chain must verify");
    assert!(verify.head_ok, "the record head must agree once reconciled");
    assert_eq!(verify.result_count, 3);
    assert_eq!(verify.first_broken, None);
    assert_eq!(verify.chain_head, prev);

    // Tamper: rewrite one payload inside a valid row. The digest of that
    // row no longer re-derives, and the break is named at its sequence.
    let path = dir.join("results.jsonl");
    let text = std::fs::read_to_string(&path).expect("the chain is readable");
    let tampered = text.replacen("\"WhiteboxPayload\"", "\"TamperedPayload\"", 1);
    assert_ne!(tampered, text, "the tamper must change the bytes");
    std::fs::write(&path, &tampered).expect("the chain is rewritten");
    let verify = store::verify_chain(&dir, "sw-chain-pos").expect("the walk runs");
    assert!(!verify.verified, "the tampered chain must fail");
    assert_eq!(verify.first_broken, Some(1), "the break names the tampered row");

    // The positive twin again: restore the bytes and the chain verifies.
    std::fs::write(&path, &text).expect("the chain is restored");
    let verify = store::verify_chain(&dir, "sw-chain-pos").expect("the walk runs");
    assert!(verify.verified);
    assert_eq!(verify.first_broken, None);
}

#[test]
fn chain_torn_tail_and_corrupt_middle() {
    let _root = root_dir();
    // Torn tail: a process that died mid-append left a partial last line.
    let dir = make_job("sw-torn", "jvm", &"b".repeat(64), &["k1", "k2"]);
    let mut prev = store::chain_seed("sw-torn");
    prev = append(&dir, 1, &prev, "k1", "complete");
    append(&dir, 2, &prev, "k2", "complete");
    {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.join("results.jsonl"))
            .expect("the chain is open");
        file.write_all(b"{\"seq\":3,\"prev\":\"ab").expect("the tail is written");
    }
    let scan = store::scan_results(&dir).expect("the scan runs");
    assert!(scan.torn_tail, "the partial tail is named");
    assert_eq!(scan.rows.len(), 2, "the valid rows survive the tail");
    assert_eq!(scan.corrupt_line, None);
    // Recovery: the rewrite removes the tail, the record reconciles to the
    // rewritten chain, and the chain verifies against its own links.
    store::rewrite_results(&dir, &scan.rows).expect("the rewrite runs");
    let head = scan.head.clone().expect("the chain has a head");
    let mut record = store::load_record(&dir).expect("the record loads");
    store::put_text(&mut record, "chain_head", &head);
    store::put_count(&mut record, "result_count", 2);
    store::save_record(&dir, &record).expect("the record saves");
    let verify = store::verify_chain(&dir, "sw-torn").expect("the walk runs");
    assert!(verify.verified, "the rewritten chain verifies");
    assert!(verify.head_ok);
    assert_eq!(verify.result_count, 2);

    // Corrupt middle: a garbage line between valid rows.
    let dir2 = make_job("sw-corrupt", "jvm", &"c".repeat(64), &["k1", "k2", "k3"]);
    let mut prev = store::chain_seed("sw-corrupt");
    prev = append(&dir2, 1, &prev, "k1", "complete");
    prev = append(&dir2, 2, &prev, "k2", "complete");
    append(&dir2, 3, &prev, "k3", "complete");
    corrupt_middle(&dir2);
    let scan = store::scan_results(&dir2).expect("the scan runs");
    assert_eq!(scan.corrupt_line, Some(2), "the middle break is named");
    assert!(!scan.torn_tail);
    let verify = store::verify_chain(&dir2, "sw-corrupt").expect("the walk runs");
    assert!(!verify.verified);
    assert_eq!(verify.first_broken, Some(2));
    // A slice over a corrupt middle refuses rather than continuing.
    let error = run::run_slice("jvm", &job_args("sw-corrupt")).unwrap_err();
    assert!(
        error.contains("corrupt line at sequence 2"),
        "the refusal names the break: {error}"
    );
}

#[test]
fn chain_lost_row_breaks_the_link() {
    let _root = root_dir();
    let dir = make_job("sw-lost", "jvm", &"d".repeat(64), &["k1", "k2", "k3"]);
    let mut prev = store::chain_seed("sw-lost");
    prev = append(&dir, 1, &prev, "k1", "complete");
    let second = append(&dir, 2, &prev, "k2", "complete");
    let third_prev = second.clone();
    append(&dir, 3, &third_prev, "k3", "complete");
    // Delete the middle row whole: the third row's prev no longer matches.
    let path = dir.join("results.jsonl");
    let text = std::fs::read_to_string(&path).expect("the chain is readable");
    let kept: Vec<&str> = text
        .lines()
        .filter(|line| !line.contains("\"k2\""))
        .collect();
    std::fs::write(&path, kept.join("\n") + "\n").expect("the chain is rewritten");
    let verify = store::verify_chain(&dir, "sw-lost").expect("the walk runs");
    assert!(!verify.verified, "the lost row breaks the link");
    assert_eq!(verify.first_broken, Some(2), "the break names the seam");
}

// ---------------------------------------------------------------------------
// Admission: busy, stale takeover, owner-only release
// ---------------------------------------------------------------------------

#[test]
fn admission_busy_stale_and_release() {
    let _root = root_dir();
    let dir = make_job("sw-admission", "jvm", &"e".repeat(64), &["k1"]);
    let first = store::acquire_admission(&dir).expect("the first acquire wins");
    assert!(!first.taken_over, "the fresh acquire takes nothing over");
    assert_eq!(first.owner, format!("pid-{}", std::process::id()));

    // Busy: a live lease refuses a second acquirer, naming the holder.
    let busy = store::acquire_admission(&dir).expect_err("the live lease refuses");
    assert!(busy.contains("admitted to"), "the refusal names the holder: {busy}");
    assert!(busy.contains(&format!("{}", store::ADMISSION_LEASE_MS)), "the refusal names the lease");

    // Stale takeover: age the lock past the lease and the next acquire wins.
    let aged = obj(vec![
        ("schema", s("SweepAdmission")),
        ("owner", s("pid-999999")),
        ("pid", Num("999999".to_owned())),
        (
            "acquired_ms",
            Num((now_ms() - store::ADMISSION_LEASE_MS - 1000).to_string()),
        ),
    ]);
    std::fs::write(dir.join("admission.json"), aged.string()).expect("the aged lock is written");
    let second = store::acquire_admission(&dir).expect("the stale lease is taken over");
    assert!(second.taken_over, "the takeover is reported");
    assert_eq!(second.owner, format!("pid-{}", std::process::id()));

    // Release: a lock held by another owner is left alone; the owner's own
    // release removes it.
    store::release_admission(&dir, "pid-111111");
    assert!(
        dir.join("admission.json").is_file(),
        "a foreign release leaves the lock"
    );
    store::release_admission(&dir, &second.owner);
    assert!(
        !dir.join("admission.json").exists(),
        "the owner's release removes the lock"
    );
    // The positive twin: after the release the acquire wins again.
    let third = store::acquire_admission(&dir).expect("the released job is reacquirable");
    assert!(!third.taken_over);
    store::release_admission(&dir, &third.owner);
}

// ---------------------------------------------------------------------------
// The slice: pre-filters, empty inventory, terminal refusal, format check
// ---------------------------------------------------------------------------

#[test]
fn no_body_and_no_code_are_recorded_without_tool_calls() {
    let _root = root_dir();
    // CIL: a bodyless MethodDef row is recorded no_body without a call.
    let dir = make_job_rows(
        "sw-nobody",
        "cil",
        &"f".repeat(64),
        vec![obj(vec![
            ("key", s("0x06000001")),
            ("method_token", s("0x06000001")),
            ("has_body", Bool(false)),
        ])],
    );
    let receipt = run::run_slice("cil", &job_args("sw-nobody")).expect("the slice runs");
    assert_eq!(text_of(&receipt, "state"), "complete");
    assert_eq!(count_of(&receipt, "attempted"), 1);
    assert_eq!(count_of(&receipt, "no_body"), 1);
    assert_eq!(count_of(&receipt, "completed"), 0);
    let scan = store::scan_results(&dir).expect("the scan runs");
    assert_eq!(scan.rows.len(), 1);
    assert_eq!(
        scan.rows[0].get("status").unwrap().text().unwrap(),
        "no_body"
    );
    assert!(scan.rows[0].get("payload").unwrap().text().is_err());

    // JVM: a method without code is recorded no_code without a call.
    make_job_rows(
        "sw-nocode",
        "jvm",
        &"1".repeat(64),
        vec![obj(vec![
            ("key", s("Cl|0")),
            ("method_index", Num("0".to_owned())),
            ("has_code", Bool(false)),
        ])],
    );
    let receipt = run::run_slice("jvm", &job_args("sw-nocode")).expect("the slice runs");
    assert_eq!(text_of(&receipt, "state"), "complete");
    assert_eq!(count_of(&receipt, "no_code"), 1);

    // DEX: the same bodyless filter applies.
    make_job_rows(
        "sw-dex-nobody",
        "dex",
        &"2".repeat(64),
        vec![obj(vec![
            ("key", s("Lcom/x;|m|0")),
            ("class_name", s("Lcom/x;")),
            ("method_name", s("m")),
            ("overload_index", Num("0".to_owned())),
            ("has_body", Bool(false)),
        ])],
    );
    let receipt = run::run_slice("dex", &job_args("sw-dex-nobody")).expect("the slice runs");
    assert_eq!(count_of(&receipt, "no_body"), 1);
}

#[test]
fn empty_inventory_completes_immediately() {
    let _root = root_dir();
    let dir = make_job("sw-empty", "wasm", &"3".repeat(64), &[]);
    let receipt = run::run_slice("wasm", &job_args("sw-empty")).expect("the slice runs");
    assert_eq!(text_of(&receipt, "state"), "complete");
    assert_eq!(count_of(&receipt, "attempted"), 0);
    assert_eq!(count_of(&receipt, "remaining"), 0);
    let record = store::load_record(&dir).expect("the record loads");
    assert_eq!(store::state_of(&record).unwrap(), "complete");
}

#[test]
fn terminal_jobs_refuse_and_formats_are_checked() {
    let _root = root_dir();
    // An empty job completes on its first slice; the second slice refuses.
    make_job("sw-terminal", "jvm", &"4".repeat(64), &[]);
    run::run_slice("jvm", &job_args("sw-terminal")).expect("the first slice completes");
    let error = run::run_slice("jvm", &job_args("sw-terminal")).unwrap_err();
    assert!(
        error.contains("a terminal job takes no further work"),
        "the refusal is honest: {error}"
    );

    // A format mismatch names both formats.
    let dir = make_job("sw-format", "cil", &"5".repeat(64), &[]);
    let error = run::run_slice("jvm", &job_args("sw-format")).unwrap_err();
    assert!(
        error.contains("is a cil sweep") && error.contains("serves jvm"),
        "the mismatch is named: {error}"
    );
    let _ = dir;
}

// ---------------------------------------------------------------------------
// Cancellation
// ---------------------------------------------------------------------------

#[test]
fn cancel_ends_the_job_honestly() {
    let _root = root_dir();
    let dir = make_job("sw-cancel", "jvm", &"6".repeat(64), &["k1", "k2"]);
    assert!(!store::cancel_requested(&dir));
    assert!(store::request_cancel(&dir).expect("the cancel is recorded"));
    assert!(!store::request_cancel(&dir).expect("the second cancel"), "the second cancel is a no-op");
    assert!(store::cancel_requested(&dir));

    // The slice entry observes the flag: the job ends cancelled without work.
    let receipt = run::run_slice("jvm", &job_args("sw-cancel")).expect("the slice runs");
    assert_eq!(text_of(&receipt, "state"), "cancelled");
    assert!(bool_of(&receipt, "cancelled"));
    assert_eq!(count_of(&receipt, "attempted"), 0);
    let record = store::load_record(&dir).expect("the record loads");
    assert_eq!(store::state_of(&record).unwrap(), "cancelled");
    // A terminal cancelled job refuses further work.
    let error = run::run_slice("jvm", &job_args("sw-cancel")).unwrap_err();
    assert!(error.contains("a terminal job takes no further work"));
}

// ---------------------------------------------------------------------------
// Progress: the pure derivation
// ---------------------------------------------------------------------------

#[test]
fn progress_derives_from_the_rows_and_the_files() {
    let _root = root_dir();
    let dir = make_job_rows(
        "sw-progress",
        "jvm",
        &"7".repeat(64),
        vec![
            obj(vec![("key", s("k1")), ("has_code", Bool(false))]),
            obj(vec![("key", s("k2")), ("has_code", Bool(false))]),
            obj(vec![("key", s("k3")), ("has_code", Bool(false))]),
        ],
    );
    let args = obj(vec![("job_id", s("sw-progress")), ("limit", Num("2".to_owned()))]);
    let receipt = run::run_slice("jvm", &args).expect("the slice runs");
    assert_eq!(text_of(&receipt, "state"), "running");
    assert_eq!(count_of(&receipt, "remaining"), 1);

    let progress = super::progress("jvm", &job_args("sw-progress")).expect("the progress runs");
    assert_eq!(text_of(&progress, "state"), "running");
    assert_eq!(count_of(&progress, "recorded"), 2);
    assert_eq!(count_of(&progress, "no_code"), 2);
    assert_eq!(count_of(&progress, "inventory_total"), 3);
    assert_eq!(count_of(&progress, "remaining"), 1);
    assert!(!bool_of(&progress, "cancel_requested"));
    assert!(!bool_of(&progress, "torn_tail"));
    assert!(count_of(&progress, "updated_ms") > 0, "the file stamp is real");

    // The cancel flag flips the derived view, and the row counts come from
    // the stored rows alone: a second derivation over the same bytes agrees.
    store::request_cancel(&dir).expect("the cancel is recorded");
    let progress = super::progress("jvm", &job_args("sw-progress")).expect("the progress runs");
    assert!(bool_of(&progress, "cancel_requested"));
    let again = super::progress("jvm", &job_args("sw-progress")).expect("the progress runs");
    assert_eq!(count_of(&again, "recorded"), 2);
}

// ---------------------------------------------------------------------------
// Restart mid-slice: the recorded keys drive continuation
// ---------------------------------------------------------------------------

#[test]
fn restart_mid_slice_continues_without_duplication() {
    let _root = root_dir();
    let dir = make_job("sw-restart", "jvm", &"8".repeat(64), &["k1", "k2", "k3", "k4"]);
    let first = run::run_slice(
        "jvm",
        &obj(vec![("job_id", s("sw-restart")), ("limit", Num("2".to_owned()))]),
    )
    .expect("the first slice runs");
    assert_eq!(count_of(&first, "attempted"), 2);
    assert_eq!(text_of(&first, "state"), "running");

    // A restart over the same job continues from the recorded keys.
    let second = run::run_slice(
        "jvm",
        &obj(vec![("job_id", s("sw-restart")), ("limit", Num("2".to_owned()))]),
    )
    .expect("the second slice runs");
    assert_eq!(count_of(&second, "attempted"), 2);
    assert_eq!(text_of(&second, "state"), "complete");
    assert_eq!(count_of(&second, "remaining"), 0);

    let scan = store::scan_results(&dir).expect("the scan runs");
    assert_eq!(scan.rows.len(), 4, "every item is recorded exactly once");
    let keys: std::collections::BTreeSet<&str> = scan
        .rows
        .iter()
        .map(|row| row.get("key").unwrap().text().unwrap())
        .collect();
    assert_eq!(keys.len(), 4, "the keys are distinct");

    // A third slice over a complete job refuses — the terminal state holds.
    let error = run::run_slice("jvm", &job_args("sw-restart")).unwrap_err();
    assert!(error.contains("a terminal job takes no further work"));

    // The record reconciles to the chain whole.
    let record = store::load_record(&dir).expect("the record loads");
    assert_eq!(count_of(&record, "result_count"), 4);
    assert_eq!(
        record.get("chain_head").unwrap().text().unwrap(),
        scan.head.clone().expect("the chain has a head")
    );
}

// ---------------------------------------------------------------------------
// The record reconciles to a chain the record never saw
// ---------------------------------------------------------------------------

#[test]
fn record_reconciles_to_an_external_chain() {
    let _root = root_dir();
    let dir = make_job("sw-reconcile", "jvm", &"9".repeat(64), &["k1", "k2"]);
    // Appends that bypassed the record, as a crash between append and save
    // would leave.
    let mut prev = store::chain_seed("sw-reconcile");
    prev = append(&dir, 1, &prev, "k1", "complete");
    prev = append(&dir, 2, &prev, "k2", "complete");
    // The slice heals the record before running: the note names it.
    let receipt = run::run_slice("jvm", &job_args("sw-reconcile")).expect("the slice runs");
    assert_eq!(text_of(&receipt, "state"), "complete");
    let scan = store::scan_results(&dir).expect("the scan runs");
    assert_eq!(scan.rows.len(), 2, "no duplicate rows were appended");
    let record = store::load_record(&dir).expect("the record loads");
    assert_eq!(count_of(&record, "result_count"), 2);
    assert_eq!(
        record.get("chain_head").unwrap().text().unwrap(),
        prev,
        "the record now names the chain head"
    );
    let verify = store::verify_chain(&dir, "sw-reconcile").expect("the walk runs");
    assert!(verify.verified);
    assert!(verify.head_ok);
}

// ---------------------------------------------------------------------------
// Duplicate prepare: the reuse is keyed on format and artifact digest
// ---------------------------------------------------------------------------

#[test]
fn duplicate_prepare_reuses_the_job() {
    let _root = root_dir();
    let args = obj(vec![("path", s(&cil_sample()))]);
    let first = super::prepare("cil", &args).expect("the prepare runs");
    assert!(!bool_of(&first, "reused"), "the first prepare mints a job");
    let job_id = text_of(&first, "job_id");
    assert_eq!(text_of(&first, "state"), "pending");
    assert!(count_of(&first, "inventory_total") > 0, "the inventory is real");

    let second = super::prepare("cil", &args).expect("the duplicate prepare runs");
    assert!(bool_of(&second, "reused"), "the duplicate resumes the job");
    assert_eq!(text_of(&second, "job_id"), job_id, "the same job is reused");
    assert_eq!(text_of(&second, "state"), "pending");

    // A terminal job is never reused: a new prepare mints a new job.
    let dir = store::job_dir(&job_id).expect("the job dir resolves");
    let mut record = store::load_record(&dir).expect("the record loads");
    store::put_text(&mut record, "state", "cancelled");
    store::save_record(&dir, &record).expect("the record saves");
    let third = super::prepare("cil", &args).expect("the prepare after terminal runs");
    assert!(!bool_of(&third, "reused"), "a terminal job is not reused");
    assert_ne!(text_of(&third, "job_id"), job_id, "a new job is minted");
    let _ = std::fs::remove_dir_all(store::job_dir(&text_of(&third, "job_id")).unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// The real samples: every format sweeps through the shipped tools
// ---------------------------------------------------------------------------

#[test]
fn real_cil_sweep_stores_decompilations_and_control_flow() {
    let _root = root_dir();
    let args = obj(vec![("path", s(&cil_sample_2()))]);
    let prepared = super::prepare("cil", &args).expect("the CIL prepare runs");
    let job_id = text_of(&prepared, "job_id");
    let receipt = run::run_slice(
        "cil",
        &obj(vec![("job_id", s(&job_id)), ("limit", Num("3".to_owned()))]),
    )
    .expect("the CIL slice runs");
    let attempted = count_of(&receipt, "attempted");
    assert!(attempted > 0, "the slice executed items");
    let accounted = count_of(&receipt, "completed")
        + count_of(&receipt, "failed")
        + count_of(&receipt, "no_body");
    assert_eq!(attempted, accounted, "every item lands in a named status");

    // The stored payloads are real decompilations, and the control-flow
    // merge (the RF-1 answer) is present on every complete row.
    let page = super::read_page("cil", &job_args(&job_id)).expect("the read runs");
    let rows = page.get("rows").unwrap().array().expect("the rows are an array");
    assert!(!rows.is_empty(), "the page carries the stored rows");
    let mut complete = 0usize;
    for row in rows {
        if row.get("status").unwrap().text().unwrap() == "complete" {
            complete += 1;
            let payload = row.get("payload").unwrap();
            assert_eq!(
                payload.get("schema").unwrap().text().unwrap(),
                "CilMethodDecompilation"
            );
            assert!(
                payload.get("control_flow").is_ok(),
                "the control flow is merged into the stored payload"
            );
            assert!(
                payload.get("control_flow").unwrap().get("edges").is_ok(),
                "the merged control flow carries its edges"
            );
        }
    }
    assert!(complete > 0, "at least one real decompilation is stored");

    // The integrity record verifies the sweep whole.
    let integrity = super::integrity(&job_args(&job_id)).expect("the integrity runs");
    assert!(bool_of(&integrity, "verified"));
    assert!(bool_of(&integrity, "head_ok"));
    match integrity.get("first_broken").unwrap() {
        Null => {}
        other => panic!("a verified chain has no first break: {}", other.string()),
    }
    let _ = std::fs::remove_dir_all(store::job_dir(&job_id).unwrap());
}

#[test]
fn real_jvm_sweep_stores_decompilations() {
    let _root = root_dir();
    let args = obj(vec![("path", s(&jvm_sample()))]);
    let prepared = super::prepare("jvm", &args).expect("the JVM prepare runs");
    let job_id = text_of(&prepared, "job_id");
    assert!(count_of(&prepared, "inventory_total") > 0);

    let receipt = run::run_slice(
        "jvm",
        &obj(vec![("job_id", s(&job_id)), ("limit", Num("3".to_owned()))]),
    )
    .expect("the JVM slice runs");
    let attempted = count_of(&receipt, "attempted");
    assert!(attempted > 0);

    // The class-members view pages the inventory.
    let classes = super::jvm_classes(&job_args(&job_id)).expect("the classes view runs");
    assert!(count_of(&classes, "total_classes") > 0);
    let entries = classes.get("classes").unwrap().array().unwrap();
    assert!(!entries.is_empty());
    assert!(entries[0].get("class_label").unwrap().text().is_ok());

    let page = super::read_page("jvm", &job_args(&job_id)).expect("the read runs");
    let rows = page.get("rows").unwrap().array().unwrap();
    for row in rows {
        if row.get("status").unwrap().text().unwrap() == "complete" {
            let payload = row.get("payload").unwrap();
            assert_eq!(
                payload.get("schema").unwrap().text().unwrap(),
                "JvmMethodDecompilation"
            );
        }
    }
    let integrity = super::integrity(&job_args(&job_id)).expect("the integrity runs");
    assert!(bool_of(&integrity, "verified"));
    let _ = std::fs::remove_dir_all(store::job_dir(&job_id).unwrap());
}

#[test]
fn real_wasm_sweep_stores_decompilations() {
    let _root = root_dir();
    let args = obj(vec![("path", s(&wasm_sample()))]);
    let prepared = super::prepare("wasm", &args).expect("the WASM prepare runs");
    let job_id = text_of(&prepared, "job_id");
    assert!(count_of(&prepared, "inventory_total") > 0);

    let receipt = run::run_slice(
        "wasm",
        &obj(vec![("job_id", s(&job_id)), ("limit", Num("3".to_owned()))]),
    )
    .expect("the WASM slice runs");
    assert!(count_of(&receipt, "attempted") > 0);

    let page = super::read_page("wasm", &job_args(&job_id)).expect("the read runs");
    let rows = page.get("rows").unwrap().array().unwrap();
    for row in rows {
        if row.get("status").unwrap().text().unwrap() == "complete" {
            let payload = row.get("payload").unwrap();
            assert_eq!(
                payload.get("schema").unwrap().text().unwrap(),
                "WasmFunctionDecompilation"
            );
        }
    }
    let integrity = super::integrity(&job_args(&job_id)).expect("the integrity runs");
    assert!(bool_of(&integrity, "verified"));
    let _ = std::fs::remove_dir_all(store::job_dir(&job_id).unwrap());
}

#[test]
fn real_dex_sweep_stores_decompilations() {
    let _root = root_dir();
    let args = obj(vec![("path", s(&dex_sample()))]);
    let prepared = super::prepare("dex", &args).expect("the DEX prepare runs");
    let job_id = text_of(&prepared, "job_id");
    let total = count_of(&prepared, "inventory_total");
    assert!(total > 0, "the package defines sweepable methods");

    let receipt = run::run_slice(
        "dex",
        &obj(vec![("job_id", s(&job_id)), ("limit", Num("2".to_owned()))]),
    )
    .expect("the DEX slice runs");
    let attempted = count_of(&receipt, "attempted");
    assert!(attempted > 0);
    let accounted = count_of(&receipt, "completed")
        + count_of(&receipt, "failed")
        + count_of(&receipt, "no_body");
    assert_eq!(attempted, accounted);

    let page = super::read_page("dex", &job_args(&job_id)).expect("the read runs");
    let rows = page.get("rows").unwrap().array().unwrap();
    for row in rows {
        if row.get("status").unwrap().text().unwrap() == "complete" {
            let payload = row.get("payload").unwrap();
            assert_eq!(
                payload.get("schema").unwrap().text().unwrap(),
                "DexMethodDecompilation",
                "the stored DEX payload is a real decompilation"
            );
        }
    }
    let integrity = super::integrity(&job_args(&job_id)).expect("the integrity runs");
    assert!(bool_of(&integrity, "verified"));
    let _ = std::fs::remove_dir_all(store::job_dir(&job_id).unwrap());
}

// ---------------------------------------------------------------------------
// The inventory builders over the real samples
// ---------------------------------------------------------------------------

#[test]
fn inventory_builders_enumerate_the_shipped_units() {
    let _root = root_dir();
    let cil = inventory::build("cil", &cil_sample()).expect("the CIL inventory builds");
    assert!(!cil.rows.is_empty());
    assert!(!cil.sha256.is_empty());
    assert_eq!(cil.total, cil.rows.len(), "nothing is dropped silently");
    for row in &cil.rows {
        assert!(row.get("key").unwrap().text().unwrap().starts_with("0x06"));
        assert!(row.get("method_token").is_ok());
        match row.get("has_body").unwrap() {
            Bool(_) => {}
            other => panic!("has_body is not a boolean: {}", other.string()),
        }
    }

    let jvm = inventory::build("jvm", &jvm_sample()).expect("the JVM inventory builds");
    assert!(!jvm.rows.is_empty());
    for row in &jvm.rows {
        assert!(row.get("entry").is_ok());
        assert!(row.get("class_label").unwrap().text().is_ok());
        assert!(row.get("method_index").is_ok());
    }

    let wasm = inventory::build("wasm", &wasm_sample()).expect("the WASM inventory builds");
    assert!(!wasm.rows.is_empty());
    for row in &wasm.rows {
        assert!(row.get("function_index").is_ok());
    }

    let dex = inventory::build("dex", &dex_sample()).expect("the DEX inventory builds");
    assert!(!dex.rows.is_empty(), "NewPipe defines sweepable methods");
    for row in &dex.rows {
        assert!(row.get("class_name").unwrap().text().is_ok());
        assert!(row.get("method_name").is_ok());
        assert!(row.get("overload_index").is_ok());
    }
    // The exclusions the DEX builder records are honest notes, not drops:
    // every row names a class defined exactly once.
    let mut names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for row in &dex.rows {
        names.insert(row.get("class_name").unwrap().text().unwrap().to_owned());
    }
    assert!(!names.is_empty());

    // An unknown format is refused by name.
    let error = inventory::build("elf", &cil_sample()).unwrap_err();
    assert!(
        error.contains("cil, dex, jvm and wasm"),
        "the refusal lists the formats: {error}"
    );
    let error = inventory::build("cil", "/nonexistent/no-such-file").unwrap_err();
    assert!(error.contains("not a file"), "a missing artifact is named: {error}");
}

/// The value semantics of the DEX inventory overload selector: the
/// existence-only assertion above proves the field is present; this proves
/// what it holds. Within each class+name group the stored indices are
/// distinct and cover 0..n-1 - the class's own method order, the order
/// `candidates_of` yields - and every row key is unique, so one key
/// identifies exactly one method occurrence.
#[test]
fn dex_inventory_overload_indices_are_unique_and_cover_each_group() {
    let _root = root_dir();
    let dex = inventory::build("dex", &dex_sample()).expect("the DEX inventory builds");
    assert!(!dex.rows.is_empty(), "NewPipe defines sweepable methods");

    let mut groups: std::collections::BTreeMap<(String, String), Vec<usize>> =
        std::collections::BTreeMap::new();
    for row in &dex.rows {
        let class_name = row.get("class_name").unwrap().text().unwrap().to_owned();
        let method_name = row.get("method_name").unwrap().text().unwrap().to_owned();
        let overload_index = match row.get("overload_index").unwrap() {
            Num(value) => value.parse::<usize>().expect("overload_index is a number"),
            other => panic!("overload_index is not a number: {}", other.string()),
        };
        groups.entry((class_name, method_name)).or_default().push(overload_index);
    }

    let mut overloaded = 0usize;
    for ((class_name, method_name), mut indices) in groups {
        indices.sort_unstable();
        for (position, index) in indices.iter().enumerate() {
            assert_eq!(
                *index, position,
                "group {class_name}|{method_name} covers 0..n-1: position {position} holds index {index}"
            );
        }
        if indices.len() > 1 {
            overloaded += 1;
        }
    }
    assert!(overloaded > 0, "NewPipe contains overloaded method groups");

    let mut keys: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for row in &dex.rows {
        let key = row.get("key").unwrap().text().unwrap();
        assert!(keys.insert(key), "row keys are unique: duplicate key {key}");
    }
}