//! Cross-platform RLLM data root, crash-safe atomic writes, and a hash-chained NDJSON ledger.
//!
//! Paths resolve to absolute directories only. Relative fallbacks such as ".", "./learned",
//! "analysis-data", and /tmp are refused so a crashed or misconfigured process never
//! scatters state under the current working directory.
use super::{obj, parse, s, Json, Result};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Inputs for data-root resolution. Tests inject these so they need not mutate process env.
#[derive(Clone, Debug, Default)]
pub struct DataRootInputs {
    pub rllm_data_dir: Option<PathBuf>,
    pub rea_data_dir: Option<PathBuf>,
    pub files_dir: Option<PathBuf>,
    pub local_app_data: Option<PathBuf>,
    pub user_profile: Option<PathBuf>,
    pub xdg_data_home: Option<PathBuf>,
    pub home: Option<PathBuf>,
    pub android: bool,
    pub windows: bool,
}

fn env_nonempty(key: &str) -> Option<String> {
    let value = std::env::var(key).ok()?;
    if value.is_empty() || value.contains('\0') || value.len() > 32768 {
        return None;
    }
    Some(value)
}

fn env_path(key: &str) -> Option<PathBuf> {
    env_nonempty(key).map(PathBuf::from)
}

fn forbidden_root(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    raw == "."
        || raw == ".."
        || raw == "./"
        || raw.starts_with("./")
        || raw.starts_with(".\\")
        || raw == "/tmp"
        || raw.starts_with("/tmp/")
        || raw == "analysis-data"
        || raw.ends_with("/analysis-data")
}

fn absolute_only(path: &Path) -> Option<PathBuf> {
    if path.as_os_str().is_empty() || !path.is_absolute() || forbidden_root(path) {
        return None;
    }
    if path.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        return None;
    }
    Some(path.to_path_buf())
}

/// Android / test paths that look absolute on the host that set them (including
/// Windows-style roots when the resolver is evaluating a Windows or Android profile).
fn usable_root(path: &Path, relax_absolute: bool) -> Option<PathBuf> {
    if path.as_os_str().is_empty()
        || forbidden_root(path)
        || path.components().any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    if path.is_absolute() || relax_absolute {
        return Some(path.to_path_buf());
    }
    None
}

fn android_files_from_process() -> Option<PathBuf> {
    if let Ok(guard) = super::peer_sync::files_dir_slot_for_data_root().lock() {
        if let Some(path) = guard.clone() {
            return absolute_only(&path);
        }
    }
    env_path("RLLM_FILES_DIR")
        .and_then(|p| absolute_only(&p))
        .or_else(|| env_path("RLLM_APP_FILES").and_then(|p| absolute_only(&p)))
}

/// Build process inputs from the environment. Relative `RLLM_DATA_DIR` is ignored.
pub fn process_inputs() -> DataRootInputs {
    DataRootInputs {
        rllm_data_dir: env_path("RLLM_DATA_DIR"),
        rea_data_dir: env_path("REA_DATA_DIR"),
        files_dir: android_files_from_process(),
        local_app_data: env_path("LOCALAPPDATA"),
        user_profile: env_path("USERPROFILE"),
        xdg_data_home: env_path("XDG_DATA_HOME"),
        home: env_path("HOME"),
        android: cfg!(target_os = "android"),
        windows: cfg!(windows),
    }
}

fn android_root_from_rea(rea: &Path) -> Option<PathBuf> {
    let name = rea.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if name.eq_ignore_ascii_case("rea") {
        rea.parent().map(|p| p.to_path_buf())
    } else {
        Some(rea.to_path_buf())
    }
}

/// Resolve the canonical RLLM data root from injected inputs.
pub fn resolve_data_root(inputs: &DataRootInputs) -> Result<PathBuf> {
    if let Some(dir) = &inputs.rllm_data_dir {
        if let Some(abs) = absolute_only(dir) {
            return Ok(abs);
        }
        // Relative RLLM_DATA_DIR is rejected: never join it to CWD.
    }

    if inputs.android {
        if let Some(rea) = inputs.rea_data_dir.as_ref().and_then(|p| usable_root(p, true)) {
            if let Some(root) = android_root_from_rea(&rea).and_then(|p| usable_root(&p, true)) {
                return Ok(root);
            }
        }
        if let Some(files) = inputs.files_dir.as_ref().and_then(|p| usable_root(p, true)) {
            return Ok(files);
        }
        return Err("Android data root is not configured to an absolute app-private path".into());
    }

    if inputs.windows {
        if let Some(base) = inputs.local_app_data.as_ref().and_then(|p| usable_root(p, true)) {
            return Ok(base.join("rllm"));
        }
        if let Some(profile) = inputs.user_profile.as_ref().and_then(|p| usable_root(p, true)) {
            return Ok(profile.join("AppData").join("Local").join("rllm"));
        }
        return Err("Windows data root needs LOCALAPPDATA or USERPROFILE".into());
    }

    if let Some(xdg) = &inputs.xdg_data_home {
        if let Some(abs) = absolute_only(xdg) {
            return Ok(abs.join("rllm"));
        }
    }
    if let Some(home) = &inputs.home {
        if let Some(abs) = absolute_only(home) {
            return Ok(abs.join(".local").join("share").join("rllm"));
        }
    }
    Err("RLLM data root could not be resolved to an absolute path".into())
}

/// Canonical absolute data root for this process.
pub fn data_root() -> Result<PathBuf> {
    resolve_data_root(&process_inputs())
}

fn path_under_root(name: &str) -> Result<PathBuf> {
    Ok(data_root()?.join(name))
}

fn ensure_under_root(name: &str) -> Result<PathBuf> {
    let dir = path_under_root(name)?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("Could not create {}: {e}", dir.display()))?;
    Ok(dir)
}

pub fn learned_dir() -> Result<PathBuf> {
    ensure_under_root("learned")
}
pub fn exploration_dir() -> Result<PathBuf> {
    ensure_under_root("exploration")
}
pub fn rea_dir() -> Result<PathBuf> {
    ensure_under_root("rea")
}
pub fn scratch_dir() -> Result<PathBuf> {
    ensure_under_root("scratch")
}
pub fn runtime_loop_dir() -> Result<PathBuf> {
    ensure_under_root("runtime-loop")
}
pub fn device_tools_dir() -> Result<PathBuf> {
    ensure_under_root("device-tools")
}

/// Absolute path for a named subdirectory without creating it.
pub fn subdir_path(name: &str) -> Result<PathBuf> {
    path_under_root(name)
}

/// Create (on demand) a named subdirectory of the data root and return it.
pub fn subdir(name: &str) -> Result<PathBuf> {
    match name {
        "learned" => learned_dir(),
        "exploration" => exploration_dir(),
        "rea" => rea_dir(),
        "scratch" => scratch_dir(),
        "runtime-loop" => runtime_loop_dir(),
        "device-tools" => device_tools_dir(),
        other => ensure_under_root(other),
    }
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Crash-safe replace: write to a unique temp in the same directory, sync, rename,
/// then best-effort fsync the parent on Unix. Failures remove the temp and leave
/// the previous target intact. Torn leftover temps are never the live file.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "atomic write target needs a parent directory"))?;
    std::fs::create_dir_all(parent)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("target");
    let tmp = parent.join(format!(
        ".{name}.{}.{}.tmp",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let write_result = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(error) = write_result {
        let _ = std::fs::remove_file(&tmp);
        return Err(error);
    }
    if let Err(error) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(error);
    }
    #[cfg(unix)]
    {
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    crate::self_build::sha256(bytes)
}

const GENESIS_PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn ledger_line_body(payload: &Json, prev_sha256: &str) -> Json {
    obj(vec![
        ("payload", payload.clone()),
        ("prev_sha256", s(prev_sha256)),
    ])
}

fn entry_sha256_of(body: &Json) -> String {
    sha256_hex(body.string().as_bytes())
}

fn read_ledger_bytes(path: &Path) -> std::io::Result<Vec<u8>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}

fn parse_ledger_entry(line: &str) -> Result<(Json, String, String)> {
    let value = parse(line).map_err(|e| format!("ledger entry is not JSON: {e}"))?;
    let prev = match &value {
        Json::Obj(fields) => fields
            .get("prev_sha256")
            .and_then(|v| v.text().ok())
            .unwrap_or("")
            .to_string(),
        _ => return Err("ledger entry must be an object".into()),
    };
    let entry = match &value {
        Json::Obj(fields) => fields
            .get("entry_sha256")
            .and_then(|v| v.text().ok())
            .unwrap_or("")
            .to_string(),
        _ => String::new(),
    };
    if prev.len() != 64 || !prev.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("ledger entry has an invalid prev_sha256".into());
    }
    if entry.len() != 64 || !entry.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("ledger entry has an invalid entry_sha256".into());
    }
    let payload = match &value {
        Json::Obj(fields) => fields.get("payload").cloned().unwrap_or(Json::Null),
        _ => Json::Null,
    };
    let body = ledger_line_body(&payload, &prev);
    let expect = entry_sha256_of(&body);
    if expect != entry {
        return Err("ledger entry_sha256 does not match entry content".into());
    }
    Ok((value, prev, entry))
}

/// Append one hash-chained NDJSON ledger entry. Durably synced.
pub fn append_ledger(path: &Path, payload: &Json) -> Result<()> {
    let bytes = read_ledger_bytes(path).map_err(|e| format!("Could not read ledger {}: {e}", path.display()))?;
    let text = String::from_utf8_lossy(&bytes);
    let mut last_hash = GENESIS_PREV.to_string();
    for (index, line) in text.split_inclusive('\n').enumerate() {
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            continue;
        }
        if !line.ends_with('\n') {
            return Err(format!(
                "ledger {} ends with a truncated line; run recover_ledger before appending",
                path.display()
            ));
        }
        let (_, _, entry) = parse_ledger_entry(trimmed)
            .map_err(|e| format!("ledger {} line {}: {e}", path.display(), index + 1))?;
        last_hash = entry;
    }
    let body = ledger_line_body(payload, &last_hash);
    let entry_hash = entry_sha256_of(&body);
    let mut line = obj(vec![
        ("payload", payload.clone()),
        ("prev_sha256", s(&last_hash)),
        ("entry_sha256", s(&entry_hash)),
    ])
    .string();
    line.push('\n');

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("Could not create {}: {e}", parent.display()))?;
        }
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("Could not append ledger {}: {e}", path.display()))?;
    file.write_all(line.as_bytes())
        .map_err(|e| format!("Could not append ledger {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("Could not sync ledger {}: {e}", path.display()))?;
    Ok(())
}

/// How many valid chained entries remain after recovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerRecovery {
    pub entries: usize,
    pub truncated_tail: bool,
}

/// Verify the ledger chain. A truncated or invalid *last* line is dropped and the
/// file is rewritten to the last valid entry. A corrupt line in the middle is an error.
pub fn recover_ledger(path: &Path) -> Result<LedgerRecovery> {
    let bytes = read_ledger_bytes(path).map_err(|e| format!("Could not read ledger {}: {e}", path.display()))?;
    if bytes.is_empty() {
        return Ok(LedgerRecovery {
            entries: 0,
            truncated_tail: false,
        });
    }
    let text = String::from_utf8_lossy(&bytes);
    let mut valid: Vec<String> = Vec::new();
    let mut expect_prev = GENESIS_PREV.to_string();
    let mut truncated_tail = false;
    let chunks: Vec<&str> = text.split_inclusive('\n').collect();
    for (index, chunk) in chunks.iter().enumerate() {
        let is_last = index + 1 == chunks.len();
        let has_newline = chunk.ends_with('\n');
        let trimmed = chunk.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            continue;
        }
        if is_last && !has_newline {
            truncated_tail = true;
            break;
        }
        match parse_ledger_entry(trimmed) {
            Ok((_, prev, entry)) => {
                if prev != expect_prev {
                    if is_last {
                        truncated_tail = true;
                        break;
                    }
                    return Err(format!(
                        "ledger {} line {}: hash chain broken",
                        path.display(),
                        index + 1
                    ));
                }
                expect_prev = entry;
                valid.push(format!("{trimmed}\n"));
            }
            Err(_) if is_last => {
                truncated_tail = true;
                break;
            }
            Err(error) => {
                return Err(format!(
                    "ledger {} line {}: {error}",
                    path.display(),
                    index + 1
                ));
            }
        }
    }
    if truncated_tail || valid.len() < chunks.iter().filter(|c| !c.trim_end_matches(&['\r', '\n'][..]).is_empty()).count() {
        let rebuilt = valid.concat();
        write_atomic(path, rebuilt.as_bytes())
            .map_err(|e| format!("Could not rewrite recovered ledger {}: {e}", path.display()))?;
    }
    Ok(LedgerRecovery {
        entries: valid.len(),
        truncated_tail,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn checks_scratch(label: &str) -> PathBuf {
        let root = std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join("output")
            .join("checks")
            .join(format!("g6-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn crash_safe_atomic_persistence_across_roots() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let scratch = checks_scratch("atomic");

        // (a) resolver inputs — never CWD "." or /tmp
        let abs = scratch.join("root-a");
        std::fs::create_dir_all(&abs).unwrap();
        assert_eq!(
            resolve_data_root(&DataRootInputs {
                rllm_data_dir: Some(abs.clone()),
                ..DataRootInputs::default()
            })
            .unwrap(),
            abs
        );
        // Relative RLLM_DATA_DIR must be ignored (never joined to CWD); HOME then wins.
        assert_eq!(
            resolve_data_root(&DataRootInputs {
                rllm_data_dir: Some(PathBuf::from("relative-data")),
                home: Some(PathBuf::from("/home/someone")),
                ..DataRootInputs::default()
            })
            .unwrap(),
            PathBuf::from("/home/someone").join(".local").join("share").join("rllm")
        );
        assert_eq!(
            resolve_data_root(&DataRootInputs {
                rllm_data_dir: Some(PathBuf::from("./not-allowed")),
                home: Some(PathBuf::from("/home/someone")),
                ..DataRootInputs::default()
            })
            .unwrap(),
            PathBuf::from("/home/someone").join(".local").join("share").join("rllm")
        );
        assert!(resolve_data_root(&DataRootInputs {
            rllm_data_dir: Some(PathBuf::from("relative-only")),
            ..DataRootInputs::default()
        })
        .is_err());
        assert_eq!(
            resolve_data_root(&DataRootInputs {
                xdg_data_home: Some(PathBuf::from("/var/xdg")),
                home: Some(PathBuf::from("/home/someone")),
                ..DataRootInputs::default()
            })
            .unwrap(),
            PathBuf::from("/var/xdg").join("rllm")
        );
        assert_eq!(
            resolve_data_root(&DataRootInputs {
                home: Some(PathBuf::from("/home/someone")),
                ..DataRootInputs::default()
            })
            .unwrap(),
            PathBuf::from("/home/someone").join(".local").join("share").join("rllm")
        );
        assert_eq!(
            resolve_data_root(&DataRootInputs {
                windows: true,
                local_app_data: Some(PathBuf::from(r"C:\Users\app\AppData\Local")),
                ..DataRootInputs::default()
            })
            .unwrap(),
            PathBuf::from(r"C:\Users\app\AppData\Local").join("rllm")
        );
        assert_eq!(
            resolve_data_root(&DataRootInputs {
                android: true,
                rea_data_dir: Some(PathBuf::from("/data/user/0/com.local.client/files/rea")),
                ..DataRootInputs::default()
            })
            .unwrap(),
            PathBuf::from("/data/user/0/com.local.client/files")
        );
        assert!(resolve_data_root(&DataRootInputs::default()).is_err());
        assert!(resolve_data_root(&DataRootInputs {
            rllm_data_dir: Some(PathBuf::from(".")),
            ..DataRootInputs::default()
        })
        .is_err());
        assert!(resolve_data_root(&DataRootInputs {
            rllm_data_dir: Some(PathBuf::from("/tmp")),
            ..DataRootInputs::default()
        })
        .is_err());
        assert!(resolve_data_root(&DataRootInputs {
            rllm_data_dir: Some(PathBuf::from("/tmp/rllm")),
            ..DataRootInputs::default()
        })
        .is_err());

        // Live module paths stay absolute and off CWD when a normal absolute root is set.
        let cwd = std::env::current_dir().unwrap();
        let before_learned = cwd.join("learned").exists();
        let before_exploration = cwd.join("exploration").exists();
        let before_analysis = cwd.join("analysis-data").exists();
        let prev_rllm = std::env::var_os("RLLM_DATA_DIR");
        let prev_rea = std::env::var_os("REA_DATA_DIR");
        let prev_learned = std::env::var_os("RLLM_LEARNED_DIR");
        let module_root = scratch.join("module-root");
        std::fs::create_dir_all(module_root.join("learned")).unwrap();
        std::env::set_var("RLLM_DATA_DIR", &module_root);
        // Gap 1: learned must follow RLLM_DATA_DIR without needing RLLM_LEARNED_DIR.
        std::env::remove_var("RLLM_LEARNED_DIR");
        std::env::remove_var("REA_DATA_DIR");

        let learned = super::super::peer_sync::learned_dir().unwrap();
        assert!(learned.is_absolute(), "learned_dir must be absolute: {}", learned.display());
        assert_eq!(learned, module_root.join("learned"));
        assert_ne!(learned, cwd.join("learned"));

        let graph = super::super::artex::graph_path_for_test().unwrap();
        assert!(graph.is_absolute(), "graph_path must be absolute: {}", graph.display());
        assert_eq!(graph, module_root.join("exploration").join("graph.json"));
        assert!(!graph.starts_with(&cwd.join("exploration")), "exploration must not be under CWD");

        let rea = super::super::rea_tool::data_dir_for_test();
        assert!(rea.is_absolute(), "rea data_dir must be absolute: {}", rea.display());
        assert_eq!(rea, module_root.join("rea"));
        assert_ne!(rea, PathBuf::from("analysis-data"));

        match prev_rllm {
            Some(v) => std::env::set_var("RLLM_DATA_DIR", v),
            None => std::env::remove_var("RLLM_DATA_DIR"),
        }
        match prev_rea {
            Some(v) => std::env::set_var("REA_DATA_DIR", v),
            None => std::env::remove_var("REA_DATA_DIR"),
        }
        match prev_learned {
            Some(v) => std::env::set_var("RLLM_LEARNED_DIR", v),
            None => std::env::remove_var("RLLM_LEARNED_DIR"),
        }

        // Resolution itself must not create CWD fallbacks.
        let _ = resolve_data_root(&process_inputs());
        assert_eq!(cwd.join("learned").exists(), before_learned);
        assert_eq!(cwd.join("exploration").exists(), before_exploration);
        assert_eq!(cwd.join("analysis-data").exists(), before_analysis);

        // (b) atomic write with a torn leftover temp beside the live file
        let live = scratch.join("state.json");
        write_atomic(&live, b"{\"ok\":1}").unwrap();
        assert_eq!(std::fs::read(&live).unwrap(), b"{\"ok\":1}");
        let torn = scratch.join(format!(".state.json.{}.999.tmp", std::process::id()));
        std::fs::write(&torn, b"PARTIAL-GARBAGE").unwrap();
        assert_eq!(std::fs::read(&live).unwrap(), b"{\"ok\":1}");
        write_atomic(&live, b"{\"ok\":2}").unwrap();
        assert_eq!(std::fs::read(&live).unwrap(), b"{\"ok\":2}");
        // Our write left no temps of its own; the simulated crash leftover may remain
        // but must not be the live file and must not block the new write.
        let leftover_ours: Vec<_> = std::fs::read_dir(&scratch)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".state.json.") && n.ends_with(".tmp") && !n.ends_with(".999.tmp"))
            .collect();
        assert!(
            leftover_ours.is_empty(),
            "write_atomic left temp files: {leftover_ours:?}"
        );
        assert_eq!(std::fs::read_to_string(&torn).unwrap(), "PARTIAL-GARBAGE");

        // (c) ledger append, truncate recovery, continued chain
        let ledger = scratch.join("events.ndjson");
        append_ledger(&ledger, &obj(vec![("n", Json::Num("1".into()))])).unwrap();
        append_ledger(&ledger, &obj(vec![("n", Json::Num("2".into()))])).unwrap();
        append_ledger(&ledger, &obj(vec![("n", Json::Num("3".into()))])).unwrap();
        let recovered = recover_ledger(&ledger).unwrap();
        assert_eq!(recovered.entries, 3);
        assert!(!recovered.truncated_tail);

        let mut raw = std::fs::read(&ledger).unwrap();
        while raw.last() == Some(&b'\n') {
            // keep the final newline of the last good entry; then append a torn fragment
            break;
        }
        raw.extend_from_slice(br#"{"payload":{"n":"4","partial":"#);
        std::fs::write(&ledger, &raw).unwrap();

        let recovered = recover_ledger(&ledger).unwrap();
        assert_eq!(recovered.entries, 3);
        assert!(recovered.truncated_tail);
        let after = std::fs::read_to_string(&ledger).unwrap();
        assert!(after.ends_with('\n'));
        assert!(!after.contains("partial"));
        assert_eq!(recover_ledger(&ledger).unwrap().entries, 3);

        append_ledger(&ledger, &obj(vec![("n", Json::Num("4".into()))])).unwrap();
        let recovered = recover_ledger(&ledger).unwrap();
        assert_eq!(recovered.entries, 4);
        assert!(!recovered.truncated_tail);

        // Torn tail whose bytes are valid JSON but lack a trailing newline must be dropped;
        // the next append must chain from the last fully newline-terminated entry.
        let good = std::fs::read_to_string(&ledger).unwrap();
        assert!(good.ends_with('\n'));
        let body = ledger_line_body(&obj(vec![("n", Json::Num("5".into()))]), &{
            let last = good.lines().last().unwrap();
            parse_ledger_entry(last).unwrap().2
        });
        let entry_hash = entry_sha256_of(&body);
        let last_prev = parse_ledger_entry(good.lines().last().unwrap()).unwrap().2;
        let torn_valid = obj(vec![
            ("payload", obj(vec![("n", Json::Num("5".into()))])),
            ("prev_sha256", s(&last_prev)),
            ("entry_sha256", s(&entry_hash)),
        ])
        .string();
        // Intentionally omit the trailing newline — a crash mid-write can look like this.
        let mut with_torn = good.into_bytes();
        with_torn.extend_from_slice(torn_valid.as_bytes());
        assert!(!torn_valid.ends_with('\n'));
        std::fs::write(&ledger, &with_torn).unwrap();
        let recovered = recover_ledger(&ledger).unwrap();
        assert_eq!(recovered.entries, 4);
        assert!(recovered.truncated_tail);
        assert!(!std::fs::read_to_string(&ledger).unwrap().contains(r#""n":"5""#));
        append_ledger(&ledger, &obj(vec![("n", Json::Num("5".into()))])).unwrap();
        let recovered = recover_ledger(&ledger).unwrap();
        assert_eq!(recovered.entries, 5);
        assert!(!recovered.truncated_tail);

        // Middle corruption must error, not silently drop.
        let mut lines: Vec<String> = std::fs::read_to_string(&ledger)
            .unwrap()
            .lines()
            .map(|l| l.to_string())
            .collect();
        assert!(lines.len() >= 3);
        lines[1] = r#"{"payload":{"n":"X"},"prev_sha256":"00","entry_sha256":"11"}"#.into();
        let broken = format!("{}\n", lines.join("\n"));
        std::fs::write(&ledger, broken).unwrap();
        assert!(recover_ledger(&ledger).is_err());

        let _ = std::fs::remove_dir_all(&scratch);
    }
}
