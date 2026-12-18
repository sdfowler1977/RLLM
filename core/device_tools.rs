//! RLLM-owned dynamic device-tool installer, registry, and sandboxed live runtime.
//! Secrets are injected only through private child env vars and never serialized
//! into blueprints, logs, argv, registry.json, or sync manifests.

use super::rea_owned::{get, text};
use super::{obj, parse, s, Json, Result};
use super::Json::*;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub(crate) const TOOL: &str = "device_tool";
pub(crate) const REFERENCE: &str = "device_tool(action,...) installs, invokes, lists, inspects, disables, or rolls back REA GAP-8 device tools under the RLLM data root. action install verifies SHA-256 and R-rules, compiles tool_rs with rustc --edition 2021 -D warnings, validates --describe, and atomically updates candidate/lkg plus registry.json. action invoke injects required sealed slots only through RLLM_SECRET_<SLOT> env vars, then scrubs stdout/stderr before return. Secrets never appear in argv, blueprints, registry.json, or logs.";

const REGISTRY: &str = "registry.json";
const DEVICE_TOOLS: &str = "device-tools";
const REQUIRED_DESCRIBE: &[&str] = &[
    "name",
    "description",
    "inputSchema",
    "required_secret_slots",
    "protocol_class",
    "blueprint_id",
    "revision",
];

fn data_root_from_state(st: &Json) -> Result<PathBuf> {
    let override_root = text(st, "data_root");
    if !override_root.is_empty() {
        return Ok(PathBuf::from(override_root));
    }
    crate::data_root::data_root()
}

fn tools_root(data_root: &Path) -> PathBuf {
    data_root.join(DEVICE_TOOLS)
}

fn registry_path(data_root: &Path) -> PathBuf {
    tools_root(data_root).join(REGISTRY)
}

fn tool_dir(data_root: &Path, tool_id: &str) -> PathBuf {
    tools_root(data_root).join(tool_id)
}

pub(crate) fn accept_tool_id(tool_id: &str) -> Result<()> {
    if tool_id.is_empty() || tool_id.len() > 128 {
        return Err("tool_id must be 1 to 128 characters".into());
    }
    if tool_id.contains("..")
        || tool_id.contains('/')
        || tool_id.contains('\\')
        || tool_id.contains('\0')
        || !tool_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("tool_id must not contain path traversal or forbidden characters".into());
    }
    Ok(())
}

fn forbidden_patterns(source: &str) -> Result<()> {
    let lower = source.to_ascii_lowercase();
    for needle in ["python3", "#!/usr/bin/env python", "/tmp", "/home/shawn"] {
        if lower.contains(needle) || source.contains(needle) {
            return Err(format!("device tool rejected by R-rules check: contains {needle}"));
        }
    }
    // Match bare "python" without catching already-handled python3.
    if lower.split(|c: char| !c.is_ascii_alphanumeric()).any(|tok| tok == "python") {
        return Err("device tool rejected by R-rules check: contains python".into());
    }
    for needle in [
        "api_key=",
        "apikey=",
        "secret=",
        "password=",
        "bearer ",
        "sk-live-",
        "sk-test-",
    ] {
        if lower.contains(needle) {
            return Err("device tool rejected by R-rules check: contains forbidden secret pattern".into());
        }
    }
    Ok(())
}

fn verify_sha256(expected: &str, bytes: &[u8]) -> Result<()> {
    let got = crate::self_build::sha256(bytes);
    let expect = expected.trim().to_ascii_lowercase();
    if expect.len() != 64 || !expect.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("sha256 must be a 64-character hex digest".into());
    }
    if got != expect {
        return Err(format!("sha256 mismatch: expected {expect}, got {got}"));
    }
    Ok(())
}

fn rustc_command() -> PathBuf {
    if let Ok(root) = std::env::var("CLIENT_RUST") {
        let candidate = PathBuf::from(root).join("bin").join("rustc");
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from("rustc")
}

fn host_target_triple() -> String {
    let Ok(out) = Command::new(rustc_command()).arg("-vV").output() else {
        return String::new();
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("host: ").map(str::trim).map(str::to_string))
        .unwrap_or_default()
}

fn load_registry(data_root: &Path) -> Json {
    let Ok(raw) = std::fs::read_to_string(registry_path(data_root)) else {
        return obj(vec![("tools", Arr(vec![]))]);
    };
    match parse(&raw) {
        Ok(value @ Obj(_)) => value,
        _ => obj(vec![("tools", Arr(vec![]))]),
    }
}

fn save_registry(data_root: &Path, doc: &Json) -> Result<()> {
    std::fs::create_dir_all(tools_root(data_root))
        .map_err(|e| format!("Could not create device-tools directory: {e}"))?;
    crate::data_root::write_atomic(&registry_path(data_root), doc.string().as_bytes())
        .map_err(|e| format!("Could not write device-tool registry: {e}"))
}

fn registry_rows(doc: &Json) -> Vec<Json> {
    match get(doc, "tools") {
        Arr(rows) => rows.clone(),
        _ => Vec::new(),
    }
}

fn put_registry_row(doc: &mut Json, row: Json) {
    let tool_id = text(&row, "tool_id");
    let mut rows = registry_rows(doc);
    if let Some(existing) = rows.iter_mut().find(|entry| text(entry, "tool_id") == tool_id) {
        *existing = row;
    } else {
        rows.push(row);
    }
    if let Obj(fields) = doc {
        fields.insert("tools".into(), Arr(rows));
    }
}

fn find_registry_row<'a>(doc: &'a Json, tool_id: &str) -> Option<&'a Json> {
    match get(doc, "tools") {
        Arr(rows) => rows.iter().find(|row| text(row, "tool_id") == tool_id),
        _ => None,
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn write_text(path: &Path, body: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    crate::data_root::write_atomic(path, body.as_bytes())
        .map_err(|e| format!("Could not write {}: {e}", path.display()))
}

fn copy_tree(from: &Path, to: &Path) -> Result<()> {
    if to.exists() {
        std::fs::remove_dir_all(to).map_err(|e| format!("Could not clear {}: {e}", to.display()))?;
    }
    std::fs::create_dir_all(to).map_err(|e| format!("Could not create {}: {e}", to.display()))?;
    for entry in std::fs::read_dir(from).map_err(|e| format!("{}: {e}", from.display()))? {
        let entry = entry.map_err(|e| format!("{}: {e}", from.display()))?;
        let src = entry.path();
        let dest = to.join(entry.file_name());
        let meta = entry.metadata().map_err(|e| format!("{}: {e}", src.display()))?;
        if meta.is_dir() {
            copy_tree(&src, &dest)?;
        } else {
            std::fs::copy(&src, &dest).map_err(|e| format!("Could not copy {}: {e}", src.display()))?;
        }
    }
    Ok(())
}

fn binary_name() -> &'static str {
    if cfg!(windows) {
        "tool.exe"
    } else {
        "tool"
    }
}

fn active_bin(data_root: &Path, tool_id: &str, active: &str) -> PathBuf {
    tool_dir(data_root, tool_id).join(active).join(binary_name())
}

fn remove_scratch(path: &Path) {
    let _ = std::fs::remove_dir_all(path);
}

fn mark_executable(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(path)
            .map_err(|e| format!("Could not set executable bit: {e}"))?
            .permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms).map_err(|e| format!("Could not set executable bit: {e}"))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn compile_tool_rs(data_root: &Path, tool_id: &str, tool_rs: &str) -> Result<(PathBuf, PathBuf)> {
    static N: AtomicU64 = AtomicU64::new(0);
    let scratch = data_root.join("scratch").join(format!(
        "build-{}-{}-{}",
        tool_id,
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&scratch).map_err(|e| format!("Could not create scratch build dir: {e}"))?;
    let src = scratch.join("tool.rs");
    let bin = scratch.join(binary_name());
    std::fs::write(&src, tool_rs).map_err(|e| format!("Could not write tool.rs: {e}"))?;
    let status = Command::new(rustc_command())
        .arg("--edition")
        .arg("2021")
        .arg("-D")
        .arg("warnings")
        .arg("-o")
        .arg(&bin)
        .arg(&src)
        .status()
        .map_err(|e| format!("rustc failed to start: {e}"))?;
    if !status.success() {
        remove_scratch(&scratch);
        return Err("rustc --edition 2021 -D warnings failed for device tool".into());
    }
    if !bin.is_file() {
        remove_scratch(&scratch);
        return Err("rustc did not produce a device tool binary".into());
    }
    Ok((scratch, bin))
}

fn run_describe(bin: &Path) -> Result<Json> {
    let output = Command::new(bin)
        .arg("--describe")
        .output()
        .map_err(|e| format!("device tool --describe failed to start: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "device tool --describe exited {}",
            output.status.code().unwrap_or(-1)
        ));
    }
    let stdout = String::from_utf8(output.stdout).map_err(|_| "device tool --describe stdout is not UTF-8".to_string())?;
    let doc = parse(stdout.trim()).map_err(|e| format!("device tool --describe JSON invalid: {e}"))?;
    validate_describe(&doc)?;
    Ok(doc)
}

fn validate_describe(doc: &Json) -> Result<()> {
    let Obj(fields) = doc else {
        return Err("device tool --describe must return a JSON object".into());
    };
    for key in REQUIRED_DESCRIBE {
        if !fields.contains_key(*key) {
            return Err(format!("device tool --describe missing required field {key}"));
        }
    }
    match get(doc, "required_secret_slots") {
        Arr(rows) => {
            for row in rows {
                let name = row.text().unwrap_or("");
                if name.is_empty() {
                    return Err("required_secret_slots entries must be strings".into());
                }
                crate::application::sealed_slot::accept_slot_name(name)?;
            }
        }
        _ => return Err("required_secret_slots must be an array of strings".into()),
    }
    Ok(())
}

fn blueprint_text(args: &Json) -> Result<String> {
    match get(args, "blueprint") {
        Obj(_) => Ok(get(args, "blueprint").string()),
        Str(value) => Ok(value.clone()),
        Null => Err("blueprint is required".into()),
        _ => Err("blueprint must be a JSON object or string".into()),
    }
}

/// Install a device tool into `data_root` using the same SHA-256, R-rules,
/// compile-or-prebuilt, and `--describe` verification as the `device_tool`
/// install action. Peer sync reuses this path so activation is never a
/// side-channel around the G2 checks.
pub(crate) fn install_for_root(data_root: &Path, args: &Json) -> Result<Json> {
    install(data_root, args)
}

fn install(data_root: &Path, args: &Json) -> Result<Json> {
    let tool_id = text(args, "tool_id");
    accept_tool_id(&tool_id)?;
    let blueprint = blueprint_text(args)?;
    let usage_recipe = text(args, "usage_recipe");
    if usage_recipe.is_empty() {
        return Err("usage_recipe is required".into());
    }
    let tool_rs = text(args, "tool_rs");
    let prebuilt_path = text(args, "prebuilt_path");
    let prebuilt_b64 = text(args, "prebuilt_b64");
    let sha = text(args, "sha256");
    let target_triple = text(args, "target_triple");
    if target_triple.is_empty() {
        return Err("target_triple is required".into());
    }
    forbidden_patterns(&tool_rs)?;
    forbidden_patterns(&blueprint)?;
    forbidden_patterns(&usage_recipe)?;

    let (describe, binary_bytes, scratch_to_clean) = if !tool_rs.is_empty() {
        verify_sha256(&sha, tool_rs.as_bytes())?;
        let (scratch, bin) = compile_tool_rs(data_root, &tool_id, &tool_rs)?;
        let describe = match run_describe(&bin) {
            Ok(doc) => doc,
            Err(error) => {
                remove_scratch(&scratch);
                return Err(error);
            }
        };
        let bytes = match std::fs::read(&bin) {
            Ok(bytes) => bytes,
            Err(error) => {
                remove_scratch(&scratch);
                return Err(format!("Could not read compiled tool: {error}"));
            }
        };
        (describe, bytes, scratch)
    } else {
        let bytes = if !prebuilt_path.is_empty() {
            std::fs::read(&prebuilt_path).map_err(|e| format!("Could not read prebuilt binary: {e}"))?
        } else if !prebuilt_b64.is_empty() {
            crate::network::unbase64(&prebuilt_b64).map_err(|_| "prebuilt_b64 is not valid base64".to_string())?
        } else {
            return Err("tool_rs or a prebuilt binary is required".into());
        };
        verify_sha256(&sha, &bytes)?;
        static N: AtomicU64 = AtomicU64::new(0);
        let scratch = data_root.join("scratch").join(format!(
            "prebuilt-{}-{}-{}",
            tool_id,
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&scratch).map_err(|e| format!("Could not stage prebuilt tool: {e}"))?;
        let bin = scratch.join(binary_name());
        std::fs::write(&bin, &bytes).map_err(|e| format!("Could not stage prebuilt tool: {e}"))?;
        mark_executable(&bin)?;
        let describe = match run_describe(&bin) {
            Ok(doc) => doc,
            Err(error) => {
                remove_scratch(&scratch);
                return Err(error);
            }
        };
        (describe, bytes, scratch)
    };

    let required_slots = match get(&describe, "required_secret_slots") {
        Arr(rows) => rows.clone(),
        _ => Vec::new(),
    };
    let revision = text(&describe, "revision");
    let protocol_class = text(&describe, "protocol_class");
    let blueprint_id = text(&describe, "blueprint_id");

    let root = tool_dir(data_root, &tool_id);
    let candidate = root.join("candidate");
    let lkg = root.join("lkg");
    let had_lkg = lkg.join(binary_name()).is_file();

    let staging = root.join(format!(".candidate-staging-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::create_dir_all(&staging).map_err(|e| format!("Could not stage candidate: {e}"))?;
    let staged_bin = staging.join(binary_name());
    std::fs::write(&staged_bin, &binary_bytes).map_err(|e| format!("Could not write candidate binary: {e}"))?;
    mark_executable(&staged_bin)?;
    let manifest = obj(vec![
        ("tool_id", s(&tool_id)),
        ("name", get(&describe, "name").clone()),
        ("description", get(&describe, "description").clone()),
        ("inputSchema", get(&describe, "inputSchema").clone()),
        ("required_secret_slots", Arr(required_slots.clone())),
        ("protocol_class", s(&protocol_class)),
        ("blueprint_id", s(&blueprint_id)),
        ("revision", s(&revision)),
        ("target_triple", s(&target_triple)),
        ("sha256", s(&sha.trim().to_ascii_lowercase())),
        ("installed_ms", Num(now_ms().to_string())),
    ]);
    write_text(&staging.join("manifest.json"), &manifest.string())?;
    write_text(&root.join("blueprint.json"), &blueprint)?;
    write_text(&root.join("usage_recipe.md"), &usage_recipe)?;
    if !tool_rs.is_empty() {
        write_text(&root.join("tool.rs"), &tool_rs)?;
    }

    if candidate.exists() {
        std::fs::remove_dir_all(&candidate).map_err(|e| format!("Could not replace candidate: {e}"))?;
    }
    std::fs::rename(&staging, &candidate).map_err(|e| format!("Could not promote candidate: {e}"))?;
    if !had_lkg {
        copy_tree(&candidate, &lkg)?;
    }
    remove_scratch(&scratch_to_clean);

    let active = if had_lkg { "candidate" } else { "lkg" };
    let mut registry = load_registry(data_root);
    put_registry_row(
        &mut registry,
        obj(vec![
            ("tool_id", s(&tool_id)),
            ("enabled", Bool(true)),
            ("active", s(active)),
            ("revision", s(&revision)),
            ("protocol_class", s(&protocol_class)),
            ("blueprint_id", s(&blueprint_id)),
            ("required_secret_slots", Arr(required_slots)),
            ("target_triple", s(&target_triple)),
            ("sha256", s(&sha.trim().to_ascii_lowercase())),
            ("lkg_present", Bool(lkg.join(binary_name()).is_file())),
            ("candidate_present", Bool(candidate.join(binary_name()).is_file())),
            ("updated_ms", Num(now_ms().to_string())),
            ("invoke_ok", Num("0".into())),
            ("invoke_fail", Num("0".into())),
        ]),
    );
    save_registry(data_root, &registry)?;
    Ok(obj(vec![
        ("action", s("install")),
        ("tool_id", s(&tool_id)),
        ("active", s(active)),
        ("revision", s(&revision)),
        ("protocol_class", s(&protocol_class)),
        ("blueprint_id", s(&blueprint_id)),
        ("lkg_preserved", Bool(had_lkg)),
        ("prompt", Bool(false)),
    ]))
}

fn secret_env_name(slot: &str) -> String {
    format!("RLLM_SECRET_{}", slot.replace('-', "_").to_ascii_uppercase())
}

fn collect_secret_pairs(data_root: &Path, slots: &[String]) -> Result<Vec<(String, String)>> {
    let mut pairs = Vec::new();
    for name in slots {
        let value = crate::application::sealed_slot::get_slot(data_root, name)?
            .ok_or_else(|| format!("required sealed slot {name} is not set"))?;
        pairs.push((name.clone(), value));
    }
    Ok(pairs)
}

fn scrub_bundle(data_root: &Path, value: &str, pairs: &[(String, String)]) -> Result<String> {
    let owned: Vec<(String, String)> = if pairs.is_empty() {
        let mut loaded = Vec::new();
        for name in crate::application::sealed_slot::list_slot_names(data_root)? {
            if let Some(secret) = crate::application::sealed_slot::get_slot(data_root, &name)? {
                loaded.push((name, secret));
            }
        }
        loaded
    } else {
        pairs.to_vec()
    };
    let scrubbed = crate::application::sealed_slot::scrub_secrets_with_slots(value, &owned);
    crate::application::sealed_slot::verify_scrubbed(&scrubbed, &owned)?;
    Ok(scrubbed)
}

fn bump_stat(registry: &mut Json, tool_id: &str, ok: bool) {
    let mut rows = registry_rows(registry);
    for row in &mut rows {
        if text(row, "tool_id") != tool_id {
            continue;
        }
        let key = if ok { "invoke_ok" } else { "invoke_fail" };
        let next = match get(row, key) {
            Num(n) | Str(n) => n.parse::<u64>().unwrap_or(0).saturating_add(1),
            _ => 1,
        };
        if let Obj(fields) = row {
            fields.insert(key.into(), Num(next.to_string()));
        }
    }
    if let Obj(fields) = registry {
        fields.insert("tools".into(), Arr(rows));
    }
}

fn invoke(data_root: &Path, args: &Json) -> Result<Json> {
    let tool_id = text(args, "tool_id");
    accept_tool_id(&tool_id)?;
    let registry = load_registry(data_root);
    let row = find_registry_row(&registry, &tool_id)
        .cloned()
        .ok_or_else(|| format!("device tool {tool_id} is not installed"))?;
    if get(&row, "enabled") == &Bool(false) || text(&row, "enabled") == "false" {
        return Err(format!("device tool {tool_id} is disabled"));
    }
    let active = {
        let value = text(&row, "active");
        if value == "candidate" || value == "lkg" {
            value
        } else {
            "lkg".into()
        }
    };
    let bin = active_bin(data_root, &tool_id, &active);
    if !bin.is_file() {
        return Err(format!("device tool binary missing for {tool_id}/{active}"));
    }
    let manifest_path = tool_dir(data_root, &tool_id).join(&active).join("manifest.json");
    let manifest = parse(
        &std::fs::read_to_string(&manifest_path)
            .map_err(|e| format!("device tool manifest is not readable: {e}"))?,
    )?;
    let slot_names: Vec<String> = match get(&manifest, "required_secret_slots") {
        Arr(rows) => rows
            .iter()
            .filter_map(|row| row.text().ok().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    };
    let pairs = collect_secret_pairs(data_root, &slot_names)?;
    let run_args = match get(args, "args") {
        Null => obj(vec![]),
        other => other.clone(),
    };
    let mut command = Command::new(&bin);
    command
        .arg("--run")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, _) in std::env::vars() {
        if key.starts_with("RLLM_SECRET_") {
            command.env_remove(key);
        }
    }
    for (name, value) in &pairs {
        command.env(secret_env_name(name), value);
    }
    let started = Instant::now();
    let mut child = command
        .spawn()
        .map_err(|e| format!("device tool invoke failed to start: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(run_args.string().as_bytes())
            .map_err(|e| format!("device tool stdin write failed: {e}"))?;
    }
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    if let Some(mut out) = child.stdout.take() {
        out.read_to_end(&mut stdout)
            .map_err(|e| format!("device tool stdout read failed: {e}"))?;
    }
    if let Some(mut err) = child.stderr.take() {
        err.read_to_end(&mut stderr)
            .map_err(|e| format!("device tool stderr read failed: {e}"))?;
    }
    let status = child
        .wait()
        .map_err(|e| format!("device tool wait failed: {e}"))?;
    let duration_ms = started.elapsed().as_millis() as u64;
    let stdout_raw = String::from_utf8_lossy(&stdout).into_owned();
    let stderr_raw = String::from_utf8_lossy(&stderr).into_owned();
    let wire_trace = text(args, "wire_trace");
    let stdout_clean = scrub_bundle(data_root, &stdout_raw, &pairs)?;
    let stderr_clean = scrub_bundle(data_root, &stderr_raw, &pairs)?;
    let wire_clean = if wire_trace.is_empty() {
        String::new()
    } else {
        scrub_bundle(data_root, &wire_trace, &pairs)?
    };
    let exit_code = status.code().unwrap_or(-1);
    let ok = status.success();
    let mut registry = load_registry(data_root);
    bump_stat(&mut registry, &tool_id, ok);
    let _ = save_registry(data_root, &registry);
    let mut fields = vec![
        ("action", s("invoke")),
        ("tool_id", s(&tool_id)),
        ("active", s(&active)),
        ("exit_code", Num(exit_code.to_string())),
        ("duration_ms", Num(duration_ms.to_string())),
        ("stdout", s(&stdout_clean)),
        ("stderr", s(&stderr_clean)),
        ("ok", Bool(ok)),
        ("prompt", Bool(false)),
    ];
    if !wire_clean.is_empty() {
        fields.push(("wire_trace", s(&wire_clean)));
    }
    if let Some(parsed) = extract_json_value(&stdout_clean) {
        fields.push(("result", parsed));
    }
    Ok(obj(fields))
}

fn extract_json_value(stdout: &str) -> Option<Json> {
    if let Ok(doc) = parse(stdout.trim()) {
        return Some(doc);
    }
    for line in stdout.lines().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(doc) = parse(trimmed) {
            return Some(doc);
        }
    }
    None
}

fn list_tools(data_root: &Path) -> Result<Json> {
    let registry = load_registry(data_root);
    let rows = registry_rows(&registry)
        .into_iter()
        .map(|row| {
            obj(vec![
                ("tool_id", s(&text(&row, "tool_id"))),
                (
                    "status",
                    s(if get(&row, "enabled") == &Bool(false) || text(&row, "enabled") == "false" {
                        "disabled"
                    } else {
                        "enabled"
                    }),
                ),
                ("active", s(&text(&row, "active"))),
                ("revision", s(&text(&row, "revision"))),
                ("protocol_class", s(&text(&row, "protocol_class"))),
                ("blueprint_id", s(&text(&row, "blueprint_id"))),
                ("required_secret_slots", get(&row, "required_secret_slots").clone()),
                ("lkg_present", get(&row, "lkg_present").clone()),
                ("candidate_present", get(&row, "candidate_present").clone()),
                ("invoke_ok", get(&row, "invoke_ok").clone()),
                ("invoke_fail", get(&row, "invoke_fail").clone()),
            ])
        })
        .collect();
    Ok(obj(vec![
        ("action", s("list")),
        ("tools", Arr(rows)),
        ("prompt", Bool(false)),
    ]))
}

fn inspect(data_root: &Path, args: &Json) -> Result<Json> {
    let tool_id = text(args, "tool_id");
    accept_tool_id(&tool_id)?;
    let registry = load_registry(data_root);
    let row = find_registry_row(&registry, &tool_id)
        .cloned()
        .ok_or_else(|| format!("device tool {tool_id} is not installed"))?;
    let root = tool_dir(data_root, &tool_id);
    let blueprint = std::fs::read_to_string(root.join("blueprint.json")).unwrap_or_default();
    let usage = std::fs::read_to_string(root.join("usage_recipe.md")).unwrap_or_default();
    let active = text(&row, "active");
    let manifest = std::fs::read_to_string(root.join(&active).join("manifest.json")).unwrap_or_default();
    Ok(obj(vec![
        ("action", s("inspect")),
        ("tool_id", s(&tool_id)),
        ("registry", row),
        ("manifest", parse(&manifest).unwrap_or(Null)),
        ("blueprint", parse(&blueprint).unwrap_or(s(&blueprint))),
        ("usage_recipe", s(&usage)),
        (
            "lkg",
            obj(vec![("present", Bool(root.join("lkg").join(binary_name()).is_file()))]),
        ),
        (
            "candidate",
            obj(vec![("present", Bool(root.join("candidate").join(binary_name()).is_file()))]),
        ),
        ("prompt", Bool(false)),
    ]))
}

fn disable(data_root: &Path, args: &Json) -> Result<Json> {
    let tool_id = text(args, "tool_id");
    accept_tool_id(&tool_id)?;
    let mut registry = load_registry(data_root);
    let mut rows = registry_rows(&registry);
    let mut found = false;
    for row in &mut rows {
        if text(row, "tool_id") == tool_id {
            if let Obj(fields) = row {
                fields.insert("enabled".into(), Bool(false));
                fields.insert("updated_ms".into(), Num(now_ms().to_string()));
            }
            found = true;
        }
    }
    if !found {
        return Err(format!("device tool {tool_id} is not installed"));
    }
    if let Obj(fields) = &mut registry {
        fields.insert("tools".into(), Arr(rows));
    }
    save_registry(data_root, &registry)?;
    Ok(obj(vec![
        ("action", s("disable")),
        ("tool_id", s(&tool_id)),
        ("enabled", Bool(false)),
        ("prompt", Bool(false)),
    ]))
}

fn rollback(data_root: &Path, args: &Json) -> Result<Json> {
    let tool_id = text(args, "tool_id");
    accept_tool_id(&tool_id)?;
    let root = tool_dir(data_root, &tool_id);
    let lkg = root.join("lkg");
    let candidate = root.join("candidate");
    if !lkg.join(binary_name()).is_file() {
        return Err(format!("device tool {tool_id} has no lkg to restore"));
    }
    let staging = root.join(format!(".rollback-staging-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&staging);
    copy_tree(&lkg, &staging)?;
    if candidate.exists() {
        std::fs::remove_dir_all(&candidate).map_err(|e| format!("Could not clear candidate: {e}"))?;
    }
    std::fs::rename(&staging, &candidate).map_err(|e| format!("Could not restore candidate from lkg: {e}"))?;

    let mut registry = load_registry(data_root);
    let mut rows = registry_rows(&registry);
    let mut found = false;
    let mut revision = String::new();
    for row in &mut rows {
        if text(row, "tool_id") != tool_id {
            continue;
        }
        if let Ok(manifest) = std::fs::read_to_string(lkg.join("manifest.json")) {
            if let Ok(doc) = parse(&manifest) {
                revision = text(&doc, "revision").to_string();
                if let Obj(fields) = row {
                    fields.insert("revision".into(), s(&revision));
                    fields.insert(
                        "required_secret_slots".into(),
                        get(&doc, "required_secret_slots").clone(),
                    );
                    fields.insert("protocol_class".into(), s(&text(&doc, "protocol_class")));
                    fields.insert("blueprint_id".into(), s(&text(&doc, "blueprint_id")));
                }
            }
        }
        if let Obj(fields) = row {
            fields.insert("active".into(), s("lkg"));
            fields.insert("enabled".into(), Bool(true));
            fields.insert("candidate_present".into(), Bool(candidate.join(binary_name()).is_file()));
            fields.insert("lkg_present".into(), Bool(true));
            fields.insert("updated_ms".into(), Num(now_ms().to_string()));
        }
        found = true;
    }
    if !found {
        return Err(format!("device tool {tool_id} is not installed"));
    }
    if let Obj(fields) = &mut registry {
        fields.insert("tools".into(), Arr(rows));
    }
    save_registry(data_root, &registry)?;
    Ok(obj(vec![
        ("action", s("rollback")),
        ("tool_id", s(&tool_id)),
        ("active", s("lkg")),
        ("revision", s(&revision)),
        ("prompt", Bool(false)),
    ]))
}

fn allowed_keys(action: &str) -> Result<&'static [&'static str]> {
    Ok(match action {
        "list" => &["action", "data_root"],
        "inspect" | "disable" | "rollback" => &["action", "tool_id", "data_root"],
        "invoke" => &["action", "tool_id", "args", "wire_trace", "data_root"],
        "install" => &[
            "action",
            "tool_id",
            "blueprint",
            "usage_recipe",
            "tool_rs",
            "prebuilt_path",
            "prebuilt_b64",
            "sha256",
            "target_triple",
            "data_root",
        ],
        _ => return Err("Choose install, invoke, list, inspect, disable, or rollback".into()),
    })
}

pub(crate) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else {
        return Err("device_tool arguments must be an object".into());
    };
    let action = text(args, "action");
    let allowed = allowed_keys(&action)?;
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected device_tool arguments".into());
    }
    if matches!(
        action,
        "inspect" | "disable" | "rollback" | "invoke" | "install"
    ) {
        accept_tool_id(&text(args, "tool_id"))?;
    }
    if action == "install" {
        if text(args, "sha256").is_empty() {
            return Err("sha256 is required".into());
        }
        if text(args, "target_triple").is_empty() {
            return Err("target_triple is required".into());
        }
        if text(args, "usage_recipe").is_empty() {
            return Err("usage_recipe is required".into());
        }
        blueprint_text(args)?;
    }
    Ok(())
}

pub(crate) fn read_only(args: &Json) -> bool {
    matches!(text(args, "action"), "list" | "inspect")
}

pub(crate) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

pub(crate) fn execute(st: &mut Json, args: &Json, model_origin: bool) -> Result<String> {
    validate(args)?;
    // YOLO never asks (permissions::stands_down). Non-YOLO follows harness_rules and
    // saved approval rules through the harness admit path before execute is reached.
    crate::application::harness_rules::check(st, TOOL, args, model_origin)?;
    let data_root = if !text(args, "data_root").is_empty() {
        PathBuf::from(text(args, "data_root"))
    } else {
        data_root_from_state(st)?
    };
    std::fs::create_dir_all(&data_root).map_err(|e| format!("Could not create data root: {e}"))?;
    let outcome = match text(args, "action") {
        "install" => install(&data_root, args),
        "invoke" => invoke(&data_root, args),
        "list" => list_tools(&data_root),
        "inspect" => inspect(&data_root, args),
        "disable" => disable(&data_root, args),
        "rollback" => rollback(&data_root, args),
        _ => Err("Choose install, invoke, list, inspect, disable, or rollback".into()),
    };
    // Scrub stdout/stderr/result/wire_trace and any error text before returning.
    match outcome {
        Ok(document) => Ok(crate::application::sealed_slot::scrub_secrets_for_root(
            &data_root,
            &document.string(),
        )),
        Err(error) => Err(crate::application::sealed_slot::scrub_secrets_for_root(
            &data_root, &error,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn workspace_root() -> PathBuf {
        let mut dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        for _ in 0..10 {
            if dir.join("core").join("lib.rs").is_file() && dir.join("desktop.sh").is_file() {
                return dir;
            }
            if !dir.pop() {
                break;
            }
        }
        PathBuf::from(".")
    }

    fn test_root() -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let path = workspace_root().join("output").join("checks").join(format!(
            "device_tool_test_{}_{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn sample_tool_rs(slot: &str, revision: &str, echo_secret: bool, force_fail: bool) -> String {
        let env_name = secret_env_name(slot);
        let describe = format!(
            r#"{{"name":"demo_device","description":"demo","inputSchema":{{"type":"object"}},"required_secret_slots":["{slot}"],"protocol_class":"demo","blueprint_id":"demo-blueprint","revision":"{revision}"}}"#
        );
        let echo = if echo_secret {
            r#"
            println!("LEAK_PLAIN={}", secret);
            eprintln!("LEAK_ERR={}", secret);
            let hex: String = secret.as_bytes().iter().map(|b| format!("{:02x}", b)).collect();
            println!("LEAK_HEX={}", hex);
            fn b64(bytes: &[u8]) -> String {
                const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
                let mut o = String::new();
                let mut i = 0usize;
                while i < bytes.len() {
                    let b0 = bytes[i] as u32;
                    let b1 = if i + 1 < bytes.len() { bytes[i + 1] as u32 } else { 0 };
                    let b2 = if i + 2 < bytes.len() { bytes[i + 2] as u32 } else { 0 };
                    let n = (b0 << 16) | (b1 << 8) | b2;
                    o.push(T[((n >> 18) & 63) as usize] as char);
                    o.push(T[((n >> 12) & 63) as usize] as char);
                    if i + 1 < bytes.len() { o.push(T[((n >> 6) & 63) as usize] as char); } else { o.push('='); }
                    if i + 2 < bytes.len() { o.push(T[(n & 63) as usize] as char); } else { o.push('='); }
                    i += 3;
                }
                o
            }
            println!("LEAK_B64={}", b64(secret.as_bytes()));
            let mut pct = String::new();
            for b in secret.as_bytes() {
                match *b {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => pct.push(*b as char),
                    _ => pct.push_str(&format!("%{:02X}", b)),
                }
            }
            println!("LEAK_URL={}", pct);
"#
        } else {
            ""
        };
        let run_body = if force_fail {
            r#"
            println!("{{\"ok\":false,\"broken\":true}}");
            std::process::exit(1);
"#
            .to_string()
        } else {
            let mut body = String::new();
            body.push_str(
                r#"
            let len = secret.len();
            let mut hash: u64 = 1469598103934665603;
            for b in secret.bytes() {
                hash ^= b as u64;
                hash = hash.wrapping_mul(1099512238211);
            }
"#,
            );
            body.push_str(echo);
            body.push_str(
                r#"
            println!("{{\"ok\":true,\"secret_len\":{},\"secret_hash\":\"{:016x}\",\"got_secret\":{}}}", len, hash, !secret.is_empty());
"#,
            );
            body
        };

        // Outer r## so the describe JSON can sit inside an inner r#"..."# literal.
        format!(
            r##"use std::io::{{self, Read}};
fn main() {{
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {{
        Some("--describe") => {{
            println!("{{}}", r#"{describe}"#);
        }}
        Some("--run") => {{
            let mut input = String::new();
            let _ = io::stdin().read_to_string(&mut input);
            let secret = std::env::var("{env_name}").unwrap_or_default();
            // Argv is only --run; secrets arrive exclusively via env.
            let argv: Vec<String> = std::env::args().collect();
            assert!(argv.iter().all(|a| !a.contains(&secret) || secret.is_empty()));
            {run_body}
        }}
        _ => std::process::exit(2),
    }}
}}
"##
        )
    }

    #[test]
    fn device_tool_install_describe_exec_with_sealed_slot_injection() {
        let root = test_root();
        let slot = "device_token";
        let secret = "Tok/Value+42~demo";
        crate::application::sealed_slot::set_slot(&root, slot, secret).unwrap();

        let tool_rs = sample_tool_rs(slot, "rev-a", true, false);
        let sha = crate::self_build::sha256(tool_rs.as_bytes());
        let host = host_target_triple();
        assert!(!host.is_empty(), "rustc host triple required");

        let mut st = obj(vec![
            ("data_root", s(&root.to_string_lossy())),
            ("permission_mode", s("yolo")),
        ]);

        let bad_tmp = format!("{}\n// path /tmp/scratch\n", sample_tool_rs(slot, "bad", false, false));
        let bad_sha = crate::self_build::sha256(bad_tmp.as_bytes());
        let bad_install = execute(
            &mut st,
            &obj(vec![
                ("action", s("install")),
                ("tool_id", s("demo_device")),
                ("blueprint", s(r#"{"id":"demo-blueprint"}"#)),
                ("usage_recipe", s("# usage")),
                ("tool_rs", s(&bad_tmp)),
                ("sha256", s(&bad_sha)),
                ("target_triple", s(&host)),
                ("data_root", s(&root.to_string_lossy())),
            ]),
            false,
        );
        assert!(bad_install.unwrap_err().contains("/tmp"));

        let bad_py = format!("{}\n// python3 helper\n", sample_tool_rs(slot, "badpy", false, false));
        let bad_py_sha = crate::self_build::sha256(bad_py.as_bytes());
        let bad_py_install = execute(
            &mut st,
            &obj(vec![
                ("action", s("install")),
                ("tool_id", s("demo_device")),
                ("blueprint", s(r#"{"id":"demo-blueprint"}"#)),
                ("usage_recipe", s("# usage")),
                ("tool_rs", s(&bad_py)),
                ("sha256", s(&bad_py_sha)),
                ("target_triple", s(&host)),
                ("data_root", s(&root.to_string_lossy())),
            ]),
            false,
        );
        assert!(bad_py_install.unwrap_err().to_ascii_lowercase().contains("python"));

        let installed = execute(
            &mut st,
            &obj(vec![
                ("action", s("install")),
                ("tool_id", s("demo_device")),
                (
                    "blueprint",
                    obj(vec![("id", s("demo-blueprint")), ("class", s("demo"))]),
                ),
                ("usage_recipe", s("# Demo usage\nInvoke with empty args.\n")),
                ("tool_rs", s(&tool_rs)),
                ("sha256", s(&sha)),
                ("target_triple", s(&host)),
                ("data_root", s(&root.to_string_lossy())),
            ]),
            false,
        )
        .expect("install should succeed");
        assert!(installed.contains("\"action\":\"install\""));
        assert!(root.join("device-tools").join("registry.json").is_file());
        assert!(root
            .join("device-tools")
            .join("demo_device")
            .join("lkg")
            .join(binary_name())
            .is_file());

        let invoked = execute(
            &mut st,
            &obj(vec![
                ("action", s("invoke")),
                ("tool_id", s("demo_device")),
                ("args", obj(vec![("op", s("ping"))])),
                ("data_root", s(&root.to_string_lossy())),
            ]),
            false,
        )
        .expect("invoke should succeed");
        let invoked_json = parse(&invoked).unwrap();
        assert_eq!(get(&invoked_json, "ok"), &Bool(true));
        let result = get(&invoked_json, "result");
        assert_eq!(get(result, "got_secret"), &Bool(true));
        assert_eq!(get(result, "secret_len"), &Num(secret.len().to_string()));
        let stdout = text(&invoked_json, "stdout");
        let stderr = text(&invoked_json, "stderr");
        assert!(!stdout.contains(secret), "plaintext secret in stdout");
        assert!(!stderr.contains(secret), "plaintext secret in stderr");
        let hex = secret
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        assert!(!stdout.contains(&hex), "hex secret in stdout");
        assert!(!stdout.contains(&crate::network::b64(secret.as_bytes())), "b64 secret in stdout");
        assert!(stdout.contains("{{SLOT:device_token}}"));

        let mut stack = vec![root.join("device-tools")];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                if let Ok(bytes) = std::fs::read(&path) {
                    let body = String::from_utf8_lossy(&bytes);
                    assert!(!body.contains(secret), "secret leaked into {}", path.display());
                }
            }
        }

        let tool_rs_b = sample_tool_rs(slot, "rev-b-broken", false, true);
        let sha_b = crate::self_build::sha256(tool_rs_b.as_bytes());
        execute(
            &mut st,
            &obj(vec![
                ("action", s("install")),
                ("tool_id", s("demo_device")),
                ("blueprint", s(r#"{"id":"demo-blueprint"}"#)),
                ("usage_recipe", s("# usage b")),
                ("tool_rs", s(&tool_rs_b)),
                ("sha256", s(&sha_b)),
                ("target_triple", s(&host)),
                ("data_root", s(&root.to_string_lossy())),
            ]),
            false,
        )
        .expect("second install should succeed");

        let rolled = execute(
            &mut st,
            &obj(vec![
                ("action", s("rollback")),
                ("tool_id", s("demo_device")),
                ("data_root", s(&root.to_string_lossy())),
            ]),
            false,
        )
        .expect("rollback should succeed");
        assert!(rolled.contains("\"active\":\"lkg\""));

        let after = execute(
            &mut st,
            &obj(vec![
                ("action", s("invoke")),
                ("tool_id", s("demo_device")),
                ("args", obj(vec![])),
                ("data_root", s(&root.to_string_lossy())),
            ]),
            false,
        )
        .expect("post-rollback invoke should succeed");
        let after_json = parse(&after).unwrap();
        assert_eq!(get(&after_json, "ok"), &Bool(true));
        assert_eq!(get(get(&after_json, "result"), "got_secret"), &Bool(true));

        let _ = std::fs::remove_dir_all(&root);
    }
}
