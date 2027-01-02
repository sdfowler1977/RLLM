use super::*;

const ACTIVE_EVENT_KINDS: &[&str] = &[
    "main-handler-invocation", "main-event-invocation", "utility-process-fork",
    "utility-process-message", "ipc-main-to-renderer", "ipc-utility-to-main",
    "ipc-renderer-send", "ipc-renderer-invoke", "ipc-renderer-post-message",
];
const OBSERVABLE_FAMILIES: &[&str] = &[
    "app-lifecycle", "window-lifecycle", "web-contents-lifecycle", "navigation",
    "shell-attempt", "process-lifecycle", "permission", "popup-attempt", "download",
    "protocol", "preload", "preload-configuration", "renderer-ipc", "ipc",
    "native-addon", "updater", "error",
];

fn safe_environment(command: &mut Command, run_id: &str, argv_plan: &str) {
    command.env_clear();
    const BASE: &[&str] = &["HOME", "LANG", "PATH", "TMP", "TMPDIR", "USER", "DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY"];
    for name in BASE {
        if let Some(value) = std::env::var_os(name) { command.env(name, value); }
    }
    #[cfg(windows)]
    for name in ["SYSTEMROOT", "TEMP", "APPDATA", "LOCALAPPDATA", "USERPROFILE", "COMSPEC", "PATHEXT", "PROGRAMDATA", "ALLUSERSPROFILE", "USERNAME", "SYSTEMDRIVE", "HOMEDRIVE", "HOMEPATH"] {
        if let Some(value) = std::env::var_os(name) { command.env(name, value); }
    }
    command.env("REA_PROCESS_RUN_ID", run_id);
    command.env("REA_ELECTRON_CAPTURE_ARGV", argv_plan);
}

pub(super) fn handed_off_instance_error() -> String {
    json_obj(vec![("error", json_obj(vec![
        ("code", json_string("application_already_running")),
        ("category", json_string("application_already_running")),
        ("message", json_string("The application is already running: the launched instance did not obtain the app's single-instance lock, so Electron handed this launch and its arguments to the running instance. REA stopped the second launch's application path at that call and failed the capture; it did not observe or drive the running instance.")),
        ("retryable", Bool(true)),
        ("remediation", json_obj(vec![("action", json_string("Close the running application, or wait for another capture of the same application to finish, then retry."))])),
        ("details", json_obj(vec![("operation", json_string("capture_electron_scenario"))])),
    ]))]).string()
}

pub(super) fn reject_handed_off_instance(state: &Json) -> std::result::Result<(), String> {
    if get(get(state, "hook"), "single_instance_lock_refused") == &Bool(true) {
        Err(handed_off_instance_error())
    } else {
        Ok(())
    }
}

fn validate_deep_link_url(value: &str) -> bool {
    let Some((scheme, rest)) = value.split_once(':') else { return false };
    !rest.is_empty() && !scheme.is_empty() && scheme.chars().enumerate().all(|(index, ch)| {
        if index == 0 { ch.is_ascii_alphabetic() } else { ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.') }
    })
}

fn action_index(action: &Json, kind: &str) -> std::result::Result<Option<usize>, String> {
    match get(action, "window_index") {
        Null if kind == "wait" => Ok(None),
        Null if matches!(kind, "click" | "renderer-reload" | "renderer-crash") => Ok(Some(0)),
        Null => Ok(None),
        value => number(value).and_then(|value| usize::try_from(value).ok()).map(Some)
            .ok_or_else(|| "window_index must be a non-negative integer representable by this host".into()),
    }
}

fn selected_window<'a>(state: &'a Json, index: usize) -> std::result::Result<&'a Json, String> {
    get(state, "windows").array().ok().and_then(|windows| windows.get(index))
        .ok_or_else(|| format!("capture_electron_scenario: window_index {index} is outside the current window inventory"))
}

fn action_row(step_id: &str, kind: &str, index: Option<usize>, target: Option<&str>, elapsed: u64, status: &str, error: Option<&str>) -> Json {
    json_obj(vec![
        ("step_id", json_string(step_id)),
        ("kind", json_string(kind)),
        ("window_index", index.map(json_num).unwrap_or(Null)),
        ("target", target.map(json_string).unwrap_or(Null)),
        ("elapsed_ms", json_num(elapsed)),
        ("status", json_string(status)),
        ("error", error.map(json_string).unwrap_or(Null)),
    ])
}

fn action_window_id(window: &Json) -> Option<String> {
    get(window, "window_id").text().ok().map(str::to_string)
}

fn coverage_family(kind: &str, process_type: &str) -> String {
    if kind == "preload" && matches!(process_type, "main" | "browser") { return "preload-configuration".into(); }
    if kind.starts_with("ipc-renderer") { return if process_type == "renderer" { "renderer-ipc".into() } else { "ipc".into() }; }
    if ACTIVE_EVENT_KINDS.contains(&kind) { return "ipc".into(); }
    kind.to_string()
}

fn node_stat_enoent(path: &str) -> String {
    format!("ENOENT: no such file or directory, stat '{path}'")
}

fn path_issue(field: &str, message: String) -> Json {
    json_obj(vec![
        ("path", json_array(vec![json_string(field)])),
        ("reason", json_string("invalid_value")),
        ("message", json_string(&message)),
    ])
}

fn capture_cli_error(code: &str, category: &str, message: &str, retryable: bool, remediation: &str, recovery: Option<Json>, details: Json) -> Json {
    let mut fields = vec![
        ("error", json_string("Electron analysis failed")),
        ("code", json_string(code)),
        ("category", json_string(category)),
        ("message", json_string(message)),
        ("retryable", Bool(retryable)),
        ("remediation", json_obj(vec![("action", json_string(remediation))])),
    ];
    if let Some(recovery) = recovery {
        fields.push(("recovery", recovery));
    }
    fields.push(("details", details));
    json_obj(fields)
}

fn capture_input_error(issues: Vec<Json>) -> Json {
    capture_cli_error(
        "invalid_request",
        "invalid_input",
        "Analysis input is invalid. Check the arguments and try again.",
        false,
        "Read the declared input schema or CLI usage for capture_electron_scenario; if using MCP and the catalog may be stale, call tools/list. Correct the listed fields, then retry. Do not repeat the unchanged call.",
        Some(json_obj(vec![
            ("kind", json_string("inspect_input_contract")),
            ("operation", json_string("capture_electron_scenario")),
        ])),
        json_obj(vec![
            ("operation", json_string("capture_electron_scenario")),
            ("issues", json_array(issues)),
        ]),
    )
}

fn capture_access_denied(path: &str, system_code: &str) -> Json {
    capture_cli_error(
        "access_denied",
        "unavailable",
        "Host filesystem permissions denied read access to the selected path.",
        false,
        "Check the current process's read access to the selected path. Retry with a readable local file.",
        None,
        json_obj(vec![
            ("operation", json_string("capture_electron_scenario")),
            ("path", json_string(path)),
            ("system_code", json_string(system_code)),
            ("boundary", json_string("filesystem-read")),
        ]),
    )
}

enum PathAdmission {
    Ready,
    Invalid(Json),
    Denied { path: String, code: &'static str },
}

/// Stat one caller path the way ElectronActiveObservationService does, before any spawn.
/// A missing path is an input issue. Permission denial is a host access failure.
/// The issue text uses the caller-supplied path and Node's ENOENT stat sentence.
fn admit_capture_path(field: &str, selected: &str, require_directory: bool, require_file: bool) -> PathAdmission {
    match std::fs::metadata(selected) {
        Ok(metadata) => {
            if require_directory && !metadata.is_dir() {
                PathAdmission::Invalid(path_issue(field, format!("application_root {selected} is not a directory")))
            } else if require_file && !metadata.is_file() {
                PathAdmission::Invalid(path_issue(field, format!("executable_path {selected} is not an executable file: not a regular file")))
            } else {
                PathAdmission::Ready
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => PathAdmission::Invalid(path_issue(
            field,
            format!("Cannot resolve {field} {selected}: {}", node_stat_enoent(selected)),
        )),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            PathAdmission::Denied { path: selected.to_string(), code: "EACCES" }
        }
        Err(error) => PathAdmission::Invalid(path_issue(field, format!("Cannot resolve {field} {selected}: {error}"))),
    }
}

fn project_active_capture(state: &Json, executable: &str, application: &str, actions: Vec<Json>, capture_limitations: &mut Vec<String>) -> std::result::Result<Json, String> {
    let electron_version = get(state, "electron_version").text().map_err(|_| "Electron did not report its runtime version")?;
    let windows = get(state, "windows").array().map_err(|_| "Electron did not report its window inventory")?.clone();
    let process_items = get(state, "processes").array().map_err(|_| "Electron did not report its process metrics")?.clone();
    let empty_events = Vec::new();
    let snapshot = get(state, "hook");
    let event_items = get(snapshot, "events").array().unwrap_or(&empty_events).clone();
    let observed = number(get(snapshot, "observed")).unwrap_or(event_items.len() as u64);
    let dropped = number(get(snapshot, "dropped")).unwrap_or(0);
    let observed_ipc = number(get(snapshot, "observed_ipc")).unwrap_or(0);
    let dropped_ipc = number(get(snapshot, "dropped_ipc")).unwrap_or(0);
    let observed_runtime = number(get(snapshot, "observed_runtime")).unwrap_or(0);
    let dropped_runtime = number(get(snapshot, "dropped_runtime")).unwrap_or(0);
    let budget = number(get(snapshot, "retention_budget_bytes")).unwrap_or(0);
    let estimated = number(get(snapshot, "estimated_retained_bytes")).unwrap_or(0);
    let serialized = number(get(snapshot, "event_serialized_byte_upper_bound")).unwrap_or(0);
    let hook_error = get(snapshot, "hook_error") == &Bool(true) || snapshot == &Null;

    let mut observed_families = BTreeSet::new();
    let mut observed_roles = BTreeSet::new();
    for event in &event_items {
        let kind = get(event, "kind").text().unwrap_or("");
        let role = get(event, "process_type").text().unwrap_or("");
        if !kind.is_empty() { observed_families.insert(coverage_family(kind, role)); }
        if !role.is_empty() { observed_roles.insert(role.to_string()); }
        if kind == "window-lifecycle" { observed_roles.insert("window".into()); }
        if kind == "web-contents-lifecycle" || kind == "navigation" { observed_roles.insert("web_contents".into()); }
        if kind == "preload" && role == "preload" { observed_roles.insert("preload".into()); }
        if kind.starts_with("ipc-renderer") && role == "renderer" { observed_roles.insert("renderer".into()); }
    }
    let mut dropped_families = get(snapshot, "dropped_event_families").array().unwrap_or(&empty_events).clone();
    let mut dropped_roles = get(snapshot, "dropped_event_roles").array().unwrap_or(&empty_events).clone();
    for row in &dropped_families {
        let family = get(row, "family").text().unwrap_or("");
        if !family.is_empty() { observed_families.insert(family.to_string()); }
    }
    for row in &dropped_roles {
        let role = get(row, "role").text().unwrap_or("");
        if !role.is_empty() { observed_roles.insert(role.to_string()); }
    }
    let mut unavailable: BTreeSet<String> = OBSERVABLE_FAMILIES.iter().map(|value| (*value).to_string()).collect();
    for family in &observed_families { unavailable.remove(family); }
    if !observed_roles.contains("preload") { unavailable.insert("preload".into()); }
    if !observed_roles.contains("renderer") { unavailable.insert("renderer-ipc".into()); }
    let ipc_items: Vec<Json> = event_items.iter().filter(|event| ACTIVE_EVENT_KINDS.contains(&get(event, "kind").text().unwrap_or(""))).cloned().collect();

    capture_limitations.push("IPC payloads are represented by value shapes; payload values are never retained.".into());
    capture_limitations.push("IPC direction and sender/receiver identifiers are observed only where Electron exposes them at the hooked boundary.".into());
    capture_limitations.push("The runtime timeline records lifecycle, navigation, shell, permission, popup, download, protocol, preload, native-addon, process, and IPC events; activity before hook installation is unavailable.".into());
    capture_limitations.push("The preload and renderer process contexts are not instrumented by the main-process -r hook; preload configuration and contextBridge API-shape events are main-boundary observations, not proof of renderer-side execution.".into());
    if !observed_families.contains("preload-configuration") {
        capture_limitations.push("Preload configuration was not exposed by the observed Electron window metadata. Preload paths and execution remain unavailable.".into());
    }
    capture_limitations.push("Process metrics are an Electron API snapshot and do not prove hostile-local-user isolation.".into());
    if dropped > 0 {
        capture_limitations.push(format!("The active hook retained {} of {observed} observed events within a {budget}-byte ({:.1} MiB) retained-data budget; {dropped} events were dropped ({dropped_ipc} IPC, {dropped_runtime} runtime). This release has no runtime override.", number(get(snapshot, "retained")).unwrap_or(event_items.len() as u64), budget as f64 / (1024.0 * 1024.0)));
    }
    capture_limitations.push("External shell opens, external navigation, permission grants, downloads, popup windows, updater relaunches, and OS integration are blocked and recorded by the active hook; other application filesystem and network behavior is not sandboxed by this provider.".into());
    if hook_error { capture_limitations.push("The active IPC hook could not be installed.".into()); }

    let retention = json_obj(vec![
        ("budget_bytes", json_num(budget)),
        ("estimated_retained_bytes", json_num(estimated)),
        ("event_serialized_byte_upper_bound", json_num(serialized)),
        ("retained", json_num(number(get(snapshot, "retained")).unwrap_or(event_items.len() as u64))),
        ("dropped", json_num(dropped)),
        ("dropped_event_families", json_array(std::mem::take(&mut dropped_families))),
        ("dropped_event_roles", json_array(std::mem::take(&mut dropped_roles))),
        ("observed_ipc", json_num(observed_ipc)),
        ("dropped_ipc", json_num(dropped_ipc)),
        ("observed_runtime", json_num(observed_runtime)),
        ("dropped_runtime", json_num(dropped_runtime)),
    ]);
    let coverage = json_obj(vec![
        ("status", json_string(if hook_error { "hook_conflict" } else { "partial_attach" })),
        ("observed_event_families", json_array(observed_families.iter().map(|value| json_string(value)).collect())),
        ("unavailable_event_families", json_array(unavailable.iter().map(|value| json_string(value)).collect())),
        ("observed_roles", json_array(observed_roles.iter().map(|value| json_string(value)).collect())),
        ("pre_capture_activity", json_string("unavailable")),
    ]);
    let normalized = json_obj(vec![
        ("application", json_obj(vec![
            ("executable_path", json_string(executable)),
            ("application_path", json_string(application)),
            ("electron_version", json_string(electron_version)),
            ("process_ownership", json_string("provider-owned")),
            ("cleanup", json_string("terminated-owned-process")),
        ])),
        ("actions", json_array(actions)),
        ("windows", json_array(windows)),
        ("processes", json_obj(vec![("items", json_array(process_items))])),
        ("ipc", json_obj(vec![("events", json_array(ipc_items)), ("observed", json_num(observed_ipc)), ("dropped", json_num(dropped_ipc))])),
        ("timeline", json_obj(vec![("events", json_array(event_items)), ("observed", json_num(observed)), ("dropped", json_num(dropped))])),
        ("retention", retention),
        ("coverage", coverage),
        ("limitations", json_array(capture_limitations.iter().map(|value| json_string(value)).collect())),
    ]);
    Ok(normalized)
}

pub fn capture_electron_scenario(args: &Json) -> std::result::Result<Json, String> {
    strict_keys(args, &["executable_path", "application_path"], &["application_root", "args", "actions"])?;
    let executable = absolute_path(args, "executable_path")?;
    let application = absolute_path(args, "application_path")?;
    let root = if get(args, "application_root") == &Null { None } else { Some(absolute_path(args, "application_root")?) };
    let extra_args = selected_args(args, "args")?;
    let actions = match get(args, "actions") { Null => Vec::new(), Arr(items) => items.clone(), _ => return Err("actions must be an array".into()) };
    let mut issues = Vec::new();
    let mut denial: Option<(String, &'static str)> = None;
    let mut selected = vec![
        ("executable_path", executable.as_str(), false, true),
        ("application_path", application.as_str(), false, false),
    ];
    if let Some(root) = &root {
        selected.push(("application_root", root.as_str(), true, false));
    }
    for (field, path, require_directory, require_file) in selected {
        match admit_capture_path(field, path, require_directory, require_file) {
            PathAdmission::Ready => {}
            PathAdmission::Invalid(issue) => issues.push(issue),
            PathAdmission::Denied { path, code } => {
                if denial.is_none() { denial = Some((path, code)); }
            }
        }
    }
    if !issues.is_empty() { return Ok(capture_input_error(issues)); }
    if let Some((path, code)) = denial { return Ok(capture_access_denied(&path, code)); }
    if super::node_cli_inspection_disabled(&executable) {
        let reason = "Target binary disables the EnableNodeCliInspectArguments fuse; Node CLI inspector arguments are ignored and active scenario capture cannot attach.";
        let reported_path = Path::new(&executable).canonicalize().map(|path| display_local_path(&path)).unwrap_or_else(|_| executable.clone());
        return Err(super::unsupported_target_error(&reported_path, reason));
    }

    let (debug_port, inspector_port) = reserve_loopback_ports().map_err(|error| format!("capture_electron_scenario: {error}"))?;
    let endpoint = format!("http://127.0.0.1:{debug_port}");
    let inspector_endpoint = format!("http://127.0.0.1:{inspector_port}");
    let hook_file = HookFile::create()?;
    let prefix = vec![
        format!("--inspect=127.0.0.1:{inspector_port}"),
        format!("--remote-debugging-port={debug_port}"),
        "--remote-debugging-address=127.0.0.1".into(),
    ];
    let mut tail = vec!["-r".to_string(), hook_file.path.to_string_lossy().into_owned(), application.clone()];
    tail.extend(extra_args.iter().cloned());
    let tail_json = json_array(tail.iter().map(|value| json_string(value)).collect()).string();
    let argv_plan = json_obj(vec![
        ("prefix_count", json_num(prefix.len())),
        ("tail_length", json_num(tail.len())),
        ("tail_sha256", json_string(&crate::cdp_client::sha256_hex(tail_json.as_bytes()))),
    ]).string();
    let run_id = format!("{}-{}-{debug_port}-{inspector_port}", std::process::id(), SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos());
    let mut command = Command::new(&executable);
    command.args(&prefix).args(&tail).stdout(Stdio::null()).stderr(Stdio::null());
    if let Some(root) = &root { command.current_dir(root); }
    safe_environment(&mut command, &run_id, &argv_plan);
    let baseline_processes = system_process_snapshot().map_err(|error| format!("capture_electron_scenario: cannot establish the pre-launch process baseline: {error}"))?;
    let process_baseline: BTreeMap<u32, Option<String>> = baseline_processes.into_iter().map(|process| (process.process_id, process.identity)).collect();
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut child = OwnedScenarioChild::new(command.spawn().map_err(|error| format!("capture_electron_scenario: cannot launch selected executable: {error}"))?, run_id.clone(), process_baseline);
    let pid = child.id();
    let root_image = Path::new(&executable).file_name().and_then(|name| name.to_str()).unwrap_or("electron-application").to_string();
    let root_identity = read_process_identity(pid).ok().flatten().or_else(|| inspect_process_run_token(pid).ok().flatten().map(|observation| observation.identity));
    let mut process_inventory = BTreeMap::new();
    let mut process_snapshots = 0u64;
    let mut process_inventory_errors = Vec::new();
    let process_roots = vec![ProcessRoot { process_id: pid, parent_process_id: std::process::id(), image_name: root_image.clone(), identity: root_identity, role: "launched-application".into() }];
    note_process_launch(&process_roots[0], &mut process_inventory);
    child.track_rows(&process_inventory);
    match observe_process_tree(&process_roots, &mut process_inventory, &mut process_snapshots) {
        Ok(()) => (),
        Err(error) => process_inventory_errors.push(error),
    }
    child.track_rows(&process_inventory);

    let Some(mut inspector) = node_inspector_link(&inspector_endpoint, pid, DEFAULT_TIMEOUT_MS, deadline) else {
        return Err("capture_electron_scenario: selected application did not expose its verified loopback Node inspector within the 60-second startup deadline".into());
    };
    let initial_state = wait_for_application_ready(&mut inspector, &mut child, deadline, DEFAULT_TIMEOUT_MS)?;
    reject_handed_off_instance(&initial_state)?;
    super::watch_single_instance_lock_refusal(&mut inspector, DEFAULT_TIMEOUT_MS)?;
    match observe_process_tree(&process_roots, &mut process_inventory, &mut process_snapshots) {
        Ok(()) => (),
        Err(error) => process_inventory_errors.push(error),
    }
    child.track_rows(&process_inventory);

    let mut action_rows = Vec::new();
    let mut stopped_by: Option<String> = None;
    for action in &actions {
        let step_id = required_text(action, "step_id")?;
        let kind = required_text(action, "kind")?;
        match kind.as_str() {
            "click" => strict_keys(action, &["step_id", "kind", "selector"], &["window_index"])? ,
            "wait" => strict_keys(action, &["step_id", "kind", "duration_ms"], &["window_index"])? ,
            "renderer-reload" | "renderer-crash" => strict_keys(action, &["step_id", "kind"], &["window_index"])? ,
            "deep-link" => strict_keys(action, &["step_id", "kind", "delivery", "url"], &[])? ,
            _ => return Err(format!("capture_electron_scenario: unsupported action kind {kind}")),
        }
        let index = action_index(action, &kind)?;
        reject_handed_off_instance(&read_active_application_state(&mut inspector, DEFAULT_TIMEOUT_MS)?)?;
        let started = Instant::now();
        let mut target_id = None;
        let outcome = if let Some(reason) = &stopped_by {
            Err(format!("not executed because the earlier action failed: {reason}"))
        } else {
            match kind.as_str() {
                "wait" => {
                    let selected_index = index.unwrap_or(0);
                    match wait_for_window_state(&mut inspector, &mut child, selected_index, DEFAULT_TIMEOUT_MS) {
                        Ok(window_state) => {
                            if index.is_some() { target_id = action_window_id(selected_window(&window_state, selected_index)?); }
                            let duration = number(get(action, "duration_ms")).ok_or("wait action requires duration_ms")?;
                            let deadline = Instant::now().checked_add(Duration::from_millis(duration))
                                .ok_or("wait action duration exceeds the host's monotonic timer range")?;
                            loop {
                                super::watch_single_instance_lock_refusal(&mut inspector, DEFAULT_TIMEOUT_MS)?;
                                let remaining = deadline.saturating_duration_since(Instant::now());
                                if remaining.is_zero() { break; }
                                thread::sleep(remaining.min(Duration::from_millis(25)));
                            }
                            Ok(())
                        }
                        Err(error) => Err(error),
                    }
                }
                "click" | "renderer-reload" | "renderer-crash" => {
                    let selected_index = index.unwrap_or(0);
                    match wait_for_window_state(&mut inspector, &mut child, selected_index, DEFAULT_TIMEOUT_MS) {
                        Err(error) => Err(error),
                        Ok(window_state) => {
                            let window = selected_window(&window_state, selected_index)?;
                            target_id = action_window_id(window);
                            let windows = get(&window_state, "windows").array().map_err(|_| "Electron window inventory disappeared during the action")?;
                            let target = window_page_target(&endpoint, windows, window, selected_index, DEFAULT_TIMEOUT_MS, &mut inspector, &mut child)?;
                            let result = (|| -> std::result::Result<(), String> {
                                let mut page = crate::cdp_client::connect_debug(&target.websocket, DEFAULT_TIMEOUT_MS)
                                    .map_err(|error| format!("capture_electron_scenario: cannot attach to selected renderer: {error}"))?;
                                for method in ["Page.enable", "Runtime.enable"] { cdp_request(&mut page, method, json_obj(Vec::new()), DEFAULT_TIMEOUT_MS)?; }
                                let action_result = match kind.as_str() {
                                    "click" => click_actionable(&mut page, &required_text(action, "selector")?, DEFAULT_TIMEOUT_MS, &mut inspector, &mut child),
                                    "renderer-reload" => {
                                        super::watch_single_instance_lock_refusal(&mut inspector, DEFAULT_TIMEOUT_MS)?;
                                        cdp_request(&mut page, "Page.reload", json_obj(vec![("ignoreCache", Bool(false))]), DEFAULT_TIMEOUT_MS).map(|_| ())
                                    }
                                    "renderer-crash" => {
                                        super::watch_single_instance_lock_refusal(&mut inspector, DEFAULT_TIMEOUT_MS)?;
                                        cdp_request(&mut page, "Page.crash", json_obj(Vec::new()), DEFAULT_TIMEOUT_MS).map(|_| ())
                                    }
                                    _ => unreachable!(),
                                };
                                page.close_link();
                                action_result
                            })();
                            result
                        }
                    }
                }
                "deep-link" => {
                    let delivery = required_text(action, "delivery")?;
                    if !matches!(delivery.as_str(), "open-url" | "second-instance") { Err("deep-link delivery must be open-url or second-instance".into()) }
                    else {
                        let url = required_text(action, "url")?;
                        if !validate_deep_link_url(&url) { Err("deep-link url must be an absolute URL".into()) }
                        else { send_deep_link(&mut inspector, &delivery, &url, DEFAULT_TIMEOUT_MS) }
                    }
                }
                _ => Err(format!("capture_electron_scenario: unsupported action kind {kind}")),
            }
        };
        let outcome = match super::watch_single_instance_lock_refusal(&mut inspector, DEFAULT_TIMEOUT_MS) {
            Err(error) => Err(error),
            Ok(()) => outcome,
        };
        let elapsed = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
        match outcome {
            Ok(()) => action_rows.push(action_row(&step_id, &kind, index, target_id.as_deref(), elapsed, "completed", None)),
            Err(error) => {
                stopped_by = Some(error.clone());
                action_rows.push(action_row(&step_id, &kind, index, target_id.as_deref(), elapsed, "failed", Some(&error)));
            }
        }
        match observe_process_tree(&process_roots, &mut process_inventory, &mut process_snapshots) {
            Ok(()) => (),
            Err(error) => process_inventory_errors.push(error),
        }
        child.track_rows(&process_inventory);
    }
    let state = read_active_application_state(&mut inspector, DEFAULT_TIMEOUT_MS)?;
    reject_handed_off_instance(&state)?;
    match observe_process_tree(&process_roots, &mut process_inventory, &mut process_snapshots) {
        Ok(()) => (),
        Err(error) => process_inventory_errors.push(error),
    }
    child.track_rows(&process_inventory);
    inspector.close_link();
    let cleanup = child.cleanup_tree().map_err(|error| format!("capture_electron_scenario: owned Electron process-tree cleanup could not be verified: {error}"))?;
    let _cleanup_evidence = (cleanup.root_exit_status, cleanup.ended_at);

    let mut capture_limitations = Vec::new();
    if !process_inventory_errors.is_empty() {
        capture_limitations.push(format!("Some operating-system process snapshots were unavailable: {}", process_inventory_errors.join("; ")));
    }
    let mut normalized = project_active_capture(&state, &executable, &application, action_rows, &mut capture_limitations)?;
    if let Obj(fields) = &mut normalized {
        fields.insert(
            "operating_system_processes".into(),
            json_array(super::process_rows(&process_inventory)),
        );
    }
    let unknowns = vec![
        "Pre-capture activity and renderer or preload execution outside the main-process hook remain unavailable.".to_string(),
        "The active hook does not sandbox application filesystem or network behavior.".to_string(),
    ];
    Ok(envelope(
        "capture_electron_scenario",
        json_obj(vec![("executable_path", json_string(&executable)), ("application_path", json_string(&application)), ("actions", json_array(actions))]),
        normalized,
        capture_limitations,
        unknowns,
    ))
}
