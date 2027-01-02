//! macOS native UI helper and analyst-engine call tracer.
//! The helper speaks the original request protocol in-process through
//! ApplicationServices, CoreGraphics, AppKit, and ScreenCaptureKit.
//! The tracer asks the analyst's own macOS observation engine, which runs
//! beside REA on the analyst's machine, to observe the selected target. REA
//! launches, configures and reads no debugger program; the engine reports the
//! observed facts over a loopback socket and REA publishes them as Evidence.
//! The Python bridge is not shipped.
use super::{adapter_error, capability_error, digest_bytes, evidence_envelope, get, input_error, n, o, s, text_field};
use crate::desktop_app::evidence_envelope_with_metadata;
use crate::Json::{self, Arr, Bool, Null, Num};
use std::ffi::{CString, c_void};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::ptr::{addr_of, null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::time::{Duration, Instant};

const OUTPUT_BUDGET: usize = 64 * 1024 * 1024;
const OUTPUT_WEIGHT: usize = 2;
const UI_DEADLINE_DEFAULT: u64 = 180_000;
const WAIT_STEP_MAX: u64 = 180_000;
const TIMER_MAX: u64 = 2_147_483_647;
const IDENTITY_LIMIT: u64 = 256 * 1024 * 1024;
const ENGINE_GRACE_MS: u64 = 60_000;
const ENGINE_ENDPOINT_VARIABLE: &str = "REA_MACOS_ENGINE_ENDPOINT";
const ENGINE_CONNECT_TIMEOUT_MS: u64 = 5_000;
const ENGINE_REPLY_LIMIT: usize = 64 * 1024 * 1024;
const TRACE_BYTES_DEFAULT: u64 = 8 * 1024 * 1024;
const TRACE_FRAMES_DEFAULT: u64 = 65_536;
const LOCATION_BYTES_DEFAULT: u64 = 8 * 1024 * 1024;
const OTHER_STOPS_DEFAULT: u64 = 256;
const SELECTOR_BYTES_DEFAULT: u64 = 1024;
const OUTPUT_BYTES_DEFAULT: u64 = 1024 * 1024;
const ENGINE_REQUIREMENT: &str = "The analyst's macOS observation engine is not configured";
const ATTACH_REMEDIATION: &str = "Allow debugging for this user (Developer Tools access: `DevToolsSecurity -enable`, or membership in the _developer group). A hardened-runtime target is debuggable only with the com.apple.security.get-task-allow entitlement; inspect_signature reports hardened_runtime and entitlements.";
const AX_SUCCESS: i32 = 0;
const AX_UNSUPPORTED: i32 = -25205;
const AX_NO_VALUE: i32 = -25212;
const BLOCK_HAS_SIGNATURE: i32 = 1 << 30;

struct Proto {
    code: String,
    message: String,
}

struct UiInput {
    pid: i32,
    window_id: u32,
    screenshot: bool,
    accessibility: bool,
    max_nodes: usize,
    deadline_ms: u64,
    steps: Vec<Json>,
}

struct CallInput {
    breakpoints: Vec<Json>,
    arguments: Vec<String>,
    environment: Vec<(String, String)>,
    working_directory: Option<String>,
    duration_ms: u64,
    max_events: u64,
    argument_registers: usize,
    backtrace_frames: usize,
    trace_bytes: u64,
    trace_frames: u64,
    location_bytes: u64,
    other_stops: u64,
    selector_bytes: u64,
    output_bytes: u64,
}

struct Limits {
    trace_bytes: u64,
    trace_frames: u64,
    breakpoint_location_bytes: u64,
    other_stops: u64,
    selector_bytes: u64,
    output_bytes: u64,
}

pub fn observe(tool: &str, args: &Json) -> Result<Json, String> {
    if tool == "observe_native_calls" {
        return observe_calls(tool, args);
    }
    observe_ui(tool, args)
}

fn observe_ui(tool: &str, args: &Json) -> Result<Json, String> {
    let input = parse_ui(tool, args)?;
    let (path, sha256, subject) = active_target()?;
    let started = Instant::now();
    let deadline = Duration::from_millis(input.deadline_ms);
    let mut launch_time: Option<f64> = None;
    let mut charged = 0usize;
    let initial = match capture_with_deadline(tool, &input, &path, &sha256, None, None, &started, deadline) {
        Ok(snapshot) => snapshot,
        Err(failure) => return Err(map_proto(tool, &failure, true)),
    };
    launch_time = snapshot_launch(&initial);
    charged = charged.saturating_add(OUTPUT_WEIGHT.saturating_mul(initial.string().len()));
    if charged > OUTPUT_BUDGET {
        return Err(budget_error(tool));
    }
    let mut steps = Vec::new();
    let mut before = initial.clone();
    let mut terminal: Option<String> = None;
    if tool == "capture_native_ui_scenario" {
        for (index, step) in input.steps.iter().enumerate() {
            if started.elapsed() >= deadline {
                terminal = Some(ui_timeout(tool, input.deadline_ms));
                steps.push(step_row(index, step, &before, None, "failed", "The scenario deadline was reached before this step"));
                break;
            }
            let kind = text_field(step, "kind");
            if kind == "wait" {
                let milliseconds = match step.get("milliseconds") {
                    Ok(Num(value)) => value.parse::<u64>().unwrap_or(WAIT_STEP_MAX + 1),
                    _ => WAIT_STEP_MAX + 1,
                };
                if milliseconds > WAIT_STEP_MAX {
                    terminal = Some(input_error(tool, "A wait step cannot exceed 180000 milliseconds", "Shorten the wait step. The 180000 ms cap has no runtime override.", Arr(vec![issue(&["steps", &index.to_string(), "milliseconds"], "out_of_range", "A wait step cannot exceed 180000 milliseconds")])));
                    steps.push(step_row(index, step, &before, None, "failed", "A wait step cannot exceed 180000 milliseconds"));
                    break;
                }
                let wait = Duration::from_millis(milliseconds);
                if started.elapsed().saturating_add(wait) > deadline {
                    terminal = Some(ui_timeout(tool, input.deadline_ms));
                    steps.push(step_row(index, step, &before, None, "failed", "The scenario deadline would be exceeded by this wait"));
                    break;
                }
                std::thread::sleep(wait);
            }
            let action = if kind == "wait" { None } else { Some(step) };
            match capture_with_deadline(tool, &input, &path, &sha256, launch_time, action, &started, deadline) {
                Ok(snapshot) => {
                    let size = OUTPUT_WEIGHT.saturating_mul(snapshot.string().len());
                    if charged.saturating_add(size) > OUTPUT_BUDGET {
                        terminal = Some(budget_error(tool));
                        steps.push(step_row(index, step, &before, None, "failed", "Scenario captures exceeded the fixed 64 MiB output budget"));
                        break;
                    }
                    charged = charged.saturating_add(size);
                    launch_time = snapshot_launch(&snapshot);
                    steps.push(step_row(index, step, &before, Some(&snapshot), "completed", ""));
                    before = snapshot;
                }
                Err(failure) => {
                    let message = failure.message.clone();
                    terminal = Some(map_proto(tool, &failure, launch_time.is_none()));
                    steps.push(step_row(index, step, &before, None, "failed", &message));
                    break;
                }
            }
        }
    }
    let limitations = ui_limitations(input.deadline_ms);
    let normalized = o(vec![
        ("target_sha256", s(&sha256)),
        ("initial", initial),
        ("steps", Arr(steps)),
        ("restore", s("leave-as-is")),
        ("limitations", Arr(limitations.iter().map(|line| s(line)).collect())),
    ]);
    if let Some(error) = terminal {
        return Err(attach_partial(error, &normalized));
    }
    let authority = if tool == "observe_native_ui" { "shipped-artifact" } else { "controlled-replay" };
    let environment = o(vec![
        ("id", s("native-macos")),
        ("platform", s(std::env::consts::OS)),
        ("architecture", s(std::env::consts::ARCH)),
        ("isolation", s("process")),
    ]);
    let locations = vec![o(vec![("kind", s("address")), ("address", s(&format!("0x{:x}", input.window_id)))])];
    evidence_envelope(tool, args.clone(), subject, normalized, "observed", authority, limitations, locations, Vec::new(), environment)
}

fn observe_calls(tool: &str, args: &Json) -> Result<Json, String> {
    let input = parse_calls(tool, args)?;
    let (path, sha256, subject) = active_target()?;
    let architecture = macho_arch(&path).ok_or_else(|| capability_error(
        tool, "native-macos", "target-unloadable: the active Mach-O slice has no architecture name",
        "This analysis is unavailable for the current target. Choose another analysis or target.",
        "This analysis is unavailable for the current target. Choose another analysis or target.",
    ))?;
    let file_sha = match hash_file(&path, IDENTITY_LIMIT) {
        Ok(value) => value,
        Err(_) => return Err(capability_error(tool, "native-macos", "target-limit: Running executable exceeds the 256 MiB identity-check budget", "Running executable exceeds the 256 MiB identity-check budget", "Running executable exceeds the 256 MiB identity-check budget")),
    };
    if file_sha != sha256 {
        return Err(integrity_error("selected executable digest changed before the observation request"));
    }
    let (device, inode) = file_identity(&path);
    // The observation is performed by the analyst's own engine, running beside
    // REA on the analyst's machine. REA launches no debugger program: it asks
    // the engine and publishes what the engine reports.
    let engine = engine_ask(tool, &input, &path, &sha256, architecture)?;
    let trace = engine_trace(tool, &engine.observation, &input, &path, &sha256)?;
    if trace.pid.is_none() {
        return Err(adapter_error(tool, "the analyst's observation engine did not report a launched process id"));
    }
    let limits = Limits {
        trace_bytes: input.trace_bytes,
        trace_frames: input.trace_frames,
        breakpoint_location_bytes: input.location_bytes,
        other_stops: input.other_stops,
        selector_bytes: input.selector_bytes,
        output_bytes: input.output_bytes,
    };
    let normalized = project_calls(&path, &sha256, architecture, &input, &limits, &engine.identity, &device, &inode, &file_sha, &trace);
    let limitations = text_list(get(&normalized, "limitations"));
    let environment = o(vec![
        ("id", s("native-macos")),
        ("platform", s("macos")),
        ("architecture", s(architecture)),
        ("isolation", s("process")),
    ]);
    evidence_envelope_with_metadata(tool, args.clone(), subject, normalized, "observed", "external-service", limitations, Vec::new(), Vec::new(), environment, "native-macos-call-observation", "REA macOS call observation", "rea.native-call-observation")
}

fn capture_with_deadline(tool: &str, input: &UiInput, path: &str, sha256: &str, launch_time: Option<f64>, action: Option<&Json>, started: &Instant, deadline: Duration) -> Result<Json, Proto> {
    if started.elapsed() >= deadline {
        return Err(Proto { code: "deadline".into(), message: format!("native_ui_deadline_ms {}", input.deadline_ms) });
    }
    let left = deadline.saturating_sub(started.elapsed()).as_millis().max(1) as u64;
    let pool = unsafe { ffi::objc_autoreleasePoolPush() };
    let result = capture_snapshot(input, path, sha256, launch_time, action, left);
    unsafe { ffi::objc_autoreleasePoolPop(pool) };
    if tool.is_empty() { return result; }
    result
}

fn capture_snapshot(input: &UiInput, executable: &str, sha256: &str, expected_launch: Option<f64>, action: Option<&Json>, timeout_ms: u64) -> Result<Json, Proto> {
    unsafe {
        let app = ffi::msg1_i32(ffi::class("NSRunningApplication"), ffi::sel("runningApplicationWithProcessIdentifier:"), input.pid);
        if app.is_null() {
            return Err(proto("pid-not-application", "LaunchServices does not expose an application for the selected PID; this does not establish that the process is absent"));
        }
        let app = ffi::retain(app);
        let url = ffi::msg0(app, ffi::sel("executableURL"));
        if url.is_null() {
            ffi::release_obj(app);
            return Err(proto("application-executable-unavailable", "The selected application does not expose an executable URL; select a PID with an identifiable application executable"));
        }
        let ns_path = ffi::msg0(url, ffi::sel("path"));
        let running_path = ffi::ns_string(ns_path);
        let canonical = ffi::canonical_path(&running_path).ok_or_else(|| proto("executable-path-unavailable", "Running executable path cannot be resolved"))?;
        if canonical != executable {
            ffi::release_obj(app);
            return Err(proto("target-mismatch", &format!("Selected PID executable {canonical} differs from active target {executable}")));
        }
        let launch_date = ffi::msg0(app, ffi::sel("launchDate"));
        if launch_date.is_null() {
            ffi::release_obj(app);
            return Err(proto("process-identity-unavailable", "Selected application does not expose a launch time; stable PID reuse checks are unavailable"));
        }
        let launch = ffi::msg_f64(launch_date, ffi::sel("timeIntervalSince1970"));
        if expected_launch.is_some_and(|expected| expected != launch) {
            ffi::release_obj(app);
            return Err(proto("process-replaced", "Selected process was replaced"));
        }
        let bytes = match std::fs::metadata(&running_path).and_then(|meta| {
            if meta.len() > IDENTITY_LIMIT { return Err(std::io::Error::other("limit")); }
            std::fs::read(&running_path)
        }) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::Other => {
                ffi::release_obj(app);
                return Err(proto("target-limit", "Running executable exceeds the 256 MiB identity-check budget"));
            }
            Err(_) => {
                ffi::release_obj(app);
                return Err(proto("target-mismatch", "Running executable bytes differ from the active target digest"));
            }
        };
        let digest = digest_bytes(&bytes).unwrap_or_default();
        if digest != sha256 {
            ffi::release_obj(app);
            return Err(proto("target-mismatch", "Running executable bytes differ from the active target digest"));
        }
        let window = match cg_window(input.pid, input.window_id) {
            Ok(window) => window,
            Err(failure) => {
                ffi::release_obj(app);
                return Err(failure);
            }
        };
        if input.screenshot && ffi::CGPreflightScreenCaptureAccess() == 0 {
            ffi::release_obj(app);
            return Err(proto("screen-recording-denied", "Grant Screen Recording to the REA host in System Settings > Privacy & Security, then retry; no broad capture fallback is used"));
        }
        let mut selected: *mut c_void = null_mut();
        if input.accessibility || action.is_some() {
            if ffi::AXIsProcessTrusted() == 0 {
                ffi::release_obj(app);
                return Err(proto("accessibility-denied", "Grant Accessibility to the REA host in System Settings > Privacy & Security, then retry"));
            }
            selected = match ax_window(input.pid, window.bounds) {
                Ok(element) => element,
                Err(failure) => {
                    ffi::release_obj(app);
                    return Err(failure);
                }
            };
        }
        if let Some(action) = action {
            if let Err(failure) = perform_action(input.pid, selected, action) {
                if !selected.is_null() { ffi::CFRelease(selected); }
                ffi::release_obj(app);
                return Err(failure);
            }
        }
        let (nodes, truncated, gaps) = if input.accessibility && !selected.is_null() {
            walk_tree(selected, input.max_nodes)
        } else {
            (Arr(Vec::new()), false, vec!["Accessibility capture was disabled".to_string()])
        };
        let screenshot = if input.screenshot {
            match take_screenshot(input.pid, input.window_id, window.bounds, timeout_ms) {
                Ok(value) => value,
                Err(failure) => {
                    if !selected.is_null() { ffi::CFRelease(selected); }
                    ffi::release_obj(app);
                    return Err(failure);
                }
            }
        } else {
            Null
        };
        if !selected.is_null() { ffi::CFRelease(selected); }
        ffi::release_obj(app);
        Ok(o(vec![
            ("window", o(vec![
                ("pid", Num(input.pid.to_string())),
                ("window_id", Num(input.window_id.to_string())),
                ("executable", s(executable)),
                ("launch_time", json_f64(launch)),
                ("title", s(&window.title)),
            ])),
            ("nodes", nodes),
            ("truncated", Bool(truncated)),
            ("screenshot", screenshot),
            ("gaps", Arr(gaps.into_iter().map(|gap| s(&gap)).collect())),
        ]))
    }
}

struct CgWindow { bounds: ffi::CGRect, title: String }

fn cg_window(pid: i32, window_id: u32) -> Result<CgWindow, Proto> {
    unsafe {
        let list = ffi::CGWindowListCopyWindowInfo(0, 0);
        if list.is_null() {
            return Err(proto("window-mismatch", "Selected window is absent or belongs to another process"));
        }
        let count = ffi::CFArrayGetCount(list);
        let mut matched: Option<CgWindow> = None;
        let mut matches = 0usize;
        for index in 0..count {
            let item = ffi::CFArrayGetValueAtIndex(list, index);
            if item.is_null() || ffi::CFGetTypeID(item) != ffi::CFDictionaryGetTypeID() { continue; }
            let number = ffi::dict_i64(item, ffi::kCGWindowNumber);
            let owner = ffi::dict_i64(item, ffi::kCGWindowOwnerPID);
            let layer = ffi::dict_i64(item, ffi::kCGWindowLayer);
            if number != Some(i64::from(window_id)) { continue; }
            matches += 1;
            let bounds_dict = ffi::CFDictionaryGetValue(item, ffi::kCGWindowBounds);
            let mut bounds = ffi::CGRect { origin: ffi::CGPoint { x: 0.0, y: 0.0 }, size: ffi::CGSize { width: 0.0, height: 0.0 } };
            let bounds_ok = !bounds_dict.is_null() && ffi::CGRectMakeWithDictionaryRepresentation(bounds_dict, &mut bounds) != 0;
            if owner == Some(i64::from(pid)) && layer == Some(0) && bounds_ok {
                let title = ffi::dict_string(item, ffi::kCGWindowName).unwrap_or_default();
                matched = Some(CgWindow { bounds, title });
            }
        }
        ffi::CFRelease(list);
        if matches == 1 {
            matched.ok_or_else(|| proto("window-mismatch", "Selected window is absent or belongs to another process"))
        } else {
            Err(proto("window-mismatch", "Selected window is absent or belongs to another process"))
        }
    }
}

fn ax_window(pid: i32, bounds: ffi::CGRect) -> Result<*mut c_void, Proto> {
    unsafe {
        let application = ffi::AXUIElementCreateApplication(pid);
        if application.is_null() {
            return Err(proto("accessibility-unavailable", "Accessibility windows are unavailable for the selected application"));
        }
        ffi::AXUIElementSetMessagingTimeout(application, 2.0);
        let windows = match ffi::copy_attribute(application, "AXWindows") {
            Ok(Some(value)) => value,
            Ok(None) => {
                ffi::CFRelease(application);
                return Err(proto("accessibility-unavailable", "Accessibility windows are unavailable for the selected application"));
            }
            Err(error) => {
                ffi::CFRelease(application);
                return Err(proto("accessibility-unavailable", &format!("Cannot read accessibility windows: AXError {error}")));
            }
        };
        if ffi::CFGetTypeID(windows) != ffi::CFArrayGetTypeID() {
            ffi::CFRelease(windows);
            ffi::CFRelease(application);
            return Err(proto("accessibility-unavailable", "Accessibility windows are unavailable for the selected application"));
        }
        let count = ffi::CFArrayGetCount(windows);
        let mut found: *mut c_void = null_mut();
        let mut found_count = 0usize;
        let mut geometry_error: Option<i32> = None;
        let mut missing_geometry = false;
        for index in 0..count {
            let element = ffi::CFArrayGetValueAtIndex(windows, index);
            if element.is_null() { continue; }
            match element_bounds(element) {
                Ok(Some(rect)) => {
                    if rect.origin.x == bounds.origin.x && rect.origin.y == bounds.origin.y && rect.size.width == bounds.size.width && rect.size.height == bounds.size.height {
                        found_count += 1;
                        found = element as *mut c_void;
                    }
                }
                Ok(None) => missing_geometry = true,
                Err(error) => geometry_error = Some(error),
            }
        }
        let selected = if found_count == 1 { ffi::cf_retain(found) } else { null_mut() };
        ffi::CFRelease(windows);
        ffi::CFRelease(application);
        if let Some(error) = geometry_error {
            return Err(proto("accessibility-unavailable", &format!("Cannot read accessibility window geometry: AXError {error}")));
        }
        if missing_geometry {
            return Err(proto("accessibility-unavailable", "Accessibility window geometry is unavailable; the selected window cannot be identified"));
        }
        if selected.is_null() {
            return Err(proto("ambiguous-window", &format!("Accessibility window geometry does not identify exactly one selected window; selected CG bounds ({}, {}, {}, {})", bounds.origin.x, bounds.origin.y, bounds.size.width, bounds.size.height)));
        }
        Ok(selected)
    }
}

fn element_bounds(element: *const c_void) -> Result<Option<ffi::CGRect>, i32> {
    unsafe {
        let position = ffi::copy_attribute(element, "AXPosition")?;
        let size = ffi::copy_attribute(element, "AXSize")?;
        let (Some(position), Some(size)) = (position, size) else {
            if let Some(value) = position { ffi::CFRelease(value); }
            if let Some(value) = size { ffi::CFRelease(value); }
            return Ok(None);
        };
        if ffi::CFGetTypeID(position) != ffi::AXValueGetTypeID() || ffi::CFGetTypeID(size) != ffi::AXValueGetTypeID() {
            ffi::CFRelease(position);
            ffi::CFRelease(size);
            return Ok(None);
        }
        let mut point = ffi::CGPoint { x: 0.0, y: 0.0 };
        let mut dimensions = ffi::CGSize { width: 0.0, height: 0.0 };
        let point_ok = ffi::AXValueGetValue(position, 1, &mut point as *mut ffi::CGPoint as *mut c_void);
        let size_ok = ffi::AXValueGetValue(size, 2, &mut dimensions as *mut ffi::CGSize as *mut c_void);
        ffi::CFRelease(position);
        ffi::CFRelease(size);
        if point_ok == 0 || size_ok == 0 { return Ok(None); }
        Ok(Some(ffi::CGRect { origin: point, size: dimensions }))
    }
}

fn perform_action(pid: i32, root: *mut c_void, action: &Json) -> Result<(), Proto> {
    if root.is_null() {
        return Err(proto("element-missing", "Selected accessibility path no longer exists"));
    }
    let kind = text_field(action, "kind");
    let path = action.get("path").and_then(Json::array).map(|items| items.as_slice()).unwrap_or(&[]);
    let mut element = root;
    unsafe {
        for part in path {
            let index = match part {
                Num(value) => value.parse::<isize>().map_err(|_| proto("element-missing", "Selected accessibility path no longer exists"))?,
                _ => return Err(proto("element-missing", "Selected accessibility path no longer exists")),
            };
            let count = ffi::child_count(element).map_err(|status| proto("accessibility-unavailable", &format!("Cannot read accessibility children: AXError {status}")))?;
            if index < 0 || index >= count {
                return Err(proto("element-missing", "Selected accessibility path no longer exists"));
            }
            let child = ffi::copy_child(element, index)?;
            if element != root { ffi::CFRelease(element); }
            element = child;
        }
        let mut owner = 0i32;
        let status = ffi::AXUIElementGetPid(element, &mut owner);
        if status != AX_SUCCESS {
            if element != root { ffi::CFRelease(element); }
            return Err(proto("accessibility-unavailable", &format!("Cannot identify accessibility element owner: AXError {status}")));
        }
        if owner != pid {
            if element != root { ffi::CFRelease(element); }
            return Err(proto("element-owner-mismatch", "Selected element belongs to another process"));
        }
        let outcome = match kind.as_str() {
            "click" => ffi::perform(element, "AXPress"),
            "scroll" => {
                let direction = text_field(action, "direction");
                let name = if direction == "increment" { "AXIncrement" } else { "AXDecrement" };
                ffi::perform(element, name)
            }
            "key-entry" => ffi::set_string(element, "AXValue", &text_field(action, "text")),
            _ => {
                if element != root { ffi::CFRelease(element); }
                return Err(proto("unsupported-action", "Only selected-element press, increment/decrement and text-value entry are admitted"));
            }
        };
        if element != root { ffi::CFRelease(element); }
        if outcome != AX_SUCCESS {
            return Err(proto("action-failed", &format!("Accessibility action failed with AXError {outcome}")));
        }
        Ok(())
    }
}

fn walk_tree(root: *mut c_void, max_nodes: usize) -> (Json, bool, Vec<String>) {
    unsafe {
        let mut nodes = Vec::new();
        let mut gaps = Vec::new();
        let mut truncated = false;
        let mut pending: Vec<(*mut c_void, Vec<i64>)> = vec![(ffi::cf_retain(root), Vec::new())];
        while let Some((element, path)) = pending.pop() {
            if nodes.len() >= max_nodes {
                truncated = true;
                ffi::CFRelease(element);
                for (left, _) in pending.drain(..) { ffi::CFRelease(left); }
                break;
            }
            let count = ffi::child_count(element);
            let actions = ffi::action_names(element);
            if let Err(error) = &actions {
                gaps.push(format!("AX actions unavailable at path {}: AXError {error}", format_path(&path)));
                truncated = true;
            }
            let role = ffi::copy_attribute(element, "AXRole");
            let title = ffi::copy_attribute(element, "AXTitle");
            let value = ffi::copy_attribute(element, "AXValue");
            for (name, result) in [("role", &role), ("title", &title), ("value", &value)] {
                if let Err(error) = result {
                    gaps.push(format!("AX {name} unavailable at path {}: AXError {error}", format_path(&path)));
                    truncated = true;
                }
            }
            let role_text = role.as_ref().ok().and_then(|item| item.as_ref()).and_then(|item| ffi::cf_to_string(*item));
            let title_text = title.as_ref().ok().and_then(|item| item.as_ref()).and_then(|item| ffi::cf_to_string(*item));
            let (value_json, value_gap) = match &value {
                Ok(Some(item)) => ffi::accessibility_value(*item),
                Ok(None) => (Null, None),
                Err(_) => (Null, None),
            };
            if let Some(gap) = value_gap {
                gaps.push(format!("{gap} at path {}", format_path(&path)));
                truncated = true;
            }
            let children_count = match &count {
                Ok(value) => Num(value.to_string()),
                Err(_) => Null,
            };
            let action_names = actions.unwrap_or_default();
            nodes.push(o(vec![
                ("path", Arr(path.iter().map(|part| Num(part.to_string())).collect())),
                ("role", role_text.map(|text| s(&text)).unwrap_or(Null)),
                ("title", title_text.map(|text| s(&text)).unwrap_or(Null)),
                ("value", value_json),
                ("actions", Arr(action_names.iter().map(|name| s(name)).collect())),
                ("children_count", children_count),
            ]));
            for result in [role, title, value] {
                if let Ok(Some(item)) = result { ffi::CFRelease(item); }
            }
            let total = match count {
                Ok(value) => value,
                Err(error) => {
                    truncated = true;
                    gaps.push(format!("AX child count unavailable at path {}: AXError {error}", format_path(&path)));
                    ffi::CFRelease(element);
                    continue;
                }
            };
            if path.len() >= 32 {
                if total > 0 { truncated = true; }
                ffi::CFRelease(element);
                continue;
            }
            let available = max_nodes.saturating_sub(nodes.len()).saturating_sub(pending.len());
            let take = available.min(total.max(0) as usize);
            if (total.max(0) as usize) > take { truncated = true; }
            if take > 0 {
                match ffi::copy_children(element, take as isize) {
                    Ok(children) => {
                        if children.len() != take { truncated = true; }
                        for (index, child) in children.into_iter().enumerate().rev() {
                            let mut child_path = path.clone();
                            child_path.push(index as i64);
                            pending.push((child, child_path));
                        }
                    }
                    Err(_) => truncated = true,
                }
            }
            ffi::CFRelease(element);
        }
        (Arr(nodes), truncated, gaps)
    }
}

fn take_screenshot(pid: i32, window_id: u32, bounds: ffi::CGRect, timeout_ms: u64) -> Result<Json, Proto> {
    let major = ffi::macos_major().unwrap_or(0);
    if major < 14 {
        return Err(proto("unsupported-host", "Selected-window screenshots require macOS 14 or later"));
    }
    if !(bounds.size.width > 0.0 && bounds.size.height > 0.0 && bounds.size.width <= 100_000.0 && bounds.size.height <= 100_000.0) {
        return Err(proto("window-bounds", "Selected window has invalid or oversized geometry"));
    }
    unsafe {
        let content_class = ffi::class("SCShareableContent");
        let filter_class = ffi::class("SCContentFilter");
        let config_class = ffi::class("SCStreamConfiguration");
        let manager_class = ffi::class("SCScreenshotManager");
        if content_class.is_null() || filter_class.is_null() || config_class.is_null() || manager_class.is_null() {
            return Err(proto("unsupported-host", "Selected-window screenshots require macOS 14 or later"));
        }
        let (content, error) = ffi::call_completion(timeout_ms, |block| {
            ffi::msg_two_bools_block(
                content_class,
                ffi::sel("getShareableContentExcludingDesktopWindows:onScreenWindowsOnly:completionHandler:"),
                1, 0, block,
            );
        })?;
        if content.is_null() {
            let message = ffi::error_text(error);
            ffi::release_obj(error);
            return Err(proto("capture-failed", if message.is_empty() { "Selected window disappeared before capture" } else { &message }));
        }
        let windows = ffi::msg0(content, ffi::sel("windows"));
        let count = ffi::msg_usize(windows, ffi::sel("count"));
        let mut sc_window: *mut c_void = null_mut();
        for index in 0..count {
            let window = ffi::msg1_usize(windows, ffi::sel("objectAtIndex:"), index);
            let id = ffi::msg_u32(window, ffi::sel("windowID"));
            let owner = ffi::msg0(window, ffi::sel("owningApplication"));
            let owner_pid = if owner.is_null() { -1 } else { ffi::msg_i32(owner, ffi::sel("processID")) };
            if id == window_id && owner_pid == pid {
                sc_window = window;
                break;
            }
        }
        if sc_window.is_null() {
            ffi::release_obj(content);
            ffi::release_obj(error);
            return Err(proto("capture-window-missing", "Selected window disappeared before capture"));
        }
        let filter = ffi::msg1_ptr(ffi::msg0(filter_class, ffi::sel("alloc")), ffi::sel("initWithDesktopIndependentWindow:"), sc_window);
        let scale = (2048.0 / bounds.size.width.max(bounds.size.height)).min(1.0);
        let width = ((bounds.size.width * scale) as isize).max(1);
        let height = ((bounds.size.height * scale) as isize).max(1);
        let config = ffi::msg0(ffi::msg0(config_class, ffi::sel("alloc")), ffi::sel("init"));
        ffi::msg1_isize(config, ffi::sel("setWidth:"), width);
        ffi::msg1_isize(config, ffi::sel("setHeight:"), height);
        ffi::msg1_i8(config, ffi::sel("setShowsCursor:"), 0);
        let (image, image_error) = ffi::call_completion(timeout_ms, |block| {
            ffi::msg_two_ptr_block(
                manager_class,
                ffi::sel("captureImageWithFilter:configuration:completionHandler:"),
                filter, config, block,
            );
        })?;
        ffi::release_obj(content);
        ffi::release_obj(error);
        ffi::release_obj(filter);
        ffi::release_obj(config);
        if image.is_null() {
            let message = ffi::error_text(image_error);
            ffi::release_obj(image_error);
            return Err(proto("capture-failed", if message.is_empty() { "Selected-window PNG encoding failed" } else { &message }));
        }
        let png = match ffi::png_bytes(image) {
            Some(bytes) => bytes,
            None => {
                ffi::CFRelease(image);
                ffi::release_obj(image_error);
                return Err(proto("capture-failed", "Selected-window PNG encoding failed"));
            }
        };
        ffi::CFRelease(image);
        ffi::release_obj(image_error);
        let (width, height) = png_size(&png).ok_or_else(|| proto("capture-failed", "Selected-window PNG encoding failed"))?;
        let sha = digest_bytes(&png).map_err(|_| proto("capture-failed", "Selected-window PNG encoding failed"))?;
        Ok(o(vec![
            ("mime_type", s("image/png")),
            ("base64", s(&base64(&png))),
            ("sha256", s(&sha)),
            ("width", Num(width.to_string())),
            ("height", Num(height.to_string())),
        ]))
    }
}

/// The observation request REA sends to the analyst's own engine. The engine
/// runs beside REA, so the request names the target and the limits and the
/// engine reports what it observed.
fn engine_request(input: &CallInput, path: &str, sha256: &str, architecture: &str) -> Json {
    let breakpoints = input.breakpoints.iter().map(normalize_request).collect::<Vec<_>>();
    o(vec![
        ("tool", s("observe_native_calls")),
        ("target", o(vec![
            ("path", s(path)),
            ("sha256", s(sha256)),
            ("architecture", s(architecture)),
        ])),
        ("arguments", o(vec![
            ("breakpoints", Arr(breakpoints)),
            ("arguments", Arr(input.arguments.iter().map(|item| s(item)).collect())),
            ("environment", environment_object(&input.environment)),
            ("working_directory", input.working_directory.as_ref().map(|item| s(item)).unwrap_or(Null)),
            ("duration_ms", n(input.duration_ms)),
            ("max_events", n(input.max_events)),
            ("argument_registers", n(input.argument_registers as u64)),
            ("backtrace_frames", n(input.backtrace_frames as u64)),
        ])),
        ("capture_limits", o(vec![
            ("trace_bytes", n(input.trace_bytes)),
            ("trace_frames", n(input.trace_frames)),
            ("breakpoint_location_bytes", n(input.location_bytes)),
            ("other_stops", n(input.other_stops)),
            ("selector_bytes", n(input.selector_bytes)),
            ("output_bytes", n(input.output_bytes)),
        ])),
    ])
}

/// Ask the analyst's engine for one observation and read its answer.
fn engine_ask(tool: &str, input: &CallInput, path: &str, sha256: &str, architecture: &str) -> Result<EngineReply, String> {
    let address = engine_endpoint(tool)?;
    let request = engine_request(input, path, sha256, architecture);
    let deadline = Duration::from_millis(input.duration_ms.saturating_add(ENGINE_GRACE_MS));
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_millis(ENGINE_CONNECT_TIMEOUT_MS))
        .map_err(|error| adapter_error(tool, &format!("the analyst's observation engine at {address} did not accept a connection: {error}")))?;
    let _ = stream.set_read_timeout(Some(deadline));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(ENGINE_CONNECT_TIMEOUT_MS)));
    let mut line = request.string();
    line.push('\n');
    stream.write_all(line.as_bytes()).map_err(|error| adapter_error(tool, &format!("the request to the analyst's observation engine at {address} was not delivered: {error}")))?;
    let _ = stream.flush();
    let mut reply = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let count = match stream.read(&mut chunk) {
            Ok(count) => count,
            Err(error) => {
                if matches!(error.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) {
                    return Err(engine_timeout(tool, input.duration_ms));
                }
                return Err(adapter_error(tool, &format!("the analyst's observation engine at {address} did not answer: {error}")));
            }
        };
        if count == 0 { break; }
        reply.extend_from_slice(&chunk[..count]);
        if reply.len() > ENGINE_REPLY_LIMIT {
            return Err(adapter_error(tool, "the analyst's observation engine answer exceeded the 64 MiB admission limit"));
        }
        if reply.contains(&b'\n') { break; }
    }
    let text = String::from_utf8_lossy(&reply);
    let first = text.lines().next().unwrap_or("").trim().to_owned();
    if first.is_empty() {
        return Err(adapter_error(tool, &format!("the analyst's observation engine at {address} closed the connection without an answer")));
    }
    let value = crate::cdp_client::parse_json(&first).map_err(|_| adapter_error(tool, "the analyst's observation engine returned an answer REA could not read"))?;
    engine_reply(tool, &value)
}

/// Read the engine's identity and observation from its answer.
fn engine_reply(tool: &str, value: &Json) -> Result<EngineReply, String> {
    if let Some(error) = value.get("error").ok() {
        let code = text_field(error, "code");
        let message = text_field(error, "message");
        let reason = if message.is_empty() {
            format!("the analyst's observation engine refused the request{}", if code.is_empty() { String::new() } else { format!(" ({code})") })
        } else {
            message
        };
        return Err(adapter_error(tool, &reason));
    }
    let identity = match value.get("engine").ok() {
        Some(engine) => EngineIdentity { id: text_field(engine, "id"), name: text_field(engine, "name"), version: text_field(engine, "version") },
        None => return Err(adapter_error(tool, "the analyst's observation engine did not identify itself in its answer")),
    };
    if identity.id.is_empty() || identity.version.is_empty() {
        return Err(adapter_error(tool, "the analyst's observation engine did not state its identity and version in its answer"));
    }
    let observation = match value.get("observation").ok() {
        Some(observation) => observation.clone(),
        None => return Err(adapter_error(tool, "the analyst's observation engine returned no observation")),
    };
    Ok(EngineReply { identity, observation })
}

/// The identity the analyst's engine reports for itself. REA never launches
/// the engine, so this is the engine's own statement and not a digest REA
/// computed over an engine binary.
struct EngineIdentity { id: String, name: String, version: String }

/// The engine's answer to one observation request.
struct EngineReply { identity: EngineIdentity, observation: Json }

struct Trace {
    outcome: String,
    pid: Option<i64>,
    target_pid: Option<i32>,
    exit_status: Option<i64>,
    exit_description: Option<String>,
    elapsed_ms: u64,
    breakpoints: Vec<BreakpointFacts>,
    events: Vec<Json>,
    other_stops: Vec<String>,
    unattributed: u64,
    resource_limit: Option<String>,
    locations_truncated: bool,
    module_path: Option<String>,
    module_uuid: Option<String>,
    stdout: Capture,
    stderr: Capture,
    terminated: bool,
}

struct BreakpointFacts {
    location_count: u64,
    locations: Vec<Json>,
}

struct Capture {
    text: String,
    bytes: u64,
    truncated: bool,
    complete: bool,
    available: bool,
}

/// Read the facts the analyst's engine reports into REA's own trace record.
/// The engine reports what it observed; REA checks the report against the
/// selected target and applies the caller's capture limits itself.
fn engine_trace(tool: &str, observation: &Json, input: &CallInput, path: &str, sha256: &str) -> Result<Trace, String> {
    if let Some(target) = observation.get("target").ok() {
        let reported_path = text_field(target, "path");
        let reported_sha = text_field(target, "sha256");
        if !reported_path.is_empty() && reported_path != path {
            return Err(integrity_error(&format!("the analyst's observation engine observed {reported_path} instead of the selected target")));
        }
        if !reported_sha.is_empty() && reported_sha != sha256 {
            return Err(integrity_error("the analyst's observation engine observed a different digest than the selected target"));
        }
    }
    let process = match observation.get("process").ok() {
        Some(process) => process,
        None => return Err(adapter_error(tool, "the analyst's observation engine reported no process outcome")),
    };
    let mut trace = Trace {
        outcome: text_field(process, "outcome"),
        pid: None,
        target_pid: None,
        exit_status: None,
        exit_description: None,
        elapsed_ms: 0,
        breakpoints: input.breakpoints.iter().map(|_| BreakpointFacts { location_count: 0, locations: Vec::new() }).collect(),
        events: Vec::new(),
        other_stops: Vec::new(),
        unattributed: 0,
        resource_limit: None,
        locations_truncated: false,
        module_path: None,
        module_uuid: None,
        stdout: empty_capture(),
        stderr: empty_capture(),
        terminated: false,
    };
    if trace.outcome.is_empty() { trace.outcome = "unknown".into(); }
    if let Some(pid) = signed_field(process, "pid") {
        trace.pid = Some(pid);
        trace.target_pid = i32::try_from(pid).ok();
    }
    trace.exit_status = signed_field(process, "exit_status");
    trace.exit_description = optional_text_field(process, "exit_description");
    trace.elapsed_ms = number_field(process, "elapsed_ms").unwrap_or(0);
    trace.terminated = matches!(process.get("terminated").ok(), Some(Bool(true)));
    trace.stdout = engine_capture(process, "stdout");
    trace.stderr = engine_capture(process, "stderr");
    if let Some(items) = process.get("other_stops").ok().and_then(|value| value.array().ok()) {
        trace.other_stops = items.iter().map(|item| item.text().unwrap_or("").to_owned()).collect();
    }
    if let Some(items) = observation.get("breakpoints").ok().and_then(|value| value.array().ok()) {
        for item in items {
            let index = number_field(item, "index").unwrap_or(0) as usize;
            let Some(slot) = trace.breakpoints.get_mut(index) else {
                trace.unattributed += 1;
                continue;
            };
            slot.location_count = number_field(item, "location_count").unwrap_or(0);
            slot.locations = match item.get("locations").ok().and_then(|value| value.array().ok()) {
                Some(locations) => locations.iter().map(engine_location).collect(),
                None => Vec::new(),
            };
        }
    }
    if let Some(items) = observation.get("events").ok().and_then(|value| value.array().ok()) {
        for item in items {
            let index = number_field(item, "breakpoint_index").unwrap_or(u64::MAX) as usize;
            if index >= input.breakpoints.len() {
                trace.unattributed += 1;
                continue;
            }
            if !wanted(&input.breakpoints[index], &text_field(item, "symbol")) {
                trace.unattributed += 1;
                continue;
            }
            trace.events.push(engine_event(item));
        }
    }
    if let Some(module) = observation.get("module").ok() {
        trace.module_path = optional_text_field(module, "path");
        trace.module_uuid = optional_text_field(module, "uuid");
    }
    if let Some(coverage) = observation.get("coverage").ok() {
        if matches!(coverage.get("event_limit_reached").ok(), Some(Bool(true))) && trace.outcome == "exited" {
            trace.outcome = "event-limit".into();
        }
        if matches!(coverage.get("resource_limit_reached").ok(), Some(Bool(true))) {
            trace.outcome = "resource-limit".into();
            trace.resource_limit = Some(text_field(coverage, "capture_limit"));
        }
        if matches!(coverage.get("breakpoint_locations_truncated").ok(), Some(Bool(true))) {
            trace.locations_truncated = true;
        }
        trace.unattributed = trace.unattributed.saturating_add(number_field(coverage, "unattributed_breakpoint_stops").unwrap_or(0));
    }
    // REA admits only what fits the caller's capture limits, whatever the
    // engine returned.
    let mut kept = Vec::new();
    let mut bytes = 0usize;
    let mut frames = 0u64;
    for event in trace.events.into_iter() {
        let size = event.string().len();
        let event_frames = 1 + match event.get("backtrace").ok().and_then(|value| value.array().ok()) {
            Some(items) => items.len() as u64,
            None => 0,
        };
        if bytes.saturating_add(size) > input.trace_bytes as usize || frames.saturating_add(event_frames) > input.trace_frames {
            trace.resource_limit = Some(if bytes.saturating_add(size) > input.trace_bytes as usize { "trace_bytes".into() } else { "trace_frames".into() });
            trace.outcome = "resource-limit".into();
            break;
        }
        bytes = bytes.saturating_add(size);
        frames = frames.saturating_add(event_frames);
        kept.push(event);
    }
    trace.events = kept;
    Ok(trace)
}

/// A number the engine reported for one field.
fn number_field(value: &Json, key: &str) -> Option<u64> {
    match value.get(key).ok()? {
        Num(raw) => raw.parse::<u64>().ok(),
        crate::Json::Str(raw) => raw.parse::<u64>().ok(),
        _ => None,
    }
}

/// A signed number the engine reported for one field.
fn signed_field(value: &Json, key: &str) -> Option<i64> {
    match value.get(key).ok()? {
        Num(raw) => raw.parse::<i64>().ok(),
        crate::Json::Str(raw) => raw.parse::<i64>().ok(),
        _ => None,
    }
}

/// Text the engine reported for one field, when it reported one.
fn optional_text_field(value: &Json, key: &str) -> Option<String> {
    value.get(key).ok().and_then(|item| item.text().ok()).map(|text| text.to_owned())
}

/// The captured output stream the engine reported.
fn engine_capture(process: &Json, key: &str) -> Capture {
    match process.get(key).ok() {
        Some(value) => Capture {
            text: text_field(value, "text"),
            bytes: number_field(value, "bytes").unwrap_or(0),
            truncated: matches!(value.get("truncated").ok(), Some(Bool(true))),
            complete: matches!(value.get("complete").ok(), Some(Bool(true))),
            available: matches!(value.get("available").ok(), Some(Bool(true))),
        },
        None => empty_capture(),
    }
}

/// One breakpoint location the engine reported, in REA's own address form.
fn engine_location(location: &Json) -> Json {
    o(vec![
        ("load_address", engine_address(location, "load_address")),
        ("file_address", engine_address(location, "file_address")),
        ("module", engine_text(location, "module")),
        ("module_path", engine_text(location, "module_path")),
        ("symbol", engine_text(location, "symbol")),
        ("source_location", get(location, "source_location").clone()),
    ])
}

/// One observed entry the engine reported, in REA's own shape.
fn engine_event(event: &Json) -> Json {
    let registers = match event.get("registers").ok().and_then(|value| value.array().ok()) {
        Some(items) => Arr(items.iter().map(|item| o(vec![
            ("name", s(&text_field(item, "name"))),
            ("value", s(&text_field(item, "value"))),
        ])).collect()),
        None => Arr(Vec::new()),
    };
    let backtrace = match event.get("backtrace").ok().and_then(|value| value.array().ok()) {
        Some(items) => Arr(items.iter().map(engine_location).collect()),
        None => Arr(Vec::new()),
    };
    o(vec![
        ("sequence", n(number_field(event, "sequence").unwrap_or(0))),
        ("elapsed_ms", n(number_field(event, "elapsed_ms").unwrap_or(0))),
        ("thread_id", n(number_field(event, "thread_id").unwrap_or(0))),
        ("breakpoint_index", n(number_field(event, "breakpoint_index").unwrap_or(0))),
        ("load_address", engine_address(event, "load_address")),
        ("file_address", engine_address(event, "file_address")),
        ("module", engine_text(event, "module")),
        ("module_path", engine_text(event, "module_path")),
        ("symbol", engine_text(event, "symbol")),
        ("source_location", get(event, "source_location").clone()),
        ("receiver_class", get(event, "receiver_class").clone()),
        ("selector", get(event, "selector").clone()),
        ("registers", registers),
        ("backtrace", backtrace),
    ])
}

/// An address the engine reported, in REA's own hexadecimal form.
fn engine_address(value: &Json, key: &str) -> Json {
    match value.get(key).ok() {
        Some(item) => item.text().map(|text| s(&normalize_hex(text))).unwrap_or(Null),
        None => Null,
    }
}

/// A text field the engine reported, when it reported one.
fn engine_text(value: &Json, key: &str) -> Json {
    match value.get(key).ok() {
        Some(item) => item.text().map(|text| s(text)).unwrap_or(Null),
        None => Null,
    }
}

fn project_calls(path: &str, sha256: &str, architecture: &str, input: &CallInput, limits: &Limits, engine: &EngineIdentity, device: &str, inode: &str, file_sha: &str, trace: &Trace) -> Json {
    let unresolved = trace.breakpoints.iter().enumerate().filter(|(_, item)| item.location_count == 0).map(|(index, _)| index).collect::<Vec<_>>();
    let event_limit = trace.outcome == "event-limit";
    let resource_limit = trace.outcome == "resource-limit";
    let partial = trace.unattributed > 0 || event_limit || resource_limit || trace.locations_truncated || trace.outcome == "duration-elapsed" || trace.outcome == "stop-limit" || !unresolved.is_empty();
    let stable = trace.module_uuid.is_some() && trace.module_path.is_some() && !device.is_empty();
    let terminated = trace.terminated;
    let termination_summary = if terminated { "the process was killed" } else { "termination was requested but could not be confirmed" };
    let mut limitations = vec![
        "Only entries are observed; return values, floating-point and stack-passed arguments are not captured.".to_string(),
        "Registers are the raw integer argument registers at entry. For Objective-C methods the first two hold the receiver and the selector.".to_string(),
        "Receiver classes come from the analyst's engine Objective-C runtime reader without running target code; they are null for class methods and for receivers the engine cannot classify.".to_string(),
        "Calls that never reach a symbol's entry, such as inlined code or objc_direct methods called directly, are not observed.".to_string(),
        "Source locations come from the analyst's engine line-table metadata; REA does not read or verify the named source-file contents.".to_string(),
        "The target is launched by the analyst's engine, not through LaunchServices; the engine disables ASLR for it, so load addresses can equal file addresses.".to_string(),
        "The observation window is checked about once a second, and recording pauses the process at every entry, which slows it.".to_string(),
        "The selected pathname digest and the engine's module identity are checked around the request. No immutable executable snapshot is used; concurrent in-place mutation or replacement and restoration cannot be ruled out, so the loaded-image digest remains unknown.".to_string(),
        "The observation was performed by the analyst's own engine running beside REA. REA launches no debugger program, does not read the engine's binary and cannot vouch for the engine's identity beyond what it reported over the socket.".to_string(),
    ];
    if event_limit {
        limitations.push(format!("Observation stopped at max_events ({}); later calls were not recorded and {termination_summary}.", input.max_events));
    }
    if resource_limit {
        let budget = match trace.resource_limit.as_deref() {
            Some("trace_bytes") => format!("capture_limits.trace_bytes ({} bytes)", limits.trace_bytes),
            Some("trace_frames") => format!("capture_limits.trace_frames ({} frames)", limits.trace_frames),
            _ => format!("capture_limits.trace_bytes ({} bytes) or capture_limits.trace_frames ({} frames)", limits.trace_bytes, limits.trace_frames),
        };
        limitations.push(format!("Observation stopped before retaining the next complete event because {budget} was reached; {termination_summary}. Select a larger corresponding budget before a new authorized observation; earlier omitted calls cannot be recovered."));
    }
    if trace.outcome == "duration-elapsed" {
        limitations.push(format!("The process was still running after duration_ms ({}); {termination_summary}.", input.duration_ms));
    }
    if !stable {
        limitations.push("The analyst's engine did not provide enough module identity evidence to confirm pathname and module continuity around the observation.".to_string());
    }
    if trace.outcome == "stop-limit" {
        limitations.push(format!("Observation stopped at capture_limits.other_stops ({} signal or exception stops); {termination_summary}. Select a larger budget before a new authorized observation; earlier omitted stops cannot be recovered.", limits.other_stops));
    }
    if trace.unattributed > 0 {
        limitations.push(format!("{} stop(s) in process.other_stops were breakpoint traps or stops on a requested breakpoint location that REA could not attribute to a recorded hit, so calls may be missing from events.", trace.unattributed));
    }
    if !unresolved.is_empty() {
        let list = unresolved.iter().map(|index| index.to_string()).collect::<Vec<_>>().join(", ");
        limitations.push(format!("Breakpoints {list} matched no code in any image loaded while observing; their calls could not be observed."));
    }
    let incomplete = trace.breakpoints.iter().any(|item| (item.locations.len() as u64) < item.location_count) && !trace.locations_truncated;
    if incomplete {
        limitations.push("The breakpoint location list is incomplete; location_count gives the full matching count.".to_string());
    }
    if trace.locations_truncated {
        limitations.push(format!("Resolved breakpoint locations exceeded capture_limits.breakpoint_location_bytes ({} bytes); omitted locations are counted in location_count. This metadata limit does not change the process outcome. Select a larger budget before a new authorized observation; earlier omitted facts cannot be recovered.", limits.breakpoint_location_bytes));
    }
    if !trace.stdout.available || !trace.stderr.available {
        limitations.push("One or more target output captures were unavailable.".to_string());
    }
    if trace.stdout.truncated || trace.stderr.truncated {
        limitations.push(format!("Target output beyond capture_limits.output_bytes ({} bytes per stream) is counted but not kept. Select a larger budget before a new authorized observation; earlier omitted output cannot be recovered.", limits.output_bytes));
    }
    if !trace.stdout.complete || !trace.stderr.complete {
        limitations.push("Target output draining did not complete; reported byte counts are observed lower bounds, not stream totals.".to_string());
    }
    if !terminated {
        let pid = trace.pid.unwrap_or(0);
        limitations.push(format!("REA could not confirm that process {pid} exited; check for it before relying on host state."));
    }
    let breakpoints = input.breakpoints.iter().enumerate().map(|(index, request)| {
        let facts = trace.breakpoints.get(index);
        o(vec![
            ("index", n(index as u64)),
            ("request", normalize_request(request)),
            ("location_count", n(facts.map(|item| item.location_count).unwrap_or(0))),
            ("locations", Arr(facts.map(|item| item.locations.clone()).unwrap_or_default())),
        ])
    }).collect::<Vec<_>>();
    let mut coverage = vec![
        ("status", s(if partial { "partial" } else { "complete" })),
        ("event_limit_reached", Bool(event_limit)),
        ("resource_limit_reached", Bool(resource_limit)),
    ];
    if let Some(limit) = &trace.resource_limit { coverage.push(("capture_limit", s(limit))); }
    if trace.locations_truncated { coverage.push(("breakpoint_locations_truncated", Bool(true))); }
    if trace.unattributed > 0 { coverage.push(("unattributed_breakpoint_stops", n(trace.unattributed))); }
    coverage.push(("unresolved_breakpoints", Arr(unresolved.iter().map(|index| n(*index as u64)).collect())));
    o(vec![
        ("capture_limits", o(vec![
            ("trace_bytes", n(limits.trace_bytes)),
            ("trace_frames", n(limits.trace_frames)),
            ("breakpoint_location_bytes", n(limits.breakpoint_location_bytes)),
            ("other_stops", n(limits.other_stops)),
            ("selector_bytes", n(limits.selector_bytes)),
            ("output_bytes", n(limits.output_bytes)),
        ])),
        ("target", o(vec![
            ("path", s(path)),
            ("sha256", s(sha256)),
            ("architecture", s(architecture)),
            ("arguments", Arr(input.arguments.iter().map(|item| s(item)).collect())),
            ("environment", environment_object(&input.environment)),
            ("working_directory", input.working_directory.as_ref().map(|item| s(item)).unwrap_or(Null)),
            ("launch_identity", o(vec![
                ("loaded_image_sha256", Null),
                ("file_device", s(device)),
                ("file_inode", s(inode)),
                ("selected_file_sha256", s(file_sha)),
                ("module_path", trace.module_path.as_ref().map(|item| s(item)).unwrap_or(Null)),
                ("module_uuid", trace.module_uuid.as_ref().map(|item| s(item)).unwrap_or(Null)),
                ("stable", Bool(stable)),
            ])),
        ])),
        ("engine", o(vec![
            ("id", s(&engine.id)),
            ("name", s(&engine.name)),
            ("version", s(&engine.version)),
        ])),
        ("process", o(vec![
            ("pid", Num(trace.pid.unwrap_or(0).to_string())),
            ("outcome", s(&trace.outcome)),
            ("exit_status", trace.exit_status.map(|value| Num(value.to_string())).unwrap_or(Null)),
            ("exit_description", trace.exit_description.as_ref().map(|item| s(item)).unwrap_or(Null)),
            ("terminated", Bool(terminated)),
            ("elapsed_ms", Num(trace.elapsed_ms.to_string())),
            ("stdout", capture_json(&trace.stdout)),
            ("stderr", capture_json(&trace.stderr)),
            ("other_stops", Arr(trace.other_stops.iter().map(|item| s(item)).collect())),
        ])),
        ("breakpoints", Arr(breakpoints)),
        ("events", Arr(trace.events.clone())),
        ("coverage", o(coverage)),
        ("limitations", Arr(limitations.iter().map(|item| s(item)).collect())),
    ])
}

fn parse_ui(tool: &str, args: &Json) -> Result<UiInput, String> {
    let allowed: &[&str] = if tool == "capture_native_ui_scenario" {
        &["pid", "window_id", "screenshot", "accessibility", "max_nodes", "native_ui_deadline_ms", "steps"]
    } else {
        &["pid", "window_id", "screenshot", "accessibility", "max_nodes", "native_ui_deadline_ms"]
    };
    reject_unknown(tool, args, allowed)?;
    let pid = required_i32(tool, args, "pid")?;
    let window_id = required_u32(tool, args, "window_id")?;
    let screenshot = optional_bool(tool, args, "screenshot", true)?;
    let accessibility = optional_bool(tool, args, "accessibility", true)?;
    let max_nodes = optional_u64(tool, args, "max_nodes", 500, 1, TIMER_MAX)? as usize;
    let deadline_ms = optional_u64(tool, args, "native_ui_deadline_ms", UI_DEADLINE_DEFAULT, 1, TIMER_MAX)?;
    let steps = if tool == "capture_native_ui_scenario" {
        let steps = args.get("steps").and_then(Json::array).map_err(|_| input_error(tool, "steps must contain at least one action", "Add a click, scroll, key-entry, or wait step.", Arr(vec![issue(&["steps"], "invalid_value", "steps must contain at least one action")])))?;
        if steps.is_empty() {
            return Err(input_error(tool, "steps must contain at least one action", "Add a click, scroll, key-entry, or wait step.", Arr(vec![issue(&["steps"], "invalid_value", "steps must contain at least one action")])));
        }
        for (index, step) in steps.iter().enumerate() {
            validate_step(tool, index, step)?;
        }
        steps.clone()
    } else {
        Vec::new()
    };
    Ok(UiInput { pid, window_id, screenshot, accessibility, max_nodes, deadline_ms, steps })
}

fn parse_calls(tool: &str, args: &Json) -> Result<CallInput, String> {
    reject_unknown(tool, args, &["capture_limits", "breakpoints", "arguments", "environment", "working_directory", "duration_ms", "max_events", "argument_registers", "backtrace_frames"])?;
    let breakpoints = args.get("breakpoints").and_then(Json::array).map_err(|_| input_error(tool, "breakpoints must contain at least one function or Objective-C method", "Add a breakpoint.", Arr(vec![issue(&["breakpoints"], "invalid_value", "breakpoints must contain at least one function or Objective-C method")])))?.clone();
    if breakpoints.is_empty() {
        return Err(input_error(tool, "breakpoints must contain at least one function or Objective-C method", "Add a breakpoint.", Arr(vec![issue(&["breakpoints"], "invalid_value", "breakpoints must contain at least one function or Objective-C method")])));
    }
    for (index, breakpoint) in breakpoints.iter().enumerate() {
        validate_breakpoint(tool, index, breakpoint)?;
    }
    let arguments = match args.get("arguments") {
        Err(_) => Vec::new(),
        Ok(Arr(items)) => items.iter().enumerate().map(|(index, item)| native_string(tool, &["arguments", &index.to_string()], item)).collect::<Result<Vec<_>, _>>()?,
        Ok(_) => return Err(input_error(tool, "arguments must be an array of strings", "Pass an array of strings.", Arr(vec![issue(&["arguments"], "invalid_type", "arguments must be an array of strings")]))),
    };
    let environment = match args.get("environment") {
        Err(_) => Vec::new(),
        Ok(value) => parse_environment(tool, value)?,
        // get returns Err for missing; object handled above. This arm is unreachable for Err.
    };
    let working_directory = match args.get("working_directory") {
        Err(_) => None,
        Ok(value) => Some(native_string(tool, &["working_directory"], value)?),
    };
    let duration_ms = optional_u64(tool, args, "duration_ms", 10_000, 100, 600_000)?;
    let max_events = optional_u64(tool, args, "max_events", 1_000, 1, 100_000)?;
    let argument_registers = optional_u64(tool, args, "argument_registers", 4, 0, 8)? as usize;
    let backtrace_frames = optional_u64(tool, args, "backtrace_frames", 0, 0, 64)? as usize;
    let (trace_bytes, trace_frames, location_bytes, other_stops, selector_bytes, output_bytes) = parse_limits(tool, args)?;
    Ok(CallInput { breakpoints, arguments, environment, working_directory, duration_ms, max_events, argument_registers, backtrace_frames, trace_bytes, trace_frames, location_bytes, other_stops, selector_bytes, output_bytes })
}

fn parse_limits(tool: &str, args: &Json) -> Result<(u64, u64, u64, u64, u64, u64), String> {
    let limits = match args.get("capture_limits") {
        Err(_) => return Ok((TRACE_BYTES_DEFAULT, TRACE_FRAMES_DEFAULT, LOCATION_BYTES_DEFAULT, OTHER_STOPS_DEFAULT, SELECTOR_BYTES_DEFAULT, OUTPUT_BYTES_DEFAULT)),
        Ok(value) => value,
    };
    reject_unknown(tool, limits, &["trace_bytes", "trace_frames", "breakpoint_location_bytes", "other_stops", "selector_bytes", "output_bytes"])?;
    Ok((
        optional_u64(tool, limits, "trace_bytes", TRACE_BYTES_DEFAULT, 1, i64::MAX as u64)?,
        optional_u64(tool, limits, "trace_frames", TRACE_FRAMES_DEFAULT, 1, i64::MAX as u64)?,
        optional_u64(tool, limits, "breakpoint_location_bytes", LOCATION_BYTES_DEFAULT, 1, i64::MAX as u64)?,
        optional_u64(tool, limits, "other_stops", OTHER_STOPS_DEFAULT, 1, i64::MAX as u64)?,
        optional_u64(tool, limits, "selector_bytes", SELECTOR_BYTES_DEFAULT, 1, i64::MAX as u64)?,
        optional_u64(tool, limits, "output_bytes", OUTPUT_BYTES_DEFAULT, 1, i64::MAX as u64)?,
    ))
}

fn validate_step(tool: &str, index: usize, step: &Json) -> Result<(), String> {
    let kind = text_field(step, "kind");
    let path = &["steps", &index.to_string()];
    match kind.as_str() {
        "click" => { let _ = step_path(tool, path, step)?; Ok(()) }
        "scroll" => {
            let _ = step_path(tool, path, step)?;
            let direction = text_field(step, "direction");
            if direction != "increment" && direction != "decrement" {
                return Err(input_error(tool, "scroll direction must be increment or decrement", "Set direction to increment or decrement.", Arr(vec![issue(&["steps", &index.to_string(), "direction"], "invalid_value", "scroll direction must be increment or decrement")])));
            }
            Ok(())
        }
        "key-entry" => {
            let _ = step_path(tool, path, step)?;
            if step.get("text").and_then(Json::text).is_err() {
                return Err(input_error(tool, "key-entry text must be a string", "Set text to a string.", Arr(vec![issue(&["steps", &index.to_string(), "text"], "invalid_type", "key-entry text must be a string")])));
            }
            Ok(())
        }
        "wait" => {
            let value = step.get("milliseconds").ok().and_then(|item| match item { Num(text) => text.parse::<u64>().ok(), _ => None }).unwrap_or(WAIT_STEP_MAX + 1);
            if value > WAIT_STEP_MAX {
                return Err(input_error(tool, "A wait step cannot exceed 180000 milliseconds", "Shorten the wait step. The 180000 ms cap has no runtime override.", Arr(vec![issue(&["steps", &index.to_string(), "milliseconds"], "out_of_range", "A wait step cannot exceed 180000 milliseconds")])));
            }
            Ok(())
        }
        _ => Err(input_error(tool, "Unsupported scenario step", "Use click, scroll, key-entry, or wait.", Arr(vec![issue(&["steps", &index.to_string(), "kind"], "invalid_value", "Unsupported scenario step")]))),
    }
}

fn step_path(tool: &str, _prefix: &[&str], step: &Json) -> Result<Vec<u64>, String> {
    let items = step.get("path").and_then(Json::array).map_err(|_| input_error(tool, "path must be an array of nonnegative indexes", "Pass a path of indexes.", Arr(vec![issue(&["path"], "invalid_type", "path must be an array of nonnegative indexes")])))?;
    if items.len() > 32 {
        return Err(input_error(tool, "path is deeper than 32", "Shorten the accessibility path.", Arr(vec![issue(&["path"], "out_of_range", "path is deeper than 32")])));
    }
    items.iter().map(|item| match item {
        Num(text) => text.parse::<u64>().map_err(|_| input_error(tool, "path indexes must be nonnegative integers", "Pass nonnegative indexes.", Arr(vec![issue(&["path"], "invalid_value", "path indexes must be nonnegative integers")]))),
        _ => Err(input_error(tool, "path indexes must be nonnegative integers", "Pass nonnegative indexes.", Arr(vec![issue(&["path"], "invalid_value", "path indexes must be nonnegative integers")]))),
    }).collect()
}

fn validate_breakpoint(tool: &str, index: usize, breakpoint: &Json) -> Result<(), String> {
    let kind = text_field(breakpoint, "kind");
    let prefix = index.to_string();
    let name_path = ["breakpoints", prefix.as_str(), "name"];
    let module_path = ["breakpoints", prefix.as_str(), "module"];
    let selector_path = ["breakpoints", prefix.as_str(), "selector"];
    let class_path = ["breakpoints", prefix.as_str(), "class_name"];
    let method_path = ["breakpoints", prefix.as_str(), "method_type"];
    let kind_path = ["breakpoints", prefix.as_str(), "kind"];
    match kind.as_str() {
        "function" => {
            let name = breakpoint.get("name").map_err(|_| {
                input_error(tool, "function name is required", "Set the function name.", Arr(vec![issue(&name_path, "invalid_value", "function name is required")]))
            })?;
            native_string(tool, &name_path, name)?;
            if let Ok(module) = breakpoint.get("module") {
                native_string(tool, &module_path, module)?;
            }
            Ok(())
        }
        "objc-method" => {
            let selector_value = breakpoint.get("selector").map_err(|_| {
                input_error(tool, "selector is required", "Set the selector.", Arr(vec![issue(&selector_path, "invalid_value", "selector is required")]))
            })?;
            let selector = native_string(tool, &selector_path, selector_value)?;
            if selector.contains(' ') || selector.contains('[') || selector.contains(']') {
                return Err(input_error(tool, "Use the bare name without spaces or brackets", "Pass the bare selector.", Arr(vec![issue(&selector_path, "invalid_value", "Use the bare name without spaces or brackets")])));
            }
            if let Ok(class_name) = breakpoint.get("class_name") {
                let class_name = native_string(tool, &class_path, class_name)?;
                if class_name.contains(' ') || class_name.contains('[') || class_name.contains(']') {
                    return Err(input_error(tool, "Use the bare name without spaces or brackets", "Pass the bare class name.", Arr(vec![issue(&class_path, "invalid_value", "Use the bare name without spaces or brackets")])));
                }
            }
            if let Ok(method_type) = breakpoint.get("method_type").and_then(Json::text) {
                if method_type != "instance" && method_type != "class" && method_type != "any" {
                    return Err(input_error(tool, "method_type must be instance, class, or any", "Set method_type to instance, class, or any.", Arr(vec![issue(&method_path, "invalid_value", "method_type must be instance, class, or any")])));
                }
            }
            Ok(())
        }
        _ => Err(input_error(tool, "breakpoint kind must be function or objc-method", "Set kind to function or objc-method.", Arr(vec![issue(&kind_path, "invalid_value", "breakpoint kind must be function or objc-method")]))),
    }
}

/// The loopback endpoint of the analyst's own observation engine. REA asks
/// that engine for the observation; it never launches a debugger program.
fn engine_endpoint(tool: &str) -> Result<SocketAddr, String> {
    let raw = match std::env::var(ENGINE_ENDPOINT_VARIABLE) {
        Ok(value) => value,
        Err(_) => return Err(engine_unavailable(tool, &format!("{ENGINE_ENDPOINT_VARIABLE} is not set, so no analyst observation engine is configured."))),
    };
    let trimmed = raw.trim();
    let host_port = trimmed.strip_prefix("tcp://").unwrap_or(trimmed).to_owned();
    let (host, port) = match host_port.rsplit_once(':') {
        Some((host, port)) => (host.trim().to_owned(), port.trim().to_owned()),
        None => return Err(engine_unavailable(tool, &format!("{ENGINE_ENDPOINT_VARIABLE} must name a loopback host and port, such as 127.0.0.1:7411."))),
    };
    let port: u16 = match port.parse() {
        Ok(value) => value,
        Err(_) => return Err(engine_unavailable(tool, &format!("{ENGINE_ENDPOINT_VARIABLE} must name a loopback host and port, such as 127.0.0.1:7411."))),
    };
    let host: IpAddr = match host.parse() {
        Ok(value) => value,
        Err(_) => return Err(engine_unavailable(tool, &format!("{ENGINE_ENDPOINT_VARIABLE} must name a literal loopback address and port, such as 127.0.0.1:7411."))),
    };
    if !host.is_loopback() {
        return Err(engine_unavailable(tool, &format!("{ENGINE_ENDPOINT_VARIABLE} must name a loopback address; REA opens no observation channel to another host.")));
    }
    Ok(SocketAddr::new(host, port))
}

/// The refusal REA returns when the analyst's engine is not reachable.
fn engine_unavailable(tool: &str, reason: &str) -> String {
    let message = format!("{reason} The analyst's macOS observation engine runs beside REA on the analyst's machine; REA launches no debugger program.");
    let remediation = format!("{ENGINE_REQUIREMENT}. Start the analyst's observation engine and set {ENGINE_ENDPOINT_VARIABLE} to its loopback host and port, then retry.");
    capability_error(tool, "native-macos", reason, &message, &remediation)
}

fn active_target() -> Result<(String, String, Json), String> {
    let active = crate::session_db::active_document().ok_or_else(|| {
        crate::evidence_bundle::admission::no_app_with_message(
            "No document is open. Call open_binary with a local path.",
        )
    })?;
    let selected = active.path.to_string_lossy().into_owned();
    crate::image_load::bind_open_image(&selected)?;
    let evidence = crate::image_load::call("inspect_native_load_image", &o(Vec::new()))?;
    let subject = evidence.get("subject").cloned().map_err(|error| error)?;
    let identity = get(&subject, "identity");
    let path = text_field(&evidence, "caller_input_path");
    let sha256 = text_field(identity, "sha256");
    if path.is_empty() || sha256.len() != 64 {
        return Err("The active image provider did not retain a usable executable identity".into());
    }
    Ok((path, sha256, subject))
}

fn hash_file(path: &str, limit: u64) -> Result<String, String> {
    let mut file = std::fs::File::open(path).map_err(|error| error.to_string())?;
    let length = file.metadata().map(|meta| meta.len()).unwrap_or(0);
    if limit > 0 && length > limit { return Err("limit".into()); }
    let mut digest = crate::application::incremental_digest::Digest::new();
    let mut buffer = [0u8; 1024 * 1024];
    loop {
        let read = std::io::Read::read(&mut file, &mut buffer).map_err(|error| error.to_string())?;
        if read == 0 { break; }
        digest.update(&buffer[..read])?;
    }
    Ok(digest.finish())
}

fn file_identity(path: &str) -> (String, String) {
    let Ok(meta) = std::fs::metadata(path) else { return (String::new(), String::new()) };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        return (meta.dev().to_string(), meta.ino().to_string());
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        (String::new(), String::new())
    }
}

fn macho_arch(path: &str) -> Option<&'static str> {
    let bytes = std::fs::read(path).ok()?;
    if bytes.len() < 12 { return None; }
    let le = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
    if le == 0xFEED_FACF {
        return arch_name(u32::from_le_bytes(bytes[4..8].try_into().ok()?), u32::from_le_bytes(bytes[8..12].try_into().ok()?));
    }
    let be = u32::from_be_bytes(bytes[0..4].try_into().ok()?);
    if be == 0xCAFE_BABE || be == 0xCAFE_BABF {
        let count = u32::from_be_bytes(bytes[4..8].try_into().ok()?) as usize;
        let stride = if be == 0xCAFE_BABF { 32 } else { 20 };
        let mut fallback = None;
        for index in 0..count {
            let at = 8 + index * stride;
            if bytes.len() < at + 8 { break; }
            let name = arch_name(u32::from_be_bytes(bytes[at..at + 4].try_into().ok()?), u32::from_be_bytes(bytes[at + 4..at + 8].try_into().ok()?));
            if matches!(name, Some("arm64" | "arm64e")) { return name; }
            if fallback.is_none() { fallback = name; }
        }
        return fallback;
    }
    None
}

fn arch_name(cpu: u32, subtype: u32) -> Option<&'static str> {
    let subtype = subtype & 0xff;
    match cpu {
        0x0100_000c => Some(if subtype == 2 { "arm64e" } else { "arm64" }),
        0x0100_0007 => Some(if subtype == 8 { "x86_64h" } else { "x86_64" }),
        _ => None,
    }
}

fn register_names(architecture: &str) -> &'static [&'static str] {
    match architecture {
        "x86_64" | "x86_64h" => &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
        _ => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
    }
}

fn breakpoint_request_map(input: &CallInput) -> std::collections::BTreeMap<usize, usize> {
    let mut map = std::collections::BTreeMap::new();
    let mut id = 1usize;
    for (index, breakpoint) in input.breakpoints.iter().enumerate() {
        if text_field(breakpoint, "kind") == "objc-method" && !text_field(breakpoint, "class_name").is_empty() {
            let method_type = text_field(breakpoint, "method_type");
            let count = if method_type == "instance" || method_type == "class" { 1 } else { 2 };
            for _ in 0..count {
                map.insert(id, index);
                id += 1;
            }
        } else {
            map.insert(id, index);
            id += 1;
        }
    }
    map
}

fn wanted(breakpoint: &Json, symbol: &str) -> bool {
    if text_field(breakpoint, "kind") != "objc-method" || !text_field(breakpoint, "class_name").is_empty() { return true; }
    match text_field(breakpoint, "method_type").as_str() {
        "instance" => symbol.starts_with("-["),
        "class" => symbol.starts_with("+["),
        _ => true,
    }
}

fn normalize_request(request: &Json) -> Json {
    if text_field(request, "kind") == "function" {
        let module = text_field(request, "module");
        o(vec![
            ("kind", s("function")),
            ("name", s(&text_field(request, "name"))),
            ("module", if module.is_empty() { Null } else { s(&module) }),
        ])
    } else {
        let class_name = text_field(request, "class_name");
        let method_type = text_field(request, "method_type");
        o(vec![
            ("kind", s("objc-method")),
            ("selector", s(&text_field(request, "selector"))),
            ("class_name", if class_name.is_empty() { Null } else { s(&class_name) }),
            ("method_type", s(if method_type.is_empty() { "any" } else { &method_type })),
        ])
    }
}


fn empty_capture() -> Capture { Capture { text: String::new(), bytes: 0, truncated: false, complete: false, available: false } }

fn capture_json(capture: &Capture) -> Json {
    o(vec![
        ("text", s(&capture.text)),
        ("bytes", n(capture.bytes)),
        ("truncated", Bool(capture.truncated)),
        ("complete", Bool(capture.complete)),
    ])
}


fn map_proto(tool: &str, failure: &Proto, initial: bool) -> String {
    if failure.code == "deadline" {
        return ui_timeout(tool, failure.message.trim_start_matches("native_ui_deadline_ms ").parse().unwrap_or(UI_DEADLINE_DEFAULT));
    }
    let field = match failure.code.as_str() {
        "pid-not-application" | "target-mismatch" => Some("pid"),
        "window-mismatch" | "ambiguous-window" => Some("window_id"),
        _ => None,
    };
    if initial {
        if let Some(field) = field {
            return input_error(tool, &failure.message, &failure.message, Arr(vec![issue(&[field], "invalid_value", &format!("{}: {}", failure.code, failure.message))]));
        }
    }
    capability_error(tool, "native-macos", &format!("{}: {}", failure.code, failure.message), &failure.message, &failure.message)
}

fn attach_partial(error: String, partial: &Json) -> String {
    let Ok(mut parsed) = crate::parse(&error) else { return error };
    let Json::Obj(root) = &mut parsed else { return error };
    let Some(Json::Obj(body)) = root.get_mut("error") else { return error };
    let details = body.entry("details".into()).or_insert_with(|| o(Vec::new()));
    if let Json::Obj(fields) = details {
        fields.insert("partial_observation".into(), partial.clone());
    }
    parsed.string()
}

fn ui_timeout(tool: &str, timeout_ms: u64) -> String {
    let message = format!("This request reached REA's native UI observation deadline of {timeout_ms} ms (native_ui_deadline_ms). This is a server/provider deadline, not the MCP client deadline. A partial observation may already be retained.");
    let adjustment = if timeout_ms >= TIMER_MAX {
        format!("native_ui_deadline_ms is already at the maximum {TIMER_MAX} ms; do not increase it.")
    } else {
        format!("Increase native_ui_deadline_ms above {timeout_ms} (integer milliseconds from 1 to {TIMER_MAX}; omitted means {UI_DEADLINE_DEFAULT}). A change applies on the next call.")
    };
    let remediation = format!("{adjustment} The 67108864-byte scenario output allowance and the 180000 ms cap on one wait step have no runtime override. Allow execution, cleanup, and delivery headroom in the outer MCP client deadline. Confirm outstanding work and cleanup before retrying.");
    o(vec![("error", o(vec![
        ("code", s("provider_timeout")),
        ("category", s("timeout")),
        ("message", s(&message)),
        ("retryable", Bool(true)),
        ("remediation", o(vec![("action", s(&remediation))])),
        ("details", o(vec![
            ("operation", s(tool)),
            ("timeout_ms", n(timeout_ms)),
            ("limit", o(vec![
                ("control_kind", s("parameter")),
                ("parameter", s("native_ui_deadline_ms")),
                ("effective_value", n(timeout_ms)),
                ("unit", s("ms")),
                ("minimum", n(1)),
                ("maximum", n(TIMER_MAX)),
                ("default_value", n(UI_DEADLINE_DEFAULT)),
                ("applies_at", s("next_call")),
            ])),
        ])),
    ]))]).string()
}

fn budget_error(tool: &str) -> String {
    let message = format!("Scenario captures exceeded the fixed 64 MiB output budget ({OUTPUT_BUDGET} bytes). This release has no runtime override.");
    let reason = format!("Scenario captures exceeded the fixed 64 MiB output budget ({OUTPUT_BUDGET} bytes). This release has no runtime override. native_ui_deadline_ms does not raise it.");
    let remediation = format!("The scenario output allowance is {OUTPUT_BUDGET} bytes. This release has no runtime override. Waiting, additional host memory, and native_ui_deadline_ms do not raise it. Repeating the unchanged request fails the same way.");
    capability_error(tool, "native-macos", &reason, &message, &remediation)
}

fn engine_timeout(tool: &str, duration_ms: u64) -> String {
    let total = duration_ms + ENGINE_GRACE_MS;
    let message = format!("observe_native_calls reached its {total} ms server/provider deadline: duration_ms {duration_ms} plus a fixed {ENGINE_GRACE_MS} ms allowance for the analyst's engine to launch the target, load symbols and tear down. This is not the MCP client deadline.");
    let remediation = format!("This release has no runtime override for the {ENGINE_GRACE_MS} ms allowance. Increase duration_ms on the next call when the observation window was too short; the allowance stays added to that window. Captured output retention is selected with capture_limits.output_bytes before the request; changing it cannot recover an earlier capture. Failure diagnostics keep at most 16384 bytes and that excerpt has no runtime override. Allow execution, cleanup, and delivery headroom in the outer MCP client deadline. Confirm the owned process was terminated and cleanup finished before retrying.");
    o(vec![("error", o(vec![
        ("code", s("provider_timeout")),
        ("category", s("timeout")),
        ("message", s(&message)),
        ("retryable", Bool(true)),
        ("remediation", o(vec![("action", s(&remediation))])),
        ("details", o(vec![
            ("operation", s(tool)),
            ("timeout_ms", n(total)),
        ])),
    ]))]).string()
}

fn integrity_error(message: &str) -> String {
    o(vec![("error", o(vec![
        ("code", s("evidence_integrity_mismatch")),
        ("category", s("integrity_mismatch")),
        ("message", s(message)),
        ("retryable", Bool(false)),
        ("remediation", o(vec![("action", s(message))])),
        ("details", o(vec![("reason", s(message))])),
    ]))]).string()
}

fn ui_limitations(deadline_ms: u64) -> Vec<String> {
    vec![
        "Only the explicitly selected already-running process/window is admitted. REA starts no target process and does not change permissions, foreground applications, or restore application data.".to_string(),
        "Click uses AXPress; scroll uses AXIncrement/AXDecrement; key-entry sets the selected element's AXValue. Unsupported elements fail without global event fallback.".to_string(),
        "Each completed action is followed immediately by capture; delayed UI changes require explicit wait steps. A failed after-capture can follow a completed action, so failure does not prove absence of application effects.".to_string(),
        "Scenarios can change app data, cause app network activity and persist changes. The caller explicitly chooses leave-as-is; automatic restoration is unsupported.".to_string(),
        format!("Window matching uses exact PID and window ID for screenshots and unique accessibility geometry. Accessibility paths can change as the UI changes; stale or ambiguous paths fail. Screenshots are scaled to at most 2048 pixels; scenario output is budgeted at 64 MiB. Execution uses the selected native_ui_deadline_ms of {deadline_ms} ms (omitted means {UI_DEADLINE_DEFAULT}). One wait step stays capped at {WAIT_STEP_MAX} ms and that cap has no runtime override."),
    ]
}

fn proto(code: &str, message: &str) -> Proto { Proto { code: code.to_string(), message: message.to_string() } }
fn snapshot_launch(snapshot: &Json) -> Option<f64> {
    match get(get(snapshot, "window"), "launch_time") {
        Num(value) => value.parse().ok(),
        _ => None,
    }
}
fn step_row(index: usize, step: &Json, before: &Json, after: Option<&Json>, outcome: &str, reason: &str) -> Json {
    o(vec![
        ("index", n(index as u64)),
        ("kind", s(&text_field(step, "kind"))),
        ("before", before.clone()),
        ("after", after.cloned().unwrap_or(Null)),
        ("outcome", s(outcome)),
        ("reason", if reason.is_empty() { Null } else { s(reason) }),
    ])
}
fn issue(path: &[&str], reason: &str, message: &str) -> Json {
    o(vec![
        ("path", Arr(path.iter().copied().map(s).collect())),
        ("reason", s(reason)),
        ("message", s(message)),
    ])
}
fn reject_unknown(tool: &str, value: &Json, allowed: &[&str]) -> Result<(), String> {
    let Json::Obj(fields) = value else { return Ok(()) };
    let mut issues = Vec::new();
    for key in fields.keys() {
        if !allowed.contains(&key.as_str()) {
            issues.push(issue(&[key], "unrecognized_keys", &format!("Unrecognized key: {key}")));
        }
    }
    if issues.is_empty() { Ok(()) } else { Err(input_error(tool, "Unrecognized argument", "Remove the unrecognized argument.", Arr(issues))) }
}
fn required_i32(tool: &str, args: &Json, key: &str) -> Result<i32, String> {
    let value = positive_int(args.get(key).map_err(|_| bad_int(tool, key))?).ok_or_else(|| bad_int(tool, key))?;
    i32::try_from(value).map_err(|_| bad_int(tool, key))
}
fn required_u32(tool: &str, args: &Json, key: &str) -> Result<u32, String> {
    let value = positive_int(args.get(key).map_err(|_| bad_int(tool, key))?).ok_or_else(|| bad_int(tool, key))?;
    u32::try_from(value).map_err(|_| bad_int(tool, key))
}
fn optional_bool(tool: &str, args: &Json, key: &str, default: bool) -> Result<bool, String> {
    match args.get(key) {
        Err(_) => Ok(default),
        Ok(Bool(value)) => Ok(*value),
        Ok(_) => Err(input_error(tool, &format!("{key} must be a boolean"), &format!("Set {key} to true or false."), Arr(vec![issue(&[key], "invalid_type", &format!("{key} must be a boolean"))]))),
    }
}
fn optional_u64(tool: &str, args: &Json, key: &str, default: u64, minimum: u64, maximum: u64) -> Result<u64, String> {
    match args.get(key) {
        Err(_) => Ok(default),
        Ok(Num(text)) => match text.parse::<u64>() {
            Ok(value) if (minimum..=maximum).contains(&value) => Ok(value),
            _ => Err(input_error(tool, &format!("{key} is outside its accepted range"), &format!("Use an integer from {minimum} to {maximum}."), Arr(vec![issue(&[key], "out_of_range", &format!("{key} is outside its accepted range"))]))),
        },
        Ok(_) => Err(input_error(tool, &format!("{key} must be an integer"), &format!("Set {key} to an integer."), Arr(vec![issue(&[key], "invalid_type", &format!("{key} must be an integer"))]))),
    }
}
fn positive_int(value: &Json) -> Option<u64> {
    let Num(text) = value else { return None };
    if text.is_empty() || text.starts_with('+') || text.starts_with('-') || text.contains('.') { return None; }
    let parsed = text.parse::<u64>().ok()?;
    if parsed == 0 { None } else { Some(parsed) }
}
fn bad_int(tool: &str, key: &str) -> String {
    input_error(tool, &format!("{key} must be a positive integer"), &format!("Set {key} to a positive integer."), Arr(vec![issue(&[key], "invalid_value", &format!("{key} must be a positive integer"))]))
}
fn native_string(tool: &str, path: &[&str], value: &Json) -> Result<String, String> {
    let text = value.text().map_err(|_| input_error(tool, "Native launch and breakpoint strings cannot contain NUL", "Remove the NUL character.", Arr(vec![issue(path, "invalid_value", "Native launch and breakpoint strings cannot contain NUL")])))?;
    if text.contains('\0') {
        return Err(input_error(tool, "Native launch and breakpoint strings cannot contain NUL", "Remove the NUL character.", Arr(vec![issue(path, "invalid_value", "Native launch and breakpoint strings cannot contain NUL")])));
    }
    Ok(text.to_string())
}
fn parse_environment(tool: &str, value: &Json) -> Result<Vec<(String, String)>, String> {
    let Json::Obj(fields) = value else {
        return Err(input_error(tool, "environment must be an object", "Pass a string map.", Arr(vec![issue(&["environment"], "invalid_type", "environment must be an object")])));
    };
    let mut pairs = Vec::new();
    for (key, item) in fields {
        if key.is_empty() || key.contains('=') || key.contains('\0') {
            return Err(input_error(tool, "Environment names cannot contain '=' or NUL", "Rename the environment variable.", Arr(vec![issue(&["environment", key], "invalid_value", "Environment names cannot contain '=' or NUL")])));
        }
        let text = item.text().map_err(|_| input_error(tool, "Environment values cannot contain NUL", "Use a string value.", Arr(vec![issue(&["environment", key], "invalid_type", "Environment values cannot contain NUL")])))?;
        if text.contains('\0') {
            return Err(input_error(tool, "Environment values cannot contain NUL", "Remove the NUL character.", Arr(vec![issue(&["environment", key], "invalid_value", "Environment values cannot contain NUL")])));
        }
        pairs.push((key.clone(), text.to_string()));
    }
    Ok(pairs)
}
fn json_f64(value: f64) -> Json {
    if !value.is_finite() { return Num("0".into()); }
    if value.fract() == 0.0 && value.abs() < 1e15 { return Num(format!("{}", value as i64)); }
    let mut text = format!("{value:.9}");
    while text.contains('.') && text.ends_with('0') { text.pop(); }
    if text.ends_with('.') { text.pop(); }
    Num(text)
}
fn frame_field(frame: &Json, key: &str) -> Json { get(frame, key).clone() }
fn text_list(value: &Json) -> Vec<String> {
    value.array().map(|items| items.iter().filter_map(|item| item.text().ok().map(str::to_owned)).collect()).unwrap_or_default()
}
fn environment_object(pairs: &[(String, String)]) -> Json {
    let mut fields = crate::JsonObject::new();
    for (key, value) in pairs {
        fields.insert(key.clone(), s(value));
    }
    Json::Obj(fields)
}

fn normalize_hex(value: &str) -> String {
    let digits = value.trim().trim_start_matches("0x").trim_start_matches("0X");
    let digits = digits.trim_start_matches('0');
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) { "0x0".into() } else { format!("0x{}", digits.to_ascii_lowercase()) }
}
fn format_path(path: &[i64]) -> String {
    let body = path.iter().map(|part| part.to_string()).collect::<Vec<_>>().join(", ");
    format!("[{body}]")
}
fn png_size(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 24 || &bytes[0..8] != b"\x89PNG\r\n\x1a\n" { return None; }
    Some((u32::from_be_bytes(bytes[16..20].try_into().ok()?), u32::from_be_bytes(bytes[20..24].try_into().ok()?)))
}
fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(bytes.len().saturating_add(2) / 3 * 4);
    for chunk in bytes.chunks(3) {
        let value = ((chunk[0] as u32) << 16) | ((chunk.get(1).copied().unwrap_or(0) as u32) << 8) | chunk.get(2).copied().unwrap_or(0) as u32;
        output.push(TABLE[((value >> 18) & 63) as usize] as char);
        output.push(TABLE[((value >> 12) & 63) as usize] as char);
        output.push(if chunk.len() > 1 { TABLE[((value >> 6) & 63) as usize] as char } else { '=' });
        output.push(if chunk.len() > 2 { TABLE[(value & 63) as usize] as char } else { '=' });
    }
    output
}

mod ffi {
    use super::*;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct CGPoint { pub x: f64, pub y: f64 }
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct CGSize { pub width: f64, pub height: f64 }
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct CGRect { pub origin: CGPoint, pub size: CGSize }

    #[repr(C)]
    struct BlockDescriptor {
        reserved: usize,
        size: usize,
        signature: *const i8,
    }
    // signature addresses the immutable SIGNATURE bytes for the process lifetime.
    unsafe impl Sync for BlockDescriptor {}
    struct Shared {
        content: AtomicPtr<c_void>,
        error: AtomicPtr<c_void>,
        abandoned: AtomicBool,
        semaphore: AtomicPtr<c_void>,
    }
    #[repr(C)]
    struct StackBlock {
        isa: *const c_void,
        flags: i32,
        reserved: i32,
        invoke: unsafe extern "C" fn(*mut StackBlock, *mut c_void, *mut c_void),
        descriptor: *const BlockDescriptor,
        shared: *mut Shared,
    }
    static SIGNATURE: &[u8] = b"v@?@@\0";
    static DESC: BlockDescriptor = BlockDescriptor { reserved: 0, size: std::mem::size_of::<StackBlock>(), signature: SIGNATURE.as_ptr() as *const i8 };

    #[link(name = "objc")]
    extern "C" {
        fn objc_getClass(name: *const i8) -> *mut c_void;
        fn sel_registerName(name: *const i8) -> *mut c_void;
        fn objc_msgSend();
        pub fn objc_autoreleasePoolPush() -> *mut c_void;
        pub fn objc_autoreleasePoolPop(pool: *mut c_void);
        static _NSConcreteStackBlock: u8;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        pub fn CFRelease(value: *const c_void);
        fn CFRetain(value: *const c_void) -> *const c_void;
        pub fn CFGetTypeID(value: *const c_void) -> usize;
        pub fn CFStringGetTypeID() -> usize;
        fn CFStringGetLength(value: *const c_void) -> isize;
        fn CFStringGetMaximumSizeForEncoding(length: isize, encoding: u32) -> isize;
        fn CFStringGetCString(value: *const c_void, buffer: *mut i8, size: isize, encoding: u32) -> u8;
        fn CFStringCreateWithCString(allocator: *mut c_void, text: *const i8, encoding: u32) -> *mut c_void;
        pub fn CFArrayGetTypeID() -> usize;
        pub fn CFArrayGetCount(array: *const c_void) -> isize;
        pub fn CFArrayGetValueAtIndex(array: *const c_void, index: isize) -> *const c_void;
        pub fn CFDictionaryGetTypeID() -> usize;
        pub fn CFDictionaryGetValue(dict: *const c_void, key: *const c_void) -> *const c_void;
        fn CFNumberGetValue(number: *const c_void, kind: i32, value: *mut c_void) -> u8;
        fn CFBooleanGetTypeID() -> usize;
        fn CFBooleanGetValue(value: *const c_void) -> u8;
        fn CFNumberGetTypeID() -> usize;
        fn CFDataCreateMutable(allocator: *mut c_void, capacity: isize) -> *mut c_void;
        fn CFDataGetBytePtr(data: *const c_void) -> *const u8;
        fn CFDataGetLength(data: *const c_void) -> isize;
    }
    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        pub static kCGWindowNumber: *const c_void;
        pub static kCGWindowOwnerPID: *const c_void;
        pub static kCGWindowLayer: *const c_void;
        pub static kCGWindowBounds: *const c_void;
        pub static kCGWindowName: *const c_void;
        pub fn CGWindowListCopyWindowInfo(option: u32, relative: u32) -> *mut c_void;
        pub fn CGRectMakeWithDictionaryRepresentation(dict: *const c_void, rect: *mut CGRect) -> u8;
        pub fn CGPreflightScreenCaptureAccess() -> u8;
        fn CGImageGetWidth(image: *const c_void) -> usize;
        fn CGImageGetHeight(image: *const c_void) -> usize;
    }
    #[link(name = "ApplicationServices", kind = "framework")]
    extern "C" {
        pub fn AXUIElementCreateApplication(pid: i32) -> *mut c_void;
        pub fn AXUIElementSetMessagingTimeout(element: *mut c_void, timeout: f32);
        fn AXUIElementCopyAttributeValue(element: *const c_void, attribute: *const c_void, value: *mut *const c_void) -> i32;
        fn AXUIElementCopyAttributeValues(element: *const c_void, attribute: *const c_void, index: isize, count: isize, values: *mut *const c_void) -> i32;
        fn AXUIElementGetAttributeValueCount(element: *const c_void, attribute: *const c_void, count: *mut isize) -> i32;
        fn AXUIElementPerformAction(element: *const c_void, action: *const c_void) -> i32;
        fn AXUIElementSetAttributeValue(element: *const c_void, attribute: *const c_void, value: *const c_void) -> i32;
        fn AXUIElementCopyActionNames(element: *const c_void, names: *mut *const c_void) -> i32;
        pub fn AXUIElementGetPid(element: *const c_void, pid: *mut i32) -> i32;
        pub fn AXIsProcessTrusted() -> u8;
        pub fn AXValueGetTypeID() -> usize;
        pub fn AXValueGetValue(value: *const c_void, kind: u32, out: *mut c_void) -> u8;
    }
    #[link(name = "ImageIO", kind = "framework")]
    extern "C" {
        fn CGImageDestinationCreateWithData(data: *mut c_void, type_id: *const c_void, count: usize, options: *const c_void) -> *mut c_void;
        fn CGImageDestinationAddImage(destination: *mut c_void, image: *const c_void, properties: *const c_void);
        fn CGImageDestinationFinalize(destination: *mut c_void) -> u8;
    }
    extern "C" {
        fn realpath(path: *const i8, resolved: *mut i8) -> *mut i8;
        fn free(pointer: *mut c_void);
        fn sysctlbyname(name: *const i8, oldp: *mut c_void, oldlenp: *mut usize, newp: *mut c_void, newlen: usize) -> i32;
        pub fn setpgid(pid: i32, pgid: i32) -> i32;
        pub fn kill(pid: i32, sig: i32) -> i32;
        fn dispatch_semaphore_create(value: isize) -> *mut c_void;
        fn dispatch_semaphore_wait(semaphore: *mut c_void, timeout: u64) -> isize;
        fn dispatch_semaphore_signal(semaphore: *mut c_void) -> isize;
        fn dispatch_time(when: u64, delta: i64) -> u64;
        fn dispatch_release(object: *mut c_void);
    }

    pub fn class(name: &str) -> *mut c_void {
        let Ok(text) = CString::new(name) else { return null_mut() };
        unsafe { objc_getClass(text.as_ptr()) }
    }
    pub fn sel(name: &str) -> *mut c_void {
        let Ok(text) = CString::new(name) else { return null_mut() };
        unsafe { sel_registerName(text.as_ptr()) }
    }
    unsafe fn send0(receiver: *mut c_void, selector: *mut c_void) -> *mut c_void {
        let function: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void = std::mem::transmute(objc_msgSend as *const ());
        function(receiver, selector)
    }
    pub fn msg0(receiver: *mut c_void, selector: *mut c_void) -> *mut c_void { unsafe { send0(receiver, selector) } }
    pub fn msg1_i32(receiver: *mut c_void, selector: *mut c_void, value: i32) -> *mut c_void {
        unsafe {
            let function: unsafe extern "C" fn(*mut c_void, *mut c_void, i32) -> *mut c_void = std::mem::transmute(objc_msgSend as *const ());
            function(receiver, selector, value)
        }
    }
    pub fn msg1_ptr(receiver: *mut c_void, selector: *mut c_void, value: *mut c_void) -> *mut c_void {
        unsafe {
            let function: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> *mut c_void = std::mem::transmute(objc_msgSend as *const ());
            function(receiver, selector, value)
        }
    }
    pub fn msg1_usize(receiver: *mut c_void, selector: *mut c_void, value: usize) -> *mut c_void {
        unsafe {
            let function: unsafe extern "C" fn(*mut c_void, *mut c_void, usize) -> *mut c_void = std::mem::transmute(objc_msgSend as *const ());
            function(receiver, selector, value)
        }
    }
    pub fn msg1_isize(receiver: *mut c_void, selector: *mut c_void, value: isize) {
        unsafe {
            let function: unsafe extern "C" fn(*mut c_void, *mut c_void, isize) = std::mem::transmute(objc_msgSend as *const ());
            function(receiver, selector, value);
        }
    }
    pub fn msg1_i8(receiver: *mut c_void, selector: *mut c_void, value: i8) {
        unsafe {
            let function: unsafe extern "C" fn(*mut c_void, *mut c_void, i8) = std::mem::transmute(objc_msgSend as *const ());
            function(receiver, selector, value);
        }
    }
    pub fn msg_f64(receiver: *mut c_void, selector: *mut c_void) -> f64 {
        unsafe {
            let function: unsafe extern "C" fn(*mut c_void, *mut c_void) -> f64 = std::mem::transmute(objc_msgSend as *const ());
            function(receiver, selector)
        }
    }
    pub fn msg_usize(receiver: *mut c_void, selector: *mut c_void) -> usize {
        unsafe {
            let function: unsafe extern "C" fn(*mut c_void, *mut c_void) -> usize = std::mem::transmute(objc_msgSend as *const ());
            function(receiver, selector)
        }
    }
    pub fn msg_u32(receiver: *mut c_void, selector: *mut c_void) -> u32 {
        unsafe {
            let function: unsafe extern "C" fn(*mut c_void, *mut c_void) -> u32 = std::mem::transmute(objc_msgSend as *const ());
            function(receiver, selector)
        }
    }
    pub fn msg_i32(receiver: *mut c_void, selector: *mut c_void) -> i32 {
        unsafe {
            let function: unsafe extern "C" fn(*mut c_void, *mut c_void) -> i32 = std::mem::transmute(objc_msgSend as *const ());
            function(receiver, selector)
        }
    }
    pub fn msg_two_bools_block(receiver: *mut c_void, selector: *mut c_void, first: i8, second: i8, block: *mut c_void) {
        unsafe {
            let function: unsafe extern "C" fn(*mut c_void, *mut c_void, i8, i8, *mut c_void) = std::mem::transmute(objc_msgSend as *const ());
            function(receiver, selector, first, second, block);
        }
    }
    pub fn msg_two_ptr_block(receiver: *mut c_void, selector: *mut c_void, first: *mut c_void, second: *mut c_void, block: *mut c_void) {
        unsafe {
            let function: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, *mut c_void, *mut c_void) = std::mem::transmute(objc_msgSend as *const ());
            function(receiver, selector, first, second, block);
        }
    }
    pub fn retain(value: *mut c_void) -> *mut c_void { if value.is_null() { null_mut() } else { msg0(value, sel("retain")) } }
    pub fn release_obj(value: *mut c_void) { if !value.is_null() { let _ = msg0(value, sel("release")); } }
    pub fn cf_retain(value: *const c_void) -> *mut c_void { unsafe { if value.is_null() { null_mut() } else { CFRetain(value) as *mut c_void } } }
    pub fn ns_string(value: *mut c_void) -> String {
        if value.is_null() { return String::new(); }
        unsafe {
            let bytes = msg0(value, sel("UTF8String")) as *const i8;
            if bytes.is_null() { return String::new(); }
            std::ffi::CStr::from_ptr(bytes).to_string_lossy().into_owned()
        }
    }
    pub fn error_text(value: *mut c_void) -> String {
        if value.is_null() { return String::new(); }
        ns_string(msg0(value, sel("localizedDescription")))
    }
    pub fn canonical_path(path: &str) -> Option<String> {
        let Ok(text) = CString::new(path) else { return None };
        unsafe {
            let resolved = realpath(text.as_ptr(), null_mut());
            if resolved.is_null() { return None; }
            let value = std::ffi::CStr::from_ptr(resolved).to_string_lossy().into_owned();
            free(resolved as *mut c_void);
            Some(value)
        }
    }
    pub fn macos_major() -> Option<u32> {
        unsafe {
            let name = CString::new("kern.osproductversion").ok()?;
            let mut length = 0usize;
            if sysctlbyname(name.as_ptr(), null_mut(), &mut length, null_mut(), 0) != 0 || length == 0 { return None; }
            let mut buffer = vec![0u8; length + 1];
            if sysctlbyname(name.as_ptr(), buffer.as_mut_ptr() as *mut c_void, &mut length, null_mut(), 0) != 0 { return None; }
            let text = String::from_utf8_lossy(&buffer[..length]);
            text.split('.').next()?.parse().ok()
        }
    }
    pub fn dict_i64(dict: *const c_void, key: *const c_void) -> Option<i64> {
        unsafe {
            let value = CFDictionaryGetValue(dict, key);
            if value.is_null() || CFGetTypeID(value) != CFNumberGetTypeID() { return None; }
            let mut number = 0i64;
            if CFNumberGetValue(value, 4, &mut number as *mut i64 as *mut c_void) == 0 { return None; }
            Some(number)
        }
    }
    pub fn dict_string(dict: *const c_void, key: *const c_void) -> Option<String> {
        unsafe {
            let value = CFDictionaryGetValue(dict, key);
            cf_to_string(value)
        }
    }
    pub fn cf_to_string(value: *const c_void) -> Option<String> {
        unsafe {
            if value.is_null() || CFGetTypeID(value) != CFStringGetTypeID() { return None; }
            let length = CFStringGetLength(value);
            let size = CFStringGetMaximumSizeForEncoding(length, 0x0800_0100).saturating_add(1).min(1 << 20);
            let mut buffer = vec![0u8; size as usize];
            if CFStringGetCString(value, buffer.as_mut_ptr() as *mut i8, size, 0x0800_0100) == 0 { return None; }
            let end = buffer.iter().position(|byte| *byte == 0).unwrap_or(buffer.len());
            Some(String::from_utf8_lossy(&buffer[..end]).into_owned())
        }
    }
    pub fn copy_attribute(element: *const c_void, name: &str) -> Result<Option<*const c_void>, i32> {
        let Ok(text) = CString::new(name) else { return Err(-1) };
        unsafe {
            let attribute = CFStringCreateWithCString(null_mut(), text.as_ptr(), 0x0800_0100);
            if attribute.is_null() { return Err(-1); }
            let mut value: *const c_void = null();
            let status = AXUIElementCopyAttributeValue(element, attribute, &mut value);
            CFRelease(attribute);
            if status == AX_SUCCESS { return Ok(Some(value)); }
            if status == AX_NO_VALUE || status == AX_UNSUPPORTED { return Ok(None); }
            Err(status)
        }
    }
    pub fn child_count(element: *const c_void) -> Result<isize, i32> {
        let Ok(text) = CString::new("AXChildren") else { return Err(-1) };
        unsafe {
            let attribute = CFStringCreateWithCString(null_mut(), text.as_ptr(), 0x0800_0100);
            if attribute.is_null() { return Err(-1); }
            let mut count = 0isize;
            let status = AXUIElementGetAttributeValueCount(element, attribute, &mut count);
            CFRelease(attribute);
            if status == AX_SUCCESS { Ok(count) } else { Err(status) }
        }
    }
    pub fn copy_child(element: *const c_void, index: isize) -> Result<*mut c_void, Proto> {
        let Ok(text) = CString::new("AXChildren") else { return Err(super::proto("accessibility-unavailable", "Cannot read selected accessibility child")) };
        unsafe {
            let attribute = CFStringCreateWithCString(null_mut(), text.as_ptr(), 0x0800_0100);
            if attribute.is_null() { return Err(super::proto("accessibility-unavailable", "Cannot read selected accessibility child")); }
            let mut values: *const c_void = null();
            let status = AXUIElementCopyAttributeValues(element, attribute, index, 1, &mut values);
            CFRelease(attribute);
            if status != AX_SUCCESS {
                return Err(super::proto("accessibility-unavailable", &format!("Cannot read selected accessibility child: AXError {status}")));
            }
            if values.is_null() || CFGetTypeID(values) != CFArrayGetTypeID() || CFArrayGetCount(values) < 1 {
                if !values.is_null() { CFRelease(values); }
                return Err(super::proto("accessibility-unavailable", "Selected accessibility child was not returned"));
            }
            let child = cf_retain(CFArrayGetValueAtIndex(values, 0));
            CFRelease(values);
            if child.is_null() { return Err(super::proto("accessibility-unavailable", "Selected accessibility child was not returned")); }
            Ok(child)
        }
    }
    pub fn copy_children(element: *const c_void, count: isize) -> Result<Vec<*mut c_void>, i32> {
        let Ok(text) = CString::new("AXChildren") else { return Err(-1) };
        unsafe {
            let attribute = CFStringCreateWithCString(null_mut(), text.as_ptr(), 0x0800_0100);
            if attribute.is_null() { return Err(-1); }
            let mut values: *const c_void = null();
            let status = AXUIElementCopyAttributeValues(element, attribute, 0, count, &mut values);
            CFRelease(attribute);
            if status != AX_SUCCESS { return Err(status); }
            if values.is_null() { return Ok(Vec::new()); }
            let available = CFArrayGetCount(values).max(0) as usize;
            let mut children = Vec::with_capacity(available.min(count.max(0) as usize));
            for index in 0..available.min(count.max(0) as usize) {
                children.push(cf_retain(CFArrayGetValueAtIndex(values, index as isize)));
            }
            CFRelease(values);
            Ok(children)
        }
    }
    pub fn action_names(element: *const c_void) -> Result<Vec<String>, i32> {
        unsafe {
            let mut names: *const c_void = null();
            let status = AXUIElementCopyActionNames(element, &mut names);
            if status != AX_SUCCESS { return Err(status); }
            if names.is_null() { return Ok(Vec::new()); }
            let count = CFArrayGetCount(names).max(0);
            let mut values = Vec::new();
            for index in 0..count {
                if let Some(name) = cf_to_string(CFArrayGetValueAtIndex(names, index)) { values.push(name); }
            }
            CFRelease(names);
            Ok(values)
        }
    }
    pub fn perform(element: *const c_void, name: &str) -> i32 {
        let Ok(text) = CString::new(name) else { return -1 };
        unsafe {
            let action = CFStringCreateWithCString(null_mut(), text.as_ptr(), 0x0800_0100);
            if action.is_null() { return -1; }
            let status = AXUIElementPerformAction(element, action);
            CFRelease(action);
            status
        }
    }
    pub fn set_string(element: *const c_void, name: &str, value: &str) -> i32 {
        let Ok(attribute_name) = CString::new(name) else { return -1 };
        let Ok(text) = CString::new(value) else { return -1 };
        unsafe {
            let attribute = CFStringCreateWithCString(null_mut(), attribute_name.as_ptr(), 0x0800_0100);
            let string = CFStringCreateWithCString(null_mut(), text.as_ptr(), 0x0800_0100);
            if attribute.is_null() || string.is_null() {
                if !attribute.is_null() { CFRelease(attribute); }
                if !string.is_null() { CFRelease(string); }
                return -1;
            }
            let status = AXUIElementSetAttributeValue(element, attribute, string);
            CFRelease(attribute);
            CFRelease(string);
            status
        }
    }
    pub fn accessibility_value(value: *const c_void) -> (Json, Option<String>) {
        unsafe {
            if value.is_null() { return (Null, None); }
            let kind = CFGetTypeID(value);
            if kind == CFStringGetTypeID() { return (cf_to_string(value).map(|text| s(&text)).unwrap_or(Null), None); }
            if kind == CFBooleanGetTypeID() { return (Bool(CFBooleanGetValue(value) != 0), None); }
            if kind == CFNumberGetTypeID() {
                let mut number = 0f64;
                if CFNumberGetValue(value, 13, &mut number as *mut f64 as *mut c_void) == 0 {
                    return (Null, Some("AXValue number cannot be represented faithfully as a JSON number".into()));
                }
                if !number.is_finite() || number.abs() > 9_007_199_254_740_991.0 {
                    return (Null, Some(format!("AXValue number {number} cannot be represented faithfully as a JSON number")));
                }
                return (super::json_f64(number), None);
            }
            (Null, Some(format!("AXValue type {kind} is not a supported JSON scalar")))
        }
    }
    pub fn png_bytes(image: *const c_void) -> Option<Vec<u8>> {
        unsafe {
            let data = CFDataCreateMutable(null_mut(), 0);
            if data.is_null() { return None; }
            let kind = CFStringCreateWithCString(null_mut(), b"public.png\0".as_ptr() as *const i8, 0x0800_0100);
            if kind.is_null() { CFRelease(data); return None; }
            let destination = CGImageDestinationCreateWithData(data, kind, 1, null());
            if destination.is_null() { CFRelease(kind); CFRelease(data); return None; }
            CGImageDestinationAddImage(destination, image, null());
            let ok = CGImageDestinationFinalize(destination);
            CFRelease(destination);
            CFRelease(kind);
            if ok == 0 { CFRelease(data); return None; }
            let pointer = CFDataGetBytePtr(data);
            let length = CFDataGetLength(data).max(0) as usize;
            let bytes = if pointer.is_null() { Vec::new() } else { std::slice::from_raw_parts(pointer, length).to_vec() };
            CFRelease(data);
            let _ = (CGImageGetWidth(image), CGImageGetHeight(image));
            if bytes.is_empty() { None } else { Some(bytes) }
        }
    }
    pub fn call_completion(timeout_ms: u64, invoke: impl FnOnce(*mut c_void)) -> Result<(*mut c_void, *mut c_void), Proto> {
        let shared = Box::new(Shared {
            content: AtomicPtr::new(null_mut()),
            error: AtomicPtr::new(null_mut()),
            abandoned: AtomicBool::new(false),
            semaphore: AtomicPtr::new(unsafe { dispatch_semaphore_create(0) }),
        });
        let shared = Box::into_raw(shared);
        let block = Box::into_raw(Box::new(StackBlock {
            isa: unsafe { addr_of!(_NSConcreteStackBlock) as *const c_void },
            flags: BLOCK_HAS_SIGNATURE,
            reserved: 0,
            invoke: on_complete,
            descriptor: addr_of!(DESC),
            shared,
        }));
        invoke(block as *mut c_void);
        let semaphore = unsafe { (*shared).semaphore.load(Ordering::SeqCst) };
        let timeout = unsafe { dispatch_time(0, (timeout_ms as i64).saturating_mul(1_000_000)) };
        let waited = unsafe { dispatch_semaphore_wait(semaphore, timeout) };
        if waited != 0 {
            unsafe { (*shared).abandoned.store(true, Ordering::SeqCst); }
            // The callback may still be in flight. Leave the block and slot allocated
            // so it can release its retains. The waiter does not free them on this path.
            return Err(super::proto("capture-failed", "Selected-window capture timed out"));
        }
        let content = unsafe { (*shared).content.swap(null_mut(), Ordering::SeqCst) };
        let error = unsafe { (*shared).error.swap(null_mut(), Ordering::SeqCst) };
        unsafe {
            dispatch_release(semaphore);
            drop(Box::from_raw(block));
            drop(Box::from_raw(shared));
        }
        Ok((content, error))
    }
    unsafe extern "C" fn on_complete(block: *mut StackBlock, content: *mut c_void, error: *mut c_void) {
        let content = retain(content);
        let error = retain(error);
        let shared = (*block).shared;
        if (*shared).abandoned.load(Ordering::SeqCst) {
            release_obj(content);
            release_obj(error);
            dispatch_semaphore_signal((*shared).semaphore.load(Ordering::SeqCst));
            return;
        }
        (*shared).content.store(content, Ordering::SeqCst);
        (*shared).error.store(error, Ordering::SeqCst);
        dispatch_semaphore_signal((*shared).semaphore.load(Ordering::SeqCst));
    }
}
