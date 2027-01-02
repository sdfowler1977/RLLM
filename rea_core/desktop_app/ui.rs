use crate::Json;
use crate::Json::*;
#[cfg(windows)]
use std::time::{Duration, Instant};

use super::{o, s};
#[cfg(any(windows, target_os = "macos"))]
use super::{digest_bytes, evidence_envelope, get, n, text_field};

#[cfg(windows)]
#[allow(dead_code)]
mod win {
    use super::*;
    use std::ffi::c_void;
    use std::fs;
    use std::mem::{size_of, zeroed};
    use std::path::PathBuf;
    use std::ptr::null_mut;

    type Hwnd = *mut c_void;
    type Handle = *mut c_void;
    type Bool32 = i32;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Rect { left: i32, top: i32, right: i32, bottom: i32 }

    #[repr(C)]
    struct FileTime { low: u32, high: u32 }

    #[repr(C)]
    struct BitmapInfoHeader {
        size: u32, width: i32, height: i32, planes: u16, bit_count: u16,
        compression: u32, size_image: u32, x_pels_per_meter: i32,
        y_pels_per_meter: i32, clr_used: u32, clr_important: u32,
    }

    #[repr(C)]
    struct RgbQuad { blue: u8, green: u8, red: u8, reserved: u8 }

    #[repr(C)]
    struct BitmapInfo { header: BitmapInfoHeader, colors: [RgbQuad; 1] }

    #[link(name = "user32")]
    extern "system" {
        fn GetWindowThreadProcessId(window: Hwnd, process_id: *mut u32) -> u32;
        fn IsWindow(window: Hwnd) -> Bool32;
        fn GetWindow(window: Hwnd, command: u32) -> Hwnd;
        fn GetWindowRect(window: Hwnd, rect: *mut Rect) -> Bool32;
        fn GetWindowTextLengthW(window: Hwnd) -> i32;
        fn GetWindowTextW(window: Hwnd, text: *mut u16, length: i32) -> i32;
        fn GetClassNameW(window: Hwnd, name: *mut u16, length: i32) -> i32;
        fn GetWindowLongPtrW(window: Hwnd, index: i32) -> isize;
        fn SendMessageTimeoutW(window: Hwnd, message: u32, wparam: usize, lparam: isize, flags: u32, timeout: u32, result: *mut usize) -> isize;
        fn SetForegroundWindow(window: Hwnd) -> Bool32;
        fn GetDC(window: Hwnd) -> Handle;
        fn ReleaseDC(window: Hwnd, dc: Handle) -> i32;
        fn PrintWindow(window: Hwnd, dc: Handle, flags: u32) -> Bool32;
        fn EnumWindows(callback: unsafe extern "system" fn(Hwnd, isize) -> Bool32, state: isize) -> Bool32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(dc: Handle) -> Handle;
        fn CreateDIBSection(dc: Handle, info: *const BitmapInfo, usage: u32, bits: *mut *mut c_void, section: Handle, offset: u32) -> Handle;
        fn SelectObject(dc: Handle, object: Handle) -> Handle;
        fn BitBlt(destination: Handle, x: i32, y: i32, width: i32, height: i32, source: Handle, sx: i32, sy: i32, operation: u32) -> Bool32;
        fn DeleteObject(object: Handle) -> Bool32;
        fn DeleteDC(dc: Handle) -> Bool32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: Bool32, process_id: u32) -> Handle;
        fn QueryFullProcessImageNameW(process: Handle, flags: u32, path: *mut u16, length: *mut u32) -> Bool32;
        fn GetProcessTimes(process: Handle, creation: *mut FileTime, exit: *mut FileTime, kernel: *mut FileTime, user: *mut FileTime) -> Bool32;
        fn CloseHandle(handle: Handle) -> Bool32;
    }

    const GW_CHILD: u32 = 5;
    const GW_HWNDNEXT: u32 = 2;
    const GWL_STYLE: i32 = -16;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const SMTO_BLOCK: u32 = 0x0001;
    const BM_CLICK: u32 = 0x00f5;
    const WM_GETTEXT: u32 = 0x000d;
    const WM_GETTEXTLENGTH: u32 = 0x000e;
    const WM_SETTEXT: u32 = 0x000c;
    const WM_VSCROLL: u32 = 0x0115;
    const WM_LBUTTONDOWN: u32 = 0x0201;
    const WM_LBUTTONUP: u32 = 0x0202;
    const SB_LINEUP: usize = 0;
    const SB_LINEDOWN: usize = 1;
    const WS_DISABLED: isize = 0x08000000;
    const ES_READONLY: isize = 0x0800;
    const BI_RGB: u32 = 0;
    const DIB_RGB_COLORS: u32 = 0;
    const SRCCOPY: u32 = 0x00cc0020;

    struct ProcessIdentity { path: String, sha256: String, start_time: String }
    struct Node { hwnd: Hwnd, json: Json }

    fn argument(args: &Json, key: &str, default: u64) -> Result<u64, String> {
        match args.get(key) {
            Ok(Num(raw)) | Ok(Str(raw)) => raw.parse::<u64>().map_err(|_| format!("{key} must be a positive integer")),
            Ok(_) => Err(format!("{key} must be an integer")),
            Err(_) => Ok(default),
        }
    }

    fn window_handle(value: u64) -> Hwnd { value as usize as Hwnd }

    fn selected_window(pid: u64, window_id: u64) -> Result<Hwnd, String> {
        let hwnd = window_handle(window_id);
        if hwnd.is_null() || unsafe { IsWindow(hwnd) } == 0 {
            return Err(format!("Window {window_id} is not present"));
        }
        let mut actual_pid = 0u32;
        unsafe { GetWindowThreadProcessId(hwnd, &mut actual_pid); }
        if actual_pid as u64 != pid {
            return Err(format!("Window {window_id} belongs to process {actual_pid}, not process {pid}"));
        }
        Ok(hwnd)
    }

    fn normalized_executable_path(path: &str) -> Result<String, String> {
        let canonical = fs::canonicalize(PathBuf::from(path)).map_err(|error| format!("Could not resolve executable path: {error}"))?;
        let mut value = canonical.to_string_lossy().replace('/', "\\");
        if let Some(rest) = value.strip_prefix("\\\\?\\") { value = rest.to_owned(); }
        Ok(value.trim_end_matches('\\').to_ascii_lowercase())
    }

    fn active_executable() -> Result<(String, String, Json), String> {
        let active = crate::session_db::active_document().ok_or_else(|| super::super::no_active_app().unwrap_err())?;
        let selected_path = active.path.to_string_lossy().into_owned();
        crate::image_load::bind_open_image(&selected_path)?;
        let evidence = crate::image_load::call("inspect_native_load_image", &o(Vec::new()))?;
        let subject = evidence.get("subject").cloned().map_err(|_| "The active image provider returned no target identity".to_string())?;
        let identity = get(&subject, "identity");
        let path = text_field(&evidence, "caller_input_path");
        let sha256 = text_field(identity, "sha256");
        if path.is_empty() || sha256.len() != 64 {
            return Err("The active image provider did not retain a usable executable identity".into());
        }
        Ok((path, sha256, subject))
    }

    fn verify_process_identity(pid: u64, expected_path: &str, expected_sha: &str, expected_start: Option<&str>) -> Result<ProcessIdentity, String> {
        let identity = process_identity(pid)?;
        if normalized_executable_path(&identity.path)? != normalized_executable_path(expected_path)? {
            return Err("The selected process executable does not match the active target".into());
        }
        if identity.sha256 != expected_sha {
            return Err("The selected process executable digest does not match the active target".into());
        }
        if expected_start.is_some_and(|start| start != identity.start_time) {
            return Err("The selected process launch identity changed during capture".into());
        }
        Ok(identity)
    }

    fn process_identity(pid: u64) -> Result<ProcessIdentity, String> {
        if pid > u32::MAX as u64 { return Err("pid is outside the Windows process identifier range".into()); }
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid as u32) };
        if process.is_null() { return Err(format!("Could not inspect process {pid}")); }
        let mut path = vec![0u16; 32768];
        let mut count = path.len() as u32;
        let path_ok = unsafe { QueryFullProcessImageNameW(process, 0, path.as_mut_ptr(), &mut count) } != 0;
        let mut created = unsafe { zeroed::<FileTime>() };
        let mut exited = unsafe { zeroed::<FileTime>() };
        let mut kernel = unsafe { zeroed::<FileTime>() };
        let mut user = unsafe { zeroed::<FileTime>() };
        let time_ok = unsafe { GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) } != 0;
        unsafe { CloseHandle(process); }
        if !path_ok { return Err(format!("Could not read the executable path for process {pid}")); }
        if !time_ok { return Err(format!("Could not read the start time for process {pid}")); }
        path.truncate(count as usize);
        let path = String::from_utf16_lossy(&path);
        let bytes = fs::read(&path).map_err(|error| format!("Could not read process executable: {error}"))?;
        let sha256 = digest_bytes(&bytes)?;
        let ticks = ((created.high as u64) << 32) | created.low as u64;
        Ok(ProcessIdentity { path, sha256, start_time: ticks.to_string() })
    }

    fn wide_text(hwnd: Hwnd, class_name: bool) -> String {
        let mut buffer = vec![0u16; 4096];
        let count = unsafe {
            if class_name { GetClassNameW(hwnd, buffer.as_mut_ptr(), buffer.len() as i32) }
            else { GetWindowTextW(hwnd, buffer.as_mut_ptr(), buffer.len() as i32) }
        };
        if count <= 0 { String::new() } else { String::from_utf16_lossy(&buffer[..count as usize]) }
    }

    fn control_value(hwnd: Hwnd) -> Option<String> {
        let mut length = 0usize;
        if unsafe { SendMessageTimeoutW(hwnd, WM_GETTEXTLENGTH, 0, 0, SMTO_BLOCK, 500, &mut length) } == 0 { return None; }
        if length == 0 { return None; }
        let mut buffer = vec![0u16; (length as usize).saturating_add(1).min(32768)];
        let mut written = 0usize;
        let ok = unsafe { SendMessageTimeoutW(hwnd, WM_GETTEXT, buffer.len(), buffer.as_mut_ptr() as isize, SMTO_BLOCK, 500, &mut written) };
        if ok == 0 { return None; }
        let count = written.min(buffer.len().saturating_sub(1));
        Some(String::from_utf16_lossy(&buffer[..count]))
    }

    fn control_actions(hwnd: Hwnd, class: &str) -> Vec<Json> {
        let style = unsafe { GetWindowLongPtrW(hwnd, GWL_STYLE) };
        if style & WS_DISABLED != 0 { return Vec::new(); }
        let lower = class.to_ascii_lowercase();
        let mut actions = Vec::new();
        if lower == "button" || lower.contains("toolbar") || lower.contains("link") { actions.push(s("click")); }
        if lower == "edit" && style & ES_READONLY == 0 { actions.push(s("key-entry")); }
        if lower.contains("scroll") || lower.contains("list") || lower.contains("tree") || lower.contains("view") { actions.push(s("scroll")); }
        actions
    }

    fn walk_nodes(hwnd: Hwnd, path: &mut Vec<u64>, limit: usize, nodes: &mut Vec<Node>) -> bool {
        if nodes.len() >= limit { return false; }
        let child = unsafe { GetWindow(hwnd, GW_CHILD) };
        let mut children = Vec::new();
        let mut current = child;
        while !current.is_null() {
            children.push(current);
            current = unsafe { GetWindow(current, GW_HWNDNEXT) };
            if children.len() >= limit.saturating_sub(nodes.len()).saturating_add(1) { break; }
        }
        let class = wide_text(hwnd, true);
        let title = wide_text(hwnd, false);
        let value = if class.eq_ignore_ascii_case("edit") { control_value(hwnd) } else { None };
        let index = nodes.len();
        nodes.push(Node {
            hwnd,
            json: o(vec![
                ("path", Arr(path.iter().map(|part| n(*part)).collect())),
                ("role", if class.is_empty() { Null } else { s(&class) }),
                ("title", if title.is_empty() { Null } else { s(&title) }),
                ("value", value.map_or(Null, |value| s(&value))),
                ("actions", Arr(control_actions(hwnd, &class))),
                ("children_count", Num(children.len().to_string())),
            ]),
        });
        for (child_index, child_hwnd) in children.iter().enumerate() {
            if nodes.len() >= limit { return false; }
            path.push(child_index as u64);
            let complete = walk_nodes(*child_hwnd, path, limit, nodes);
            path.pop();
            if !complete { return false; }
        }
        let _ = index;
        true
    }

    fn capture(hwnd: Hwnd, pid: u64, window_id: u64, screenshot: bool, accessibility: bool, max_nodes: usize) -> Result<Json, String> {
        let mut actual_pid = 0u32;
        unsafe { GetWindowThreadProcessId(hwnd, &mut actual_pid); }
        if unsafe { IsWindow(hwnd) } == 0 || actual_pid as u64 != pid {
            return Err("The selected window no longer belongs to the pinned process".into());
        }
        let title = wide_text(hwnd, false);
        let process = process_identity(pid)?;
        let mut nodes = Vec::new();
        let mut complete = true;
        if accessibility {
            let mut path = Vec::new();
            complete = walk_nodes(hwnd, &mut path, max_nodes.max(1), &mut nodes);
        }
        let screenshot_json = if screenshot { screenshot_png(hwnd)? } else { Null };
        let node_json = nodes.iter().map(|node| node.json.clone()).collect::<Vec<_>>();
        let mut gaps = Vec::new();
        if accessibility { gaps.push(s("The native Windows tree includes window and child-control nodes; controls without a window handle are not represented.")); }
        if screenshot && screenshot_json == Null { gaps.push(s("The operating system did not return a window image.")); }
        Ok(o(vec![
            ("window", o(vec![
                ("pid", n(pid)),
                ("window_id", n(window_id)),
                ("executable", s(&process.path)),
                ("launch_time", Num(process.start_time.clone())),
                ("title", s(&title)),
            ])),
            ("nodes", Arr(node_json)),
            ("truncated", Bool(accessibility && !complete)),
            ("screenshot", screenshot_json),
            ("gaps", Arr(gaps)),
        ]))
    }

    fn screenshot_png(hwnd: Hwnd) -> Result<Json, String> {
        let mut rect = Rect { left: 0, top: 0, right: 0, bottom: 0 };
        if unsafe { GetWindowRect(hwnd, &mut rect) } == 0 { return Err("Could not read the window bounds".into()); }
        let width = rect.right.saturating_sub(rect.left);
        let height = rect.bottom.saturating_sub(rect.top);
        if width <= 0 || height <= 0 { return Err("The selected window has no drawable area".into()); }
        let pixels_len = (width as usize).checked_mul(height as usize).and_then(|count| count.checked_mul(4)).ok_or("Window image dimensions overflow")?;
        let info = BitmapInfo {
            header: BitmapInfoHeader {
                size: size_of::<BitmapInfoHeader>() as u32, width, height: -height, planes: 1,
                bit_count: 32, compression: BI_RGB, size_image: pixels_len.min(u32::MAX as usize) as u32,
                x_pels_per_meter: 0, y_pels_per_meter: 0, clr_used: 0, clr_important: 0,
            },
            colors: [RgbQuad { blue: 0, green: 0, red: 0, reserved: 0 }],
        };
        let screen = unsafe { GetDC(null_mut()) };
        if screen.is_null() { return Err("Could not access the display device".into()); }
        let memory = unsafe { CreateCompatibleDC(screen) };
        let mut pixels = null_mut();
        let bitmap = unsafe { CreateDIBSection(screen, &info, DIB_RGB_COLORS, &mut pixels, null_mut(), 0) };
        if memory.is_null() || bitmap.is_null() || pixels.is_null() {
            if !bitmap.is_null() { unsafe { DeleteObject(bitmap); } }
            if !memory.is_null() { unsafe { DeleteDC(memory); } }
            unsafe { ReleaseDC(null_mut(), screen); }
            return Err("Could not allocate the native window image".into());
        }
        let old = unsafe { SelectObject(memory, bitmap) };
        let printed = unsafe { PrintWindow(hwnd, memory, 2) } != 0;
        if !printed {
            let source = unsafe { GetDC(hwnd) };
            if source.is_null() || unsafe { BitBlt(memory, 0, 0, width, height, source, 0, 0, SRCCOPY) } == 0 {
                if !source.is_null() { unsafe { ReleaseDC(hwnd, source); } }
                unsafe { SelectObject(memory, old); DeleteObject(bitmap); DeleteDC(memory); ReleaseDC(null_mut(), screen); }
                return Err("Could not capture the selected window".into());
            }
            unsafe { ReleaseDC(hwnd, source); }
        }
        let raw = unsafe { std::slice::from_raw_parts(pixels as *const u8, pixels_len) };
        let png = encode_png(raw, width as u32, height as u32);
        unsafe { SelectObject(memory, old); DeleteObject(bitmap); DeleteDC(memory); ReleaseDC(null_mut(), screen); }
        let sha256 = digest_bytes(&png)?;
        Ok(o(vec![
            ("mime_type", s("image/png")),
            ("base64", s(&base64(&png))),
            ("sha256", s(&sha256)),
            ("width", n(width as u64)),
            ("height", n(height as u64)),
        ]))
    }

    fn act(hwnd: Hwnd, step: &Json) -> Result<(), String> {
        let kind = text_field(step, "kind");
        let mut result = 0usize;
        match kind.as_str() {
            "click" => {
                let class = wide_text(hwnd, true);
                unsafe { SetForegroundWindow(hwnd); }
                let message = if class.eq_ignore_ascii_case("button") { BM_CLICK } else { WM_LBUTTONDOWN };
                if unsafe { SendMessageTimeoutW(hwnd, message, 1, 0, SMTO_BLOCK, 1000, &mut result) } == 0 {
                    return Err("The selected control did not accept the press".into());
                }
                if message == WM_LBUTTONDOWN {
                    unsafe { SendMessageTimeoutW(hwnd, WM_LBUTTONUP, 0, 0, SMTO_BLOCK, 1000, &mut result); }
                }
            }
            "scroll" => {
                let direction = text_field(step, "direction");
                let command = if direction == "increment" { SB_LINEDOWN } else { SB_LINEUP };
                if unsafe { SendMessageTimeoutW(hwnd, WM_VSCROLL, command, 0, SMTO_BLOCK, 1000, &mut result) } == 0 {
                    return Err("The selected control did not accept the scroll".into());
                }
            }
            "key-entry" => {
                let value = step.get("text").and_then(Json::text).map_err(|_| "key-entry text must be a string")?;
                let wide: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
                if unsafe { SendMessageTimeoutW(hwnd, WM_SETTEXT, 0, wide.as_ptr() as isize, SMTO_BLOCK, 1000, &mut result) } == 0 {
                    return Err("The selected control did not accept the text".into());
                }
            }
            _ => return Err(format!("Unsupported native action {kind}")),
        }
        Ok(())
    }

    fn resolve_control(hwnd: Hwnd, path: &[Json]) -> Result<Hwnd, String> {
        let mut selected = hwnd;
        for part in path {
            let index = match part {
                Num(raw) | Str(raw) => raw.parse::<usize>().map_err(|_| "Control path must contain nonnegative indexes")?,
                _ => return Err("Control path must contain nonnegative indexes".into()),
            };
            let mut child = unsafe { GetWindow(selected, GW_CHILD) };
            for _ in 0..index {
                if child.is_null() { return Err("Control path does not exist in the current window".into()); }
                child = unsafe { GetWindow(child, GW_HWNDNEXT) };
            }
            if child.is_null() { return Err("Control path does not exist in the current window".into()); }
            selected = child;
        }
        Ok(selected)
    }

    fn capture_result(args: &Json, hwnd: Hwnd, pid: u64, window_id: u64, executable_path: &str, target_sha256: &str, launch_time: Option<&str>) -> Result<Json, String> {
        let screenshot = match args.get("screenshot") { Ok(Bool(value)) => *value, _ => true };
        let accessibility = match args.get("accessibility") { Ok(Bool(value)) => *value, _ => true };
        if !screenshot && !accessibility { return Err("screenshot or accessibility must be enabled".into()); }
        let max_nodes = argument(args, "max_nodes", 1000)?.max(1).min(100_000) as usize;
        let before = verify_process_identity(pid, executable_path, target_sha256, launch_time)?;
        let observed = capture(hwnd, pid, window_id, screenshot, accessibility, max_nodes)?;
        let window = get(&observed, "window");
        if text_field(window, "executable") != before.path || get(window, "launch_time") != &Num(before.start_time.clone()) {
            return Err("The native window capture returned a different launch identity".into());
        }
        let after = verify_process_identity(pid, executable_path, target_sha256, Some(&before.start_time))?;
        if after.path != before.path { return Err("The process executable path changed during capture".into()); }
        Ok(observed)
    }

    pub(super) fn call(tool: &str, args: &Json) -> Result<Json, String> {
        let pid = argument(args, "pid", 0)?;
        let window_id = argument(args, "window_id", 0)?;
        if pid == 0 || window_id == 0 { return Err("pid and window_id must be positive integers".into()); }
        let (executable_path, target_sha256, target_subject) = active_executable()?;
        let source_identity = verify_process_identity(pid, &executable_path, &target_sha256, None)?;
        let hwnd = selected_window(pid, window_id)?;
        let environment = o(vec![
            ("id", s("windows-native")), ("platform", s(std::env::consts::OS)),
            ("architecture", s(std::env::consts::ARCH)), ("isolation", s("process")),
        ]);
        let parameters = args.clone();
        let locations = vec![o(vec![("kind", s("address")), ("address", s(&format!("0x{:x}", window_id)))])];
        let initial = capture_result(args, hwnd, pid, window_id, &executable_path, &target_sha256, Some(&source_identity.start_time))?;
        let limitations = vec![
            "Only the explicitly selected already-running process and window are admitted; the target process is not started by this operation.".to_string(),
            "The native Windows tree includes window and child-control nodes; controls without a window handle are not represented.".to_string(),
            "Scenario actions can change application state. The result uses leave-as-is and does not restore application data.".to_string(),
        ];
        let mut results = Vec::new();
        if tool == "capture_native_ui_scenario" {
            let steps = args.get("steps").and_then(Json::array)?;
            let started = Instant::now();
            let deadline_ms = argument(args, "native_ui_deadline_ms", 30_000)?;
            let deadline = started + Duration::from_millis(deadline_ms);
            let mut before = initial.clone();
            let mut retained_output_bytes = initial.string().len();
            for (index, step) in steps.iter().enumerate() {
                let kind = text_field(step, "kind");
                let operation = if Instant::now() >= deadline {
                    Err("The scenario deadline was reached before this step".to_string())
                } else if kind == "wait" {
                    match argument(step, "milliseconds", 0) {
                        Ok(milliseconds) if milliseconds <= 30_000 => {
                            let wait = Duration::from_millis(milliseconds);
                            if Instant::now() + wait > deadline { Err("The scenario deadline would be exceeded by this wait".into()) }
                            else { std::thread::sleep(wait); Ok(()) }
                        }
                        Ok(_) => Err("A wait step cannot exceed 30000 milliseconds".into()),
                        Err(error) => Err(error),
                    }
                } else {
                    match step.get("path").and_then(Json::array) {
                        Ok(path) => match verify_process_identity(pid, &executable_path, &target_sha256, Some(&source_identity.start_time)) {
                            Ok(_) => match selected_window(pid, window_id).and_then(|window| resolve_control(window, path)) {
                                Ok(control) => act(control, step),
                                Err(error) => Err(error),
                            },
                            Err(error) => Err(error),
                        },
                        Err(error) => Err(error.to_string()),
                    }
                };
                let result = match operation {
                    Ok(()) => selected_window(pid, window_id)
                        .and_then(|window| capture_result(args, window, pid, window_id, &executable_path, &target_sha256, Some(&source_identity.start_time)))
                        .and_then(|snapshot| {
                            let size = snapshot.string().len();
                            if retained_output_bytes.saturating_add(size) > 64 * 1024 * 1024 {
                                Err("Scenario captures exceeded the fixed 64 MiB output budget".to_string())
                            } else {
                                retained_output_bytes = retained_output_bytes.saturating_add(size);
                                Ok(snapshot)
                            }
                        }),
                    Err(error) => Err(error),
                };
                match result {
                    Ok(snapshot) => {
                        results.push(o(vec![
                            ("index", n(index as u64)), ("kind", s(&kind)), ("before", before.clone()),
                            ("after", snapshot.clone()), ("outcome", s("completed")), ("reason", Null),
                        ]));
                        before = snapshot;
                    }
                    Err(reason) => {
                        results.push(o(vec![
                            ("index", n(index as u64)), ("kind", s(&kind)), ("before", before.clone()),
                            ("after", Null), ("outcome", s("failed")), ("reason", s(&reason)),
                        ]));
                        break;
                    }
                }
            }
        }
        let normalized = o(vec![
            ("target_sha256", s(&target_sha256)), ("initial", initial), ("steps", Arr(results)),
            ("restore", s("leave-as-is")), ("limitations", Arr(limitations.iter().map(|value| s(value)).collect())),
        ]);
        let authority = if tool == "observe_native_ui" { "shipped-artifact" } else { "controlled-replay" };
        evidence_envelope(tool, parameters, target_subject, normalized, "observed", authority, limitations, locations, Vec::new(), environment)
    }

    fn encode_png(raw_bgra: &[u8], width: u32, height: u32) -> Vec<u8> {
        let stride = width as usize * 4;
        let mut filtered = Vec::with_capacity((stride + 1) * height as usize);
        for y in 0..height as usize {
            filtered.push(1);
            let row = &raw_bgra[y * stride..(y + 1) * stride];
            let mut previous_pixel = [0u8; 4];
            for x in 0..width as usize {
                let at = x * 4;
                let pixel = [row[at + 2], row[at + 1], row[at], 255u8];
                for channel in 0..4 {
                    let left = previous_pixel[channel];
                    filtered.push(pixel[channel].wrapping_sub(left));
                }
                previous_pixel = pixel;
            }
        }
        let zlib = deflate_fixed(&filtered);
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut header = Vec::with_capacity(13);
        header.extend_from_slice(&width.to_be_bytes()); header.extend_from_slice(&height.to_be_bytes());
        header.extend_from_slice(&[8, 6, 0, 0, 0]);
        png_chunk(&mut png, *b"IHDR", &header);
        png_chunk(&mut png, *b"IDAT", &zlib);
        png_chunk(&mut png, *b"IEND", &[]);
        png
    }

    fn png_chunk(output: &mut Vec<u8>, kind: [u8; 4], data: &[u8]) {
        output.extend_from_slice(&(data.len() as u32).to_be_bytes());
        output.extend_from_slice(&kind); output.extend_from_slice(data);
        let mut crc_input = Vec::with_capacity(kind.len() + data.len()); crc_input.extend_from_slice(&kind); crc_input.extend_from_slice(data);
        output.extend_from_slice(&crc32(&crc_input).to_be_bytes());
    }

    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = !0u32;
        for byte in bytes { crc ^= *byte as u32; for _ in 0..8 { crc = (crc >> 1) ^ (0xedb88320 & (0u32.wrapping_sub(crc & 1))); } }
        !crc
    }

    struct BitWriter { data: Vec<u8>, bits: u64, count: u8 }
    impl BitWriter {
        fn new() -> Self { Self { data: Vec::new(), bits: 0, count: 0 } }
        fn put(&mut self, value: u32, count: u8) {
            self.bits |= (value as u64) << self.count; self.count += count;
            while self.count >= 8 { self.data.push(self.bits as u8); self.bits >>= 8; self.count -= 8; }
        }
        fn finish(mut self) -> Vec<u8> { if self.count != 0 { self.data.push(self.bits as u8); } self.data }
    }

    fn reverse(mut code: u32, length: u8) -> u32 { let mut result = 0; for _ in 0..length { result = (result << 1) | (code & 1); code >>= 1; } result }
    fn fixed_code(writer: &mut BitWriter, symbol: u16) {
        let (code, width) = match symbol {
            0..=143 => (0x30 + symbol as u32, 8), 144..=255 => (0x190 + symbol as u32 - 144, 9),
            256..=279 => (symbol as u32 - 256, 7), _ => (0xc0 + symbol as u32 - 280, 8),
        };
        writer.put(reverse(code, width), width);
    }

    const LENGTH_BASE: [usize; 29] = [3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258];
    const LENGTH_EXTRA: [u8; 29] = [0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0];
    const DIST_BASE: [usize; 30] = [1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577];
    const DIST_EXTRA: [u8; 30] = [0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13];

    fn deflate_fixed(input: &[u8]) -> Vec<u8> {
        let mut writer = BitWriter::new(); writer.put(1, 1); writer.put(1, 2);
        let mut previous = vec![-1i32; input.len()];
        let mut heads = std::collections::HashMap::<u32, i32>::new();
        let mut position = 0usize;
        while position < input.len() {
            let mut best_length = 0usize; let mut best_distance = 0usize;
            let hash = if position + 2 < input.len() { Some(hash3(&input[position..position + 3])) } else { None };
            if let Some(key) = hash {
                let mut candidate = *heads.get(&key).unwrap_or(&-1);
                let mut attempts = 0;
                while candidate >= 0 && attempts < 96 {
                    let at = candidate as usize; let distance = position - at;
                    if distance > 32768 { break; }
                    let mut length = 0usize;
                    while length < 258 && position + length < input.len() && input[at + length] == input[position + length] { length += 1; }
                    if length > best_length && length >= 3 { best_length = length; best_distance = distance; if length == 258 { break; } }
                    candidate = previous[at]; attempts += 1;
                }
            }
            if best_length >= 3 {
                let length_index = (0..LENGTH_BASE.len()).rev().find(|index| best_length >= LENGTH_BASE[*index]).unwrap_or(0);
                fixed_code(&mut writer, 257 + length_index as u16);
                let length_extra = LENGTH_EXTRA[length_index];
                if length_extra != 0 { writer.put((best_length - LENGTH_BASE[length_index]) as u32, length_extra); }
                let dist_index = (0..DIST_BASE.len()).rev().find(|index| best_distance >= DIST_BASE[*index]).unwrap_or(0);
                writer.put(reverse(dist_index as u32, 5), 5);
                let dist_extra = DIST_EXTRA[dist_index];
                if dist_extra != 0 { writer.put((best_distance - DIST_BASE[dist_index]) as u32, dist_extra); }
                for at in position..position + best_length { if at + 2 < input.len() { let h = hash3(&input[at..at + 3]); previous[at] = *heads.get(&h).unwrap_or(&-1); heads.insert(h, at as i32); } }
                position += best_length;
            } else {
                fixed_code(&mut writer, input[position] as u16);
                if let Some(key) = hash { previous[position] = *heads.get(&key).unwrap_or(&-1); heads.insert(key, position as i32); }
                position += 1;
            }
        }
        fixed_code(&mut writer, 256);
        let raw = writer.finish();
        let mut result = vec![0x78, 0x9c]; result.extend_from_slice(&raw); result.extend_from_slice(&adler32(input).to_be_bytes()); result
    }

    fn hash3(bytes: &[u8]) -> u32 { (bytes[0] as u32).wrapping_mul(251).wrapping_add(bytes[1] as u32).wrapping_mul(31).wrapping_add(bytes[2] as u32) }
    fn adler32(bytes: &[u8]) -> u32 { let mut a = 1u32; let mut b = 0u32; for chunk in bytes.chunks(5552) { for byte in chunk { a += *byte as u32; b += a; } a %= 65521; b %= 65521; } (b << 16) | a }

    fn base64(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut output = String::with_capacity(bytes.len().saturating_add(2) / 3 * 4);
        for chunk in bytes.chunks(3) {
            let value = ((chunk[0] as u32) << 16) | ((chunk.get(1).copied().unwrap_or(0) as u32) << 8) | chunk.get(2).copied().unwrap_or(0) as u32;
            output.push(TABLE[((value >> 18) & 63) as usize] as char); output.push(TABLE[((value >> 12) & 63) as usize] as char);
            output.push(if chunk.len() > 1 { TABLE[((value >> 6) & 63) as usize] as char } else { '=' });
            output.push(if chunk.len() > 2 { TABLE[(value & 63) as usize] as char } else { '=' });
        }
        output
    }
}

const NO_APP: &str = "No document is open. Call open_binary with a local path.";
const HOST_REASON: &str = "Native UI observation is provided on Windows by REA's own native window capture and on macOS by the native macOS utilities; this Linux host has no native UI implementation.";
const UNAVAILABLE_MESSAGE: &str = "This analysis is unavailable for the current target. Choose another analysis or target.";
const UI_MACHO_REASON: &str = "Native UI observation requires an active Mach-O executable or app target";
const CALLS_MACHO_REASON: &str = "Native call observation launches a Mach-O executable; the active target is not one";
const BOTH_DISABLED: &str = "Enable screenshot or accessibility capture; both cannot be disabled.";
const BOTH_REMEDIATION: &str = "Set screenshot or accessibility to true, then retry.";

#[cfg(target_os = "macos")]
#[path = "ui_macos.rs"]
mod macos;

/// Dispatch native observations to the host's UI or debugger implementation.
pub(super) fn call(tool: &str, args: &Json) -> Result<Json, String> {
    if crate::session_db::active_document().is_none() {
        return Err(crate::evidence_bundle::admission::no_app_with_message(NO_APP));
    }
    #[cfg(windows)]
    { return if tool == "observe_native_calls" { crate::debug_session::observe_calls(args) } else { win::call(tool, args) }; }
    if std::env::consts::OS != "macos" {
        // On Linux this row is served by REA's own device-free instrumentation
        // engine, which records the function entries of one session's target.
        // The cfg-gated Windows branch above and the macOS branch below are
        // untouched, so those hosts keep their present behaviour byte for byte.
        if tool == "observe_native_calls" {
            return crate::instrumentation::call(tool, args);
        }
        return Err(capability_error(tool, "local", HOST_REASON, UNAVAILABLE_MESSAGE, UNAVAILABLE_MESSAGE));
    }
    darwin_observe(tool, args)
}

fn capability_error(operation: &str, provider_id: &str, reason: &str, message: &str, remediation: &str) -> String {
    o(vec![
        ("error", o(vec![
            ("code", s("capability_unavailable")),
            ("category", s("unsupported_provider")),
            ("message", s(message)),
            ("retryable", Bool(false)),
            ("remediation", o(vec![("action", s(remediation))])),
            ("details", o(vec![
                ("provider_id", s(provider_id)),
                ("operation", s(operation)),
                ("reason", s(reason)),
            ])),
        ])),
    ]).string()
}

fn input_error(operation: &str, message: &str, remediation: &str, issues: Json) -> String {
    o(vec![
        ("error", o(vec![
            ("code", s("invalid_request")),
            ("category", s("invalid_input")),
            ("message", s(message)),
            ("retryable", Bool(false)),
            ("remediation", o(vec![("action", s(remediation))])),
            ("recovery", o(vec![
                ("kind", s("inspect_input_contract")),
                ("operation", s(operation)),
            ])),
            ("details", o(vec![
                ("operation", s(operation)),
                ("issues", issues),
            ])),
        ])),
    ]).string()
}

fn darwin_observe(tool: &str, args: &Json) -> Result<Json, String> {
    let Some(document) = crate::session_db::active_document() else {
        return Err(crate::evidence_bundle::admission::no_app_with_message(NO_APP));
    };
    let mut prefix = [0u8; 4096];
    let read = std::fs::File::open(&document.path).and_then(|mut file| std::io::Read::read(&mut file, &mut prefix)).unwrap_or(0);
    let macho = crate::application::macho_recognized(&prefix[..read]);
    if !macho {
        let reason = if tool == "observe_native_calls" { CALLS_MACHO_REASON } else { UI_MACHO_REASON };
        return Err(capability_error(tool, "native-macos", reason, UNAVAILABLE_MESSAGE, UNAVAILABLE_MESSAGE));
    }
    if tool != "observe_native_calls" {
        let screenshot = match args.get("screenshot") { Ok(Bool(value)) => *value, _ => true };
        let accessibility = match args.get("accessibility") { Ok(Bool(value)) => *value, _ => true };
        if !screenshot && !accessibility {
            let issue = |field: &str| o(vec![
                ("path", Arr(vec![s(field)])),
                ("reason", s("invalid_value")),
                ("message", s("Enable screenshot or accessibility capture")),
            ]);
            return Err(input_error(tool, BOTH_DISABLED, BOTH_REMEDIATION, Arr(vec![issue("screenshot"), issue("accessibility")])));
        }
    }
    #[cfg(target_os = "macos")]
    {
        return macos::observe(tool, args);
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (tool, args);
        Err(adapter_error(tool, "Native helper failed, timed out, or returned malformed capture data; install compatible Xcode command-line tools and inspect local OS permissions"))
    }
}

fn adapter_error(operation: &str, reason: &str) -> String {
    let message = format!("The native-macos provider could not complete {operation}, and REA did not classify the failure. Any reason the provider reported is in details.diagnostics.");
    let remediation = "Review the reported details for the provider's reason; REA has no specific recovery for this unclassified failure. Repeating the unchanged request is not expected to succeed.";
    o(vec![
        ("error", o(vec![
            ("code", s("execution_failure")),
            ("category", s("execution_failure")),
            ("message", s(&message)),
            ("retryable", Bool(false)),
            ("remediation", o(vec![("action", s(remediation))])),
            ("details", o(vec![
                ("provider_id", s("native-macos")),
                ("operation", s(operation)),
                ("diagnostics", o(vec![
                    ("reason", s(reason)),
                    ("remediation", s(reason)),
                ])),
            ])),
        ])),
    ]).string()
}
