//! The Windows window. The core says what is on screen, `arrange` lays it out for
//! a desktop window, `raster` draws it, and this file owns the window itself:
//! the pixel surface, the text boxes, the pointer and the keyboard.
use super::{advance_shown, get, obj, s, text, Bool, BusyNav, Json, Null, Num, Result, Vault};
use std::collections::{BTreeMap, BTreeSet};
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};

#[path = "arrange.rs"]
pub(super) mod arrange;
#[path = "picture.rs"]
mod picture;
#[path = "raster.rs"]
mod raster;

use arrange::{compose, elements, rows, Item, Pal, Ruler, Scene, View, BODY, CENTER, FACES, FONTS, RIGHT, SPACED, WRAP};
use raster::{over, with_alpha, Canvas, Glyph, Picture};

const WM_DESTROY: u32 = 0x0002;
const WM_SIZE: u32 = 0x0005;
const WM_KILLFOCUS: u32 = 0x0008;
const WM_SETFOCUS: u32 = 0x0007;
const WM_PAINT: u32 = 0x000F;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_SETCURSOR: u32 = 0x0020;
const WM_GETMINMAXINFO: u32 = 0x0024;
const WM_SETFONT: u32 = 0x0030;
const WM_SETICON: u32 = 0x0080;
const WM_KEYDOWN: u32 = 0x0100;
const WM_KEYUP: u32 = 0x0101;
const WM_SYSKEYDOWN: u32 = 0x0104;
const WM_COMMAND: u32 = 0x0111;
const WM_TIMER: u32 = 0x0113;
const WM_CTLCOLOREDIT: u32 = 0x0133;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_RBUTTONUP: u32 = 0x0205;
const WM_MOUSEWHEEL: u32 = 0x020A;
const WM_XBUTTONUP: u32 = 0x020C;
const WM_CAPTURECHANGED: u32 = 0x0215;
const WM_MOUSELEAVE: u32 = 0x02A3;
const WM_DPICHANGED: u32 = 0x02E0;
const WM_APP: u32 = 0x8000;
const WM_SHOWN: u32 = WM_APP + 1;
const WM_STARTUP: u32 = WM_APP + 2;
const WM_FOCUS_INSTANCE: u32 = WM_APP + 3;
const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
const WS_CLIPCHILDREN: u32 = 0x0200_0000;
const WS_CHILD: u32 = 0x4000_0000;
const ES_MULTILINE: u32 = 0x0004;
const ES_PASSWORD: u32 = 0x0020;
const ES_AUTOVSCROLL: u32 = 0x0040;
const ES_AUTOHSCROLL: u32 = 0x0080;
const ES_WANTRETURN: u32 = 0x1000;
const EM_GETLINECOUNT: u32 = 0x00BA;
const EM_SETSEL: u32 = 0x00B1;
const EM_GETSEL: u32 = 0x00B0;
const EM_SETLIMITTEXT: u32 = 0x00C5;

#[repr(C)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct PaintInfo {
    hdc: isize,
    erase: i32,
    area: Rect,
    restore: i32,
    update: i32,
    reserved: [u8; 32],
}

#[repr(C)]
struct BitmapInfo {
    size: u32,
    width: i32,
    height: i32,
    planes: u16,
    bits: u16,
    compression: u32,
    image: u32,
    across: i32,
    down: i32,
    used: u32,
    important: u32,
    colors: [u32; 1],
}

#[repr(C)]
struct Track {
    size: u32,
    flags: u32,
    hwnd: isize,
    hover: u32,
}

#[repr(C)]
struct IconInfo {
    icon: i32,
    x: u32,
    y: u32,
    mask: isize,
    color: isize,
}

#[repr(C)]
struct WndClassEx {
    size: u32,
    style: u32,
    wnd_proc: unsafe extern "system" fn(isize, u32, usize, isize) -> isize,
    cls_extra: i32,
    wnd_extra: i32,
    instance: isize,
    icon: isize,
    cursor: isize,
    background: isize,
    menu: *const u16,
    class: *const u16,
    small_icon: isize,
}

#[repr(C)]
struct Msg {
    hwnd: isize,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    point_x: i32,
    point_y: i32,
}

#[link(name = "user32")]
unsafe extern "system" {
    fn BeginPaint(hwnd: isize, paint: *mut PaintInfo) -> isize;
    fn EndPaint(hwnd: isize, paint: *const PaintInfo) -> i32;
    fn GetClientRect(hwnd: isize, rect: *mut Rect) -> i32;
    fn DrawTextW(hdc: isize, text: *const u16, len: i32, rect: *mut Rect, format: u32) -> i32;
    fn InvalidateRect(hwnd: isize, rect: *const Rect, erase: i32) -> i32;
    fn PostMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> i32;
    fn SendMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn DefWindowProcW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn CallWindowProcW(proc: isize, hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn SetWindowLongPtrW(hwnd: isize, index: i32, value: isize) -> isize;
    fn PostQuitMessage(code: i32);
    fn SetWindowTextW(hwnd: isize, text: *const u16) -> i32;
    fn GetWindowTextLengthW(hwnd: isize) -> i32;
    fn GetWindowTextW(hwnd: isize, buf: *mut u16, max: i32) -> i32;
    fn MoveWindow(hwnd: isize, x: i32, y: i32, w: i32, h: i32, repaint: i32) -> i32;
    fn ShowWindow(hwnd: isize, cmd: i32) -> i32;
    fn IsIconic(hwnd: isize) -> i32;
    fn BringWindowToTop(hwnd: isize) -> i32;
    fn SetForegroundWindow(hwnd: isize) -> i32;
    fn SetWindowPos(hwnd: isize, after: isize, x: i32, y: i32, w: i32, h: i32, flags: u32) -> i32;
    fn CreateWindowExW(ex: u32, class: *const u16, title: *const u16, style: u32, x: i32, y: i32, w: i32, h: i32, parent: isize, menu: isize, instance: isize, param: *mut u8) -> isize;
    fn DestroyWindow(hwnd: isize) -> i32;
    fn SetFocus(hwnd: isize) -> isize;
    fn GetFocus() -> isize;
    fn SetCapture(hwnd: isize) -> isize;
    fn ReleaseCapture() -> i32;
    fn TrackMouseEvent(track: *mut Track) -> i32;
    fn LoadCursorW(instance: isize, name: *const u16) -> isize;
    fn LoadImageW(instance: isize, name: usize, kind: u32, cx: i32, cy: i32, flags: u32) -> isize;
    fn SetCursor(cursor: isize) -> isize;
    fn SetTimer(hwnd: isize, id: usize, ms: u32, proc: usize) -> usize;
    fn KillTimer(hwnd: isize, id: usize) -> i32;
    fn GetKeyState(key: i32) -> i16;
    fn OpenClipboard(hwnd: isize) -> i32;
    fn EmptyClipboard() -> i32;
    fn SetClipboardData(format: u32, handle: isize) -> isize;
    fn CloseClipboard() -> i32;
    fn GetDC(hwnd: isize) -> isize;
    fn ReleaseDC(hwnd: isize, dc: isize) -> i32;
    fn SetProcessDpiAwarenessContext(context: isize) -> i32;
    fn RegisterClassExW(class: *const WndClassEx) -> u16;
    fn GetMessageW(msg: *mut Msg, hwnd: isize, min: u32, max: u32) -> i32;
    fn TranslateMessage(msg: *const Msg) -> i32;
    fn DispatchMessageW(msg: *const Msg) -> isize;
    fn GetDpiForWindow(hwnd: isize) -> u32;
    fn SystemParametersInfoW(action: u32, param: u32, out: *mut Rect, ini: u32) -> i32;
    fn CreateIconIndirect(info: *const IconInfo) -> isize;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn CreateCompatibleDC(hdc: isize) -> isize;
    fn CreateDIBSection(hdc: isize, info: *const BitmapInfo, usage: u32, bits: *mut *mut u32, section: isize, offset: u32) -> isize;
    fn CreateBitmap(w: i32, h: i32, planes: u32, bits: u32, data: *const u8) -> isize;
    fn SelectObject(hdc: isize, object: isize) -> isize;
    fn DeleteObject(object: isize) -> i32;
    fn DeleteDC(hdc: isize) -> i32;
    fn BitBlt(dst: isize, x: i32, y: i32, w: i32, h: i32, src: isize, sx: i32, sy: i32, rop: u32) -> i32;
    fn SetTextColor(hdc: isize, color: u32) -> u32;
    fn SetBkColor(hdc: isize, color: u32) -> u32;
    fn SetBkMode(hdc: isize, mode: i32) -> i32;
    fn CreateSolidBrush(color: u32) -> isize;
    fn CreateFontW(height: i32, width: i32, esc: i32, orient: i32, weight: i32, italic: u32, underline: u32, strike: u32, charset: u32, out: u32, clip: u32, quality: u32, pitch: u32, face: *const u16) -> isize;
    fn GetTextMetricsW(hdc: isize, metrics: *mut [i32; 16]) -> i32;
    fn IntersectClipRect(hdc: isize, left: i32, top: i32, right: i32, bottom: i32) -> i32;
    fn SelectClipRgn(hdc: isize, region: isize) -> i32;
    fn SetTextCharacterExtra(hdc: isize, extra: i32) -> i32;
    fn SetTextAlign(hdc: isize, mode: u32) -> u32;
    fn TextOutW(hdc: isize, x: i32, y: i32, text: *const u16, len: i32) -> i32;
    fn GdiFlush() -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> isize;
    fn GetLastError() -> u32;
    fn GlobalAlloc(flags: u32, bytes: usize) -> isize;
    fn GlobalLock(handle: isize) -> *mut u8;
    fn GlobalUnlock(handle: isize) -> i32;
}

#[link(name = "dwmapi")]
unsafe extern "system" {
    fn DwmSetWindowAttribute(hwnd: isize, attribute: u32, data: *const u32, size: u32) -> i32;
}

#[link(name = "comdlg32")]
unsafe extern "system" {
    fn GetOpenFileNameW(request: *mut OpenFile) -> i32;
    fn GetSaveFileNameW(request: *mut OpenFile) -> i32;
    fn CommDlgExtendedError() -> u32;
}

/// The system "Open" dialog request (OPENFILENAMEW).
#[repr(C)]
struct OpenFile {
    size: u32,
    owner: isize,
    instance: isize,
    filter: *const u16,
    custom_filter: *mut u16,
    custom_filter_length: u32,
    filter_index: u32,
    file: *mut u16,
    file_length: u32,
    file_title: *mut u16,
    file_title_length: u32,
    initial_directory: *const u16,
    title: *const u16,
    flags: u32,
    file_offset: u16,
    file_extension: u16,
    default_extension: *const u16,
    custom_data: isize,
    hook: usize,
    template_name: *const u16,
    reserved_pointer: *mut u8,
    reserved: u32,
    flags_extended: u32,
}

/// Whether the window is open, so a file can be asked for.
pub fn showing() -> bool {
    FRAME.load(Ordering::Relaxed) != 0
}

/// Lay out a saved surface with the real composer and write that report.
/// `showing` does not call this, and neither does the file-picker check.
pub fn write_scene_report() -> Result<()> {
    let source = std::env::var("RLLM_SCENE_UI").map_err(|_| "RLLM_SCENE_UI is not set".to_string())?;
    let dest = std::env::var("RLLM_SCENE_OUT").map_err(|_| "RLLM_SCENE_OUT is not set".to_string())?;
    if source.is_empty() || dest.is_empty() {
        return Err("RLLM_SCENE_UI and RLLM_SCENE_OUT must name files".into());
    }
    let report = match std::fs::read_to_string(&source) {
        Ok(raw) => match super::parse(raw.trim()) {
            Ok(ui) => scene_report(&ui),
            Err(error) => format!("scene: ui did not parse: {error}\n"),
        },
        Err(error) => format!("scene: ui was not read: {error}\n"),
    };
    std::fs::write(&dest, report).map_err(|error| format!("{dest}: {error}"))
}

/// What the file dialog is asked to offer.
pub enum Files {
    /// A picture or a text file to attach.
    Attachment,
    /// A picture for the wallpaper.
    Picture,
    /// A saved RLLM document.
    Backup,
}

#[repr(C)]
struct BrowseInfo {
    owner: isize,
    root: *mut std::ffi::c_void,
    display: *mut u16,
    title: *const u16,
    flags: u32,
    callback: usize,
    param: isize,
    image: i32,
}

/// Shows the system folder dialog. `Ok(None)` when it is closed without a choice.
pub fn choose_folder(title: &str) -> Result<Option<String>> {
    let frame = FRAME.load(Ordering::Relaxed);
    if frame == 0 {
        return Err("Choosing a folder needs the RLLM window".into());
    }
    let title = wide(title);
    let mut display = [0u16; 260];
    let mut info = BrowseInfo {
        owner: frame,
        root: std::ptr::null_mut(),
        display: display.as_mut_ptr(),
        title: title.as_ptr(),
        flags: 0x0001,
        callback: 0,
        param: 0,
        image: 0,
    };
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn SHBrowseForFolderW(info: *mut BrowseInfo) -> *mut std::ffi::c_void;
        fn SHGetPathFromIDListW(pidl: *mut std::ffi::c_void, path: *mut u16) -> i32;
    }
    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CoTaskMemFree(block: *mut std::ffi::c_void);
    }
    let pidl = unsafe { SHBrowseForFolderW(&mut info) };
    if pidl.is_null() {
        return Ok(None);
    }
    let mut path = [0u16; 260];
    let ok = unsafe { SHGetPathFromIDListW(pidl, path.as_mut_ptr()) };
    unsafe { CoTaskMemFree(pidl) };
    if ok == 0 {
        return Err("The selected folder could not be read".into());
    }
    let length = path.iter().position(|unit| *unit == 0).unwrap_or(path.len());
    let chosen = String::from_utf16_lossy(&path[..length]);
    if !super::host_fs::windows_folder_path(&chosen) {
        return Err("Choose a folder".into());
    }
    Ok(Some(chosen))
}

/// Shows the system "Open" dialog over the window. `Ok(None)` when it is closed
/// without a choice. Safe to call from the worker that runs the core's effects.
pub fn choose(title: &str, files: Files) -> Result<Option<String>> {
    let filter = match files {
        Files::Picture => "Images (PNG, JPEG, WebP, BMP)\0*.png;*.jpg;*.jpeg;*.webp;*.bmp\0All files\0*.*\0\0",
        Files::Backup => "RLLM backup (JSON)\0*.json\0All files\0*.*\0\0",
        Files::Attachment => "All files\0*.*\0Images (PNG, JPEG)\0*.png;*.jpg;*.jpeg\0\0",
    };
    file_dialog(title, filter, "", false)
}

/// Shows the system "Save as" dialog with a suggested name. `Ok(None)` when it
/// is closed without a choice. Replacing an existing file is confirmed by the
/// dialog itself.
pub fn save(title: &str, name: &str) -> Result<Option<String>> {
    let ending = name.rsplit_once('.').map(|(_, ending)| ending.to_lowercase()).unwrap_or_default();
    let filter = match ending.as_str() {
        "json" => "JSON document\0*.json\0All files\0*.*\0\0".to_string(),
        "zip" => "Zip archive\0*.zip\0All files\0*.*\0\0".to_string(),
        "" => "All files\0*.*\0\0".to_string(),
        other => format!("{} file\0*.{other}\0All files\0*.*\0\0", other.to_uppercase()),
    };
    file_dialog(title, &filter, name, true)
}

fn file_dialog(title: &str, filter: &str, name: &str, saving: bool) -> Result<Option<String>> {
    let frame = FRAME.load(Ordering::Relaxed);
    if frame == 0 {
        return Err("Choosing a file needs the RLLM window".into());
    }
    let filter: Vec<u16> = filter.encode_utf16().collect();
    let title = wide(title);
    let mut file = vec![0u16; 4096];
    for (slot, unit) in file.iter_mut().zip(name.encode_utf16().filter(|unit| !matches!(*unit, 0..=31 | 34 | 42 | 47 | 58 | 60 | 62 | 63 | 92 | 124)).take(240)) {
        *slot = unit;
    }
    let ending = wide(name.rsplit_once('.').map(|(_, ending)| ending).unwrap_or(""));
    // Explorer style, no read-only box, and the working directory is left
    // alone. Opening needs an existing file; saving asks before replacing one.
    let common = 0x0008_0000 | 0x0000_0800 | 0x0000_0004 | 0x0000_0008;
    let mut request = OpenFile {
        size: std::mem::size_of::<OpenFile>() as u32,
        owner: frame,
        instance: 0,
        filter: filter.as_ptr(),
        custom_filter: std::ptr::null_mut(),
        custom_filter_length: 0,
        filter_index: 1,
        file: file.as_mut_ptr(),
        file_length: file.len() as u32,
        file_title: std::ptr::null_mut(),
        file_title_length: 0,
        initial_directory: std::ptr::null(),
        title: title.as_ptr(),
        flags: common | if saving { 0x0000_0002 } else { 0x0000_1000 },
        file_offset: 0,
        file_extension: 0,
        default_extension: if saving && ending.len() > 1 { ending.as_ptr() } else { std::ptr::null() },
        custom_data: 0,
        hook: 0,
        template_name: std::ptr::null(),
        reserved_pointer: std::ptr::null_mut(),
        reserved: 0,
        flags_extended: 0,
    };
    let chosen = unsafe { if saving { GetSaveFileNameW(&mut request) } else { GetOpenFileNameW(&mut request) } };
    if chosen != 0 {
        let length = file.iter().position(|unit| *unit == 0).unwrap_or(file.len());
        return Ok(Some(String::from_utf16_lossy(&file[..length])));
    }
    match unsafe { CommDlgExtendedError() } {
        0 => Ok(None),
        code => Err(format!("The file dialog could not be shown (code {code:#06x})")),
    }
}

struct VerifyChoice {
    key: String,
    expanded: bool,
}

struct App {
    state: Json,
    ui: Json,
    vault: Vault,
    root: String,
    frame: isize,
    draft: isize,
    fields: Vec<(String, isize, bool)>,
    scroll: i32,
    stick: bool,
    modal_scroll: i32,
    page_at: BTreeMap<String, usize>,
    busy: bool,
    busy_nav: BusyNav,
    tick: u32,
    note: String,
    menu: bool,
    /// One Esc or Back that arrived while a core action was busy and required an effect. Applied once when that action settles.
    pending_back: String,
    /// Last text accepted for each dialog edit. An unfocused control that has moved off this value still holds a user edit.
    field_sync: BTreeMap<String, String>,
    synced_draft: String,
    inflight_send_draft: String,
    draft_lines: i32,
    dpi: u32,
    width: i32,
    height: i32,
    scene: Scene,
    pointer: (i32, i32),
    hover: Option<usize>,
    thumb_drag: Option<(i32,i32)>,
    pressed: Option<usize>,
    /// Where the button went down, so a press survives the page being laid out
    /// again underneath it (a reply streaming in while Cancel is clicked).
    press_at: Option<(i32, i32)>,
    press_action: Option<String>,
    tracking: bool,
    fonts: [isize; FONTS],
    lines: [i32; FONTS],
    font_key: String,
    marks: BTreeMap<i32, isize>,
    memo: BTreeMap<(u64, usize, i32), i32>,
    canvas: isize,
    bitmap: isize,
    bits: *mut u32,
    size: (i32, i32),
    backdrop: Vec<u32>,
    backdrop_key: String,
    walls: BTreeMap<String, Vec<Picture>>,
    brush: isize,
    look_key: String,
    /// Choices for verification sections. A refresh replaces the surface from
    /// the core, which stores expanded as false, so the open section is kept
    /// here for as long as that conversation stays open.
    verify: BTreeMap<String, BTreeMap<usize, VerifyChoice>>,
}

// The window lives on the thread that created it; the lock only guards against
// a handler being entered again while another one is still running.
unsafe impl Send for App {}

struct Finished {
    result: std::result::Result<(Json, Json, Vault), String>,
}

static APP: Mutex<Option<App>> = Mutex::new(None);
static FINISHED: Mutex<Option<Finished>> = Mutex::new(None);
static SHOWN: Mutex<Option<Json>> = Mutex::new(None);
static WORKER_ACTIVE: AtomicBool = AtomicBool::new(false);
static HINTS: Mutex<BTreeMap<isize, String>> = Mutex::new(BTreeMap::new());
static FRAME: AtomicIsize = AtomicIsize::new(0);
static EDIT_PROC: AtomicIsize = AtomicIsize::new(0);
static FIELD_BRUSH: AtomicIsize = AtomicIsize::new(0);
static HINT_FONT: AtomicIsize = AtomicIsize::new(0);
static INK: AtomicU32 = AtomicU32::new(0x00FF_FAF7);
static FIELD: AtomicU32 = AtomicU32::new(0x0024_1710);
static MUTED: AtomicU32 = AtomicU32::new(0x00C5_BCA2);

fn wide(value: &str) -> Vec<u16> {
    std::ffi::OsStr::new(value).encode_wide().chain(std::iter::once(0)).collect()
}

fn px(dp: i32, dpi: u32) -> i32 {
    dp * dpi as i32 / 96
}

/// 0xAARRGGBB to the colour order the text calls take.
fn gdi(color: u32) -> u32 {
    ((color >> 16) & 255) | (color & 0xFF00) | ((color & 255) << 16)
}

fn with_app<R>(work: impl FnOnce(&mut App) -> R) -> Option<R> {
    let mut slot = APP.try_lock().ok()?;
    slot.as_mut().map(work)
}

fn glyphs() -> &'static BTreeMap<&'static str, Glyph> {
    static SET: OnceLock<BTreeMap<&'static str, Glyph>> = OnceLock::new();
    SET.get_or_init(|| {
        let mut set = BTreeMap::new();
        for (name, document) in [
            ("actions", include_str!("../res/drawable/actions.xml")),
            ("addition", include_str!("../res/drawable/addition.xml")),
            ("arrow_left", include_str!("../res/drawable/arrow_left.xml")),
            ("arrow_right", include_str!("../res/drawable/arrow_right.xml")),
            ("arrow_up", include_str!("../res/drawable/arrow_up.xml")),
            ("cancellation", include_str!("../res/drawable/cancellation.xml")),
            ("confirmation", include_str!("../res/drawable/confirmation.xml")),
            ("conversation", include_str!("../res/drawable/conversation.xml")),
            ("directory", include_str!("../res/drawable/directory.xml")),
            ("remote", arrange::REMOTE_ICON),
            ("history", include_str!("../res/drawable/history.xml")),
            ("icon", include_str!("../res/drawable/icon.xml")),
            ("message", include_str!("../res/drawable/message.xml")),
            ("paper_plane", include_str!("../res/drawable/paper_plane.xml")),
            ("settings", include_str!("../res/drawable/settings.xml")),
            ("transfer", include_str!("../res/drawable/transfer.xml")),
        ] {
            set.insert(name, raster::glyph(document));
        }
        set
    })
}

struct Gauge<'a> {
    dc: isize,
    fonts: [isize; FONTS],
    lines: [i32; FONTS],
    memo: &'a mut BTreeMap<(u64, usize, i32), i32>,
}

fn digest(value: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

impl Ruler for Gauge<'_> {
    fn height(&mut self, font: usize, value: &str, width: i32) -> i32 {
        if value.is_empty() {
            return self.lines[font];
        }
        let key = (digest(value), font, width);
        if let Some(known) = self.memo.get(&key) {
            return *known;
        }
        let letters: Vec<u16> = value.encode_utf16().collect();
        let mut rect = Rect { left: 0, top: 0, right: width.max(1), bottom: 0 };
        unsafe {
            let old = SelectObject(self.dc, self.fonts[font]);
            DrawTextW(self.dc, letters.as_ptr(), letters.len() as i32, &mut rect, 0x400 | 0x10 | 0x800 | 0x2000);
            SelectObject(self.dc, old);
        }
        let tall = rect.bottom.max(self.lines[font]);
        if self.memo.len() > 8192 {
            self.memo.clear();
        }
        self.memo.insert(key, tall);
        tall
    }

    fn width(&mut self, font: usize, value: &str) -> i32 {
        if value.is_empty() {
            return 0;
        }
        let key = (digest(value), font, -1);
        if let Some(known) = self.memo.get(&key) {
            return *known;
        }
        let letters: Vec<u16> = value.encode_utf16().collect();
        // Measured the way it is drawn, so characters the face borrows from
        // another font (arrows, symbols) are counted at their real width.
        let mut rect = Rect { left: 0, top: 0, right: 0, bottom: 0 };
        unsafe {
            let old = SelectObject(self.dc, self.fonts[font]);
            DrawTextW(self.dc, letters.as_ptr(), letters.len() as i32, &mut rect, 0x400 | 0x20 | 0x800);
            SelectObject(self.dc, old);
        }
        let wide = rect.right + 2;
        self.memo.insert(key, wide);
        wide
    }

    fn line(&self, font: usize) -> i32 {
        self.lines[font]
    }
}

fn window_text(hwnd: isize) -> String {
    let len = unsafe { GetWindowTextLengthW(hwnd) };
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; len as usize + 1];
    let read = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if read <= 0 { String::new() } else { String::from_utf16_lossy(&buf[..read as usize]).replace("\r\n", "\n") }
}

fn set_text(hwnd: isize, value: &str) {
    let text = wide(&value.replace("\r\n", "\n").replace('\n', "\r\n"));
    unsafe { SetWindowTextW(hwnd, text.as_ptr()); }
}

fn edit_selection(hwnd: isize) -> (usize, isize) {
    let mut start = 0u32;
    let mut end = 0u32;
    unsafe {
        SendMessageW(hwnd, EM_GETSEL, &mut start as *mut u32 as usize, &mut end as *mut u32 as isize);
    }
    (start as usize, end as isize)
}

/// Write model text into an edit the user is not using.
/// A focused control keeps its live text, caret, and IME composition across a refresh.
fn replace_edit(hwnd: isize, value: &str) {
    if hwnd == 0 {
        return;
    }
    let live = window_text(hwnd);
    if live == value {
        return;
    }
    let focused = unsafe { GetFocus() } == hwnd;
    // The user owns a focused control until it gives up focus. A refresh must not
    // replace the text or move the caret, including when the model is empty or
    // the edit is in the middle of the value.
    if focused {
        return;
    }
    let (start, end) = edit_selection(hwnd);
    set_text(hwnd, value);
    unsafe { SendMessageW(hwnd, EM_SETSEL, start, end); }
}

fn invalidate(hwnd: isize) {
    unsafe { InvalidateRect(hwnd, std::ptr::null(), 0); }
}

fn invalidate_area(hwnd: isize, [x, y, width, height]: [i32; 4]) {
    let rect = Rect { left: x, top: y, right: x + width, bottom: y + height };
    unsafe { InvalidateRect(hwnd, &rect, 0); }
}

fn invalidate_hit(app: &App, index: Option<usize>) {
    if let Some(hit) = index.and_then(|index| app.scene.hits.get(index)) {
        invalidate_area(app.frame, hit.area);
    }
}

fn put(target: &mut Json, key: &str, value: Json) {
    if let super::Obj(fields) = target {
        fields.insert(key.into(), value);
    }
}

fn device() -> Json {
    #[repr(C)]
    struct Memory { length: u32, load: u32, total: u64, avail: u64, page: u64, page_avail: u64, virt: u64, virt_avail: u64, ext: u64 }
    #[link(name = "kernel32")]
    unsafe extern "system" { fn GlobalMemoryStatusEx(memory: *mut Memory) -> i32; }
    let mut memory = Memory { length: std::mem::size_of::<Memory>() as u32, load: 0, total: 0, avail: 0, page: 0, page_avail: 0, virt: 0, virt_avail: 0, ext: 0 };
    unsafe { GlobalMemoryStatusEx(&mut memory); }
    let cores = std::thread::available_parallelism().map(|value| value.get()).unwrap_or(4);
    obj(vec![
        ("memory_bytes", Num(memory.total.to_string())),
        ("heap_bytes", Num(memory.total.to_string())),
        ("cores", Num(cores.to_string())),
        ("abi", s(if cfg!(target_arch = "aarch64") { "aarch64" } else { "x86_64" })),
        ("application_id", s("RLLM")),
        ("microphone_granted", Bool(false)),
    ])
}

fn offset_minutes() -> i32 {
    #[repr(C)]
    struct Zone { bias: i32, standard_name: [u16; 32], standard_date: [u16; 8], standard_bias: i32, daylight_name: [u16; 32], daylight_date: [u16; 8], daylight_bias: i32 }
    #[link(name = "kernel32")]
    unsafe extern "system" { fn GetTimeZoneInformation(zone: *mut Zone) -> u32; }
    let mut zone = Zone { bias: 0, standard_name: [0; 32], standard_date: [0; 8], standard_bias: 0, daylight_name: [0; 32], daylight_date: [0; 8], daylight_bias: 0 };
    let kind = unsafe { GetTimeZoneInformation(&mut zone) };
    -(zone.bias + if kind == 2 { zone.daylight_bias } else { 0 })
}

/// What the Android layer sends with every action: the draft and each field.
fn inputs_from(app: &App, action: &str) -> Json {
    let mut inputs = obj(vec![("draft", s(&window_text(app.draft)))]);
    for field in rows(get(&app.ui, "modal"), "fields") {
        let key = text(&field, "key");
        match text(&field, "kind").as_str() {
            "readonly" => {}
            "check" => put(&mut inputs, &key, Bool(text(&field, "value") == "true")),
            "choice" => put(&mut inputs, &key, s(&text(&field, "value"))),
            _ => {
                let typed = app.fields.iter().find(|(name, _, _)| name == &key).map(|(_, hwnd, _)| window_text(*hwnd));
                put(&mut inputs, &key, s(&typed.unwrap_or_else(|| text(&field, "value"))));
            }
        }
    }
    if matches!(action, "send" | "retry" | "regenerate") {
        put(&mut inputs, "offset_minutes", Num(offset_minutes().to_string()));
    }
    put(&mut inputs, "device", device());
    inputs
}

fn alter_field(ui: &mut Json, key: &str, change: impl Fn(&str) -> String) {
    let mut modal = get(ui, "modal").clone();
    let mut fields = rows(&modal, "fields");
    for field in &mut fields {
        if text(field, "key") == key {
            let next = change(&text(field, "value"));
            put(field, "value", s(&next));
        }
    }
    put(&mut modal, "fields", super::Arr(fields));
    put(ui, "modal", modal);
}

fn copy(frame: isize, value: &str) -> bool {
    let letters = wide(value);
    unsafe {
        if OpenClipboard(frame) == 0 {
            return false;
        }
        EmptyClipboard();
        let handle = GlobalAlloc(2, letters.len() * 2);
        let mut done = false;
        if handle != 0 {
            let target = GlobalLock(handle);
            if !target.is_null() {
                std::ptr::copy_nonoverlapping(letters.as_ptr() as *const u8, target, letters.len() * 2);
                GlobalUnlock(handle);
                done = SetClipboardData(13, handle) != 0;
            }
        }
        CloseClipboard();
        done
    }
}

fn toast(app: &mut App, message: &str) {
    app.note = message.to_string();
    // Long enough to read: a short note three seconds, a sentence up to eight.
    let shown = (2400 + message.chars().count() as u32 * 45).clamp(3200, 8000);
    unsafe { SetTimer(app.frame, 2, shown, 0); }
}

fn hit_at(app: &App, x: i32, y: i32) -> Option<usize> {
    app.scene.hits.iter().enumerate().rev().find_map(|(index, hit)| {
        let inside = x >= hit.area[0] && y >= hit.area[1] && x < hit.area[0] + hit.area[2] && y < hit.area[1] + hit.area[3];
        let shown = hit.clip.map_or(true, |clip| x >= clip[0] && y >= clip[1] && x < clip[2] && y < clip[3]);
        (inside && shown).then_some(index)
    })
}

fn face(ui: &Json) -> String {
    let font = text(get(ui, "appearance"), "font");
    if font.contains("round") {
        "Candara".into()
    } else if font.contains("serif") && !font.contains("sans") {
        "Georgia".into()
    } else {
        "Segoe UI".into()
    }
}

fn scale(ui: &Json) -> i32 {
    match super::number(get(ui, "appearance"), "scale") {
        0 => 100,
        value => value.clamp(100, 200) as i32,
    }
}

/// Fonts, colours and the title bar follow the appearance the core reports.
fn tune(app: &mut App) {
    let pal = Pal::of(&app.ui);
    INK.store(gdi(pal.ink), Ordering::Relaxed);
    FIELD.store(gdi(pal.field), Ordering::Relaxed);
    MUTED.store(gdi(pal.dim), Ordering::Relaxed);
    let look = format!("{:08x}{:08x}{:08x}", pal.field, pal.surface, pal.ink);
    if look != app.look_key {
        app.look_key = look;
        let fresh = unsafe { CreateSolidBrush(gdi(pal.field)) };
        let old = FIELD_BRUSH.swap(fresh, Ordering::Relaxed);
        if old != 0 {
            unsafe { DeleteObject(old); }
        }
        app.brush = fresh;
        let (dark, caption, letters) = (pal.dark as u32, gdi(pal.surface), gdi(pal.ink));
        unsafe {
            DwmSetWindowAttribute(app.frame, 20, &dark, 4);
            DwmSetWindowAttribute(app.frame, 35, &caption, 4);
            DwmSetWindowAttribute(app.frame, 36, &letters, 4);
            DwmSetWindowAttribute(app.frame, 34, &caption, 4);
        }
    }
    let key = format!("{}|{}|{}", app.dpi, scale(&app.ui), face(&app.ui));
    if key == app.font_key {
        return;
    }
    app.font_key = key;
    let name = wide(&face(&app.ui));
    let zoom = scale(&app.ui);
    for (index, (size, weight)) in FACES.iter().enumerate() {
        if app.fonts[index] != 0 {
            unsafe { DeleteObject(app.fonts[index]); }
        }
        let tall = px(*size, app.dpi) * zoom / 100;
        app.fonts[index] = unsafe { CreateFontW(-tall, 0, 0, 0, *weight, 0, 0, 0, 1, 0, 0, 5, 0, name.as_ptr()) };
        let mut metrics = [0i32; 16];
        unsafe {
            let old = SelectObject(app.canvas, app.fonts[index]);
            GetTextMetricsW(app.canvas, &mut metrics);
            SelectObject(app.canvas, old);
        }
        app.lines[index] = metrics[0].max(tall);
    }
    for (_, font) in std::mem::take(&mut app.marks) {
        unsafe { DeleteObject(font); }
    }
    app.memo.clear();
    HINT_FONT.store(app.fonts[BODY], Ordering::Relaxed);
    unsafe {
        SendMessageW(app.draft, WM_SETFONT, app.fonts[BODY] as usize, 1);
        for (_, hwnd, _) in &app.fields {
            SendMessageW(*hwnd, WM_SETFONT, app.fonts[BODY] as usize, 1);
        }
    }
}

unsafe extern "system" fn edit_proc(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize {
    let result = unsafe { CallWindowProcW(EDIT_PROC.load(Ordering::Relaxed), hwnd, msg, wparam, lparam) };
    if msg == WM_KILLFOCUS {
        with_app(|app| commit_field_text(app, hwnd));
    }
    if msg == WM_PAINT && unsafe { GetWindowTextLengthW(hwnd) } == 0 {
        let hint = HINTS.try_lock().ok().and_then(|hints| hints.get(&hwnd).cloned()).unwrap_or_default();
        if !hint.is_empty() {
            let letters: Vec<u16> = hint.encode_utf16().collect();
            let mut area = Rect { left: 0, top: 0, right: 0, bottom: 0 };
            unsafe {
                GetClientRect(hwnd, &mut area);
                area.left += 1;
                let dc = GetDC(hwnd);
                let old = SelectObject(dc, HINT_FONT.load(Ordering::Relaxed));
                SetBkMode(dc, 1);
                SetTextColor(dc, MUTED.load(Ordering::Relaxed));
                DrawTextW(dc, letters.as_ptr(), letters.len() as i32, &mut area, 0x20 | 0x800 | 0x8000);
                SelectObject(dc, old);
                ReleaseDC(hwnd, dc);
            }
        }
    }
    result
}

fn make_edit(app: &App, multiline: bool, secret: bool, hint: &str) -> isize {
    let class = wide("EDIT");
    let empty = wide("");
    let style = WS_CHILD | if multiline { ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN } else { ES_AUTOHSCROLL } | if secret { ES_PASSWORD } else { 0 };
    let hwnd = unsafe { CreateWindowExW(0, class.as_ptr(), empty.as_ptr(), style, 0, 0, 10, 10, app.frame, 0, GetModuleHandleW(std::ptr::null()), std::ptr::null_mut()) };
    if hwnd == 0 {
        return 0;
    }
    unsafe {
        SendMessageW(hwnd, WM_SETFONT, app.fonts[BODY] as usize, 1);
        SendMessageW(hwnd, EM_SETLIMITTEXT, 4_000_000, 0);
        let original = SetWindowLongPtrW(hwnd, -4, edit_proc as *const () as usize as isize);
        EDIT_PROC.store(original, Ordering::Relaxed);
    }
    if !hint.is_empty() {
        if let Ok(mut hints) = HINTS.lock() {
            hints.insert(hwnd, hint.to_string());
        }
    }
    hwnd
}

fn drop_fields(app: &mut App) {
    for (_, hwnd, _) in app.fields.drain(..) {
        if let Ok(mut hints) = HINTS.lock() {
            hints.remove(&hwnd);
        }
        unsafe { DestroyWindow(hwnd); }
    }
}

/// Copy a dialog field into the model when it gives up focus. The next layout
/// then reads the typed text instead of the value from before the edit.
fn commit_field_text(app: &mut App, hwnd: isize) {
    if hwnd == 0 || hwnd == app.draft {
        return;
    }
    let Some(key) = app.fields.iter().find(|(_, handle, _)| *handle == hwnd).map(|(key, _, _)| key.clone()) else {
        return;
    };
    let live = window_text(hwnd);
    alter_field(&mut app.ui, &key, |_| live.clone());
    app.field_sync.insert(key, live);
}

fn verification_key(message: &Json) -> String {
    let section = get(message, "verification_section");
    if !matches!(section, super::Obj(_)) {
        return String::new();
    }
    let body = text(section, "body");
    let head: String = body.chars().take(48).collect();
    format!("{}|{}|{}|{head}", text(message, "role"), text(section, "title"), body.chars().count())
}

fn apply_verification(ui: &mut Json, choices: &BTreeMap<String, BTreeMap<usize, VerifyChoice>>) {
    let id = text(ui, "conversation_id");
    let Some(chosen) = choices.get(&id) else { return };
    let mut messages = rows(ui, "messages");
    let mut changed = false;
    for (index, message) in messages.iter_mut().enumerate() {
        let Some(choice) = chosen.get(&index) else { continue };
        if choice.key.is_empty() || verification_key(message) != choice.key {
            continue;
        }
        let section = get(message, "verification_section");
        if !matches!(section, super::Obj(_)) || super::boolean(section, "expanded") == choice.expanded {
            continue;
        }
        let mut section = section.clone();
        put(&mut section, "expanded", Bool(choice.expanded));
        put(message, "verification_section", section);
        changed = true;
    }
    if changed {
        put(ui, "messages", super::Arr(messages));
    }
}

fn toggle_verification(ui: &Json, choices: &mut BTreeMap<String, BTreeMap<usize, VerifyChoice>>, index: usize) {
    let id = text(ui, "conversation_id");
    let messages = rows(ui, "messages");
    let Some(message) = messages.get(index) else { return };
    let key = verification_key(message);
    if key.is_empty() {
        return;
    }
    let current = choices.get(&id).and_then(|map| map.get(&index)).filter(|choice| choice.key == key).map(|choice| choice.expanded).unwrap_or_else(|| super::boolean(get(message, "verification_section"), "expanded"));
    choices.entry(id).or_default().insert(index, VerifyChoice { key, expanded: !current });
}

fn scene_has(scene: &Scene, needle: &str) -> bool {
    !needle.is_empty() && scene.items.iter().any(|item| matches!(item, Item::Text { value, .. } if value.contains(needle)))
}

fn scene_hits(scene: &Scene) -> Vec<String> {
    scene.hits.iter().filter(|hit| hit.action.starts_with("verify_toggle:")).map(|hit| hit.action.clone()).collect()
}

fn lay_scene(dc: isize, fonts: &[isize; FONTS], lines: &[i32; FONTS], ui: &Json, memo: &mut BTreeMap<(u64, usize, i32), i32>) -> Scene {
    let mut gauge = Gauge { dc, fonts: *fonts, lines: *lines, memo };
    let view = View {
        ui,
        profile_form: false,
        width: 1400,
        height: 4000,
        dpi: 96,
        scroll: 0,
        stick: false,
        modal_scroll: 0,
        page_at: 0,
        draft_lines: 1,
        working: false,
        menu: false,
        note: "",
    };
    compose(&view, &mut gauge)
}

/// Run the same composer the window paints with, on a memory surface. Collapsed,
/// then expanded, then again after the surface is replaced the way a refresh does.
fn scene_report(ui: &Json) -> String {
    let dc = unsafe { CreateCompatibleDC(0) };
    if dc == 0 {
        return "scene: no drawing surface\n".into();
    }
    let zoom = match super::number(get(ui, "appearance"), "scale") {
        0 => 100,
        value => value.clamp(100, 200) as i32,
    };
    let face = wide(&face(ui));
    let mut fonts = [0isize; FONTS];
    let mut lines = [16i32; FONTS];
    for (index, (size, weight)) in FACES.iter().enumerate() {
        let tall = px(*size, 96) * zoom / 100;
        fonts[index] = unsafe { CreateFontW(-tall, 0, 0, 0, *weight, 0, 0, 0, 1, 0, 0, 5, 0, face.as_ptr()) };
        let mut metrics = [0i32; 16];
        unsafe {
            let old = SelectObject(dc, fonts[index]);
            GetTextMetricsW(dc, &mut metrics);
            SelectObject(dc, old);
        }
        lines[index] = metrics[0].max(tall);
    }
    let mut memo = BTreeMap::new();
    let messages = rows(ui, "messages");
    let index = messages.iter().position(|message| !verification_key(message).is_empty());
    let body = index.and_then(|index| messages.get(index)).map(|message| text(get(message, "verification_section"), "body")).unwrap_or_default();
    let sections = messages.iter().filter(|message| !verification_key(message).is_empty()).count();
    let mut choices = BTreeMap::new();
    let collapsed = lay_scene(dc, &fonts, &lines, ui, &mut memo);
    let mut opened = ui.clone();
    if let Some(index) = index {
        toggle_verification(ui, &mut choices, index);
        apply_verification(&mut opened, &choices);
    }
    let expanded = lay_scene(dc, &fonts, &lines, &opened, &mut memo);
    let mut refreshed = ui.clone();
    apply_verification(&mut refreshed, &choices);
    let refresh = lay_scene(dc, &fonts, &lines, &refreshed, &mut memo);
    for font in fonts {
        if font != 0 {
            unsafe { DeleteObject(font); }
        }
    }
    unsafe { DeleteDC(dc); }
    let line = |name: &str, scene: &Scene| {
        format!(
            "{name} hits {} plus {} minus {} body {}\n",
            scene_hits(scene).join(","),
            scene_has(scene, "+ Verification"),
            scene_has(scene, "- Verification"),
            scene_has(scene, &body)
        )
    };
    format!(
        "sections {sections}\n{}{}{}",
        line("collapsed", &collapsed),
        line("expanded", &expanded),
        line("refresh", &refresh)
    )
}

/// Arrange the scene for the current size and move the text boxes onto it.
fn place(app: &mut App) {
    apply_verification(&mut app.ui, &app.verify);
    let mut memo = std::mem::take(&mut app.memo);
    let page = text(&app.ui, "page");
    // Remember the offset before compose. An unmeasured pass reports no content
    // and a scroll of zero; that must not throw away the page the user is reading
    // or the dialog offset they scrolled to.
    let kept_page = app.scroll;
    let kept_modal = app.modal_scroll;
    let mut laid = Scene::default();
    for _ in 0..2 {
        let mut gauge = Gauge { dc: app.canvas, fonts: app.fonts, lines: app.lines, memo: &mut memo };
        let view = View {
            ui: &app.ui,
            profile_form: text(&app.state, "dialog") == "profile",
            width: app.width,
            height: app.height,
            dpi: app.dpi,
            scroll: app.scroll,
            stick: app.stick,
            modal_scroll: app.modal_scroll,
            page_at: app.page_at.get(&page).copied().unwrap_or(0),
            draft_lines: app.draft_lines,
            working: app.busy && app.tick >= 4,
            menu: app.menu,
            note: &app.note,
        };
        laid = compose(&view, &mut gauge);
        // A pass that has not measured the page yet reports no content and a
        // scroll of zero. Keep the offset the user was reading; the next pass
        // clamps it once the content has a height.
        let next = if laid.content <= 0 && kept_page > 0 { kept_page } else { laid.scroll };
        let settled = next == app.scroll;
        app.scroll = next;
        if settled {
            break;
        }
    }
    app.memo = memo;
    if laid.modal_span > 0 {
        app.modal_scroll = kept_modal.clamp(0, laid.modal_span);
    } else if kept_modal > 0 {
        app.modal_scroll = kept_modal;
    }
    unsafe {
        match laid.draft {
            Some(area) => {
                MoveWindow(app.draft, area[0], area[1], area[2], area[3], 1);
                ShowWindow(app.draft, 8);
            }
            None => {
                ShowWindow(app.draft, 0);
            }
        }
    }
    for field in &laid.fields {
        let known = app.fields.iter().find(|(key, _, _)| key == &field.key).map(|(_, hwnd, _)| *hwnd);
        let hwnd = match known {
            Some(hwnd) => {
                let live = window_text(hwnd);
                let focused = unsafe { GetFocus() } == hwnd;
                let prior = app.field_sync.get(&field.key).cloned().unwrap_or_else(|| field.value.clone());
                // Tabbing away leaves the edit unfocused. A scroll then lays the
                // dialog out again. The model is still the old value unless the
                // edit was committed, so keep the typed text and store it.
                if !focused && live != field.value && live != prior {
                    let key = field.key.clone();
                    alter_field(&mut app.ui, &key, |_| live.clone());
                    app.field_sync.insert(key, live);
                } else {
                    replace_edit(hwnd, &field.value);
                    if window_text(hwnd) == field.value {
                        app.field_sync.insert(field.key.clone(), field.value.clone());
                    }
                }
                hwnd
            }
            None => {
                let hwnd = make_edit(app, field.multiline, field.secret, &field.hint);
                if hwnd == 0 {
                    continue;
                }
                set_text(hwnd, &field.value);
                app.field_sync.insert(field.key.clone(), field.value.clone());
                app.fields.push((field.key.clone(), hwnd, field.multiline));
                hwnd
            }
        };
        unsafe {
            MoveWindow(hwnd, field.area[0], field.area[1], field.area[2], field.area[3], 1);
            ShowWindow(hwnd, 8);
        }
    }
    for (key, hwnd, _) in &app.fields {
        if !laid.fields.iter().any(|field| &field.key == key) {
            unsafe { ShowWindow(*hwnd, 0); }
        }
    }
    app.scene = laid;
    app.hover = hit_at(app, app.pointer.0, app.pointer.1);
    app.pressed = app.press_at.and_then(|at| hit_at(app, at.0, at.1));
    if app.pointer.0 >= 0 {
        // The page changed under a resting pointer: show the right cursor now
        // rather than at the next mouse move.
        let hand = app.hover.and_then(|index| app.scene.hits.get(index)).map(|hit| !hit.action.is_empty()).unwrap_or(false);
        unsafe { SetCursor(LoadCursorW(0, if hand { 32649 } else { 32512 } as *const u16)); }
    }
}

fn surface(app: &mut App, width: i32, height: i32) {
    if app.size == (width, height) && app.bitmap != 0 {
        return;
    }
    let info = BitmapInfo { size: 40, width, height: -height, planes: 1, bits: 32, compression: 0, image: 0, across: 0, down: 0, used: 0, important: 0, colors: [0] };
    let mut bits: *mut u32 = std::ptr::null_mut();
    let bitmap = unsafe { CreateDIBSection(app.canvas, &info, 0, &mut bits, 0, 0) };
    if bitmap == 0 || bits.is_null() {
        return;
    }
    unsafe {
        SelectObject(app.canvas, bitmap);
        if app.bitmap != 0 {
            DeleteObject(app.bitmap);
        }
    }
    app.bitmap = bitmap;
    app.bits = bits;
    app.size = (width, height);
}

/// The wallpaper, cropped to the window, under the veil: the Android scene.
fn backdrop(app: &mut App, pal: &Pal) {
    let (width, height) = (app.size.0 as usize, app.size.1 as usize);
    let look = get(&app.ui, "appearance");
    let mode = match text(look, "background") {
        value if value.is_empty() => "waves".to_string(),
        value => value,
    };
    let chosen = text(look, "wallpaper");
    let key = format!("{width}x{height}|{mode}|{chosen}|{:08x}|{:08x}|{}", pal.surface, pal.veil, pal.dark);
    if key == app.backdrop_key && app.backdrop.len() == width * height {
        return;
    }
    app.backdrop_key = key;
    app.backdrop.clear();
    app.backdrop.resize(width * height, pal.surface & 0x00FF_FFFF);
    if mode == "solid" {
        return;
    }
    let name = if mode == "image" && !chosen.is_empty() { chosen.clone() } else if pal.dark { "dark".to_string() } else { "light".to_string() };
    if !app.walls.contains_key(&name) {
        let loaded = if name == "dark" || name == "light" { picture::bundled(pal.dark) } else { picture::from_file(chosen.trim_start_matches("file:///")) };
        let levels = match loaded {
            Ok(full) => {
                let mut levels = vec![full];
                while levels.last().map(|level| level.width > 640 && level.height > 360).unwrap_or(false) {
                    let next = levels[levels.len() - 1].half();
                    levels.push(next);
                }
                levels
            }
            Err(error) => {
                toast(app, &format!("The wallpaper could not be shown: {error}"));
                Vec::new()
            }
        };
        app.walls.insert(name.clone(), levels);
    }
    let Some(levels) = app.walls.get(&name) else { return };
    let Some(level) = levels.iter().rev().find(|level| level.width >= width && level.height >= height).or(levels.first()) else { return };
    level.cover(&mut app.backdrop, width, height);
    let veil = pal.veil;
    for pixel in &mut app.backdrop {
        *pixel = over(*pixel, veil, veil >> 24);
    }
}

fn mark_font(app: &mut App, size: i32) -> isize {
    if let Some(font) = app.marks.get(&size) {
        return *font;
    }
    let name = wide(&face(&app.ui));
    let font = unsafe { CreateFontW(-size, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, name.as_ptr()) };
    app.marks.insert(size, font);
    font
}

/// Corner radius of a submenu pill: half the painted control height.
fn submenu_pill_radius(height: i32) -> i32 {
    (height.max(2) / 2).max(1)
}

fn inset_pill(area: [i32; 4], inset: i32) -> [i32; 4] {
    let inset = inset.min(area[2] / 6).min(area[3] / 6).max(0);
    [area[0] + inset, area[1] + inset, (area[2] - inset * 2).max(1), (area[3] - inset * 2).max(1)]
}

fn paint(app: &mut App, full: bool) {
    let mut info = PaintInfo { hdc: 0, erase: 0, area: Rect { left: 0, top: 0, right: 0, bottom: 0 }, restore: 0, update: 0, reserved: [0; 32] };
    let hdc = unsafe { BeginPaint(app.frame, &mut info) };
    let (width, height) = (app.width.max(1), app.height.max(1));
    surface(app, width, height);
    if app.bits.is_null() || app.size != (width, height) {
        unsafe { EndPaint(app.frame, &info); }
        return;
    }
    let damage = if full {
        [0, 0, width, height]
    } else {
        [info.area.left.max(0), info.area.top.max(0), info.area.right.min(width), info.area.bottom.min(height)]
    };
    let [left, top, right, bottom] = damage;
    if left >= right || top >= bottom {
        unsafe { EndPaint(app.frame, &info); }
        return;
    }
    let pal = Pal::of(&app.ui);
    backdrop(app, &pal);
    let pixels = unsafe { std::slice::from_raw_parts_mut(app.bits, (width * height) as usize) };
    for row in top..bottom {
        let span = (row * width + left) as usize..(row * width + right) as usize;
        pixels[span.clone()].copy_from_slice(&app.backdrop[span]);
    }
    let mut canvas = Canvas::new(pixels, width, height);
    canvas.set_clip(Some(damage));
    let dc = app.canvas;
    let line = px(1, app.dpi).max(1) as f32;
    unsafe {
        SetBkMode(dc, 1);
        SelectClipRgn(dc, 0);
        IntersectClipRect(dc, left, top, right, bottom);
    }
    let standard = px(10, app.dpi);
    let modal = get(&app.ui, "modal");
    let presentation = text(modal, "presentation");
    let button_pills = modal != &Null && presentation == "pills";
    let list_pills = modal != &Null && presentation == "list";
    let composer = app.menu && modal == &Null;
    let submenu_events: BTreeSet<String> = if list_pills {
        elements(modal, "buttons").iter().map(|button| text(button, "event")).collect()
    } else {
        BTreeSet::new()
    };
    let composer_events: BTreeSet<String> = if composer {
        elements(&app.ui, "composer_menu").iter().map(|choice| text(choice, "event")).collect()
    } else {
        BTreeSet::new()
    };
    let mut in_dialog = false;
    let items = std::mem::take(&mut app.scene.items);
    for item in &items {
        match item {
            Item::Fill { area, radius, color } => {
                if area[0] == 0 && area[1] == 0 && area[2] == width && area[3] == height && *radius == 0 {
                    in_dialog = true;
                }
                if list_pills && in_dialog && area[3] <= 1 {
                    continue;
                }
                let radius = if button_pills && in_dialog && *radius == standard { submenu_pill_radius(area[3]) } else { *radius };
                canvas.round(area[0], area[1], area[2], area[3], radius as f32, *color);
            }
            Item::Edge { area, radius, color } => {
                let radius = if button_pills && in_dialog && *radius == standard { submenu_pill_radius(area[3]) } else { *radius };
                canvas.ring(area[0], area[1], area[2], area[3], radius as f32, line, *color);
            }
            Item::Icon { x, y, size, name, color } => {
                if let Some(glyph) = glyphs().get(name.as_str()) {
                    canvas.glyph(glyph, *x as f32, *y as f32, *size as f32, if *color == 0 { None } else { Some(*color) });
                }
            }
            Item::Clip(area) => {
                canvas.set_clip(Some(area.map_or(damage, |area| [
                    left.max(area[0]), top.max(area[1]), right.min(area[2]), bottom.min(area[3]),
                ])));
                unsafe {
                    SelectClipRgn(dc, 0);
                    IntersectClipRect(dc, left, top, right, bottom);
                    if let Some(area) = area {
                        IntersectClipRect(dc, area[0], area[1], area[2], area[3]);
                    }
                }
            }
            Item::Hot(index) => {
                if let Some(hit) = app.scene.hits.get(*index) {
                    let area = hit.area;
                    let action = hit.action.as_str();
                    let hit_radius = hit.radius;
                    let list_row = list_pills && in_dialog && submenu_events.contains(action);
                    let composer_row = composer && composer_events.contains(action);
                    if list_row || composer_row {
                        let pill = inset_pill(area, px(3, app.dpi));
                        let radius = submenu_pill_radius(pill[3]) as f32;
                        canvas.round(pill[0], pill[1], pill[2], pill[3], radius, pal.card);
                        canvas.ring(pill[0], pill[1], pill[2], pill[3], radius, line, pal.border);
                    }
                    if app.hover == Some(*index) {
                        let wash = if list_row || composer_row { inset_pill(area, px(3, app.dpi)) } else { area };
                        let radius = if button_pills && in_dialog && hit_radius == standard {
                            submenu_pill_radius(area[3])
                        } else if list_row || composer_row {
                            submenu_pill_radius(wash[3])
                        } else {
                            hit_radius
                        };
                        let strength = if app.pressed == Some(*index) { 0x38 } else { 0x1E };
                        canvas.round(wash[0], wash[1], wash[2], wash[3], radius as f32, with_alpha(pal.ink, strength));
                    }
                }
            }
            Item::Line { from, to, width, color } => canvas.strokes(&[[from.0, from.1, to.0, to.1]], *width, *color),
            Item::Arc { center, radius, start, sweep, width, color } => canvas.arc(center.0, center.1, *radius, *start, *sweep, *width, *color),
            Item::Disc { center, radius, color } => canvas.disc(center.0, center.1, *radius, *color),
            Item::Busy { area, color } => {
                canvas.round(area[0], area[1], area[2], area[3], area[3] as f32 / 2.0, with_alpha(*color, 0x30));
                let part = area[2] / 4;
                let travel = area[2] + part;
                let at = (app.tick as i32 * px(14, app.dpi)) % travel.max(1) - part;
                let (from, to) = (at.max(0), (at + part).min(area[2]));
                if to > from {
                    canvas.round(area[0] + from, area[1], to - from, area[3], area[3] as f32 / 2.0, *color);
                }
            }
            Item::Text { area, font, color, value, mode } => {
                let letters: Vec<u16> = value.encode_utf16().collect();
                let mut rect = Rect { left: area[0], top: area[1], right: area[0] + area[2], bottom: area[1] + area[3] };
                let align = if mode & CENTER != 0 { 1 } else if mode & RIGHT != 0 { 2 } else { 0 };
                let format = if mode & WRAP != 0 { 0x10 | 0x800 | 0x2000 | align } else { 0x20 | 0x4 | 0x800 | 0x8000 | align };
                unsafe {
                    let old = SelectObject(dc, app.fonts[*font]);
                    SetTextColor(dc, gdi(*color));
                    if mode & SPACED != 0 {
                        SetTextCharacterExtra(dc, px(2, app.dpi).max(1));
                    }
                    DrawTextW(dc, letters.as_ptr(), letters.len() as i32, &mut rect, format);
                    if mode & SPACED != 0 {
                        SetTextCharacterExtra(dc, 0);
                    }
                    SelectObject(dc, old);
                    GdiFlush();
                }
            }
            Item::Mark { x, y, size, color, align, value } => {
                let font = mark_font(app, size.round() as i32);
                let letters: Vec<u16> = value.encode_utf16().collect();
                unsafe {
                    let old = SelectObject(dc, font);
                    SetTextColor(dc, gdi(*color));
                    SetTextAlign(dc, 24 | if align & CENTER != 0 { 6 } else if align & RIGHT != 0 { 2 } else { 0 });
                    TextOutW(dc, x.round() as i32, y.round() as i32, letters.as_ptr(), letters.len() as i32);
                    SetTextAlign(dc, 0);
                    SelectObject(dc, old);
                    GdiFlush();
                }
            }
        }
    }
    app.scene.items = items;
    unsafe {
        SelectClipRgn(dc, 0);
        BitBlt(hdc, left, top, right - left, bottom - top, dc, left, top, 0x00CC_0020);
        EndPaint(app.frame, &info);
    }
}

fn identity(ui: &Json) -> String {
    let modal = get(ui, "modal");
    if modal == &Null {
        return String::new();
    }
    let keys: Vec<String> = rows(modal, "fields").iter().map(|field| text(field, "key")).collect();
    format!("{}|{}", text(modal, "title"), keys.join(","))
}

fn draft_lines(app: &App) -> i32 {
    (unsafe { SendMessageW(app.draft, EM_GETLINECOUNT, 0, 0) } as i32).clamp(1, 6)
}

/// The title bar: the product name and what is open, capitalised.
fn caption_for(ui: &Json) -> String {
    let name = text(ui, "title");
    let mut letters = name.chars();
    let name = match letters.next() {
        Some(first) => first.to_uppercase().collect::<String>() + letters.as_str(),
        None => String::new(),
    };
    if name.is_empty() || name == "RLLM" { "RLLM".to_string() } else { format!("RLLM · {name}") }
}

/// True while the user owns the draft or a dialog field. A refresh must not
/// move the caret, drop that control, or jump the scroll offset.
fn editing(app: &App) -> bool {
    let focused = unsafe { GetFocus() };
    focused != 0 && (focused == app.draft || app.fields.iter().any(|(_, hwnd, _)| *hwnd == focused))
}

/// Take a surface the core rendered. A settled surface ends the action; one
/// shown on the way (the turn being sent, the reply arriving) does not.
fn adopt(app: &mut App, ui: Json, settled: bool) {
    let typing = editing(app);
    let before = (text(&app.ui, "page"), text(&app.ui, "conversation_id"), elements(&app.ui, "messages").len(), identity(&app.ui));
    let draft = text(&ui, "draft");
    let changed_chat = before.1 != text(&ui, "conversation_id");
    app.ui = ui;
    let live = window_text(app.draft);
    if changed_chat || live == app.synced_draft || live == draft {
        if live != draft { set_text(app.draft, &draft); }
        app.synced_draft = draft;
    }
    let page = text(&app.ui, "page");
    let messages = elements(&app.ui, "messages");
    let dialog = identity(&app.ui);
    let changed = dialog != before.3;
    // A settled navigation explicitly moved the user to another page, chat, or
    // dialog; only in-place refreshes keep the focused text box's state.
    let navigated = settled && (page != before.0 || changed_chat || changed);
    let keep_typing = typing && !navigated;
    if !keep_typing && (page != before.0 || changed_chat) {
        app.scroll = 0;
        app.stick = true;
    }
    if !keep_typing && messages.len() > before.2 && messages.last().map(|message| text(message, "role") == "user" || get(message, "error") == &Bool(true)).unwrap_or(false) {
        app.stick = true;
    }
    if changed && !keep_typing {
        drop_fields(app);
        app.modal_scroll = 0;
        app.field_sync.clear();
    }
    if !keep_typing && (page != before.0 || changed) {
        app.menu = false;
    }
    tune(app);
    let title = wide(&caption_for(&app.ui));
    unsafe { SetWindowTextW(app.frame, title.as_ptr()); }
    place(app);
    let lines = draft_lines(app);
    if lines != app.draft_lines {
        app.draft_lines = lines;
        place(app);
    }
    if settled && !keep_typing {
        unsafe {
            let focused = GetFocus();
            if !dialog.is_empty() {
                if changed {
                    if let Some((_, hwnd, _)) = app.fields.first() {
                        if focused != *hwnd { SetFocus(*hwnd); }
                    } else if focused != app.frame {
                        SetFocus(app.frame);
                    }
                }
            } else if page == "chat" && focused != app.draft && !app.fields.iter().any(|(_, hwnd, _)| *hwnd == focused) {
                SetFocus(app.draft);
            } else if page != "chat" && focused != app.frame {
                SetFocus(app.frame);
            }
        }
    }
    invalidate(app.frame);
}

fn launch(action: String) {
    let prepared = with_app(|app| {
        let (name, extra) = match action.split_once('#') {
            Some((name, extra)) => (name.to_string(), extra.to_string()),
            None => (action.clone(), String::new()),
        };
        if app.busy {
            if action == "send" && get(get(&app.state, "rc"), "active") != &Bool(true) {
                let msg = window_text(app.draft).trim().to_string();
                if !msg.is_empty() {
                    let chat_id = text(&app.state, "active");
                    super::push_local_steer(&chat_id, &msg);
                    set_text(app.draft, "");
                    app.synced_draft.clear();
                    app.draft_lines = 1;
                    if text(&app.ui, "page") == "chat" {
                        let mut messages = rows(&app.ui, "messages");
                        messages.push(obj(vec![
                            ("role", s("user")),
                            ("speaker", s("You · Queued steer")),
                            ("content", s(&msg)),
                            ("queued_steer", Bool(true)),
                        ]));
                        put(&mut app.ui, "messages", super::Arr(messages));
                    }
                    toast(app, "Queued steer for the next turn.");
                    place(app);
                    invalidate(app.frame);
                }
                return None;
            }
            if action == "cancel" {
                super::clear_local_steers();
                super::set_cancel_flag(true);
                toast(app, "Cancelling…");
                place(app);
                invalidate(app.frame);
                return None;
            }
            if get(get(&app.state, "rc"), "active") != &Bool(true) {
                let name = action.split_once('#').map(|(n, _)| n).unwrap_or(action.as_str());
                let inputs = inputs_from(app, name);
                match app.busy_nav.apply_action(&app.state, &app.ui, &app.root, &action, inputs) {
                    Ok(Some(ui)) => {
                        app.menu = false;
                        adopt(app, ui, true);
                        return None;
                    }
                    Err(error) => {
                        toast(app, &error);
                        place(app);
                        invalidate(app.frame);
                        return None;
                    }
                    Ok(None) => {}
                }
            }
            if action == "close" || action == "back" || action == "menu:close" {
                app.pending_back = action;
            } else {
                toast(app, "Wait for the current operation or cancel it");
                place(app);
                invalidate(app.frame);
            }
            return None;
        }
        let mut inputs = inputs_from(app, &name);
        for pair in extra.split('&') {
            if let Some((key, value)) = pair.split_once('=') {
                put(&mut inputs, key, if value.parse::<i64>().is_ok() { Num(value.to_string()) } else { s(value) });
            }
        }
        super::set_cancel_flag(false);
        app.busy = true;
        app.busy_nav.reset();
        WORKER_ACTIVE.store(true, Ordering::Release);
        app.tick = 0;
        app.menu = false;
        let current_draft = window_text(app.draft);
        if name == "send" && get(get(&app.state, "rc"), "active") != &Bool(true) {
            app.inflight_send_draft = current_draft;
            set_text(app.draft, "");
            app.synced_draft.clear();
            app.draft_lines = 1;
            place(app);
            invalidate(app.frame);
        } else {
            app.inflight_send_draft.clear();
            app.synced_draft = current_draft;
        }
        unsafe { SetTimer(app.frame, 1, 40, 0); }
        Some((app.state.clone(), Vault { path: app.vault.path.clone(), key: app.vault.key }, app.root.clone(), inputs, name))
    })
    .flatten();
    let Some((mut state, vault, root, inputs, name)) = prepared else { return };
    let spawned = std::thread::Builder::new().name("rllm-worker".into()).spawn(move || {
        let frame = FRAME.load(Ordering::Relaxed);
        let mut guard = super::WorkerExitGuard::new(move |msg| {
            *FINISHED.lock().unwrap_or_else(|e| e.into_inner()) = Some(Finished { result: Err(msg) });
            WORKER_ACTIVE.store(false, Ordering::Release);
            unsafe { PostMessageW(frame, WM_APP, 0, 0); }
        });
        let result = super::execute_worker_result(std::panic::AssertUnwindSafe(|| {
            let outcome = advance_shown(&mut state, &root, &name, inputs, &mut |ui| {
                *SHOWN.lock().unwrap_or_else(|e| e.into_inner()) = Some(ui.clone());
                unsafe { PostMessageW(frame, WM_SHOWN, 0, 0); }
            });
            outcome.and_then(|ui| {
                vault
                    .save(&state)
                    .map(|()| {
                        super::commit_inflight_local_steers();
                        (state, ui, vault)
                    })
                    .map_err(|err| {
                        super::restore_inflight_local_steers();
                        err
                    })
            })
        }));
        *FINISHED.lock().unwrap_or_else(|e| e.into_inner()) = Some(Finished { result });
        WORKER_ACTIVE.store(false, Ordering::Release);
        guard.mark_completed();
        unsafe { PostMessageW(frame, WM_APP, 0, 0); }
    });
    if let Err(error) = spawned {
        WORKER_ACTIVE.store(false, Ordering::Release);
        with_app(|app| {
            app.busy = false;
            app.busy_nav.reset();
            app.tick = 0;
            let inflight = std::mem::take(&mut app.inflight_send_draft);
            if !inflight.is_empty() {
                let existing = window_text(app.draft);
                let mut restored = inflight;
                if !existing.is_empty() {
                    restored.push(char::from(10));
                    restored.push_str(&existing);
                }
                set_text(app.draft, &restored);
                app.synced_draft = restored;
                app.draft_lines = draft_lines(app);
            }
            unsafe { KillTimer(app.frame, 1); }
            toast(app, &format!("Could not start background operation: {error}"));
            place(app);
            invalidate(app.frame);
        });
    }
}

pub(super) fn chosen_work_tree(state: &Json) -> Option<String> {
    let approved = text(state, "approval_root");
    if super::host_fs::windows_folder_path(&approved)
        && !super::host_fs::is_windows_system_directory(&approved)
        && std::path::Path::new(&approved).is_dir()
    {
        return Some(approved);
    }
    let chosen = text(state, "phone_uri");
    if super::host_fs::windows_folder_path(&chosen)
        && !super::host_fs::is_windows_system_directory(&chosen)
        && std::path::Path::new(&chosen).is_dir()
    {
        return Some(chosen);
    }
    None
}

fn finish() {
    let finished = match FINISHED.lock().unwrap_or_else(|e| e.into_inner()).take() {
        Some(done) => done,
        None => {
            if WORKER_ACTIVE.load(Ordering::Acquire) {
                return;
            }
            match FINISHED.lock().unwrap_or_else(|e| e.into_inner()).take() {
                Some(done) => done,
                None => Finished { result: Err("Background operation finished without a result.".into()) },
            }
        }
    };
    *SHOWN.lock().unwrap_or_else(|e| e.into_inner()) = None;
    let pending = with_app(|app| {
        if !app.busy && matches!(&finished.result, Err(msg) if msg == "Background operation finished without a result.") {
            return String::new();
        }
        app.busy = false;
        app.tick = 0;
        unsafe { KillTimer(app.frame, 1); }
        match finished.result {
            Ok((mut state, mut ui, vault)) => {
                app.inflight_send_draft.clear();
                app.busy_nav.reconcile_finished(&mut state, &mut ui);
                let before = text(&app.state, "notice");
                let said = text(&state, "notice");
                if let Some(tree) = chosen_work_tree(&state) {
                    app.root = tree;
                }
                app.state = state;
                app.vault = vault;
                // What the core reports about a finished action (a file saved,
                // an export verified) is said once when no page is showing it.
                let silent = text(&app.ui, "visible_status").is_empty() && text(&ui, "visible_status").is_empty();
                if said != before && !said.is_empty() && !said.starts_with("Ready") && silent {
                    toast(app, &said);
                }
                adopt(app, ui, true);
            }
            Err(error) => {
                let inflight = std::mem::take(&mut app.inflight_send_draft);
                app.busy_nav.reset();
                let active_id = text(&app.state, "active");
                let pending = super::pending_local_steers(&active_id);
                super::clear_local_steers();
                adopt(app, super::application::ui(&app.state), true);
                let existing = window_text(app.draft);
                if !pending.is_empty() {
                    let mut combined = pending.join("\n");
                    if !existing.trim().is_empty() && existing.trim() != combined.trim() {
                        combined.push('\n');
                        combined.push_str(existing.trim());
                    }
                    set_text(app.draft, &combined);
                    app.synced_draft = combined;
                    app.draft_lines = draft_lines(app);
                } else if existing.trim().is_empty() && !inflight.trim().is_empty() {
                    set_text(app.draft, &inflight);
                    app.synced_draft = inflight;
                    app.draft_lines = draft_lines(app);
                }
                toast(app, &error);
                place(app);
                invalidate(app.frame);
            }
        }
        std::mem::take(&mut app.pending_back)
    });
    if let Some(action) = pending.filter(|action| !action.is_empty()) {
        activate(action);
    }
}

/// Actions the window settles itself; everything else goes to the core.
fn activate(action: String) {
    if action.is_empty() {
        return;
    }
    let own = action.starts_with("scroll:") || matches!(action.as_str(), "menu:open" | "menu:close" | "latest" | "page:prev" | "page:next") || action.starts_with("check:") || action.starts_with("choice:") || action.starts_with("verify_toggle:");
    if !own {
        launch(action);
        return;
    }
    with_app(|app| {
        match action.as_str() {
            a if a.starts_with("scroll:") => {
                if let Some(offset) = app.scene.chat_offset(a, px(32,app.dpi)) {
                    app.scroll = offset;
                    app.stick = offset == app.scene.content;
                }
            }
            "menu:open" => app.menu = !app.menu,
            "menu:close" => app.menu = false,
            "latest" => app.stick = true,
            "page:prev" | "page:next" => {
                let page = text(&app.ui, "page");
                let size = app.scene.page_size.max(1);
                let count = rows(&app.ui, "rows").len();
                let current = app.page_at.get(&page).copied().unwrap_or(0) / size * size;
                let next = if action == "page:prev" { current.saturating_sub(size) } else if current + size < count { current + size } else { current };
                app.page_at.insert(page, next);
            }
            _ => {
                if let Some(key) = action.strip_prefix("check:") {
                    alter_field(&mut app.ui, key, |value| if value == "true" { "false".into() } else { "true".into() });
                } else if let Some((key, value)) = action.strip_prefix("choice:").and_then(|rest| rest.split_once(':')) {
                    alter_field(&mut app.ui, key, |_| value.to_string());
                    // An editable picker also owns a native text field. A pill
                    // click explicitly replaces its draft, including while focused.
                    if rows(get(&app.ui,"modal"),"fields").iter().any(|f|text(f,"key")==key&&text(f,"kind")=="editable_choice") {
                        if let Some((_,hwnd,_))=app.fields.iter().find(|(name,_,_)|name==key){set_text(*hwnd,value);}
                        app.field_sync.insert(key.to_string(),value.to_string());
                    }
                } else if let Some(index) = action.strip_prefix("verify_toggle:").and_then(|raw| raw.parse::<usize>().ok()) {
                    toggle_verification(&app.ui, &mut app.verify, index);
                }
            }
        }
        place(app);
        invalidate(app.frame);
    });
}

unsafe extern "system" fn wndproc(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize {
    let point = ((lparam & 0xFFFF) as i16 as i32, ((lparam >> 16) & 0xFFFF) as i16 as i32);
    match msg {
        WM_APP => {
            finish();
            return 0;
        }
        WM_SHOWN => {
            let shown = SHOWN.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(ui) = shown {
                with_app(|app| {
                    if app.busy {
                        let chat_id = text(&app.state, "active");
                        let ui = app.busy_nav.merge_shown(ui, &app.ui, &chat_id);
                        adopt(app, ui, false);
                    }
                });
            }
            return 0;
        }
        WM_FOCUS_INSTANCE => {
            unsafe {
                if IsIconic(hwnd) != 0 {
                    ShowWindow(hwnd, 9);
                } else {
                    ShowWindow(hwnd, 5);
                }
                BringWindowToTop(hwnd);
                SetForegroundWindow(hwnd);
            }
            with_app(|app| {
                if app.draft != 0 {
                    unsafe { SetFocus(app.draft); }
                }
            });
            invalidate(hwnd);
            return 0;
        }
        WM_ERASEBKGND => return 1,
        WM_SIZE => {
            if wparam != 1 {
                with_app(|app| {
                    app.width = point.0.max(1);
                    app.height = point.1.max(1);
                    place(app);
                });
                invalidate(hwnd);
            }
            return 0;
        }
        WM_PAINT => {
            if with_app(|app| paint(app, false)).is_none() {
                let mut info = PaintInfo { hdc: 0, erase: 0, area: Rect { left: 0, top: 0, right: 0, bottom: 0 }, restore: 0, update: 0, reserved: [0; 32] };
                unsafe {
                    BeginPaint(hwnd, &mut info);
                    EndPaint(hwnd, &info);
                }
            }
            return 0;
        }
        WM_TIMER => {
            let mut recover_finished = false;
            with_app(|app| {
                if wparam == 1 && app.busy {
                    if !WORKER_ACTIVE.load(Ordering::Acquire) {
                        recover_finished = true;
                    } else {
                        app.tick += 1;
                        if app.tick == 4 {
                            place(app);
                            invalidate(app.frame);
                        } else if app.tick > 4 {
                            for item in &app.scene.items {
                                if let Item::Busy { area, .. } = item {
                                    invalidate_area(app.frame, *area);
                                }
                            }
                        }
                    }
                } else if wparam == 2 {
                    unsafe { KillTimer(app.frame, 2); }
                    app.note.clear();
                    place(app);
                    invalidate(app.frame);
                }
            });
            if recover_finished {
                finish();
            }
            if wparam==4 && super::task_host::session::waiting() && with_app(|app|!app.busy).unwrap_or(false) {
                launch("__linked".into());
            }
            if wparam == 3 {
                let fire = with_app(|app| !app.busy && super::application::routines::due(&app.state)).unwrap_or(false);
                if fire {
                    launch("loop_due".into());
                }
            }
            return 0;
        }
        WM_MOUSEMOVE => {
            with_app(|app| {
                app.pointer = point;
                if let Some((start,initial)) = app.thumb_drag {
                    if let Some(offset) = app.scene.drag_offset(initial, point.1 - start) {
                        app.scroll = offset;
                        app.stick = offset == app.scene.content;
                        place(app); invalidate(app.frame);
                    }
                }
                let now = hit_at(app, point.0, point.1);
                if now != app.hover {
                    invalidate_hit(app, app.hover);
                    app.hover = now;
                    invalidate_hit(app, now);
                }
                if !app.tracking {
                    let mut track = Track { size: std::mem::size_of::<Track>() as u32, flags: 2, hwnd, hover: 0 };
                    app.tracking = unsafe { TrackMouseEvent(&mut track) } != 0;
                }
            });
            return 0;
        }
        WM_MOUSELEAVE => {
            with_app(|app| {
                app.tracking = false;
                app.pointer = (-1, -1);
                let previous = app.hover.take();
                invalidate_hit(app, previous);
            });
            return 0;
        }
        WM_SETCURSOR => {
            if wparam as isize == hwnd && (lparam & 0xFFFF) == 1 {
                let hand = with_app(|app| app.hover.and_then(|index| app.scene.hits.get(index)).map(|hit| !hit.action.is_empty()).unwrap_or(false)).unwrap_or(false);
                unsafe { SetCursor(LoadCursorW(0, if hand { 32649 } else { 32512 } as *const u16)); }
                return 1;
            }
        }
        WM_CAPTURECHANGED => {
            with_app(|app| {
                let previous = app.pressed.take();
                app.press_at = None;
                app.press_action = None;
                app.thumb_drag = None;
                invalidate_hit(app, previous);
            });
            return 0;
        }
        WM_LBUTTONDOWN => {
            with_app(|app| {
                app.press_at = Some(point);
                app.pressed = hit_at(app, point.0, point.1);
                app.press_action = app
                    .pressed
                    .and_then(|index| app.scene.hits.get(index))
                    .map(|hit| hit.action.clone())
                    .filter(|action| !action.is_empty());
                app.thumb_drag = app.pressed.filter(|&i| app.scene.hits[i].action == "scroll:thumb").map(|_| (point.1,app.scroll));
                invalidate_hit(app, app.pressed);
            });
            unsafe { SetCapture(hwnd); }
            return 0;
        }
        WM_LBUTTONUP => {
            let action = with_app(|app| {
                if app.thumb_drag.take().is_some() {
                    let previous = app.pressed.take();
                    app.press_at = None;
                    app.press_action = None;
                    invalidate_hit(app, previous);
                    return None;
                }
                let now = hit_at(app, point.0, point.1);
                let now_action = now
                    .and_then(|index| app.scene.hits.get(index))
                    .map(|hit| hit.action.clone())
                    .filter(|action| !action.is_empty());
                let fire = if now_action.is_some() && now_action == app.press_action {
                    now_action
                } else {
                    None
                };
                invalidate_hit(app, app.pressed);
                app.pressed = None;
                app.press_at = None;
                app.press_action = None;
                fire
            })
            .flatten();
            unsafe { ReleaseCapture(); }
            if let Some(action) = action {
                activate(action);
            }
            return 0;
        }
        WM_RBUTTONUP => {
            with_app(|app| {
                let index = hit_at(app, point.0, point.1).and_then(|index| app.scene.hits.get(index)).and_then(|hit| hit.action.strip_prefix("branch:").and_then(|value| value.parse::<usize>().ok()));
                if let Some(message) = index.and_then(|index| elements(&app.ui, "messages").get(index)) {
                    let done = copy(app.frame, get(message, "content").text().unwrap_or_default());
                    toast(app, if done { "Message copied" } else { "The clipboard is busy; the message was not copied" });
                    place(app);
                    invalidate(app.frame);
                }
            });
            return 0;
        }
        WM_MOUSEWHEEL => {
            with_app(|app| {
                let delta = ((wparam >> 16) as i16 as i32) * px(64, app.dpi) / 120;
                if get(&app.ui, "modal") != &Null {
                    app.modal_scroll = (app.modal_scroll - delta).clamp(0, app.scene.modal_span);
                } else if app.scene.view.is_some() {
                    app.stick = false;
                    app.scroll = (app.scroll - delta).clamp(0, app.scene.content);
                    if text(&app.ui, "page") == "chat" && app.scroll >= app.scene.content {
                        app.stick = true;
                    }
                }
                place(app);
                invalidate(app.frame);
            });
            return 0;
        }
        WM_COMMAND => {
            if (wparam >> 16) & 0xFFFF == 0x0300 && lparam != 0 {
                if unsafe { GetWindowTextLengthW(lparam) } == 0 {
                    invalidate(lparam);
                }
                with_app(|app| {
                    if lparam == app.draft {
                        let lines = draft_lines(app);
                        if lines != app.draft_lines {
                            app.draft_lines = lines;
                            place(app);
                            invalidate(app.frame);
                        }
                    }
                });
            }
            return 0;
        }
        WM_CTLCOLOREDIT => {
            unsafe {
                SetTextColor(wparam as isize, INK.load(Ordering::Relaxed));
                SetBkColor(wparam as isize, FIELD.load(Ordering::Relaxed));
            }
            return FIELD_BRUSH.load(Ordering::Relaxed);
        }
        0x001C if wparam!=0 => {
            if with_app(|app| get(&app.state,"verification_launched")==&Bool(true)).unwrap_or(false) {
                launch("verification_return".into());
            }
        }
        WM_SETFOCUS => {
            with_app(|app| {
                if get(&app.ui, "modal") == &Null && app.scene.draft.is_some() {
                    unsafe { SetFocus(app.draft); }
                }
            });
            return 0;
        }
        WM_GETMINMAXINFO => {
            let dpi = unsafe { GetDpiForWindow(hwnd) }.max(96);
            let info = lparam as *mut [i32; 10];
            if !info.is_null() {
                unsafe {
                    (*info)[6] = px(720, dpi);
                    (*info)[7] = px(540, dpi);
                }
            }
            return 0;
        }
        WM_DPICHANGED => {
            let area = lparam as *const Rect;
            with_app(|app| {
                app.dpi = ((wparam >> 16) & 0xFFFF) as u32;
                tune(app);
            });
            if !area.is_null() {
                unsafe { SetWindowPos(hwnd, 0, (*area).left, (*area).top, (*area).right - (*area).left, (*area).bottom - (*area).top, 0x14); }
            }
            return 0;
        }
        WM_DESTROY => {
            unsafe { PostQuitMessage(0); }
            return 0;
        }
        _ => {}
    }
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

fn dismiss_one(menu: bool, dialog: bool, can_back: bool) {
    if menu {
        activate("menu:close".into());
    } else if dialog {
        activate("close".into());
    } else if can_back {
        activate("back".into());
    }
}

/// Keys the window handles before a text box sees them. Returns true when the
/// key was used.
fn key(message: &Msg) -> bool {
    if message.message == WM_KEYUP && message.wparam == 0x1B {
        return true;
    }
    let repeat = (message.lparam & (1 << 30)) != 0;
    let back = (message.message == WM_SYSKEYDOWN && message.wparam == 0x25) || (message.message == WM_XBUTTONUP && (message.wparam >> 16) & 0xFFFF == 1);
    if back {
        if message.message != WM_XBUTTONUP && repeat {
            return true;
        }
        if let Some((menu, dialog, can_back)) = with_app(|app| (app.menu, get(&app.ui, "modal") != &Null, super::boolean(&app.ui, "can_navigate_back"))) {
            dismiss_one(menu, dialog, can_back);
        }
        return true;
    }
    if message.message != WM_KEYDOWN {
        return false;
    }
    let shift = unsafe { GetKeyState(0x10) } < 0;
    let control = unsafe { GetKeyState(0x11) } < 0;
    let Some((draft, dialog, menu, fields, primary, can_back, shown)) = with_app(|app| {
        (
            app.draft,
            get(&app.ui, "modal") != &Null,
            app.menu,
            app.fields.clone(),
            app.scene.primary.clone(),
            super::boolean(&app.ui, "can_navigate_back"),
            app.scene.fields.iter().map(|field| field.key.clone()).collect::<Vec<String>>(),
        )
    }) else {
        return false;
    };
    let field = fields.iter().find(|(_, hwnd, _)| *hwnd == message.hwnd);
    if !dialog && !menu && field.is_none() && !shift {
        let editing = message.hwnd == draft && unsafe { GetWindowTextLengthW(draft) } > 0;
        let action = match message.wparam {
            0x21 => "scroll:prev", 0x22 => "scroll:next",
            0x26 if !editing => "scroll:up", 0x28 if !editing => "scroll:down",
            0x24 if !editing => "scroll:first", 0x23 if !editing => "scroll:last", _ => "",
        };
        if !action.is_empty() && (!editing || control) && with_app(|app| app.scene.thumb_travel.is_some()).unwrap_or(false) {
            activate(action.into()); return true;
        }
    }
    match message.wparam {
        0x0D => {
            if message.hwnd == draft && !shift && !control {
                if !window_text(draft).trim().is_empty() {
                    activate("send".into());
                }
                return true;
            }
            if let Some((_, _, multiline)) = field {
                if !multiline {
                    activate(primary);
                    return true;
                }
            }
            false
        }
        0x1B => {
            if repeat {
                return true;
            }
            dismiss_one(menu, dialog, can_back);
            true
        }
        0x09 => {
            let visible: Vec<isize> = fields.iter().filter(|(name, _, _)| shown.contains(name)).map(|(_, hwnd, _)| *hwnd).collect();
            if !dialog || visible.is_empty() {
                return false;
            }
            let at = visible.iter().position(|hwnd| *hwnd == message.hwnd);
            let next = match at {
                Some(at) if shift => (at + visible.len() - 1) % visible.len(),
                Some(at) => (at + 1) % visible.len(),
                None => 0,
            };
            unsafe {
                SetFocus(visible[next]);
                SendMessageW(visible[next], EM_SETSEL, 0, -1);
            }
            true
        }
        0x41 if control && (message.hwnd == draft || field.is_some()) => {
            unsafe { SendMessageW(message.hwnd, EM_SETSEL, 0, -1); }
            true
        }
        _ => false,
    }
}

/// The launcher drawable as a window icon.
/// The launcher glyph as 0xAARRGGBB pixels with straight alpha, recovered by
/// drawing it over black and over white.
fn emblem_pixels(size: i32) -> Option<Vec<u32>> {
    let glyph = glyphs().get("icon")?;
    let count = (size * size) as usize;
    let mut dark = vec![0u32; count];
    let mut light = vec![0x00FF_FFFFu32; count];
    Canvas::new(&mut dark, size, size).glyph(glyph, 0.0, 0.0, size as f32, None);
    Canvas::new(&mut light, size, size).glyph(glyph, 0.0, 0.0, size as f32, None);
    Some(
        dark.iter()
            .zip(&light)
            .map(|(dark, light)| {
                let alpha = 255 - (((light >> 16) & 255) as i32 - ((dark >> 16) & 255) as i32).clamp(0, 255) as u32;
                let straight = |shift: u32| if alpha == 0 { 0 } else { (((dark >> shift) & 255) * 255 / alpha).min(255) << shift };
                (alpha << 24) | straight(16) | straight(8) | straight(0)
            })
            .collect(),
    )
}

/// The launcher glyph as a Windows .ico holding 32-bit images from 16 to 256 pixels.
pub fn icon_file() -> Result<Vec<u8>> {
    let sizes = [16, 20, 24, 32, 40, 48, 64, 96, 128, 256];
    let mut images = Vec::new();
    for size in sizes {
        let pixels = emblem_pixels(size).ok_or("The launcher glyph is missing")?;
        let mask_row = (((size + 31) / 32) * 4) as usize;
        let mut image = Vec::new();
        for value in [40u32, size as u32, (size * 2) as u32] {
            image.extend_from_slice(&value.to_le_bytes());
        }
        image.extend_from_slice(&1u16.to_le_bytes());
        image.extend_from_slice(&32u16.to_le_bytes());
        image.extend_from_slice(&[0u8; 24]);
        for row in (0..size as usize).rev() {
            for pixel in &pixels[row * size as usize..(row + 1) * size as usize] {
                image.extend_from_slice(&pixel.to_le_bytes());
            }
        }
        image.resize(image.len() + mask_row * size as usize, 0);
        images.push((size, image));
    }
    let mut file = Vec::new();
    for value in [0u16, 1, images.len() as u16] {
        file.extend_from_slice(&value.to_le_bytes());
    }
    let mut offset = 6 + 16 * images.len();
    for (size, image) in &images {
        let edge = if *size >= 256 { 0 } else { *size as u8 };
        file.extend_from_slice(&[edge, edge, 0, 0]);
        file.extend_from_slice(&1u16.to_le_bytes());
        file.extend_from_slice(&32u16.to_le_bytes());
        file.extend_from_slice(&(image.len() as u32).to_le_bytes());
        file.extend_from_slice(&(offset as u32).to_le_bytes());
        offset += image.len();
    }
    for (_, image) in &images {
        file.extend_from_slice(image);
    }
    Ok(file)
}

/// The window icon is the embedded icon group, at the size the shell asked for.
/// A device-dependent bitmap passed to CreateIconIndirect drops the alpha channel
/// and paints a square, so the resource is loaded first.
fn emblem(size: i32) -> isize {
    let instance = unsafe { GetModuleHandleW(std::ptr::null()) };
    let loaded = unsafe { LoadImageW(instance, 1, 1, size, size, 0) };
    if loaded != 0 {
        return loaded;
    }
    let Some(pixels) = emblem_pixels(size) else { return 0 };
    let mask = vec![0u8; (((size + 15) / 16) * 2 * size) as usize];
    unsafe {
        let color = CreateBitmap(size, size, 1, 32, pixels.as_ptr() as *const u8);
        let shape = CreateBitmap(size, size, 1, 1, mask.as_ptr());
        let icon = CreateIconIndirect(&IconInfo { icon: 1, x: 0, y: 0, mask: shape, color });
        DeleteObject(color);
        DeleteObject(shape);
        icon
    }
}

fn png_frame(pixels: &[u32], width: i32, height: i32) -> Result<Vec<u8>> {
    if width <= 0 || height <= 0 || pixels.len() != (width as usize) * (height as usize) {
        return Err("The submenu frame has no pixels".into());
    }
    let mut raw = Vec::with_capacity(pixels.len() * 4 + height as usize);
    for row in pixels.chunks(width as usize) {
        raw.push(0);
        for pixel in row {
            raw.push((pixel >> 16) as u8);
            raw.push((pixel >> 8) as u8);
            raw.push(*pixel as u8);
            raw.push(255);
        }
    }
    let mut z = vec![0x78, 0x01];
    let pieces: Vec<&[u8]> = raw.chunks(65535).collect();
    for (index, piece) in pieces.iter().enumerate() {
        z.push(if index + 1 == pieces.len() { 1 } else { 0 });
        let len = piece.len() as u16;
        z.extend_from_slice(&len.to_le_bytes());
        z.extend_from_slice(&(!len).to_le_bytes());
        z.extend_from_slice(piece);
    }
    let (mut a, mut b) = (1u32, 0u32);
    for byte in &raw {
        a = (a + *byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    z.extend_from_slice(&((b << 16) | a).to_be_bytes());
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut header = Vec::new();
    header.extend_from_slice(&(width as u32).to_be_bytes());
    header.extend_from_slice(&(height as u32).to_be_bytes());
    header.extend_from_slice(&[8, 6, 0, 0, 0]);
    let mut crc = |kind: &[u8; 4], data: &[u8]| {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let at = out.len();
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let mut c = !0u32;
        for byte in &out[at..] {
            c ^= *byte as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
            }
        }
        out.extend_from_slice(&(!c).to_be_bytes());
    };
    crc(b"IHDR", &header);
    crc(b"IDAT", &z);
    crc(b"IEND", &[]);
    Ok(out)
}

fn open_menu(state: &mut Json, action: &str) -> Result<Json> {
    open_menu_at(state, action, "menu-proof")
}

fn open_menu_at(state: &mut Json, action: &str, root: &str) -> Result<Json> {
    let result = crate::application::event(&obj(vec![
        ("state", state.clone()),
        ("action", s(action)),
        ("inputs", obj(vec![])),
        ("root", s(root)),
        ("defer_policy_commit", Bool(true)),
    ]))?;
    *state = get(&result, "state").clone();
    Ok(get(&result, "ui").clone())
}

fn media_workspace(dir: &str) -> Result<String> {
    let root = std::path::Path::new(dir).join("media-root");
    let files = root.join("service-files");
    std::fs::create_dir_all(&files).map_err(|error| error.to_string())?;
    std::fs::write(files.join("sample.txt"), b"sample").map_err(|error| error.to_string())?;
    Ok(root.to_string_lossy().into_owned())
}

fn save_menu(app: &mut App, dir: &str, file: &str, ui: &Json, menu: bool) -> Result<()> {
    app.ui = ui.clone();
    app.menu = menu;
    app.hover = None;
    app.pressed = None;
    app.modal_scroll = 0;
    app.scroll = 0;
    tune(app);
    place(app);
    paint(app, true);
    let (width, height) = app.size;
    if app.bits.is_null() || width <= 0 || height <= 0 {
        return Err("The submenu frame was not drawn".into());
    }
    let pixels = unsafe { std::slice::from_raw_parts(app.bits, (width * height) as usize) };
    let path = std::path::Path::new(dir).join(format!("{file}.png"));
    std::fs::write(&path, png_frame(pixels, width, height)?).map_err(|error| error.to_string())?;
    Ok(())
}

fn capture_pill_proof(app: &mut App, dir: &str) -> Result<()> {
    std::fs::create_dir_all(dir).map_err(|error| error.to_string())?;
    let mut notes = String::from("submenu\told form\tnew form\tscreenshot\tresult\n");
    let menus = [
        ("navigation", "Navigation", "navigation", "list rows"),
        ("config", "App settings", "app-settings", "list rows"),
        ("agent_settings", "Agent settings", "agent-settings", "list rows"),
        ("instruction_settings", "Instructions and preferences", "instructions", "list rows"),
        ("connections", "LLM connections", "llm-connections", "list rows"),
        ("services", "Network services", "network-services", "list rows"),
        ("observability", "Diagnostics", "diagnostics", "list rows"),
        ("investigation_preferences", "Investigation preferences", "investigation-preferences", "list rows"),
        ("agents", "Agent profiles", "agent-profiles", "list rows"),
        ("skills", "Skills", "skills", "list rows"),
        ("mcp_streams", "Server streams", "server-streams", "list rows"),
        ("jobs_menu", "Generation jobs", "generation-jobs", "list rows"),
        ("media_files", "Local media files", "local-media-files", "list rows"),
        ("apps_view", "App inspection", "app-inspection", "list rows"),
        ("chat_models", "Connection", "connection", "list rows"),
        ("chat_agents", "Main agent", "main-agent", "list rows"),
    ];
    for (action, title, file, old) in menus {
        let mut state = if action == "chat_models" {
            // Two seeded connections, the first selected, so the Connection
            // picker is captured with its real contents instead of an empty
            // list. The event pipeline only accepts version-1 state objects,
            // so the seed carries the same base fields as a blank state.
            obj(vec![
                ("version", Num("1".to_string())),
                ("page", s("chat")),
                ("theme", s("dark")),
                ("profiles", super::Arr(vec![
                    obj(vec![("name", s("Evidence connection")), ("model", s("evidence-model")), ("protocol", s("chat"))]),
                    obj(vec![("name", s("Second connection")), ("model", s("second-model")), ("protocol", s("chat"))]),
                ])),
                ("chats", super::Arr(vec![])),
                ("selected", Num("0".to_string())),
                ("notice", s("Connect to LLM to start chatting. Workspace tools also work without a model.")),
            ])
        } else {
            Null
        };
        let opened = if action == "media_files" {
            match media_workspace(dir) {
                Ok(root) => open_menu_at(&mut state, action, &root),
                Err(error) => Err(error),
            }
        } else {
            open_menu(&mut state, action)
        };
        match opened {
            Ok(ui) => {
                let shown = text(get(&ui, "modal"), "title");
                let expected = if action == "navigation" { "RLLM" } else { title };
                if shown != expected {
                    let _ = save_menu(app, dir, file, &ui, false);
                    notes.push_str(&format!("{title}\t{old}\tpill buttons\t{file}.png\topened \"{shown}\"\n"));
                } else {
                    match save_menu(app, dir, file, &ui, false) {
                        Ok(()) => notes.push_str(&format!("{title}\t{old}\tpill buttons\t{file}.png\tok\n")),
                        Err(error) => notes.push_str(&format!("{title}\t{old}\tpill buttons\t{file}.png\t{error}\n")),
                    }
                }
            }
            Err(error) => notes.push_str(&format!("{title}\t{old}\tpill buttons\t\t{error}\n")),
        }
    }
    let mut state = Null;
    if let Ok(_) = open_menu(&mut state, "new") {
        let id = text(&state, "active");
        if !id.is_empty() {
            match open_menu(&mut state, &format!("chat_options:{id}")) {
                Ok(ui) => match save_menu(app, dir, "conversation-options", &ui, false) {
                    Ok(()) => notes.push_str("Conversation options\tlist rows\tpill buttons\tconversation-options.png\tok\n"),
                    Err(error) => notes.push_str(&format!("Conversation options\tlist rows\tpill buttons\tconversation-options.png\t{error}\n")),
                },
                Err(error) => notes.push_str(&format!("Conversation options\tlist rows\tpill buttons\t\t{error}\n")),
            }
            let _ = open_menu(&mut state, "chat_delete_review");
            let _ = open_menu(&mut state, "chat_delete");
            match open_menu(&mut state, "trash") {
                Ok(ui) => match save_menu(app, dir, "trash", &ui, false) {
                    Ok(()) => notes.push_str("Trash\tlist rows\tpill buttons\ttrash.png\tok\n"),
                    Err(error) => notes.push_str(&format!("Trash\tlist rows\tpill buttons\ttrash.png\t{error}\n")),
                },
                Err(error) => notes.push_str(&format!("Trash\tlist rows\tpill buttons\t\t{error}\n")),
            }
            match open_menu(&mut state, &format!("trash_options:{id}")) {
                Ok(ui) => match save_menu(app, dir, "trash-options", &ui, false) {
                    Ok(()) => notes.push_str("Trash item options\tlist rows\tpill buttons\ttrash-options.png\tok\n"),
                    Err(error) => notes.push_str(&format!("Trash item options\tlist rows\tpill buttons\ttrash-options.png\t{error}\n")),
                },
                Err(error) => notes.push_str(&format!("Trash item options\tlist rows\tpill buttons\t\t{error}\n")),
            }
        }
    }
    let mut state = Null;
    if let Ok(ui) = open_menu(&mut state, "navigation") {
        let mut page = ui;
        put(&mut page, "modal", Null);
        match save_menu(app, dir, "conversation-actions", &page, true) {
            Ok(()) => notes.push_str("Conversation actions\ticon list rows\tpill buttons\tconversation-actions.png\tok\n"),
            Err(error) => notes.push_str(&format!("Conversation actions\ticon list rows\tpill buttons\tconversation-actions.png\t{error}\n")),
        }
    }
    // A choice field is a pill selector too: capture the Appearance dialog with
    // its theme on Dark, then switch the theme to Light and capture again, so
    // the filled face moving from one pill to the other is on disk.
    let mut state = Null;
    if let Ok(ui) = open_menu(&mut state, "appearance") {
        let mut before = ui.clone();
        alter_field(&mut before, "theme", |_| "dark".to_string());
        match save_menu(app, dir, "choice-pills", &before, false) {
            Ok(()) => notes.push_str("Appearance choice pills\tsegmented buttons\tpill selectors\tchoice-pills.png\tok\n"),
            Err(error) => notes.push_str(&format!("Appearance choice pills\tsegmented buttons\tpill selectors\tchoice-pills.png\t{error}\n")),
        }
        let mut after = before.clone();
        alter_field(&mut after, "theme", |_| "light".to_string());
        match save_menu(app, dir, "choice-pills-switched", &after, false) {
            Ok(()) => notes.push_str("Appearance after switching theme\tsegmented buttons\tpill selectors\tchoice-pills-switched.png\ttheme dark then light\tok\n"),
            Err(error) => notes.push_str(&format!("Appearance after switching theme\tsegmented buttons\tpill selectors\tchoice-pills-switched.png\ttheme dark then light\t{error}\n")),
        }
    } else {
        notes.push_str("Appearance choice pills\tsegmented buttons\tpill selectors\t\tThe Appearance dialog did not open\n");
    }
    std::fs::write(std::path::Path::new(dir).join("submenu-forms.txt"), notes).map_err(|error| error.to_string())?;
    Ok(())
}

fn create_frame(title_text: &str) -> Result<isize> {
    let existing = FRAME.load(Ordering::Relaxed);
    if existing != 0 {
        let title = wide(title_text);
        unsafe { SetWindowTextW(existing, title.as_ptr()); }
        return Ok(existing);
    }
    unsafe { SetProcessDpiAwarenessContext(-4); }
    picture::start();
    let class_name = wide("RLLM");
    let title = wide(title_text);
    let instance = unsafe { GetModuleHandleW(std::ptr::null()) };
    let cursor = unsafe { LoadCursorW(0, 32512 as *const u16) };
    let icon = emblem(48);
    let small_icon = emblem(20);
    let class = WndClassEx {
        size: std::mem::size_of::<WndClassEx>() as u32,
        style: 0,
        wnd_proc: wndproc,
        cls_extra: 0,
        wnd_extra: 0,
        instance,
        icon,
        cursor,
        background: 0,
        menu: std::ptr::null(),
        class: class_name.as_ptr(),
        small_icon,
    };
    if unsafe { RegisterClassExW(&class) } == 0 {
        let code = unsafe { GetLastError() };
        if code != 1410 {
            return Err(format!("The desktop window could not be registered ({code})"));
        }
    }
    let mut work = Rect { left: 0, top: 0, right: 1280, bottom: 800 };
    unsafe { SystemParametersInfoW(0x30, 0, &mut work, 0); }
    let screen_w = (work.right - work.left).max(1);
    let screen_h = (work.bottom - work.top).max(1);
    let window_w = (screen_w * 3 / 4).max(960).min((screen_w - 32).max(1));
    let window_h = (screen_h * 5 / 6).max(640).min((screen_h - 32).max(1));
    let frame = unsafe {
        CreateWindowExW(0, class_name.as_ptr(), title.as_ptr(), WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, work.left + (screen_w - window_w) / 2, work.top + (screen_h - window_h) / 3, window_w, window_h, 0, 0, instance, std::ptr::null_mut())
    };
    if frame == 0 {
        return Err("The desktop window could not be opened".into());
    }
    FRAME.store(frame, Ordering::Relaxed);
    unsafe {
        SendMessageW(frame, WM_SETICON, 1, icon);
        SendMessageW(frame, WM_SETICON, 0, small_icon);
        ShowWindow(frame, 5);
    }
    Ok(frame)
}

fn session(frame: isize, state: Json, ui: Json, vault: Vault, root: String) -> App {
    let dpi = unsafe { GetDpiForWindow(frame) }.max(96);
    let mut area = Rect { left: 0, top: 0, right: 0, bottom: 0 };
    unsafe { GetClientRect(frame, &mut area); }
    let mut app = App {
        state,
        ui,
        vault,
        root,
        frame,
        draft: 0,
        fields: Vec::new(),
        scroll: 0,
        stick: true,
        modal_scroll: 0,
        page_at: BTreeMap::new(),
        busy: false,
        busy_nav: BusyNav::default(),
        tick: 0,
        note: String::new(),
        menu: false,
        pending_back: String::new(),
        field_sync: BTreeMap::new(),
        synced_draft: String::new(),
        inflight_send_draft: String::new(),
        draft_lines: 1,
        dpi,
        width: area.right.max(1),
        height: area.bottom.max(1),
        scene: Scene::default(),
        pointer: (-1, -1),
        hover: None,
        thumb_drag: None,
        pressed: None,
        press_at: None,
        press_action: None,
        tracking: false,
        fonts: [0; FONTS],
        lines: [16; FONTS],
        font_key: String::new(),
        marks: BTreeMap::new(),
        memo: BTreeMap::new(),
        canvas: unsafe { CreateCompatibleDC(0) },
        bitmap: 0,
        bits: std::ptr::null_mut(),
        size: (0, 0),
        backdrop: Vec::new(),
        backdrop_key: String::new(),
        walls: BTreeMap::new(),
        brush: 0,
        look_key: String::new(),
        verify: BTreeMap::new(),
    };
    tune(&mut app);
    app.draft = make_edit(&app, true, false, "Ask anything");
    app.synced_draft = text(&app.ui, "draft");
    set_text(app.draft, &app.synced_draft);
    place(&mut app);
    let lines = draft_lines(&app);
    if lines != app.draft_lines {
        app.draft_lines = lines;
        place(&mut app);
    }
    app
}

/// Request that the running Windows GUI window restore and take foreground focus.
pub fn request_focus() {
    let frame = FRAME.load(Ordering::Relaxed);
    if frame != 0 {
        unsafe { PostMessageW(frame, WM_FOCUS_INSTANCE, 0, 0); }
    }
}

pub fn open(root: String, load: impl FnOnce(&str) -> Result<(Json, Json, Vault)> + Send + 'static) -> Result<()> {
    let frame = create_frame("RLLM")?;
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    let workspace = root.clone();
    std::thread::Builder::new().spawn(move || {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| load(&workspace)))
            .unwrap_or_else(|_| Err("The desktop session could not be loaded".into()));
        if send.send(result).is_ok() {
            unsafe { PostMessageW(frame, WM_STARTUP, 0, 0); }
        }
    }).map_err(|error| format!("The desktop session could not start: {error}"))?;
    let mut message = Msg { hwnd: 0, message: 0, wparam: 0, lparam: 0, time: 0, point_x: 0, point_y: 0 };
    loop {
        let code = unsafe { GetMessageW(&mut message, 0, 0, 0) };
        if code < 0 {
            return Err("The desktop message loop failed".into());
        }
        if code == 0 {
            break;
        }
        if message.hwnd == frame && message.message == WM_STARTUP {
            if let Ok(result) = receive.try_recv() {
                let (state, ui, vault) = result?;
                let title = wide(&caption_for(&ui));
                let initial_root = chosen_work_tree(&state)
                    .unwrap_or_else(|| super::conversation_workspace_root(&state, &root));
                let mut app = session(frame, state, ui, vault, initial_root);
                if let Ok(dir) = std::env::var("RLLM_PILL_PROOF") {
                    if !dir.is_empty() {
                        let saved = capture_pill_proof(&mut app, &dir);
                        unsafe { DestroyWindow(frame); }
                        return saved;
                    }
                }
                let draft = app.draft;
                *APP.lock().map_err(|_| "Desktop session is unavailable".to_string())? = Some(app);
                unsafe {
                    SetWindowTextW(frame, title.as_ptr());
                    SetFocus(draft);
                    SetTimer(frame, 3, 15000, 0);
                    SetTimer(frame, 4, 180, 0);
                }
                invalidate(frame);
            }
            continue;
        }
        if key(&message) {
            continue;
        }
        unsafe {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    Ok(())
}
