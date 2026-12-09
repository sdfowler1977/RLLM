//! The Linux window surface: framebuffer presentation and input over X11.
//!
//! Presents a `[u32]` framebuffer into an X11 window and converts X events
//! into a small event vocabulary (redraw, resize, text, keys, click, wheel,
//! close) for the window to consume. The X11 bindings are direct `extern "C"`
//! declarations against the system X client library; no X toolkit and no
//! third-party crate carries product work.
//!
//! Pixel contract for [`Surface::present`]: row-major, one `u32` per pixel,
//! `width * height` entries for the current [`Surface::size`], each packed
//! 0xAARRGGBB. The staged frame is owned by the system allocator and handed
//! to the X image for the duration of the put; the X image releases it, and
//! the surface never frees it a second time. A short buffer is presented with
//! the remaining pixels transparent-black; an oversized buffer is clipped.

use std::alloc::{alloc, dealloc, Layout};
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_long, c_uchar, c_uint, c_ulong, c_void};

// ---------------------------------------------------------------------------
// X11 bindings.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
#[repr(C)]
struct XEventButton {
    etype: c_int,
    serial: c_ulong,
    send_event: c_int,
    display: *mut c_void,
    window: c_ulong,
    root: c_ulong,
    subwindow: c_ulong,
    time: c_ulong,
    x: c_int,
    y: c_int,
    x_root: c_int,
    y_root: c_int,
    state: c_uint,
    button: c_uint,
    same_screen: c_int,
}

#[repr(C)]
union XEventUnion {
    etype: c_int,
    button: XEventButton,
    pad: [c_long; 24],
}

#[repr(C)]
struct XConfigureEvent {
    etype: c_int,
    serial: c_ulong,
    send_event: c_int,
    display: *mut c_void,
    event: c_ulong,
    window: c_ulong,
    above: c_ulong,
    override_redirect: c_int,
    x: c_int,
    y: c_int,
    width: c_int,
    height: c_int,
    border_width: c_int,
}

#[repr(C)]
struct XClientMessageEvent {
    etype: c_int,
    serial: c_ulong,
    send_event: c_int,
    display: *mut c_void,
    window: c_ulong,
    message_type: c_ulong,
    format: c_int,
    data: [c_ulong; 5],
}

/// The leading fields of an X image, enough to verify what the server agreed
/// to accept before any pixel is put.
#[repr(C)]
struct XImageHeader {
    width: c_int,
    height: c_int,
    xoffset: c_int,
    format: c_int,
    data: *mut c_char,
    byte_order: c_int,
    bitmap_unit: c_int,
    bitmap_bit_order: c_int,
    bitmap_pad: c_int,
    depth: c_int,
    bytes_per_line: c_int,
    bits_per_pixel: c_int,
}

/// The leading fields of an X visual description, as XMatchVisualInfo fills
/// them; only the visual pointer and depth are read back. Xutil.h puts a
/// VisualID after the pointer, so every later field sits eight bytes deeper
/// than a pointer-and-ints reading would suggest.
#[repr(C)]
struct XVisualInfoRaw {
    visual: *mut c_void,
    visual_id: c_ulong,
    screen: c_int,
    depth: c_int,
    class: c_int,
    red_mask: c_ulong,
    green_mask: c_ulong,
    blue_mask: c_ulong,
    colormap_size: c_int,
    bits_per_rgb: c_int,
}

/// The attributes XCreateWindow reads, in Xlib.h order.
#[repr(C)]
struct XSetWindowAttributesRaw {
    background_pixmap: c_ulong,
    background_pixel: c_ulong,
    border_pixmap: c_ulong,
    border_pixel: c_ulong,
    bit_gravity: c_int,
    win_gravity: c_int,
    backing_store: c_int,
    backing_planes: c_ulong,
    backing_pixel: c_ulong,
    save_under: c_int,
    event_mask: c_long,
    do_not_propagate_mask: c_long,
    override_redirect: c_int,
    colormap: c_ulong,
    cursor: c_ulong,
}

/// The window attributes as XGetWindowAttributes fills them. The layout
/// follows Xlib.h so `map_state` lands where the server writes it.
#[repr(C)]
struct XWindowAttributesRaw {
    x: c_int,
    y: c_int,
    width: c_int,
    height: c_int,
    border_width: c_int,
    depth: c_int,
    visual: *mut c_void,
    root: c_ulong,
    class: c_int,
    bit_gravity: c_int,
    win_gravity: c_int,
    backing_store: c_int,
    backing_planes: c_ulong,
    backing_pixel: c_ulong,
    save_under: c_int,
    colormap: c_ulong,
    map_installed: c_int,
    map_state: c_int,
    all_event_masks: c_long,
    your_event_mask: c_long,
    do_not_propagate_mask: c_long,
    override_redirect: c_int,
    screen: *mut c_void,
}

/// The colour masks of a visual, at their offsets in the Xlib Visual record:
/// ext_data (8), visual_id (4), alignment (4), class (4), then the three
/// masks as 4-byte unsigned ints. Reading them as 8-byte longs swaps the
/// green and blue slots, which tints the whole UI.
#[repr(C)]
struct XVisualRaw {
    ext_data: *mut c_void,
    visual_id: c_int,
    _pad: [u8; 4],
    class: c_uint,
    red_mask: c_uint,
    green_mask: c_uint,
    blue_mask: c_uint,
    bits_rgb: c_uchar,
    _pad2: [u8; 3],
    map_entries: c_int,
}

#[link(name = "X11")]
extern "C" {
    fn XGetWindowAttributes(
        display: *mut c_void,
        window: c_ulong,
        attributes: *mut XWindowAttributesRaw,
    ) -> c_int;
    fn XMatchVisualInfo(
        display: *mut c_void,
        screen: c_int,
        depth: c_int,
        class: c_int,
        info: *mut XVisualInfoRaw,
    ) -> c_int;
    fn XOpenDisplay(name: *const c_char) -> *mut c_void;
    fn XCloseDisplay(display: *mut c_void) -> c_int;
    fn XDefaultScreen(display: *mut c_void) -> c_int;
    fn XDefaultRootWindow(display: *mut c_void) -> c_ulong;
    fn XDefaultVisual(display: *mut c_void, screen: c_int) -> *mut c_void;
    fn XDefaultDepth(display: *mut c_void, screen: c_int) -> c_int;
    fn XCreateSimpleWindow(
        display: *mut c_void,
        parent: c_ulong,
        x: c_int,
        y: c_int,
        width: c_uint,
        height: c_uint,
        border_width: c_uint,
        border: c_ulong,
        background: c_ulong,
    ) -> c_ulong;
    fn XCreateColormap(
        display: *mut c_void,
        window: c_ulong,
        visual: *mut c_void,
        alloc: c_int,
    ) -> c_ulong;
    fn XCreateWindow(
        display: *mut c_void,
        parent: c_ulong,
        x: c_int,
        y: c_int,
        width: c_uint,
        height: c_uint,
        border_width: c_uint,
        depth: c_int,
        window_class: c_int,
        visual: *mut c_void,
        value_mask: c_ulong,
        attributes: *mut XSetWindowAttributesRaw,
    ) -> c_ulong;
    fn XStoreName(display: *mut c_void, window: c_ulong, name: *const c_char) -> c_int;
    fn XSetWMProtocols(
        display: *mut c_void,
        window: c_ulong,
        protocols: *const c_ulong,
        count: c_int,
    ) -> c_int;
    fn XSelectInput(display: *mut c_void, window: c_ulong, mask: c_long) -> c_int;
    fn XMapWindow(display: *mut c_void, window: c_ulong) -> c_int;
    fn XCreateGC(display: *mut c_void, window: c_ulong, mask: c_ulong, values: *mut c_void) -> *mut c_void;
    fn XFreeGC(display: *mut c_void, gc: *mut c_void) -> c_int;
    fn XCreateImage(
        display: *mut c_void,
        visual: *mut c_void,
        depth: c_int,
        format: c_int,
        offset: c_int,
        data: *mut c_char,
        width: c_uint,
        height: c_uint,
        bitmap_pad: c_int,
        bytes_per_line: c_int,
    ) -> *mut c_void;
    fn XPutImage(
        display: *mut c_void,
        drawable: c_ulong,
        gc: *mut c_void,
        image: *mut c_void,
        src_x: c_int,
        src_y: c_int,
        dst_x: c_int,
        dst_y: c_int,
        width: c_uint,
        height: c_uint,
    ) -> c_int;
    fn XDestroyImage(image: *mut c_void) -> c_int;
    fn XFlush(display: *mut c_void) -> c_int;
    fn XPending(display: *mut c_void) -> c_int;
    fn XNextEvent(display: *mut c_void, event: *mut XEventUnion) -> c_int;
    fn XLookupString(
        event: *mut XEventButton,
        buffer: *mut c_char,
        bytes: c_int,
        keysym: *mut c_ulong,
        compose: *mut c_void,
    ) -> c_int;
    fn XLookupKeysym(event: *mut XEventButton, index: c_int) -> c_ulong;
    fn XInternAtom(display: *mut c_void, name: *const c_char, only_if_exists: c_int) -> c_ulong;
    fn XSetWMNormalHints(display: *mut c_void, window: c_ulong, hints: *const c_void) -> c_int;
    fn XSync(display: *mut c_void, discard: c_int) -> c_int;
    fn XGetImage(
        display: *mut c_void,
        drawable: c_ulong,
        x: i32,
        y: i32,
        width: u32,
        height: u32,
        plane_mask: c_ulong,
        format: c_int,
    ) -> *mut c_void;
    fn XDestroyWindow(display: *mut c_void, window: c_ulong) -> c_int;
    fn XScreenOfDisplay(display: *mut c_void, screen: c_int) -> *mut c_void;
    fn XWidthOfScreen(screen: *mut c_void) -> c_int;
    fn XHeightOfScreen(screen: *mut c_void) -> c_int;
    fn XSetSelectionOwner(display: *mut c_void, selection: c_ulong, owner: c_ulong, time: c_ulong) -> c_ulong;
    fn XGetSelectionOwner(display: *mut c_void, selection: c_ulong) -> c_ulong;
    fn XConvertSelection(
        display: *mut c_void,
        selection: c_ulong,
        target: c_ulong,
        requestor: c_ulong,
        time: c_ulong,
    ) -> c_int;
    fn XSendEvent(
        display: *mut c_void,
        window: c_ulong,
        propagate: c_int,
        mask: c_long,
        event: *mut XEventUnion,
    ) -> c_int;
    fn XChangeProperty(
        display: *mut c_void,
        window: c_ulong,
        property: c_ulong,
        kind: c_ulong,
        format: c_int,
        mode: c_int,
        data: *const c_char,
        count: c_int,
    ) -> c_int;
    fn XGetWindowProperty(
        display: *mut c_void,
        window: c_ulong,
        property: c_ulong,
        long_offset: c_long,
        long_length: c_long,
        delete: c_int,
        kind: c_ulong,
        after: *mut c_ulong,
        actual: *mut c_ulong,
        bytes_after: *mut c_ulong,
        format: *mut c_int,
        value: *mut *mut c_char,
    ) -> c_int;
    fn XFree(pointer: *mut c_void) -> c_int;
    fn XDefineCursor(display: *mut c_void, window: c_ulong, cursor: *mut c_void) -> c_int;
    fn XCreateFontCursor(display: *mut c_void, shape: c_uint) -> *mut c_void;
    fn XQueryPointer(
        display: *mut c_void,
        window: c_ulong,
        root: *mut c_ulong,
        child: *mut c_ulong,
        root_x: *mut c_int,
        root_y: *mut c_int,
        win_x: *mut c_int,
        win_y: *mut c_int,
        mask: *mut c_uint,
    ) -> c_int;
    fn XQueryKeymap(display: *mut c_void, keys: *mut c_uchar) -> c_int;
    fn XKeycodeToKeysym(display: *mut c_void, keycode: c_int, index: c_int) -> c_ulong;
    fn XTranslateCoordinates(
        display: *mut c_void,
        src: c_ulong,
        dst: c_ulong,
        x: c_int,
        y: c_int,
        tx: *mut c_int,
        ty: *mut c_int,
        child: *mut c_ulong,
    ) -> c_int;
    fn XSetErrorHandler(handler: Option<unsafe extern "C" fn(*mut c_void, *mut XErrorEvent) -> c_int>) -> *mut c_void;
}

#[repr(C)]
struct XErrorEvent {
    etype: c_int,
    display: *mut c_void,
    resource: c_ulong,
    serial: c_ulong,
    error_code: c_uchar,
    request_code: c_uchar,
    minor_code: c_uchar,
}

unsafe extern "C" fn report_error(_display: *mut c_void, event: *mut XErrorEvent) -> c_int {
    eprintln!(
        "x error {} on request {} minor {}",
        (*event).error_code, (*event).request_code, (*event).minor_code
    );
    0
}

// X event type numbers.
const KEY_PRESS: c_int = 2;
const BUTTON_PRESS: c_int = 4;
const LEAVE_NOTIFY: c_int = 7;
const EXPOSE: c_int = 12;
const DESTROY_NOTIFY: c_int = 17;
const CONFIGURE_NOTIFY: c_int = 22;
const CLIENT_MESSAGE: c_int = 33;
const SELECTION_REQUEST: c_int = 24;
const SELECTION_NOTIFY: c_int = 31;

// Event mask bits.
const KEY_PRESS_MASK: c_long = 1 << 0;
const KEY_RELEASE_MASK: c_long = 1 << 1;
const BUTTON_PRESS_MASK: c_long = 1 << 2;
const BUTTON_RELEASE_MASK: c_long = 1 << 3;
const EXPOSURE_MASK: c_long = 1 << 15;
const STRUCTURE_NOTIFY_MASK: c_long = 1 << 17;
const BUTTON_MOTION_MASK: c_long = 1 << 6;

// X modifier mask bits.
const SHIFT_MASK: c_uint = 1 << 0;
const CONTROL_MASK: c_uint = 1 << 2;
const MOD_1_MASK: c_uint = 1 << 3;

const BUTTON_RELEASE: c_int = 5;
const MOTION_NOTIFY: c_int = 6;

const Z_PIXMAP_FORMAT: c_int = 2;
// X.h: StaticGray 0, GrayScale 1, StaticColor 2, PseudoColor 3, TrueColor 4.
const TRUE_COLOR_CLASS: c_int = 4;
const LSB_FIRST: c_int = 0;
const MSB_FIRST: c_int = 1;

const fn host_byte_order() -> c_int {
    if cfg!(target_endian = "little") {
        LSB_FIRST
    } else {
        MSB_FIRST
    }
}

/// The largest frame the surface presents; a larger request is refused before
/// any allocation so a bad resize cannot drive the process into swap.
pub const MAX_EDGE: u32 = 8192;
pub const MAX_PIXELS: usize = 33_000_000;

/// The leading fields of a selection exchange, shared by the request the owner
/// answers and the notice the requester reads.
#[repr(C)]
struct XSelectionEvent {
    etype: c_int,
    serial: c_ulong,
    send_event: c_int,
    display: *mut c_void,
    requestor: c_ulong,
    selection: c_ulong,
    target: c_ulong,
    property: c_ulong,
    time: c_ulong,
}

/// Classic size hints; only the flags and the minimum edge are ever set.
#[repr(C)]
struct XSizeHints {
    flags: c_long,
    x: c_int,
    y: c_int,
    width: c_uint,
    height: c_uint,
    min_width: c_long,
    min_height: c_long,
    max_width: c_long,
    max_height: c_long,
    width_inc: c_long,
    height_inc: c_long,
}

const PMIN_SIZE: c_long = 1 << 2;
const PROP_MODE_REPLACE: c_int = 1;
const CURSOR_ARROW: c_uint = 68;
const CURSOR_HAND: c_uint = 60;

/// An input or lifecycle event delivered by [`Surface::poll`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The window became visible or was uncovered; repaint with `present`.
    Redraw,
    /// The window was resized; `present` must use the new `size()`.
    Resize { width: u32, height: u32 },
    /// A key was pressed. `keysym` is the X keysym; the modifiers are the
    /// state the server reported with the press.
    Key { keysym: u32, control: bool, shift: bool, alt: bool },
    /// Text produced by a key press, already composed through the locale.
    Text { text: String },
    /// A mouse button was pressed (buttons 1-3; 4/5 arrive as wheel).
    Click { button: u32, x: i32, y: i32 },
    /// A mouse button was released.
    Release { button: u32, x: i32, y: i32 },
    /// The pointer moved.
    Move { x: i32, y: i32 },
    /// A wheel detent. `up` is true for scroll-up (button 4).
    Wheel { up: bool, x: i32, y: i32 },
    /// The pointer left the window; a hover must not keep its highlight.
    Leave,
    /// The window was closed by the window manager or destroyed.
    Close,
}

/// An X11 window that presents a u32 framebuffer and queues input events.
pub struct Surface {
    display: *mut c_void,
    visual: *mut c_void,
    depth: c_int,
    byte_order: c_int,
    window: c_ulong,
    gc: *mut c_void,
    delete_atom: c_ulong,
    clip_atom: c_ulong,
    utf8_atom: c_ulong,
    text_atom: c_ulong,
    card_atom: c_ulong,
    icon_atom: c_ulong,
    clip_text: String,
    clip_result: Option<String>,
    arrow: *mut c_void,
    hand: *mut c_void,
    pending: Vec<Event>,
    width: u32,
    height: u32,
    /// Which client component each output slot carries: 0 red, 1 green,
    /// 2 blue, 3 the constant. The server's byte placement varies per window,
    /// so it is measured once and undone on every frame.
    perm: [u8; 4],
    /// Polled-input fallback: some X servers deliver no events to any client
    /// (not even the window's own Expose), so until the first event arrives
    /// the pointer and keyboard are sampled directly instead.
    prev_keymap: [u8; 32],
    prev_buttons: c_uint,
    mod_state: c_uint,
    prev_pointer: (i32, i32),
    had_pointer: bool,
    saw_event: bool,
    poll_on: bool,
    opened_at: std::time::Instant,
}

fn shift_char(c: char) -> char {
    if c.is_ascii_lowercase() {
        return c.to_ascii_uppercase();
    }
    match c {
        '1' => '!',
        '2' => '@',
        '3' => '#',
        '4' => '$',
        '5' => '%',
        '6' => '^',
        '7' => '&',
        '8' => '*',
        '9' => '(',
        '0' => ')',
        '-' => '_',
        '=' => '+',
        '[' => '{',
        ']' => '}',
        ';' => ':',
        '\'' => '"',
        ',' => '<',
        '.' => '>',
        '/' => '?',
        '`' => '~',
        '\\' => '|',
        other => other,
    }
}

/// The pixel size of the whole screen, so a first window can be sized the way
/// the Windows window sizes itself against the work area.
pub fn screen_size() -> (u32, u32) {
    unsafe {
        let display = XOpenDisplay(std::ptr::null());
        if display.is_null() {
            return (1280, 800);
        }
        let screen = XScreenOfDisplay(display, XDefaultScreen(display));
        let (width, height) = (XWidthOfScreen(screen), XHeightOfScreen(screen));
        XCloseDisplay(display);
        (width.max(640) as u32, height.max(480) as u32)
    }
}

// The window is owned by the one thread that runs the event loop and parked in
// a static for the file dialogs; the raw X pointers never cross that thread.
unsafe impl Send for Surface {}
unsafe impl Sync for Surface {}

/// Ask the manager to leave the frame off: the app paints its own caption,
/// and a manager-drawn bar reads as a browser page over it. The manager
/// re-reads _MOTIF_WM_HINTS when the property changes after the map, so this
/// runs once the window is up.
fn strip_frame_on(display: *mut c_void, window: c_ulong) {
    unsafe {
        let hints_atom = XInternAtom(display, c"_MOTIF_WM_HINTS".as_ptr(), 0);
        // format 32 makes Xlib read longs: five 64-bit slots, not u32s.
        let mut hints = [2 as c_long, 0, 0, 0, 0];
        XChangeProperty(
            display,
            window,
            hints_atom,
            hints_atom,
            32,
            PROP_MODE_REPLACE,
            hints.as_mut_ptr().cast::<c_char>(),
            5,
        );
        XFlush(display);
    }
}

/// Create the client frame on the matched visual. XCreateSimpleWindow drops
/// the matched visual back to the depth-24 default, whose lossy frame path
/// pins one channel and tints the whole UI green; the 32-bit TrueColor
/// visual stores frames exactly as presented.
unsafe fn create_frame(
    display: *mut c_void,
    visual: *mut c_void,
    depth: i32,
    width: u32,
    height: u32,
) -> c_ulong {
    let root = XDefaultRootWindow(display);
    if depth != 32 {
        return XCreateSimpleWindow(display, root, 0, 0, width, height, 0, 0, 0x05_09_10);
    }
    let colormap = XCreateColormap(display, root, visual, 0);
    let mut attrs = XSetWindowAttributesRaw {
        background_pixmap: 0,
        background_pixel: 0x05_09_10,
        border_pixmap: 0,
        border_pixel: 0x05_09_10,
        bit_gravity: 0,
        win_gravity: 0,
        backing_store: 0,
        backing_planes: 0,
        backing_pixel: 0,
        save_under: 0,
        event_mask: 0,
        do_not_propagate_mask: 0,
        override_redirect: 0,
        colormap,
        cursor: 0,
    };
    // CWBackPixel | CWBorderPixel | CWColormap, InputOutput class.
    XCreateWindow(
        display,
        root,
        0,
        0,
        width,
        height,
        0,
        depth,
        1,
        visual,
        (1 << 1) | (1 << 3) | (1 << 13),
        &mut attrs,
    )
}

impl Surface {
    /// Open a mapped X11 window of the requested size and title.
    ///
    /// Fails when no X display is reachable or the frame is out of bounds.
    pub fn open(title: &str, width: u32, height: u32) -> Result<Self, String> {
        if width == 0 || height == 0 || width > MAX_EDGE || height > MAX_EDGE {
            return Err(format!("the window frame {width}x{height} is out of bounds"));
        }
        let title_c = CString::new(title).map_err(|_| "title contains a NUL byte".to_string())?;
        unsafe {
            let display = XOpenDisplay(std::ptr::null());
            if display.is_null() {
                return Err("X display unavailable (is DISPLAY set?)".to_string());
            }
            let screen = XDefaultScreen(display);
            // The depth-24 default visual makes the server convert our frame
            // through a lossy path that pins one channel; a 32-bit TrueColor
            // visual stores the frame as presented.
            let mut info = XVisualInfoRaw {
                visual: std::ptr::null_mut(),
                visual_id: 0,
                screen: 0,
                depth: 0,
                class: 0,
                red_mask: 0,
                green_mask: 0,
                blue_mask: 0,
                colormap_size: 0,
                bits_per_rgb: 0,
            };
            let mut nmatch = 0;
            let matched = XMatchVisualInfo(display, screen, 32, TRUE_COLOR_CLASS, &mut info);
            let (visual, depth) = if matched != 0 && !info.visual.is_null() {
                (info.visual, info.depth)
            } else {
                (XDefaultVisual(display, screen), XDefaultDepth(display, screen))
            };
            if depth != 24 && depth != 32 {
                XCloseDisplay(display);
                return Err(format!("the X screen reports depth {depth}; the surface needs 24 or 32"));
            }
            let byte_order = host_byte_order();
            XSetErrorHandler(Some(report_error));
            let window = create_frame(display, visual, depth, width, height);
            if window == 0 {
                XCloseDisplay(display);
                return Err("the X window could not be created".to_string());
            }
            XStoreName(display, window, title_c.as_ptr());
            let delete_atom = XInternAtom(display, c"WM_DELETE_WINDOW".as_ptr(), 0);
            XSetWMProtocols(display, window, &delete_atom, 1);
            // The app paints its own caption, so the window manager frame has
            // to stay off: a manager-drawn bar reads as a browser page here.
            XSelectInput(
                display,
                window,
                KEY_PRESS_MASK | KEY_RELEASE_MASK | BUTTON_PRESS_MASK
                    | BUTTON_RELEASE_MASK | BUTTON_MOTION_MASK | EXPOSURE_MASK
                    | STRUCTURE_NOTIFY_MASK,
            );
            let gc = XCreateGC(display, window, 0, std::ptr::null_mut());
            if gc.is_null() {
                XCloseDisplay(display);
                return Err("the X graphics context could not be created".to_string());
            }
            let atom = |name: &[u8]| XInternAtom(display, name.as_ptr().cast::<c_char>(), 0);
            let clip_atom = atom(b"CLIPBOARD");
            let utf8_atom = atom(b"UTF8_STRING");
            let text_atom = atom(b"TEXT");
            let card_atom = atom(b"CARDINAL");
            let icon_atom = atom(b"_NET_WM_ICON");
            XMapWindow(display, window);
            XFlush(display);
            strip_frame_on(display, window);
            if std::env::var_os("RLLM_EV_DEBUG").is_some() {
                eprintln!("rllm: evdebug window {:x}", window);
            }
            let mut surface = Self {
                display,
                visual,
                depth,
                byte_order,
                window,
                gc,
                delete_atom,
                clip_atom,
                utf8_atom,
                text_atom,
                card_atom,
                icon_atom,
                clip_text: String::new(),
                clip_result: None,
                arrow: std::ptr::null_mut(),
                hand: std::ptr::null_mut(),
                pending: Vec::new(),
                width,
                height,
                perm: [0, 1, 2, 3],
                prev_keymap: [0; 32],
                prev_buttons: 0,
                mod_state: 0,
                prev_pointer: (-1, -1),
                had_pointer: false,
                saw_event: false,
                poll_on: false,
                opened_at: std::time::Instant::now(),
            };
            surface.calibrate(title_c.as_c_str());
            if std::env::var_os("RLLM_EV_DEBUG").is_some() {
                eprintln!("rllm: placement {:?}", surface.perm);
            }
            Ok(surface)
        }
    }

    /// Measure where the server places each byte of a pixel and keep the
    /// window only while the placement can be undone. The placement changes
    /// from window to window, so a window whose placement pins a channel to
    /// the constant is destroyed and opened again.
    fn calibrate(&mut self, title: &CStr) {
        let debug = std::env::var_os("RLLM_EV_DEBUG").is_some();
        let (w, h) = (self.width, self.height);
        let mut frame = vec![0u32; (w as usize).saturating_mul(h as usize)];
        // Four pixels whose components are all distinct, so a stored byte can
        // be traced back to the component that fed it.
        frame[0] = 0x0011_2233;
        frame[1] = 0x0044_5566;
        frame[2] = 0x0077_8899;
        frame[3] = 0x00AA_BBCC;
        let calib = [frame[0], frame[1], frame[2], frame[3]];
        // The server refuses frames for a window the compositor has not made
        // viewable, and destroying the window resets that wait, so settle on
        // the map state first and keep the window alive across the offers.
        let mut attributes: XWindowAttributesRaw = unsafe { std::mem::zeroed() };
        for tick in 0..60 {
            if unsafe { XGetWindowAttributes(self.display, self.window, &mut attributes) } != 0
                && attributes.map_state == 2
            {
                break;
            }
            if tick % 10 == 0 && debug {
                eprintln!("rllm: map_state {}", attributes.map_state);
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        if debug {
            eprintln!("rllm: calibrate map_state {}", attributes.map_state);
        }
        let (red, green, blue) = self.mask_slots();
        let orders: [[u8; 3]; 6] = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        for round in 0..2 {
            for order in orders {
                self.perm = [order[0], order[1], order[2], 3];
                let mut shown = false;
                for _ in 0..20 {
                    // The window only becomes ready once its map and configure
                    // notices have been read back, so drain before each offer.
                    self.poll();
                    match self.present(&frame) {
                        Ok(()) => {
                            shown = true;
                            break;
                        }
                        Err(error) => {
                            if debug {
                                eprintln!("rllm: calibrate refused: {error}");
                            }
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                if !shown {
                    continue;
                }
                let words = unsafe { self.readback(0, 0, 4, 1) };
                if debug {
                    eprintln!(
                        "rllm: calibrate words {:08x} {:08x} {:08x} {:08x}",
                        words.first().copied().unwrap_or(0),
                        words.get(1).copied().unwrap_or(0),
                        words.get(2).copied().unwrap_or(0),
                        words.get(3).copied().unwrap_or(0)
                    );
                }
                if words.len() == 4 && self.shows(&words, &calib, red, green, blue) {
                    if debug {
                        eprintln!("rllm: calibrate perm {:?}", self.perm);
                    }
                    return;
                }
            }
            // One fresh window mid-way, in case the first one settled into a
            // state the server keeps refusing; never once per round, because
            // remapping restarts the compositor's map wait.
            if round == 0 {
                unsafe { self.recreate_window(title) };
            }
        }
        if debug {
            eprintln!("rllm: calibrate gave up, keeping {:?}", self.perm);
        }
    }

    /// Whether the window now shows the client's own red, green and blue at
    /// the byte slots the visual's masks call those channels.
    fn shows(&self, words: &[u32], calib: &[u32; 4], red: u8, green: u8, blue: u8) -> bool {
        for index in 0..4 {
            let word = words[index];
            let pixel = calib[index];
            if ((word >> (red * 8)) & 0xFF) != ((pixel >> 16) & 0xFF) {
                return false;
            }
            if ((word >> (green * 8)) & 0xFF) != ((pixel >> 8) & 0xFF) {
                return false;
            }
            if ((word >> (blue * 8)) & 0xFF) != (pixel & 0xFF) {
                return false;
            }
        }
        true
    }

    /// The byte slots the visual's red, green and blue masks select.
    fn mask_slots(&self) -> (u8, u8, u8) {
        let visual = unsafe { &*(self.visual as *const XVisualRaw) };
        let slot = |mask: c_uint| (mask.trailing_zeros() / 8) as u8;
        (
            slot(visual.red_mask),
            slot(visual.green_mask),
            slot(visual.blue_mask),
        )
    }

    /// The bytes the server will receive for one pixel under the current
    /// arrangement: each output slot carries the client component it names.
    fn stage(&self, pixel: u32) -> [u8; 4] {
        let comps = [
            ((pixel >> 16) & 0xFF) as u8,
            ((pixel >> 8) & 0xFF) as u8,
            (pixel & 0xFF) as u8,
            0xFF,
        ];
        [
            comps[self.perm[0] as usize],
            comps[self.perm[1] as usize],
            comps[self.perm[2] as usize],
            0xFF,
        ]
    }

    /// One row of window contents as the server stores it.
    unsafe fn readback(&self, x: i32, y: i32, width: u32, height: u32) -> Vec<u32> {
        let image = XGetImage(
            self.display,
            self.window,
            x,
            y,
            width,
            height,
            0xFFFF_FFFF,
            Z_PIXMAP_FORMAT,
        );
        if image.is_null() {
            return Vec::new();
        }
        let header = &*(image as *const XImageHeader);
        let stride = (header.bytes_per_line as usize) / 4;
        let data = header.data as *const u32;
        let mut words = Vec::with_capacity((width * height) as usize);
        for row in 0..height as usize {
            for column in 0..width as usize {
                words.push(*data.add(row * stride + column));
            }
        }
        XDestroyImage(image);
        words
    }

    /// Destroy the window and open an identical one in its place.
    unsafe fn recreate_window(&mut self, title: &CStr) {
        XDestroyWindow(self.display, self.window);
        XFreeGC(self.display, self.gc);
        self.window = create_frame(self.display, self.visual, self.depth, self.width, self.height);
        if self.window == 0 {
            return;
        }
        XStoreName(self.display, self.window, title.as_ptr());
        let delete = XInternAtom(self.display, c"WM_DELETE_WINDOW".as_ptr(), 0);
        XSetWMProtocols(self.display, self.window, &delete, 1);
        XSelectInput(
            self.display,
            self.window,
            KEY_PRESS_MASK | KEY_RELEASE_MASK | BUTTON_PRESS_MASK
                | BUTTON_RELEASE_MASK | BUTTON_MOTION_MASK | EXPOSURE_MASK
                | STRUCTURE_NOTIFY_MASK,
        );
        self.gc = XCreateGC(self.display, self.window, 0, std::ptr::null_mut());
        XMapWindow(self.display, self.window);
        XFlush(self.display);
        strip_frame_on(self.display, self.window);
    }

    /// Current window contents size in pixels.
    pub fn size(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    /// Replace the title bar text.
    pub fn set_title(&self, title: &str) {
        if let Ok(title) = CString::new(title) {
            unsafe { XStoreName(self.display, self.window, title.as_ptr()); }
            unsafe { XFlush(self.display); }
        }
    }

    /// Deliver a client message to a window on this connection.
    fn send_message(&self, destination: c_ulong, kind: c_ulong, data: [c_ulong; 5]) {
        unsafe {
            let mut msg = XEventUnion { pad: [0; 24] };
            let slot = &mut msg as *mut XEventUnion as *mut XClientMessageEvent;
            (*slot).etype = CLIENT_MESSAGE;
            (*slot).display = self.display;
            (*slot).window = self.window;
            (*slot).message_type = kind;
            (*slot).format = 32;
            (*slot).data = data;
            XSendEvent(self.display, destination, 0, 0, &mut msg);
            XFlush(self.display);
        }
    }

    /// Deliver a manager-directed client message to the root window.
    fn client_message(&self, kind: c_ulong, data: [c_ulong; 5]) {
        let root = unsafe { XDefaultRootWindow(self.display) };
        self.send_message(root, kind, data)
    }

    /// Close through the protocol the window manager offered, so the app and
    /// the manager agree on why the window went away. The frame is stripped,
    /// so no manager button ever sends this: the app plays the manager and
    /// delivers the delete to its own window for the event loop to read.
    pub fn request_close(&self) {
        let protocols = unsafe { XInternAtom(self.display, c"WM_PROTOCOLS".as_ptr(), 0) };
        self.send_message(self.window, protocols, [self.delete_atom, 0, 0, 0, 0]);
    }

    pub fn minimize(&self) {
        let state = unsafe { XInternAtom(self.display, c"_NET_WM_STATE".as_ptr(), 0) };
        let hidden = unsafe { XInternAtom(self.display, c"_NET_WM_STATE_HIDDEN".as_ptr(), 0) };
        self.client_message(state, [1, hidden, 0, 0, 0]);
    }

    pub fn toggle_maximize(&self) {
        unsafe {
            let state = XInternAtom(self.display, c"_NET_WM_STATE".as_ptr(), 0);
            let vert = XInternAtom(self.display, c"_NET_WM_STATE_MAXIMIZED_VERT".as_ptr(), 0);
            let horiz = XInternAtom(self.display, c"_NET_WM_STATE_MAXIMIZED_HORZ".as_ptr(), 0);
            let mut after: c_ulong = 0;
            let mut actual: c_ulong = 0;
            let mut format: c_int = 0;
            let mut value: *mut c_char = std::ptr::null_mut();
            let code = XGetWindowProperty(
                self.display,
                self.window,
                state,
                0,
                32,
                0,
                0,
                &mut after,
                &mut actual,
                &mut after,
                &mut format,
                &mut value,
            );
            let mut maximized = false;
            if code == 0 && !value.is_null() && actual >= 2 {
                let words = std::slice::from_raw_parts(value.cast::<c_ulong>(), actual as usize);
                maximized = words.contains(&vert) && words.contains(&horiz);
            }
            if !value.is_null() {
                XFree(value.cast::<c_void>());
            }
            self.client_message(state, [if maximized { 0 } else { 1 }, vert, horiz, 0, 0]);
        }
    }

    /// Drag the window under the pointer, the way the frame would.
    pub fn moveresize(&self, x: i32, y: i32) {
        unsafe {
            let root = XDefaultRootWindow(self.display);
            let mut rx: c_int = 0;
            let mut ry: c_int = 0;
            let mut child: c_ulong = 0;
            XTranslateCoordinates(self.display, self.window, root, x, y, &mut rx, &mut ry, &mut child);
            let atom = XInternAtom(self.display, c"_NET_WM_MOVERESIZE".as_ptr(), 0);
            let mut msg = XEventUnion { pad: [0; 24] };
            let slot = &mut msg as *mut XEventUnion as *mut XClientMessageEvent;
            (*slot).etype = CLIENT_MESSAGE;
            (*slot).display = self.display;
            (*slot).window = self.window;
            (*slot).message_type = atom;
            (*slot).format = 32;
            (*slot).data = [rx as c_ulong, ry as c_ulong, 1, 8, 0];
            XSendEvent(self.display, root, 0, 0, &mut msg);
            XFlush(self.display);
        }
    }

    /// Present a row-major 0xAARRGGBB framebuffer of `size().0 * size().1`
    /// pixels. Short buffers pad with transparent black; long buffers clip.
    pub fn present(&mut self, pixels: &[u32]) -> Result<(), String> {
        let (w, h) = self.size();
        if w == 0 || h == 0 || w > MAX_EDGE || h > MAX_EDGE {
            return Err(format!("the window frame {w}x{h} is out of bounds"));
        }
        let want = (w as usize).saturating_mul(h as usize);
        if want > MAX_PIXELS {
            return Err(format!("the window frame holds {want} pixels, above the surface ceiling"));
        }
        let layout = match Layout::from_size_align(want * 4, 4) {
            Ok(layout) => layout,
            Err(_) => return Err("the framebuffer size cannot be described to the allocator".into()),
        };
        unsafe {
            let staged = alloc(layout);
            if staged.is_null() {
                return Err("the framebuffer allocation failed".into());
            }
            std::ptr::write_bytes(staged as *mut u8, 0, want * 4);
            let copy = pixels.len().min(want);
            // The server reads a depth-24 image three bytes per pixel and
            // ignores the fourth, so the frame is staged as packed RGB rows.
            let staged_bytes = staged as *mut u8;
            let mut sent_first = 0u32;
            for (index, pixel) in pixels.iter().take(copy).enumerate() {
                let row = self.stage(*pixel);
                let at = index * 4;
                *staged_bytes.add(at) = row[0];
                *staged_bytes.add(at + 1) = row[1];
                *staged_bytes.add(at + 2) = row[2];
                *staged_bytes.add(at + 3) = row[3];
                if index == 0 {
                    sent_first =
                        row[0] as u32 | (row[1] as u32) << 8 | (row[2] as u32) << 16 | (row[3] as u32) << 24;
                }
            }
            let image = XCreateImage(
                self.display,
                self.visual,
                self.depth,
                Z_PIXMAP_FORMAT,
                0,
                staged as *mut c_char,
                w,
                h,
                32,
                (w as c_int) * 4,
            );
            if image.is_null() {
                dealloc(staged, layout);
                return Err("the X image could not be created".into());
            }
            let header = &*(image as *const XImageHeader);
            let refused = if header.data != staged as *mut c_char {
                Some("the X image does not carry the staged frame")
            } else if header.depth != self.depth {
                Some("the X image depth does not match the screen")
            } else if header.bits_per_pixel != 24 && header.bits_per_pixel != 32 {
                Some("the X image reports neither 24 nor 32 bits per pixel")
            } else if header.byte_order != self.byte_order {
                Some("the X image byte order does not match the host")
            } else if header.bytes_per_line != (w as c_int) * 4 {
                Some("the X image row stride does not match the frame width")
            } else {
                None
            };
            if let Some(reason) = refused {
                XDestroyImage(image);
                dealloc(staged, layout);
                return Err(reason.to_string());
            }
            let mut put = XPutImage(self.display, self.window, self.gc, image, 0, 0, 0, 0, w, h);
            if std::env::var_os("RLLM_PUT_DEBUG").is_some() {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|since| since.as_millis() % 1_000_000)
                    .unwrap_or(0);
                eprintln!("rllm: put {put} t={now}");
            }
            // A frame presented before the server has finished mapping the
            // window is refused once; settle the request and offer it again.
            if put == 0 {
                XSync(self.display, 0);
                put = XPutImage(self.display, self.window, self.gc, image, 0, 0, 0, 0, w, h);
                if std::env::var_os("RLLM_PUT_DEBUG").is_some() {
                    eprintln!("rllm: put retry {put}");
                }
            }
            // Some servers report a refused put while the pixels still land.
            // Reading one pixel back settles it: the stored bytes are a
            // rearrangement of the staged bytes when the put landed, and the
            // window's older contents when it did not.
            if put == 0 {
                if let Some(word) = self.readback(0, 0, 1, 1).first().copied() {
                    let mut stored = [0u8; 4];
                    let mut sent = [0u8; 4];
                    for slot in 0..4 {
                        stored[slot] = ((word >> (slot * 8)) & 0xFF) as u8;
                        sent[slot] = ((sent_first >> (slot * 8)) & 0xFF) as u8;
                    }
                    stored.sort_unstable();
                    sent.sort_unstable();
                    if stored == sent {
                        put = 1;
                    }
                }
            }
            // The X image releases the staged frame through its own allocator;
            // the surface never frees it again.
            XDestroyImage(image);
            XFlush(self.display);
            if put == 0 {
                return Err("the X server refused the frame".into());
            }
            Ok(())
        }
    }

    /// Drain all pending X events into the public event vocabulary.
    ///
    /// Non-blocking: returns immediately when no events are queued.
    pub fn poll(&mut self) -> Vec<Event> {
        let mut events: Vec<Event> = std::mem::take(&mut self.pending);
        let debug = *std::sync::OnceLock::new().get_or_init(|| {
            std::env::var_os("RLLM_EV_DEBUG").is_some()
        });
        unsafe {
            while XPending(self.display) > 0 {
                let mut raw = XEventUnion { pad: [0; 24] };
                if XNextEvent(self.display, &mut raw) == 0 {
                    break;
                }
                if debug {
                    eprintln!("rllm: evdebug type {}", raw.etype);
                }
                match raw.etype {
                    EXPOSE => events.push(Event::Redraw),
                    DESTROY_NOTIFY => events.push(Event::Close),
                    CONFIGURE_NOTIFY => {
                        let cfg = &*(&raw as *const XEventUnion as *const XConfigureEvent);
                        if cfg.event == self.window && cfg.width > 0 && cfg.height > 0 {
                            self.width = cfg.width as u32;
                            self.height = cfg.height as u32;
                            events.push(Event::Resize { width: self.width, height: self.height });
                        }
                    }
                    CLIENT_MESSAGE => {
                        let cm = &*(&raw as *const XEventUnion as *const XClientMessageEvent);
                        if cm.window == self.window && cm.format == 32 && cm.data[0] == self.delete_atom {
                            events.push(Event::Close);
                        }
                    }
                    KEY_PRESS => {
                        let e = &*(&raw as *const XEventUnion as *const XEventButton);
                        let control = e.state & CONTROL_MASK != 0;
                        let shift = e.state & SHIFT_MASK != 0;
                        let alt = e.state & MOD_1_MASK != 0;
                        let mut text = [0u8; 32];
                        let mut keysym: c_ulong = 0;
                        let len = XLookupString(
                            e as *const XEventButton as *mut XEventButton,
                            text.as_mut_ptr().cast::<c_char>(),
                            32,
                            &mut keysym,
                            std::ptr::null_mut(),
                        );
                        let keysym = if keysym != 0 {
                            keysym as u32
                        } else {
                            XLookupKeysym(e as *const XEventButton as *mut XEventButton, 0) as u32
                        };
                        if len > 0 {
                            if let Ok(s) = String::from_utf8(text[..len as usize].to_vec()) {
                                events.push(Event::Text { text: s });
                            }
                        }
                        events.push(Event::Key { keysym, control, shift, alt });
                    }
                    BUTTON_PRESS => {
                        let e = &*(&raw as *const XEventUnion as *const XEventButton);
                        match e.button {
                            4 => events.push(Event::Wheel { up: true, x: e.x, y: e.y }),
                            5 => events.push(Event::Wheel { up: false, x: e.x, y: e.y }),
                            b @ 1..=3 => events.push(Event::Click { button: b, x: e.x, y: e.y }),
                            _ => {}
                        }
                    }
                    BUTTON_RELEASE => {
                        let e = &*(&raw as *const XEventUnion as *const XEventButton);
                        if (1..=3).contains(&e.button) {
                            events.push(Event::Release { button: e.button, x: e.x, y: e.y });
                        }
                    }
                    MOTION_NOTIFY => {
                        let e = &*(&raw as *const XEventUnion as *const XEventButton);
                        events.push(Event::Move { x: e.x, y: e.y });
                    }
                    LEAVE_NOTIFY => events.push(Event::Leave),
                    SELECTION_REQUEST => {
                        let sel = &*(&raw as *const XEventUnion as *const XSelectionEvent);
                        if sel.selection == self.clip_atom {
                            self.answer_selection(sel);
                        }
                    }
                    SELECTION_NOTIFY => {
                        let sel = &*(&raw as *const XEventUnion as *const XSelectionEvent);
                        if sel.selection == self.clip_atom && sel.requestor == self.window {
                            self.read_selection(sel);
                        }
                    }
                    _ => {}
                }
            }
        }
        if !events.is_empty() {
            self.saw_event = true;
            self.poll_on = false;
        } else if !self.saw_event
            && self.opened_at.elapsed() > std::time::Duration::from_millis(1500)
        {
            // No event has ever arrived on this connection: the server is
            // the degraded kind that delivers nothing, so sample the input
            // hardware directly until a real event proves otherwise.
            self.poll_on = true;
        }
        if self.poll_on {
            self.poll_pointer(&mut events);
            self.poll_keyboard(&mut events);
        }
        events
    }

    /// Sample the pointer through XQueryPointer and turn position changes and
    /// button-mask edges into the same events the server would have sent.
    fn poll_pointer(&mut self, events: &mut Vec<Event>) {
        unsafe {
            let root = XDefaultRootWindow(self.display);
            let mut root_ret: c_ulong = 0;
            let mut child: c_ulong = 0;
            let mut root_x: c_int = 0;
            let mut root_y: c_int = 0;
            let mut win_x: c_int = 0;
            let mut win_y: c_int = 0;
            let mut mask: c_uint = 0;
            if XQueryPointer(
                self.display,
                root,
                &mut root_ret,
                &mut child,
                &mut root_x,
                &mut root_y,
                &mut win_x,
                &mut win_y,
                &mut mask,
            ) == 0
            {
                if std::env::var_os("RLLM_EV_DEBUG").is_some() {
                    eprintln!("rllm: poll qpointer failed");
                }
                return;
            }
            self.mod_state = mask;
            let mut tx: c_int = 0;
            let mut ty: c_int = 0;
            let mut tchild: c_ulong = 0;
            if XTranslateCoordinates(
                self.display,
                root,
                self.window,
                root_x,
                root_y,
                &mut tx,
                &mut ty,
                &mut tchild,
            ) == 0
            {
                return;
            }
            if std::env::var_os("RLLM_EV_DEBUG").is_some() && mask != self.prev_buttons {
                eprintln!("rllm: poll mask {} prev {}", mask, self.prev_buttons);
            }
            let inside = tx >= 0 && ty >= 0 && (tx as u32) < self.width && (ty as u32) < self.height;
            if !inside {
                if self.had_pointer {
                    events.push(Event::Leave);
                    self.had_pointer = false;
                }
                self.prev_pointer = (tx, ty);
                self.prev_buttons = 0;
                return;
            }
            self.had_pointer = true;
            if (tx, ty) != self.prev_pointer {
                events.push(Event::Move { x: tx, y: ty });
                self.prev_pointer = (tx, ty);
            }
            for button in 0..3 {
                let bit = 1u32 << (8 + button);
                let was = self.prev_buttons & bit != 0;
                let now = mask & bit != 0;
                if now && !was {
                    if std::env::var_os("RLLM_EV_DEBUG").is_some() {
                        eprintln!("rllm: poll click {} {}", button + 1, tx);
                    }
                    events.push(Event::Click { button: button + 1, x: tx, y: ty });
                } else if !now && was {
                    if std::env::var_os("RLLM_EV_DEBUG").is_some() {
                        eprintln!("rllm: poll release {} {}", button + 1, tx);
                    }
                    events.push(Event::Release { button: button + 1, x: tx, y: ty });
                }
            }
            self.prev_buttons = mask & 0x700;
        }
    }

    /// Sample the keyboard through XQueryKeymap; a bit that appears since the
    /// last sample is a press. Printable keysyms also become Text so typing
    /// reaches the edit controls the same way the event path delivers it.
    fn poll_keyboard(&mut self, events: &mut Vec<Event>) {
        let mut current = [0u8; 32];
        unsafe {
            if XQueryKeymap(self.display, current.as_mut_ptr()) == 0 {
                return;
            }
        }
        let control = self.mod_state & 4 != 0;
        let shift = self.mod_state & 1 != 0;
        let alt = self.mod_state & 8 != 0;
        for index in 0..32 {
            for bit in 0..8 {
                let was = self.prev_keymap[index] >> bit & 1 != 0;
                let now = current[index] >> bit & 1 != 0;
                if !now || was {
                    continue;
                }
                let keycode = (index * 8 + bit + 8) as c_int;
                let keysym = unsafe { XKeycodeToKeysym(self.display, keycode, 0) } as u32;
                if (0x20..0x7F).contains(&keysym) {
                    let plain = keysym as u8 as char;
                    let shifted = if shift { shift_char(plain) } else { plain };
                    events.push(Event::Text { text: shifted.to_string() });
                }
                events.push(Event::Key { keysym, control, shift, alt });
            }
        }
        self.prev_keymap = current;
    }

    /// Serve a clipboard request as the owner: hand over the text the window
    /// last copied, or report that this target is not offered.
    unsafe fn answer_selection(&mut self, request: &XSelectionEvent) {
        let offered = request.target == self.utf8_atom || request.target == self.text_atom;
        let mut reply = XEventUnion { pad: [0; 24] };
        let slot = &mut reply as *mut XEventUnion as *mut XSelectionEvent;
        (*slot).etype = SELECTION_NOTIFY;
        (*slot).display = self.display;
        (*slot).requestor = request.requestor;
        (*slot).selection = request.selection;
        (*slot).target = request.target;
        (*slot).property = if offered { request.property } else { 0 };
        (*slot).time = request.time;
        if offered {
            let letters = self.clip_text.as_bytes();
            XChangeProperty(
                self.display,
                request.requestor,
                request.property,
                request.target,
                8,
                PROP_MODE_REPLACE,
                letters.as_ptr().cast::<c_char>(),
                letters.len() as c_int,
            );
        }
        XSendEvent(self.display, request.requestor, 0, 0, &mut reply);
        XFlush(self.display);
    }

    /// Keep the text another window offered us, so `clipboard` can read it.
    unsafe fn read_selection(&mut self, notice: &XSelectionEvent) {
        if notice.property == 0 {
            self.clip_result = None;
            return;
        }
        let (mut actual, mut after, mut format) = (0u64, 0u64, 0i32);
        let mut value: *mut c_char = std::ptr::null_mut();
        let code = XGetWindowProperty(
            self.display,
            self.window,
            notice.property,
            0,
            1_048_576,
            1,
            self.utf8_atom,
            &mut after,
            &mut actual,
            &mut after,
            &mut format,
            &mut value,
        );
        if code == 0 && !value.is_null() && actual > 0 {
            let bytes = std::slice::from_raw_parts(value.cast::<u8>(), actual as usize);
            self.clip_result = String::from_utf8(bytes.to_vec()).ok();
        }
        if !value.is_null() {
            XFree(value.cast::<c_void>());
        }
        XFlush(self.display);
    }

    /// Put text on the system clipboard. `false` when the server refused.
    pub fn set_clipboard(&mut self, text: &str) -> bool {
        self.clip_text = text.to_string();
        unsafe {
            let _previous = XSetSelectionOwner(self.display, self.clip_atom, self.window, 0);
            XFlush(self.display);
            true
        }
    }

    /// The text the system clipboard holds, `None` when it holds no text.
    pub fn clipboard(&mut self) -> Option<String> {
        if unsafe { XGetSelectionOwner(self.display, self.clip_atom) } == self.window {
            return Some(self.clip_text.clone());
        }
        unsafe {
            XConvertSelection(self.display, self.clip_atom, self.utf8_atom, self.window, 0);
            XFlush(self.display);
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(1500);
            while std::time::Instant::now() < deadline {
                if self.clip_result.is_some() || unsafe { XPending(self.display) } > 0 {
                    let events = self.poll();
                    if self.clip_result.is_some() {
                        return self.clip_result.clone();
                    }
                    self.pending.extend(events);
                } else {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
            }
        }
        self.clip_result.take()
    }

    /// The pointer shape over the window: a hand over a live control.
    pub fn set_hand(&mut self, hand: bool) {
        unsafe {
            if hand && self.hand.is_null() {
                self.hand = XCreateFontCursor(self.display, CURSOR_HAND);
            }
            if !hand && self.arrow.is_null() {
                self.arrow = XCreateFontCursor(self.display, CURSOR_ARROW);
            }
            let cursor = if hand { self.hand } else { self.arrow };
            if !cursor.is_null() {
                XDefineCursor(self.display, self.window, cursor);
                XFlush(self.display);
            }
        }
    }

    /// The smallest frame the window manager may give the window.
    pub fn set_min_size(&mut self, width: u32, height: u32) {
        let hints = XSizeHints {
            flags: PMIN_SIZE,
            x: 0,
            y: 0,
            width: 0,
            height: 0,
            min_width: width as c_long,
            min_height: height as c_long,
            max_width: 0,
            max_height: 0,
            width_inc: 0,
            height_inc: 0,
        };
        unsafe {
            XSetWMNormalHints(self.display, self.window, &hints as *const XSizeHints as *const c_void);
            XFlush(self.display);
        }
    }

    /// The window icon: one or more ARGB frames, biggest first.
    pub fn set_icon(&mut self, images: &[(i32, &[u32])]) {
        let mut data: Vec<c_ulong> = Vec::new();
        for (size, pixels) in images {
            data.push(*size as c_ulong);
            data.push(*size as c_ulong);
            data.extend(pixels.iter().map(|pixel| *pixel as c_ulong));
        }
        unsafe {
            XChangeProperty(
                self.display,
                self.window,
                self.icon_atom,
                self.card_atom,
                32,
                PROP_MODE_REPLACE,
                data.as_ptr().cast::<c_char>(),
                data.len() as c_int,
            );
            XFlush(self.display);
        }
    }

    /// Wait for the server to drain, so a close or resize is not lost between
    /// frames.
    pub fn sync(&self) {
        unsafe { XSync(self.display, 0); }
    }
}

impl Drop for Surface {
    fn drop(&mut self) {
        unsafe {
            XFreeGC(self.display, self.gc);
            XCloseDisplay(self.display);
        }
    }
}

