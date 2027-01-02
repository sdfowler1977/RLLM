//! The Linux window. The core says what is on screen, `arrange` lays it out,
//! `raster` draws it, `font` measures and paints the text, `surface` owns the
//! X11 window, and this file owns the window itself: the pixel surface, the
//! text boxes, the pointer and the keyboard. It mirrors the Windows window
//! action for action so both platforms answer the core the same way.
use super::{advance_shown, get, obj, s, text, Bool, Json, Null, Num, Result, Vault};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;
use std::sync::mpsc;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

#[path = "arrange.rs"]
mod arrange;
#[path = "font.rs"]
mod font;
#[path = "jpeg.rs"]
mod jpeg;
#[path = "picture.rs"]
mod picture;
#[path = "raster.rs"]
mod raster;
#[path = "surface.rs"]
mod surface;

use arrange::{compose, rows, Item, Pal, Ruler, Scene, View, BODY, FACES, FONTS, RIGHT, SPACED};
use font::Role;
use raster::{over, with_alpha, Canvas, Glyph, Picture};
use surface::{Event, Surface};

const KEY_ESCAPE: u32 = 0xFF_1B;
const KEY_RETURN: u32 = 0xFF_0D;
const KEY_KP_ENTER: u32 = 0xFF_8D;
const KEY_TAB: u32 = 0xFF_09;
const KEY_BACKSPACE: u32 = 0xFF_08;
const KEY_DELETE: u32 = 0xFF_FF;
const KEY_LEFT: u32 = 0xFF_51;
const KEY_UP: u32 = 0xFF_52;
const KEY_RIGHT: u32 = 0xFF_53;
const KEY_DOWN: u32 = 0xFF_54;
const KEY_HOME: u32 = 0xFF_50;
const KEY_END: u32 = 0xFF_57;

fn px(dp: i32, dpi: u32) -> i32 {
    dp * dpi as i32 / 96
}

fn digest(value: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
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

/// Measures text the way the Windows window measures it with DrawTextW, so
/// the composer lays out the same pages on both platforms.
struct Gauge<'a> {
    role: Role,
    sizes: [i32; FONTS],
    lines: [i32; FONTS],
    memo: &'a mut BTreeMap<(u64, usize, i32), i32>,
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
        let family = font::family(self.role, FACES[font].1);
        let size = self.sizes[font];
        let wrapped = family.wrap(value, width.max(1), size, 0);
        let tall = (wrapped.len().max(1) as i32) * family.line(size);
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
        let family = font::family(self.role, FACES[font].1);
        // Measured the way it is drawn, plus the pair of pixels GDI's
        // single-line rectangle always carries.
        let wide = family.width(value, self.sizes[font], 0) + 2;
        self.memo.insert(key, wide);
        wide
    }

    fn line(&self, font: usize) -> i32 {
        self.lines[font]
    }
}

// ------------------------------------------------------------------ text edit

/// One text box the person is editing, with the undo history the Windows edit
/// controls carry. Indices are character indices, the way the edit itself
/// counts them.
struct Edit {
    text: String,
    caret: usize,
    sel: Option<(usize, usize)>,
    undo: Vec<String>,
    redo: Vec<String>,
}

impl Edit {
    fn new(text: &str) -> Edit {
        Edit { text: text.to_string(), caret: text.chars().count(), sel: None, undo: Vec::new(), redo: Vec::new() }
    }

    fn chars(&self) -> Vec<char> {
        self.text.chars().collect()
    }

    fn byte(&self, index: usize) -> usize {
        self.text.char_indices().nth(index).map(|(at, _)| at).unwrap_or(self.text.len())
    }

    fn remember(&mut self) {
        self.undo.push(self.text.clone());
        if self.undo.len() > 128 {
            self.undo.remove(0);
        }
        self.redo.clear();
    }

    fn undo_one(&mut self) {
        if let Some(prior) = self.undo.pop() {
            self.redo.push(self.text.clone());
            self.text = prior;
            self.caret = self.caret.min(self.chars().len());
            self.sel = None;
        }
    }

    fn redo_one(&mut self) {
        if let Some(prior) = self.redo.pop() {
            self.undo.push(self.text.clone());
            self.text = prior;
            self.caret = self.caret.min(self.chars().len());
            self.sel = None;
        }
    }

    fn insert(&mut self, value: &str) {
        self.remember();
        if let Some((from, to)) = self.sel.take() {
            let start = self.byte(from);
            let end = self.byte(to);
            self.text.replace_range(start..end, "");
            self.caret = from;
        }
        let at = self.byte(self.caret);
        self.text.insert_str(at, value);
        self.caret += value.chars().count();
    }

    fn take_selection(&mut self) -> String {
        let Some((from, to)) = self.sel.take() else { return String::new() };
        let start = self.byte(from);
        let end = self.byte(to);
        let held: String = self.text[start..end].chars().collect();
        self.remember();
        self.text.replace_range(start..end, "");
        self.caret = from;
        held
    }

    fn cut(&mut self) -> String {
        let held = self.take_selection();
        held
    }

    fn selected(&self) -> &str {
        self.sel.map_or("", |(from, to)| &self.text[self.byte(from)..self.byte(to)])
    }

    fn backspace(&mut self) {
        self.remember();
        if let Some((from, to)) = self.sel.take() {
            let start = self.byte(from);
            let end = self.byte(to);
            self.text.replace_range(start..end, "");
            self.caret = from;
            return;
        }
        if self.caret == 0 {
            return;
        }
        let at = self.byte(self.caret);
        let prior = self.text[..at].chars().count() - 1;
        let start = self.byte(prior);
        self.text.replace_range(start..at, "");
        self.caret = prior;
    }

    fn delete(&mut self) {
        self.remember();
        if let Some((from, to)) = self.sel.take() {
            let start = self.byte(from);
            let end = self.byte(to);
            self.text.replace_range(start..end, "");
            self.caret = from;
            return;
        }
        let count = self.chars().len();
        if self.caret >= count {
            return;
        }
        let at = self.byte(self.caret);
        let next = self.byte(self.caret + 1);
        self.text.replace_range(at..next, "");
    }

    fn select_all(&mut self) {
        let count = self.chars().len();
        self.sel = Some((0, count));
        self.caret = count;
    }

    fn move_caret(&mut self, index: usize, extend: bool) {
        let count = self.chars().len();
        let target = index.clamp(0, count);
        if extend {
            let anchor = self.sel.map(|(from, _)| from).unwrap_or(self.caret);
            self.caret = target;
            self.sel = Some(if anchor <= target { (anchor, target) } else { (target, anchor) });
        } else {
            self.caret = target;
            self.sel = None;
        }
    }

    fn home(&mut self, extend: bool) {
        self.move_caret(0, extend);
    }

    fn end(&mut self, extend: bool) {
        let count = self.chars().len();
        self.move_caret(count, extend);
    }
}

/// The visual lines of one edit, with the character range each line holds.
/// The same greedy rule the font uses to wrap, kept so the caret and the
/// painted text agree on where every line begins.
fn wrap_indexed(text: &str, width: i32, family: &font::Family, size: i32, extra: i32) -> Vec<(usize, usize)> {
    let chars: Vec<char> = text.chars().collect();
    let mut lines = Vec::new();
    let mut start = 0;
    let ends = chars.iter().enumerate().filter_map(|(at, c)| (*c == '\n').then_some(at))
        .chain(std::iter::once(chars.len()));
    for end in ends {
        let mut at = start;
        let mut space = None;
        while at < end {
            let row: String = chars[start..=at].iter().collect();
            if at > start && family.width(&row, size, extra) > width {
                let stop = space.unwrap_or(at);
                lines.push((start, stop));
                start = stop;
                at = stop;
                space = None;
            } else {
                at += 1;
                if chars[at - 1] == ' ' {
                    space = Some(at);
                }
            }
        }
        lines.push((start, end));
        start = end + 1;
    }
    lines
}

// ------------------------------------------------------------------ window state

#[derive(Clone, Copy, PartialEq)]
enum Focus {
    None,
    Draft,
    Field(usize),
}

struct FieldState {
    key: String,
    edit: Edit,
    multiline: bool,
    secret: bool,
    hint: String,
}

struct VerifyChoice {
    key: String,
    expanded: bool,
}

#[derive(Clone)]
struct Entry {
    name: String,
    directory: bool,
}

enum PickKind {
    Folder,
    Open(String),
    Save,
}

/// One of the file and folder dialogs the Windows window shows over itself.
/// The Linux window draws the same request in its own language.
struct Pick {
    title: String,
    kind: PickKind,
    directory: std::path::PathBuf,
    entries: Vec<Entry>,
    at: usize,
    top: usize,
    name: Edit,
    confirm: bool,
    error: String,
    reply: mpsc::Sender<std::result::Result<Option<String>, String>>,
}

struct App {
    state: Json,
    ui: Json,
    vault: Vault,
    root: String,
    role: Role,
    sizes: [i32; FONTS],
    lines: [i32; FONTS],
    memo: BTreeMap<(u64, usize, i32), i32>,
    draft: Edit,
    fields: Vec<FieldState>,
    focus: Focus,
    scroll: i32,
    stick: bool,
    modal_scroll: i32,
    page_at: BTreeMap<String, usize>,
    busy: bool,
    tick: u32,
    note: String,
    note_until: Option<Instant>,
    menu: bool,
    pending_back: String,
    busy_nav: Option<Json>,
    busy_live_ui: Option<Json>,
    field_sync: BTreeMap<String, String>,
    synced_draft: String,
    draft_lines: i32,
    dpi: u32,
    width: i32,
    height: i32,
    scene: Scene,
    pointer: (i32, i32),
    hover: Option<usize>,
    thumb_drag: Option<(i32,i32)>,
    pressed: Option<usize>,
    press_at: Option<(i32, i32)>,
    backdrop: Vec<u32>,
    backdrop_key: String,
    walls: BTreeMap<String, Vec<Picture>>,
    verify: BTreeMap<String, BTreeMap<usize, VerifyChoice>>,
    tick_at: Instant,
    loop_at: Instant,
    dirty: bool,
    clip: Option<String>,
    pick: Option<Pick>,
    title_press: Option<String>,
    title_drag: Option<(i32, i32)>,
}

struct Finished {
    result: Result<(Json, Json, Vault)>,
}

static SHOWN: Mutex<Option<Json>> = Mutex::new(None);
static FINISHED: Mutex<Option<Finished>> = Mutex::new(None);
static PICKS: Mutex<VecDeque<Pick>> = Mutex::new(VecDeque::new());
static SHELL: Mutex<Option<Surface>> = Mutex::new(None);
static OPENED: AtomicBool = AtomicBool::new(false);

/// Whether the window is open, so a file can be asked for.
pub fn showing() -> bool {
    OPENED.load(Ordering::Relaxed)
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

fn device() -> Json {
    let mut total = "0".to_string();
    if let Ok(info) = std::fs::read_to_string("/proc/meminfo") {
        for line in info.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                total = rest.trim().trim_end_matches("kB").trim().to_string();
                break;
            }
        }
    }
    let bytes = total.parse::<u64>().unwrap_or(0) * 1024;
    let cores = std::thread::available_parallelism().map(|value| value.get()).unwrap_or(4);
    obj(vec![
        ("memory_bytes", Num(bytes.to_string())),
        ("heap_bytes", Num(bytes.to_string())),
        ("cores", Num(cores.to_string())),
        ("abi", s(if cfg!(target_arch = "aarch64") { "aarch64" } else { "x86_64" })),
        ("application_id", s("RLLM")),
        ("microphone_granted", Bool(false)),
    ])
}

fn offset_minutes() -> i32 {
    #[repr(C)]
    struct BrokenTime {
        seconds: i32,
        minute: i32,
        hour: i32,
        day: i32,
        month: i32,
        year: i32,
        weekday: i32,
        yday: i32,
        daylight: i32,
        gmtoff: i64,
        zone: *const i8,
    }
    unsafe extern "C" {
        fn time(at: *mut i64) -> i64;
        fn localtime_r(at: *const i64, into: *mut BrokenTime) -> *mut BrokenTime;
    }
    let mut now = 0i64;
    let mut broken = BrokenTime { seconds: 0, minute: 0, hour: 0, day: 0, month: 0, year: 0, weekday: 0, yday: 0, daylight: 0, gmtoff: 0, zone: std::ptr::null() };
    unsafe {
        time(&mut now);
        if localtime_r(&now, &mut broken).is_null() {
            return 0;
        }
    }
    (broken.gmtoff / 60) as i32
}

/// What the Android layer sends with every action: the draft and each field.
fn inputs_from(app: &App, action: &str) -> Json {
    let mut inputs = obj(vec![("draft", s(&app.draft.text))]);
    for field in rows(get(&app.ui, "modal"), "fields") {
        let key = text(&field, "key");
        match text(&field, "kind").as_str() {
            "readonly" => {}
            "check" => put(&mut inputs, &key, Bool(text(&field, "value") == "true")),
            "choice" => put(&mut inputs, &key, s(&text(&field, "value"))),
            _ => {
                let typed = app.fields.iter().find(|state| state.key == key).map(|state| state.edit.text.clone());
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

fn put(target: &mut Json, key: &str, value: Json) {
    if let super::Obj(fields) = target {
        fields.insert(key.into(), value);
    }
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

fn toast(app: &mut App, message: &str) {
    app.note = message.to_string();
    // Long enough to read: a short note three seconds, a sentence up to eight.
    let shown = (2400 + message.chars().count() as u32 * 45).clamp(3200, 8000);
    app.note_until = Some(Instant::now() + Duration::from_millis(shown as u64));
}

fn hit_at(app: &App, x: i32, y: i32) -> Option<usize> {
    app.scene.hits.iter().enumerate().rev().find_map(|(index, hit)| {
        let inside = x >= hit.area[0] && y >= hit.area[1] && x < hit.area[0] + hit.area[2] && y < hit.area[1] + hit.area[3];
        let shown = hit.clip.map_or(true, |clip| x >= clip[0] && y >= clip[1] && x < clip[2] && y < clip[3]);
        (inside && shown).then_some(index)
    })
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

fn lay_scene(ui: &Json) -> Scene {
    let mut sizes = [0i32; FONTS];
    let mut lines = [16i32; FONTS];
    let zoom = scale(ui);
    let role = Role::of(&face(ui));
    for index in 0..FONTS {
        sizes[index] = px(FACES[index].0, 96) * zoom / 100;
        lines[index] = font::family(role, FACES[index].1).line(sizes[index]);
    }
    let mut memo = BTreeMap::new();
    let mut gauge = Gauge { role, sizes, lines, memo: &mut memo };
    compose(&View {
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
    }, &mut gauge)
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

/// Run the same composer the window paints with. Collapsed, then expanded,
/// then again after the surface is replaced the way a refresh does.
fn scene_report(ui: &Json) -> String {
    let messages = rows(ui, "messages");
    let index = messages.iter().position(|message| !verification_key(message).is_empty());
    let body = index.and_then(|index| messages.get(index)).map(|message| text(get(message, "verification_section"), "body")).unwrap_or_default();
    let sections = messages.iter().filter(|message| !verification_key(message).is_empty()).count();
    let mut choices = BTreeMap::new();
    let collapsed = lay_scene(ui);
    let mut opened = ui.clone();
    if let Some(index) = index {
        toggle_verification(ui, &mut choices, index);
        apply_verification(&mut opened, &choices);
    }
    let expanded = lay_scene(&opened);
    let mut refreshed = ui.clone();
    apply_verification(&mut refreshed, &choices);
    let refresh = lay_scene(&refreshed);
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

// ------------------------------------------------------------------ layout

/// The caption strip the window draws for itself. The Windows window carries
/// the same strip as part of its frame; here the frame is the app's, so the
/// manager cannot draw a lighter bar over it.
fn title_height(app: &App) -> i32 {
    px(32, app.dpi).max(28)
}

/// The three caption buttons, right aligned the way the Windows caption sets
/// them: minimize, maximize, close.
fn title_cells(width: i32, height: i32) -> [([i32; 4], &'static str); 3] {
    let cell = 46 * height / 32;
    [
        ([width - cell * 3, 0, cell, height], "minimize"),
        ([width - cell * 2, 0, cell, height], "maximize"),
        ([width - cell, 0, cell, height], "close"),
    ]
}

/// Move an arranged scene below the caption strip.
fn shift_scene(scene: &mut Scene, dy: i32) {
    for item in &mut scene.items {
        match item {
            Item::Fill { area, .. }
            | Item::Edge { area, .. }
            | Item::Busy { area, .. }
            | Item::Text { area, .. } => area[1] += dy,
            // A clip is [x0, y0, x1, y1]; the caption strip moves every bound.
            Item::Clip(Some(area)) => {
                area[1] += dy;
                area[3] += dy;
            }
            Item::Clip(None) => {}
            Item::Icon { y, .. } => *y += dy,
            Item::Mark { y, .. } => *y += dy as f32,
            Item::Line { from, to, .. } => {
                from.1 += dy as f32;
                to.1 += dy as f32;
            }
            Item::Arc { center, .. } => center.1 += dy as f32,
            Item::Disc { center, .. } => center.1 += dy as f32,
            Item::Hot(_) => {}
        }
    }
    for hit in &mut scene.hits {
        hit.area[1] += dy;
        if let Some(clip) = &mut hit.clip {
            clip[1] += dy;
            clip[3] += dy;
        }
    }
    for field in &mut scene.fields {
        field.area[1] += dy;
    }
    if let Some(area) = &mut scene.draft {
        area[1] += dy;
    }
    if let Some(area) = &mut scene.view {
        area[1] += dy;
    }
}

/// Arrange the scene for the current size and settle the text boxes on it.
fn place(app: &mut App) {
    apply_verification(&mut app.ui, &app.verify);
    let mut memo = std::mem::take(&mut app.memo);
    let page = text(&app.ui, "page");
    // Remember the offset before compose. An unmeasured pass reports no content
    // and a scroll of zero; that must not throw away the page the person is
    // reading or the dialog offset they scrolled to.
    let kept_page = app.scroll;
    let kept_modal = app.modal_scroll;
    let mut laid = Scene::default();
    for _ in 0..2 {
        let mut gauge = Gauge { role: app.role, sizes: app.sizes, lines: app.lines, memo: &mut memo };
        let view = View {
            ui: &app.ui,
            profile_form: text(&app.state, "dialog") == "profile",
            width: app.width,
            height: (app.height - title_height(app)).max(1),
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
        // scroll of zero. Keep the offset the person was reading; the next pass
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
    for field in &laid.fields {
        let known = app.fields.iter().position(|state| state.key == field.key);
        match known {
            Some(index) => {
                let prior = app.field_sync.get(&field.key).cloned().unwrap_or_else(|| field.value.clone());
                let focused = app.focus == Focus::Field(index);
                let live = app.fields[index].edit.text.clone();
                if !focused && live != field.value && live != prior {
                    // Tabbing away leaves the box unfocused; the typed text is
                    // the person's and the model still holds the old value.
                    alter_field(&mut app.ui, &field.key, |_| live.clone());
                    app.field_sync.insert(field.key.clone(), live);
                } else if !focused {
                    app.fields[index].edit = Edit::new(&field.value);
                    app.field_sync.insert(field.key.clone(), field.value.clone());
                } else if live == field.value {
                    app.field_sync.insert(field.key.clone(), field.value.clone());
                }
            }
            None => {
                app.fields.push(FieldState {
                    key: field.key.clone(),
                    edit: Edit::new(&field.value),
                    multiline: field.multiline,
                    secret: field.secret,
                    hint: field.hint.clone(),
                });
                app.field_sync.insert(field.key.clone(), field.value.clone());
            }
        }
    }
    app.fields.retain(|state| laid.fields.iter().any(|field| field.key == state.key));
    app.scene = laid;
    let dy = title_height(app);
    shift_scene(&mut app.scene, dy);
    app.hover = hit_at(app, app.pointer.0, app.pointer.1);
    app.pressed = app.press_at.and_then(|at| hit_at(app, at.0, at.1));
}

/// The wallpaper, cropped to the window, under the veil: the Android scene.
fn backdrop(app: &mut App, pal: &Pal) {
    let (width, height) = (app.width.max(1) as usize, app.height.max(1) as usize);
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

/// Corner radius of a submenu pill: half the painted control height.
fn submenu_pill_radius(height: i32) -> i32 {
    (height.max(2) / 2).max(1)
}

fn inset_pill(area: [i32; 4], inset: i32) -> [i32; 4] {
    let inset = inset.min(area[2] / 6).min(area[3] / 6).max(0);
    [area[0] + inset, area[1] + inset, (area[2] - inset * 2).max(1), (area[3] - inset * 2).max(1)]
}

fn draw_editor(app: &App, canvas: &mut Canvas, area: [i32; 4], edit: &Edit, hint: &str, focused: bool, secret: bool, multiline: bool) {
    let pal = Pal::of(&app.ui);
    canvas.rect(area[0], area[1], area[2], area[3], pal.field);
    let family = font::family(app.role, FACES[BODY].1);
    let size = app.sizes[BODY];
    let line = family.line(size);
    let ascent = family.ascent(size);
    let display: String = if secret { edit.chars().iter().map(|_| '•').collect() } else { edit.text.clone() };
    if display.is_empty() {
        if !hint.is_empty() {
            family.draw(canvas, hint, [area[0] + 1, area[1], (area[2] - 2).max(1), area[3]], size, pal.dim, 0, 0);
        }
        if focused {
            canvas.rect(area[0] + 1, area[1] + (area[3] - line) / 2, 2, line, pal.ink);
        }
        return;
    }
    let chars: Vec<char> = display.chars().collect();
    let width_of = |range: std::ops::Range<usize>| family.width(&chars[range].iter().collect::<String>(), size, 0);
    let caret = edit.caret.min(chars.len());
    let saved_clip = canvas.clip;
    let clip = [area[0].max(saved_clip[0]), area[1].max(saved_clip[1]),
        (area[0] + area[2]).min(saved_clip[2]), (area[1] + area[3]).min(saved_clip[3])];
    canvas.set_clip(Some(clip));
    if multiline {
        let lines = wrap_indexed(&display, area[2], family, size, 0);
        for (index, (start, end)) in lines.iter().enumerate() {
            let baseline = area[1] + index as i32 * line + ascent;
            let mut pen = area[0] as f32;
            for character in &chars[*start..*end] {
                let outlines = family.outlines(*character, pen, baseline as f32, size);
                if !outlines.is_empty() {
                    canvas.polygon(&outlines, pal.ink);
                }
                pen += family.width(&character.to_string(), size, 0) as f32;
            }
            if focused && caret >= *start && caret <= *end {
                let column = width_of(*start..caret.min(*end));
                canvas.rect(area[0] + column, baseline - ascent + 1, 2, line - 2, pal.ink);
            }
        }
        canvas.set_clip(Some(saved_clip));
        return;
    }
    // One line: scroll the view so the caret stays visible, then clip.
    let mut from = caret;
    let mut shown = 0;
    while from > 0 {
        let advance = family.width(&chars[from - 1].to_string(), size, 0);
        if shown + advance > (area[2] - 4).max(0) {
            break;
        }
        shown += advance;
        from -= 1;
    }
    let mut pen = area[0] as f32;
    for character in &chars[from..] {
        let outlines = family.outlines(*character, pen, (area[1] + (area[3] - line) / 2 + ascent) as f32, size);
        if !outlines.is_empty() {
            canvas.polygon(&outlines, pal.ink);
        }
        pen += family.width(&character.to_string(), size, 0) as f32;
        if pen > (area[0] + area[2]) as f32 {
            break;
        }
    }
    if focused && caret >= from {
        canvas.rect(area[0] + width_of(from..caret), area[1] + (area[3] - line) / 2, 2, line, pal.ink);
    }
    canvas.set_clip(Some(saved_clip));
}

fn paint(app: &mut App, surface: &mut Surface) {
    let (width, height) = (app.width.max(1), app.height.max(1));
    let pal = Pal::of(&app.ui);
    backdrop(app, &pal);
    let mut frame = vec![0u32; (width * height) as usize];
    frame.copy_from_slice(&app.backdrop);
    let mut canvas = Canvas::new(&mut frame, width, height);
    let line = px(1, app.dpi).max(1) as f32;
    // The caption strip the Windows window shows as part of its frame.
    let dy = title_height(app);
    canvas.rect(0, 0, width, dy, pal.raised);
    canvas.rect(0, dy.saturating_sub(1), width, 1, pal.border);
    let emblem = px(18, app.dpi);
    if let Some(glyph) = glyphs().get("icon") {
        canvas.glyph(
            glyph,
            px(12, app.dpi) as f32,
            ((dy - emblem) / 2) as f32,
            emblem as f32,
            None,
        );
    }
    let caption = caption_for(&app.ui);
    let caption_font = font::family(app.role, FACES[BODY].1);
    let start = px(40, app.dpi);
    let end = (width - px(140, app.dpi)).max(start + 1);
    let size = app.sizes[BODY];
    if let Some((brand, title)) = caption.split_once(" · ") {
        let name_width = caption_font.width(brand, size, 0);
        let space = caption_font.width(" ", size, 0).max(2);
        let dot = start + name_width + space + px(1, app.dpi);
        let title_x = dot + space + px(3, app.dpi);
        caption_font.draw(&mut canvas, brand, [start, 0, name_width.max(1), dy], size, pal.ink, 0, 0);
        canvas.disc(dot as f32, (dy / 2) as f32, px(1, app.dpi).max(1) as f32, pal.ink);
        caption_font.draw(&mut canvas, title, [title_x, 0, (end - title_x).max(1), dy], size, pal.ink, 0, 0);
    } else {
        caption_font.draw(&mut canvas, &caption, [start, 0, end - start, dy], size, pal.ink, 0, 0);
    }
    for (area, name) in title_cells(width, dy) {
        let hot = inside(area, app.pointer.0, app.pointer.1);
        let color = if hot { pal.ink } else { pal.muted };
        let cx = area[0] + area[2] / 2;
        let cy = dy / 2;
        let (cx, cy, step) = (cx as f32, cy as f32, 6.0f32);
        match name {
            "minimize" => canvas.strokes(&[[cx - step, cy, cx + step, cy]], line, color),
            "maximize" => canvas.ring(
                (cx - step) as i32,
                (cy - step) as i32,
                (step * 2.0) as i32,
                (step * 2.0) as i32,
                0.0,
                line,
                color,
            ),
            _ => canvas.strokes(
                &[
                    [cx - step, cy - step, cx + step, cy + step],
                    [cx + step, cy - step, cx - step, cy + step],
                ],
                line,
                color,
            ),
        }
    }
    let standard = px(10, app.dpi);
    let modal = get(&app.ui, "modal");
    let presentation = text(modal, "presentation");
    let button_pills = modal != &Null && presentation == "pills";
    let list_pills = modal != &Null && presentation == "list";
    let composer = app.menu && modal == &Null;
    let submenu_events: BTreeSet<String> = rows(modal, "buttons").into_iter().map(|button| text(&button, "event")).collect();
    let composer_events: BTreeSet<String> = rows(&app.ui, "composer_menu").into_iter().map(|choice| text(&choice, "event")).collect();
    let mut in_dialog = false;
    let items = std::mem::take(&mut app.scene.items);
    for item in &items {
        match item {
            Item::Fill { area, radius, color } => {
                if area[0] == 0 && area[1] == dy && area[2] == width && area[3] + dy == height && *radius == 0 {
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
                if let Some(a) = area {
                    if std::env::var_os("RLLM_EV_DEBUG").is_some() && a[2] - a[0] > 400 && a[2] - a[0] < 700 {
                        eprintln!("rllm: exec clip {a:?} dy={dy}");
                    }
                }
                canvas.set_clip(*area)
            }
            Item::Hot(index) => {
                if let Some(hit) = app.scene.hits.get(*index) {
                    let area = hit.area;
                    let action = hit.action.clone();
                    let hit_radius = hit.radius;
                    let list_row = list_pills && in_dialog && submenu_events.contains(&action);
                    let composer_row = composer && composer_events.contains(&action);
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
                let family = font::family(app.role, FACES[*font].1);
                let extra = if mode & SPACED != 0 { px(2, app.dpi).max(1) } else { 0 };
                family.draw(&mut canvas, value, *area, app.sizes[*font], *color, *mode, extra);
            }
            Item::Mark { x, y, size, color, align, value } => {
                let family = font::family(app.role, 400);
                family.draw_mark(&mut canvas, value, *x, *y, size.round() as i32, *color, *align);
            }
        }
    }
    app.scene.items = items;
    canvas.set_clip(None);
    // The text boxes, the way the Windows window hosts them as child windows.
    if let Some(area) = app.scene.draft {
        draw_editor(app, &mut canvas, area, &app.draft, "Ask anything", app.focus == Focus::Draft, false, false);
    }
    for (index, field) in app.scene.fields.iter().enumerate() {
        if let Some(state) = app.fields.iter().find(|state| state.key == field.key) {
            draw_editor(app, &mut canvas, field.area, &state.edit, &state.hint, app.focus == Focus::Field(index), state.secret, state.multiline);
        }
    }
    if let Some(pick) = app.pick.as_ref() {
        draw_pick(app, &mut canvas, pick);
    }
    let hand = app.hover.and_then(|index| app.scene.hits.get(index)).map(|hit| !hit.action.is_empty()).unwrap_or(false);
    surface.set_hand(hand);
    if std::env::var_os("RLLM_PROBE").is_some() {
        let (pw, ph) = surface.size();
        for (index, pixel) in frame.iter_mut().enumerate() {
            let x = (index as i32) % pw as i32;
            let y = (index as i32) / pw as i32;
            *pixel = match (x < pw as i32 / 2, y < ph as i32 / 2) {
                (true, true) => 0x00FF_0000,
                (false, true) => 0x0000_FF00,
                (true, false) => 0x0000_00FF,
                (false, false) => 0x00FF_FF00,
            };
        }
    }
    // RLLM_SHOT writes the presented framebuffer as a PPM every fifteenth
    // frame, so the window can be inspected without a screen grab.
    static DUMPS: AtomicU32 = AtomicU32::new(0);
    if let Ok(path) = std::env::var("RLLM_SHOT") {
        if DUMPS.fetch_add(1, Ordering::Relaxed) % 15 == 0 {
            let mut bytes = Vec::with_capacity(64 + frame.len() * 3);
            bytes.extend_from_slice(format!("P6\n{width} {height}\n255\n").as_bytes());
            for pixel in &frame {
                bytes.extend_from_slice(&[(pixel >> 16) as u8, (pixel >> 8) as u8, *pixel as u8]);
            }
            let _ = std::fs::write(&path, bytes);
        }
    }
    static SAMPLED: AtomicBool = AtomicBool::new(false);
    if !SAMPLED.swap(true, Ordering::Relaxed) && std::env::var_os("RLLM_EV_DEBUG").is_some() {
        eprintln!("frame px {:08x} {:08x} {:08x}", frame[0], frame[frame.len() / 2], frame[frame.len() - 1]);
    }
    static REPORTED: AtomicBool = AtomicBool::new(false);
    if let Err(error) = surface.present(&frame) {
        if !REPORTED.swap(true, Ordering::Relaxed) {
            eprintln!("the window refused the frame: {error}");
        }
    }
}

// ------------------------------------------------------------------ the dialogs

fn list_directory(directory: &std::path::Path) -> Vec<Entry> {
    let mut entries: Vec<Entry> = std::fs::read_dir(directory)
        .map(|listing| {
            listing
                .flatten()
                .filter_map(|entry| {
                    let directory = entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false);
                    Some(Entry { name: entry.file_name().to_string_lossy().into_owned(), directory })
                })
                .collect()
        })
        .unwrap_or_default();
    entries.sort_by(|left, right| right.directory.cmp(&left.directory).then(left.name.to_lowercase().cmp(&right.name.to_lowercase())));
    entries
}

fn pick_panel(app: &App) -> [i32; 4] {
    let width = (app.width - 96).clamp(420, 640);
    let height = (app.height - 96).clamp(320, 460);
    [(app.width - width) / 2, (app.height - height) / 2, width, height]
}

fn draw_pick(app: &App, canvas: &mut Canvas, pick: &Pick) {
    let pal = Pal::of(&app.ui);
    canvas.rect(0, 0, app.width, app.height, with_alpha(0x00_0000, 0x66));
    let panel = pick_panel(app);
    canvas.round(panel[0], panel[1], panel[2], panel[3], 12f32, pal.raised);
    canvas.ring(panel[0], panel[1], panel[2], panel[3], 12f32, px(1, app.dpi).max(1) as f32, pal.border);
    let family = font::family(app.role, 700);
    let title = font::family(app.role, FACES[BODY].1);
    let size = app.sizes[BODY];
    family.draw(canvas, &pick.title, [panel[0] + 16, panel[1] + 12, panel[2] - 32, px(20, app.dpi)], size, pal.ink, 0, 0);
    let body_top = panel[1] + px(44, app.dpi);
    match &pick.kind {
        PickKind::Folder => {
            let area = [panel[0] + 16, body_top, panel[2] - 32, px(28, app.dpi)];
            draw_editor(app, canvas, area, &pick.name, "Folder path", true, false, false);
            let hint = if pick.error.is_empty() { "Enter chooses it, Esc cancels." } else { &pick.error };
            title.draw(canvas, hint, [panel[0] + 16, body_top + px(34, app.dpi), panel[2] - 32, px(20, app.dpi)], size, if pick.error.is_empty() { pal.dim } else { pal.error }, 0, 0);
        }
        PickKind::Open(filter) => {
            title.draw(canvas, &pick.directory.to_string_lossy(), [panel[0] + 16, body_top, panel[2] - 32, px(18, app.dpi)], app.sizes[FACES.len() - 2], pal.dim, 0, 0);
            let row = px(26, app.dpi);
            let top = body_top + px(24, app.dpi);
            let room = panel[1] + panel[3] - top - px(34, app.dpi);
            let visible = (room / row).max(1);
            canvas.set_clip(Some([panel[0] + 8, top, panel[0] + panel[2] - 8, top + visible * row]));
            for (index, entry) in pick.entries.iter().enumerate().skip(pick.top).take(visible as usize) {
                let line_top = top + (index - pick.top) as i32 * row;
                if index == pick.at {
                    canvas.round(panel[0] + 10, line_top, panel[2] - 20, row - 2, 6f32, with_alpha(pal.accent, 0x33));
                }
                let icon = if entry.directory { "directory" } else { "message" };
                if let Some(glyph) = glyphs().get(icon) {
                    canvas.glyph(glyph, (panel[0] + 18) as f32, (line_top + (row - px(16, app.dpi)) / 2) as f32, px(16, app.dpi) as f32, if entry.directory { Some(pal.accent) } else { Some(pal.dim) });
                }
                title.draw(canvas, &entry.name, [panel[0] + 42, line_top, panel[2] - 56, row], size, pal.ink, RIGHT, 0);
            }
            canvas.set_clip(None);
            let _ = filter;
            let hint = if pick.confirm { "Enter again replaces it, Esc cancels." } else if pick.error.is_empty() { "Enter opens, Esc cancels." } else { &pick.error };
            title.draw(canvas, hint, [panel[0] + 16, panel[1] + panel[3] - px(30, app.dpi), panel[2] - 32, px(20, app.dpi)], size, if pick.error.is_empty() { pal.dim } else { pal.error }, 0, 0);
        }
        PickKind::Save => {
            let area = [panel[0] + 16, body_top, panel[2] - 32, px(28, app.dpi)];
            draw_editor(app, canvas, area, &pick.name, "File name", true, false, false);
            let hint = if pick.error.is_empty() { "Enter saves it, Esc cancels." } else { &pick.error };
            title.draw(canvas, hint, [panel[0] + 16, body_top + px(34, app.dpi), panel[2] - 32, px(20, app.dpi)], size, if pick.error.is_empty() { pal.dim } else { pal.error }, 0, 0);
        }
    }
}

fn expand_home(value: &str) -> std::path::PathBuf {
    if let Some(rest) = value.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return std::path::Path::new(&home).join(rest);
        }
    }
    std::path::PathBuf::from(value)
}

fn start_pick(app: &mut App, mut pick: Pick) {
    match &pick.kind {
        PickKind::Folder => {
            pick.directory = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("/"));
        }
        PickKind::Open(_) => {
            let listing = list_directory(&pick.directory);
            let mut entries = Vec::new();
            if pick.directory.parent().is_some() {
                entries.push(Entry { name: "..".into(), directory: true });
            }
            entries.extend(listing);
            pick.entries = entries;
            pick.at = 0;
            pick.top = 0;
        }
        PickKind::Save => {}
    }
    app.pick = Some(pick);
    app.dirty = true;
}

/// Resolve one dialog request into its answer, mirroring what the Windows
/// dialog returns when the person confirms or closes it.
fn settle_pick(app: &mut App, answer: std::result::Result<Option<String>, String>) {
    let Some(mut pick) = app.pick.take() else { return };
    let reply = pick.reply.clone();
    let _ = reply.send(answer);
    app.dirty = true;
}

fn open_directory(app: &mut App, directory: &std::path::Path) {
    let Some(pick) = app.pick.as_mut() else { return };
    pick.directory = directory.to_path_buf();
    let mut entries = Vec::new();
    if directory.parent().is_some() {
        entries.push(Entry { name: "..".into(), directory: true });
    }
    entries.extend(list_directory(directory));
    pick.entries = entries;
    pick.at = 0;
    pick.top = 0;
    pick.error.clear();
    app.dirty = true;
}

fn pick_key(app: &mut App, keysym: u32, control: bool, shift: bool) -> bool {
    let Some(pick) = app.pick.as_mut() else { return false };
    match keysym {
        KEY_ESCAPE => {
            settle_pick(app, Ok(None));
            true
        }
        KEY_RETURN | KEY_KP_ENTER => {
            match &pick.kind {
                PickKind::Folder => {
                    let chosen = expand_home(pick.name.text.trim());
                    if chosen.as_os_str().is_empty() || !chosen.is_dir() {
                        if let Some(pick) = app.pick.as_mut() {
                            pick.error = "That folder does not exist.".into();
                        }
                        return true;
                    }
                    settle_pick(app, Ok(Some(chosen.to_string_lossy().into_owned())));
                }
                PickKind::Open(filter) => {
                    if let Some(entry) = pick.entries.get(pick.at).cloned() {
                        let path = pick.directory.join(&entry.name);
                        if entry.directory {
                            let parent = pick.directory.parent().map(|up| up.to_path_buf()).unwrap_or_else(|| pick.directory.clone());
                            open_directory(app, if entry.name == ".." { &parent } else { &path });
                            return true;
                        }
                        let allowed = match filter.as_str() {
                            "picture" => ["png", "jpg", "jpeg", "webp", "bmp"].contains(&path.extension().and_then(|value| value.to_str()).unwrap_or_default()),
                            "backup" => ["json"].contains(&path.extension().and_then(|value| value.to_str()).unwrap_or_default()),
                            _ => true,
                        };
                        if !allowed {
                            if let Some(pick) = app.pick.as_mut() {
                                pick.error = "That file type is not offered here.".into();
                            }
                            return true;
                        }
                        settle_pick(app, Ok(Some(path.to_string_lossy().into_owned())));
                    }
                }
                PickKind::Save => {
                    let name = pick.name.text.trim();
                    if name.is_empty() {
                        if let Some(pick) = app.pick.as_mut() {
                            pick.error = "The file needs a name.".into();
                        }
                        return true;
                    }
                    let path = pick.directory.join(name);
                    if path.is_file() && !pick.confirm {
                        if let Some(pick) = app.pick.as_mut() {
                            pick.confirm = true;
                        }
                        return true;
                    }
                    settle_pick(app, Ok(Some(path.to_string_lossy().into_owned())));
                }
            }
            true
        }
        KEY_UP => {
            if let Some(pick) = app.pick.as_mut() {
                match &pick.kind {
                    PickKind::Open(_) if !pick.entries.is_empty() => {
                        pick.at = pick.at.saturating_sub(1);
                        if pick.at < pick.top {
                            pick.top = pick.at;
                        }
                    }
                    _ => pick.name.move_caret(pick.name.caret.saturating_sub(1), shift),
                }
            }
            true
        }
        KEY_DOWN => {
            if let Some(pick) = app.pick.as_mut() {
                match &pick.kind {
                    PickKind::Open(_) => {
                        let count = pick.entries.len();
                        if pick.at + 1 < count {
                            pick.at += 1;
                        }
                    }
                    _ => pick.name.move_caret((pick.name.caret + 1).min(pick.name.chars().len()), shift),
                }
            }
            true
        }
        KEY_BACKSPACE => {
            if let Some(pick) = app.pick.as_mut() {
                if matches!(&pick.kind, PickKind::Open(_)) && pick.name.text.is_empty() && pick.directory.parent().is_some() {
                    let parent = pick.directory.parent().map(|up| up.to_path_buf()).unwrap_or(pick.directory.clone());
                    open_directory(app, &parent);
                } else {
                    pick.name.backspace();
                }
            }
            true
        }
        KEY_DELETE => {
            if let Some(pick) = app.pick.as_mut() {
                pick.name.delete();
            }
            true
        }
        KEY_LEFT => {
            if let Some(pick) = app.pick.as_mut() {
                pick.name.move_caret(pick.name.caret.saturating_sub(1), shift);
            }
            true
        }
        KEY_RIGHT => {
            if let Some(pick) = app.pick.as_mut() {
                let count = pick.name.chars().len();
                pick.name.move_caret((pick.name.caret + 1).min(count), shift);
            }
            true
        }
        KEY_HOME => {
            if let Some(pick) = app.pick.as_mut() {
                pick.name.home(shift);
            }
            true
        }
        KEY_END => {
            if let Some(pick) = app.pick.as_mut() {
                pick.name.end(shift);
            }
            true
        }
        _ => {
            if let Some(pick) = app.pick.as_mut() {
                if control && keysym == 'a' as u32 {
                    pick.name.select_all();
                }
            }
            false
        }
    }
}

fn pick_text(app: &mut App, value: &str) {
    if let Some(pick) = app.pick.as_mut() {
        pick.name.insert(value);
    }
}

fn pick_click(app: &mut App, x: i32, y: i32) {
    let panel = pick_panel(app);
    let Some(pick) = app.pick.as_mut() else { return };
    if !matches!(pick.kind, PickKind::Open(_)) {
        return;
    }
    let row = px(26, app.dpi);
    let top = panel[1] + px(44 + 24, app.dpi);
    if x < panel[0] || x > panel[0] + panel[2] || y < top || y > top + row * (pick.entries.len() as i32) {
        return;
    }
    let index = pick.top + ((y - top) / row).max(0) as usize;
    if let Some(entry) = pick.entries.get(index).cloned() {
        let path = pick.directory.join(&entry.name);
        if entry.directory {
            let parent = if entry.name == ".." { pick.directory.parent().map(|up| up.to_path_buf()).unwrap_or(pick.directory.clone()) } else { path.clone() };
            open_directory(app, &parent);
        } else {
            pick.at = index;
        }
    }
}

// ------------------------------------------------------------------ the window

fn caption_for(ui: &Json) -> String {
    let name = text(ui, "title");
    let mut letters = name.chars();
    let name = match letters.next() {
        Some(first) => first.to_uppercase().collect::<String>() + letters.as_str(),
        None => String::new(),
    };
    if name.is_empty() || name == "RLLM" { "RLLM".to_string() } else { format!("RLLM · {name}") }
}

/// True while the person owns the draft or a dialog field. A refresh must not
/// move the caret, drop that control, or jump the scroll offset.
fn editing(app: &App) -> bool {
    app.focus != Focus::None
}

/// Take a surface the core rendered. A settled surface ends the action; one
/// shown on the way (the turn being sent, the reply arriving) does not.
fn adopt(app: &mut App, ui: Json, settled: bool) {
    let typing = editing(app);
    let before = (text(&app.ui, "page"), text(&app.ui, "conversation_id"), rows(&app.ui, "messages").len(), identity(&app.ui));
    let draft = text(&ui, "draft");
    let changed_chat = before.1 != text(&ui, "conversation_id");
    app.ui = ui;
    if changed_chat || app.draft.text == app.synced_draft || app.draft.text == draft {
        if app.draft.text != draft { app.draft = Edit::new(&draft); }
        app.synced_draft = draft;
    }
    let page = text(&app.ui, "page");
    let messages = rows(&app.ui, "messages");
    // A navigation the person is not in the middle of typing may start at the top.
    // A refresh while a field is focused keeps the offset and the focused control.
    if !typing && (page != before.0 || text(&app.ui, "conversation_id") != before.1) {
        app.scroll = 0;
        app.stick = true;
    }
    if !typing && messages.len() > before.2 && messages.last().map(|message| text(message, "role") == "user").unwrap_or(false) {
        app.stick = true;
    }
    let dialog = identity(&app.ui);
    let changed = dialog != before.3;
    if changed && !typing {
        app.fields.clear();
        app.modal_scroll = 0;
        app.field_sync.clear();
    }
    if !typing && (page != before.0 || changed) {
        app.menu = false;
    }
    tune(app);
    place(app);
    app.draft_lines = draft_lines(app);
    place(app);
    if settled && !typing {
        let dialog = identity(&app.ui);
        if !dialog.is_empty() {
            if changed && !app.scene.fields.is_empty() {
                app.focus = Focus::Field(0);
            }
        } else if page == "chat" && app.scene.draft.is_some() {
            app.focus = Focus::Draft;
        }
    }
    app.dirty = true;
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
    let Some(area) = app.scene.draft else { return 1 };
    let family = font::family(app.role, FACES[BODY].1);
    let lines = wrap_indexed(&app.draft.text, area[2], family, app.sizes[BODY], 0).len() as i32;
    lines.clamp(1, 6)
}

/// Fonts, colours and the title bar follow the appearance the core reports.
fn tune(app: &mut App) {
    app.role = Role::of(&face(&app.ui));
    let zoom = scale(&app.ui);
    for index in 0..FONTS {
        app.sizes[index] = px(FACES[index].0, app.dpi) * zoom / 100;
        app.lines[index] = font::family(app.role, FACES[index].1).line(app.sizes[index]);
    }
    app.memo.clear();
}

fn set_focus(app: &mut App, focus: Focus) {
    if focus == app.focus {
        return;
    }
    // A field giving up focus copies its text into the model, the way the
    // Windows edit commits on kill focus.
    if let Focus::Field(index) = app.focus {
        if let Some(state) = app.fields.get(index) {
            let key = state.key.clone();
            let live = state.edit.text.clone();
            alter_field(&mut app.ui, &key, |_| live.clone());
            app.field_sync.insert(key, live);
        }
    }
    app.focus = focus;
    app.dirty = true;
}

fn launch(app: &mut App, action: String) {
    if app.busy {
        if action == "send" && get(get(&app.state, "rc"), "active") != &Bool(true) {
            let msg = app.draft.text.trim().to_string();
            if !msg.is_empty() {
                let chat_id = text(&app.state, "active");
                super::push_local_steer(&chat_id, &msg);
                app.draft = Edit::new("");
                app.synced_draft.clear();
                app.draft_lines = 1;
                let mut messages = rows(&app.ui, "messages");
                messages.push(obj(vec![
                    ("role", s("user")),
                    ("speaker", s("You · Queued steer")),
                    ("content", s(&msg)),
                    ("queued_steer", Bool(true)),
                ]));
                put(&mut app.ui, "messages", super::Arr(messages));
                toast(app, "Queued steer for the next turn.");
                place(app);
                app.dirty = true;
            }
            return;
        }
        if action == "cancel" {
            super::clear_local_steers();
            super::set_cancel_flag(true);
            toast(app, "Cancelling…");
            place(app);
            app.dirty = true;
            return;
        }
        if get(get(&app.state, "rc"), "active") != &Bool(true) {
            let (name, extra) = match action.split_once('#') {
                Some((name, extra)) => (name.to_string(), extra.to_string()),
                None => (action.clone(), String::new()),
            };
            if super::application::is_busy_safe_navigation(&name) {
                let mut inputs = inputs_from(app, &name);
                for pair in extra.split('&') {
                    if let Some((key, value)) = pair.split_once('=') {
                        put(&mut inputs, key, if value.parse::<i64>().is_ok() { Num(value.to_string()) } else { s(value) });
                    }
                }
                let mut nav_base = app.busy_nav.as_ref().unwrap_or(&app.state).clone();
                put(&mut nav_base, "busy", Bool(true));
                match super::preview_busy_navigation(&nav_base, &app.root, &name, inputs) {
                    Ok(Some((next_state, mut next_ui))) => {
                        app.menu = false;
                        app.pending_back.clear();
                        if text(&next_state, "page") == "chat" && get(&next_state, "dialog") == &Null {
                            let live_is_chat = if let Some(live) = app.busy_live_ui.as_ref() {
                                text(live, "page") == "chat" && get(live, "modal") == &Null
                            } else {
                                text(&app.state, "page") == "chat" && get(&app.state, "dialog") == &Null
                            };
                            if live_is_chat {
                                app.busy_nav = None;
                                if let Some(live) = app.busy_live_ui.clone() {
                                    adopt(app, live, true);
                                } else {
                                    adopt(app, next_ui, true);
                                }
                            } else {
                                // Live worker UI is showing another page or modal.
                                // Keep the user's return to chat, and keep busy_nav
                                // so the next live update does not snap back.
                                app.busy_nav = Some(next_state);
                                adopt(app, next_ui, true);
                            }
                        } else {
                            if let Some(live) = &app.busy_live_ui {
                                if text(&next_ui, "visible_status").is_empty() && !text(live, "visible_status").is_empty() {
                                    put(&mut next_ui, "visible_status", get(live, "visible_status").clone());
                                }
                            }
                            app.busy_nav = Some(next_state);
                            adopt(app, next_ui, true);
                        }
                        return;
                    }
                    Ok(None) => {}
                    Err(error) => {
                        toast(app, &error);
                        place(app);
                        app.dirty = true;
                        return;
                    }
                }
            }
        }
        if action == "close" || action == "back" || action == "menu:close" {
            app.pending_back = action;
        } else {
            toast(app, "Wait for the current operation or cancel it");
            place(app);
            app.dirty = true;
        }
        return;
    }
    let (name, extra) = match action.split_once('#') {
        Some((name, extra)) => (name.to_string(), extra.to_string()),
        None => (action.clone(), String::new()),
    };
    let mut inputs = inputs_from(app, &name);
    for pair in extra.split('&') {
        if let Some((key, value)) = pair.split_once('=') {
            put(&mut inputs, key, if value.parse::<i64>().is_ok() { Num(value.to_string()) } else { s(value) });
        }
    }
    super::set_cancel_flag(false);
    app.busy = true;
    app.tick = 0;
    app.menu = false;
    app.synced_draft = app.draft.text.clone();
    app.tick_at = Instant::now() + Duration::from_millis(40);
    app.dirty = true;
    let mut state = app.state.clone();
    let vault = Vault { path: app.vault.path.clone(), key: app.vault.key };
    let root = app.root.clone();
    std::thread::spawn(move || {
        let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let outcome = advance_shown(&mut state, &root, &name, inputs, &mut |ui| {
                if let Ok(mut slot) = SHOWN.lock() {
                    *slot = Some(ui.clone());
                }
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
        })) {
            Ok(result) => result,
            Err(_) => {
                super::restore_inflight_local_steers();
                Err("The background operation failed unexpectedly".into())
            }
        };
        if let Ok(mut slot) = FINISHED.lock() {
            *slot = Some(Finished { result });
        }
    });
}

fn finish(app: &mut App, finished: Finished) {
    if let Ok(mut slot) = SHOWN.lock() {
        *slot = None;
    }
    app.busy = false;
    app.tick = 0;
    app.busy_live_ui = None;
    let busy_nav = app.busy_nav.take();
    match finished.result {
        Ok((mut state, mut ui, vault)) => {
            if let Some(nav) = busy_nav {
                if let Some(merged_ui) = super::merge_busy_navigation(&mut state, &nav) {
                    ui = merged_ui;
                }
            }
            let before = text(&app.state, "notice");
            let said = text(&state, "notice");
            if let Some(tree) = chosen_work_tree(&state) {
                app.root = tree;
            }
            app.state = state;
            app.vault = vault;
            // What the core reports about a finished action (a file saved, an
            // export verified) is said once when no page is showing it.
            let silent = text(&app.ui, "visible_status").is_empty() && text(&ui, "visible_status").is_empty();
            if said != before && !said.is_empty() && !said.starts_with("Ready") && silent {
                toast(app, &said);
            }
            adopt(app, ui, true);
        }
        Err(error) => {
            let active_id = text(&app.state, "active");
            let pending = super::pending_local_steers(&active_id);
            super::clear_local_steers();
            if !pending.is_empty() {
                let mut combined = pending.join("\n");
                if !app.draft.text.trim().is_empty() {
                    combined.push('\n');
                    combined.push_str(app.draft.text.trim());
                }
                app.draft = Edit::new(&combined);
                app.synced_draft = combined;
                app.draft_lines = draft_lines(app);
            }
            if let Some(nav) = busy_nav.as_ref() {
                let mut state = app.state.clone();
                if let Some(mut ui) = super::merge_busy_navigation_after_error(&mut state, nav) {
                    app.state = state;
                    if !pending.is_empty() {
                        put(&mut ui, "draft", s(&app.draft.text));
                    }
                    adopt(app, ui, true);
                } else {
                    app.ui = super::application::ui(&app.state);
                    place(app);
                    app.dirty = true;
                }
            } else {
                app.ui = super::application::ui(&app.state);
                place(app);
                app.dirty = true;
            }
            toast(app, &error);
            place(app);
            app.dirty = true;
        }
    }
    if let Some(action) = std::mem::take(&mut app.pending_back).into_option() {
        activate(app, action);
    }
}

trait IntoOption {
    fn into_option(self) -> Option<String>;
}

impl IntoOption for String {
    fn into_option(self) -> Option<String> {
        if self.is_empty() { None } else { Some(self) }
    }
}

pub(super) fn chosen_work_tree(state: &Json) -> Option<String> {
    let approved = text(state, "approval_root");
    if !approved.is_empty()
        && !super::host_fs::is_windows_system_directory(&approved)
        && std::path::Path::new(&approved).is_dir()
    {
        return Some(approved);
    }
    let chosen = text(state, "phone_uri");
    if !chosen.is_empty()
        && !super::host_fs::is_windows_system_directory(&chosen)
        && std::path::Path::new(&chosen).is_dir()
    {
        return Some(chosen);
    }
    None
}

/// Actions the window settles itself; everything else goes to the core.
fn activate(app: &mut App, action: String) {
    if action.is_empty() {
        return;
    }
    let own = action.starts_with("scroll:") || matches!(action.as_str(), "menu:open" | "menu:close" | "latest" | "page:prev" | "page:next") || action.starts_with("check:") || action.starts_with("choice:") || action.starts_with("verify_toggle:");
    if !own {
        launch(app, action);
        return;
    }
    // menu:close is settled here, so it never reaches launch. While a core
    // action is busy it joins the same pending_back slot as Esc and Back.
    if action == "menu:close" && app.busy {
        app.pending_back = action.clone();
        return;
    }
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
                // An editable picker also owns a text field. A pill click
                // explicitly replaces its draft, including while focused.
                if rows(get(&app.ui, "modal"), "fields").iter().any(|field| text(field, "key") == key && text(field, "kind") == "editable_choice") {
                    if let Some(state) = app.fields.iter_mut().find(|state| state.key == key) {
                        state.edit = Edit::new(value);
                    }
                    app.field_sync.insert(key.to_string(), value.to_string());
                }
            } else if let Some(index) = action.strip_prefix("verify_toggle:").and_then(|raw| raw.parse::<usize>().ok()) {
                toggle_verification(&app.ui, &mut app.verify, index);
            }
        }
    }
    place(app);
    app.dirty = true;
}

fn dismiss_one(app: &mut App) {
    let menu = app.menu;
    let dialog = get(&app.ui, "modal") != &Null;
    let can_back = super::boolean(&app.ui, "can_navigate_back");
    if menu {
        activate(app, "menu:close".into());
    } else if dialog {
        activate(app, "close".into());
    } else if can_back {
        activate(app, "back".into());
    }
}

/// The keys the window handles itself. Returns true when the key was used.
fn key(app: &mut App, keysym: u32, control: bool, shift: bool, alt: bool) -> bool {
    if app.pick.is_some() {
        return pick_key(app, keysym, control, shift);
    }
    if !alt && !shift && !app.menu && get(&app.ui,"modal")==&Null && app.scene.thumb_travel.is_some() {
        let editing = app.focus == Focus::Draft && !app.draft.text.is_empty();
        let action = match keysym {
            0xff55 => "scroll:prev", 0xff56 => "scroll:next",
            0xff52 if !editing => "scroll:up", 0xff54 if !editing => "scroll:down",
            0xff50 if !editing => "scroll:first", 0xff57 if !editing => "scroll:last", _ => "",
        };
        if !action.is_empty() && (!editing || control) { activate(app,action.into()); return true; }
    }
    let back = alt && keysym == KEY_LEFT;
    if back {
        dismiss_one(app);
        return true;
    }
    match keysym {
        KEY_ESCAPE => {
            dismiss_one(app);
            true
        }
        KEY_RETURN | KEY_KP_ENTER => {
            let dialog = get(&app.ui, "modal") != &Null;
            if app.focus == Focus::Draft && !shift && !control {
                if !app.draft.text.trim().is_empty() {
                    activate(app, "send".into());
                }
                return true;
            }
            if let Focus::Field(index) = app.focus {
                if let Some(state) = app.fields.get(index) {
                    if !state.multiline {
                        let primary = app.scene.primary.clone();
                        activate(app, primary);
                        return true;
                    }
                }
            }
            let _ = dialog;
            false
        }
        KEY_TAB => {
            let dialog = get(&app.ui, "modal") != &Null;
            let shown: Vec<String> = app.scene.fields.iter().map(|field| field.key.clone()).collect();
            let visible: Vec<usize> = app.fields.iter().enumerate().filter(|(_, state)| shown.contains(&state.key)).map(|(index, _)| index).collect();
            if !dialog || visible.is_empty() {
                return false;
            }
            let at = match app.focus {
                Focus::Field(index) => visible.iter().position(|known| *known == index),
                _ => None,
            };
            let next = match at {
                Some(at) if shift => (at + visible.len() - 1) % visible.len(),
                Some(at) => (at + 1) % visible.len(),
                None => 0,
            };
            set_focus(app, Focus::Field(visible[next]));
            if let Focus::Field(index) = app.focus {
                if let Some(state) = app.fields.get_mut(index) {
                    state.edit.select_all();
                }
            }
            true
        }
        KEY_BACKSPACE | KEY_DELETE => {
            match app.focus {
                Focus::Draft => {
                    if keysym == KEY_BACKSPACE { app.draft.backspace(); } else { app.draft.delete(); }
                    app.dirty = true;
                }
                Focus::Field(index) => {
                    if let Some(state) = app.fields.get_mut(index) {
                        if keysym == KEY_BACKSPACE { state.edit.backspace(); } else { state.edit.delete(); }
                    }
                    app.dirty = true;
                }
                Focus::None => return false,
            }
            true
        }
        KEY_LEFT => {
            move_caret(app, app.focus, -1, shift);
            true
        }
        KEY_RIGHT => {
            move_caret(app, app.focus, 1, shift);
            true
        }
        KEY_UP | KEY_DOWN => move_caret(app, app.focus, if keysym == KEY_UP { -1 } else { 1 }, shift),
        KEY_HOME => {
            move_to(app, 0, shift);
            true
        }
        KEY_END => {
            move_to(app, usize::MAX, shift);
            true
        }
        _ => {
            if control {
                match keysym {
                    0x61 => {
                        // Ctrl+A selects everything in the focused box.
                        if let Some(state) = app.focus_edit() {
                            state.select_all();
                        }
                        return true;
                    }
                    0x63 => {
                        if let Some(state) = app.focus_edit() {
                            let held = state.selected().to_owned();
                            if !held.is_empty() {
                                app.clip = Some(held);
                            }
                        }
                        return true;
                    }
                    0x78 => {
                        if let Some(state) = app.focus_edit() {
                            let held = state.cut();
                            if !held.is_empty() {
                                app.clip = Some(held);
                            }
                        }
                        return true;
                    }
                    0x76 => return false,
                    0x7a => {
                        if let Some(state) = app.focus_edit() {
                            state.undo_one();
                        }
                        return true;
                    }
                    0x79 => {
                        if let Some(state) = app.focus_edit() {
                            state.redo_one();
                        }
                        return true;
                    }
                    _ => {}
                }
            }
            false
        }
    }
}

impl App {
    fn focus_edit(&mut self) -> Option<&mut Edit> {
        match self.focus {
            Focus::Draft => Some(&mut self.draft),
            Focus::Field(index) => self.fields.get_mut(index).map(|state| &mut state.edit),
            Focus::None => None,
        }
    }
}

fn inside(area: [i32; 4], x: i32, y: i32) -> bool {
    x >= area[0] && y >= area[1] && x < area[0] + area[2] && y < area[1] + area[3]
}

fn move_caret(app: &mut App, _focus: Focus, direction: i32, shift: bool) -> bool {
    let Some(state) = app.focus_edit() else { return false };
    let count = state.chars().len();
    let target = if direction < 0 { state.caret.saturating_sub(1) } else { (state.caret + 1).min(count) };
    state.move_caret(target, shift);
    app.dirty = true;
    true
}

fn move_to(app: &mut App, index: usize, shift: bool) -> bool {
    let Some(state) = app.focus_edit() else { return false };
    let target = if index == usize::MAX { state.chars().len() } else { index };
    state.move_caret(target, shift);
    app.dirty = true;
    true
}

// ------------------------------------------------------------------ clipboard

fn copy(app: &mut App, surface: &mut Surface, value: &str) -> bool {
    surface.set_clipboard(value)
}

// ------------------------------------------------------------------ the shell

fn create_frame(title: &str) -> Result<()> {
    let mut slot = SHELL.lock().map_err(|_| "The desktop session is unavailable".to_string())?;
    if slot.is_some() {
        return Ok(());
    }
    let (screen_w, screen_h) = surface::screen_size();
    let window_w = (screen_w * 3 / 4).max(960).min(screen_w.saturating_sub(32).max(1));
    let window_h = (screen_h * 5 / 6).max(640).min(screen_h.saturating_sub(32).max(1));
    let frame = Surface::open(title, window_w, window_h)?;
    *slot = Some(frame);
    Ok(())
}

/// The window appears before the saved vault and the first layout.
fn show_shell() -> Result<()> {
    create_frame("RLLM")?;
    if let Ok(mut slot) = SHELL.lock() {
        if let Some(frame) = slot.as_mut() {
            frame.set_min_size(720, 540);
            let icons: Vec<_> = [48, 32, 16].into_iter()
                .filter_map(|size| emblem_pixels(size).map(|pixels| (size, pixels)))
                .collect();
            let frames: Vec<_> = icons.iter().map(|(size, pixels)| (*size, pixels.as_slice())).collect();
            frame.set_icon(&frames);
        }
    }
    Ok(())
}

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

/// The launcher glyph as a .ico holding 32-bit images from 16 to 256 pixels.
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

/// What the file dialog is asked to offer.
pub enum Files {
    /// A picture or a text file to attach.
    Attachment,
    /// A picture for the wallpaper.
    Picture,
    /// A saved RLLM document.
    Backup,
}

fn request(title: &str, kind: PickKind, suggested: &str) -> Result<Option<String>> {
    if !showing() {
        return Err(match kind {
            PickKind::Folder => "Choosing a folder needs the RLLM window",
            _ => "Choosing a file needs the RLLM window",
        }
        .into());
    }
    let (reply, received) = mpsc::channel();
    let directory = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("/"));
    if let Ok(mut slot) = PICKS.lock() {
        slot.push_back(Pick {
            title: title.to_string(),
            kind,
            directory,
            entries: Vec::new(),
            at: 0,
            top: 0,
            name: Edit::new(suggested),
            confirm: false,
            error: String::new(),
            reply,
        });
    }
    received.recv().map_err(|_| "The RLLM window closed the dialog".to_string()).and_then(|answer| answer)
}

/// Shows the system folder dialog. `Ok(None)` when it is closed without a choice.
pub fn choose_folder(title: &str) -> Result<Option<String>> {
    request(title, PickKind::Folder, "")
}

/// Shows the open dialog over the window. `Ok(None)` when it is closed
/// without a choice. Safe to call from the worker that runs the core's effects.
pub fn choose(title: &str, files: Files) -> Result<Option<String>> {
    let filter = match files {
        Files::Picture => "picture",
        Files::Backup => "backup",
        Files::Attachment => "all",
    };
    request(title, PickKind::Open(filter.into()), "")
}

/// Shows the save dialog with a suggested name. `Ok(None)` when it is closed
/// without a choice. Replacing an existing file is confirmed by the dialog.
pub fn save(title: &str, name: &str) -> Result<Option<String>> {
    request(title, PickKind::Save, name)
}

pub fn open(root: String, load: impl FnOnce(&str) -> Result<(Json, Json, Vault)> + Send + 'static) -> Result<()> {
    show_shell()?;
    let mut surface = SHELL.lock().map_err(|_| "The desktop session is unavailable".to_string())?
        .take().ok_or("The RLLM window is gone")?;
    let (send, receive) = mpsc::sync_channel(1);
    let workspace = root.clone();
    std::thread::Builder::new().spawn(move || {
        let _ = send.send(load(&workspace));
    }).map_err(|error| format!("The desktop session could not start: {error}"))?;
    let (state, ui, vault) = loop {
        if surface.poll().contains(&Event::Close) {
            return Ok(());
        }
        match receive.recv_timeout(Duration::from_millis(8)) {
            Ok(result) => break result?,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err("The desktop session could not be loaded".into()),
        }
    };
    let root = chosen_work_tree(&state).unwrap_or_else(|| super::conversation_workspace_root(&state, &root));
    let (width, height) = surface.size();
    let mut app = App {
        state,
        vault,
        root,
        role: Role::of(&face(&ui)),
        sizes: [0; FONTS],
        lines: [16; FONTS],
        memo: BTreeMap::new(),
        draft: Edit::new(&text(&ui, "draft")),
        fields: Vec::new(),
        focus: Focus::None,
        scroll: 0,
        stick: true,
        modal_scroll: 0,
        page_at: BTreeMap::new(),
        busy: false,
        tick: 0,
        note: String::new(),
        note_until: None,
        menu: false,
        pending_back: String::new(),
        busy_nav: None,
        busy_live_ui: None,
        field_sync: BTreeMap::new(),
        synced_draft: text(&ui, "draft"),
        draft_lines: 1,
        dpi: 96,
        width: width as i32,
        height: height as i32,
        scene: Scene::default(),
        pointer: (-1, -1),
        hover: None,
        thumb_drag: None,
        pressed: None,
        press_at: None,
        backdrop: Vec::new(),
        backdrop_key: String::new(),
        walls: BTreeMap::new(),
        verify: BTreeMap::new(),
        tick_at: Instant::now(),
        loop_at: Instant::now() + Duration::from_millis(15_000),
        dirty: true,
        clip: None,
        pick: None,
        title_press: None,
        title_drag: None,
        ui,
    };
    tune(&mut app);
    place(&mut app);
    app.draft_lines = draft_lines(&mut app);
    place(&mut app);
    if get(&app.ui, "modal") == &Null && app.scene.draft.is_some() {
        app.focus = Focus::Draft;
    }
    surface.set_title(&caption_for(&app.ui));
    OPENED.store(true, Ordering::Relaxed);
    if std::env::var_os("RLLM_EV_DEBUG").is_some() {
        eprintln!("rllm: the window is open");
    }
    let mut running = true;
    while running {
        for event in surface.poll() {
            match event {
                Event::Close => running = false,
                Event::Redraw => app.dirty = true,
                Event::Resize { width, height } => {
                    app.width = width as i32;
                    app.height = height as i32;
                    place(&mut app);
                    app.dirty = true;
                }
                Event::FocusIn => {
                    if get(&app.state,"verification_launched")==&Bool(true) {
                        launch(&mut app,"verification_return".into());
                    }
                }
                Event::Leave => {
                    app.pointer = (-1, -1);
                    if app.hover.take().is_some() {
                        app.dirty = true;
                    }
                }
                Event::Move { x, y } => {
                    app.pointer = (x, y);
                    if let Some((start,initial)) = app.thumb_drag {
                    if let Some(offset) = app.scene.drag_offset(initial, y - start) {
                        app.scroll = offset;
                        app.stick = offset == app.scene.content;
                        place(&mut app); app.dirty = true;
                    }
                }
                    if let Some((ox, oy)) = app.title_drag {
                        if (x - ox).abs() > 4 || (y - oy).abs() > 4 {
                            surface.moveresize(x, y);
                            app.title_drag = Some((x, y));
                        }
                    }
                    let now = hit_at(&app, x, y);
                    if now != app.hover {
                        app.hover = now;
                        app.dirty = true;
                    }
                }
                Event::Click { button, x, y } => {
                    if button == 1 && y < title_height(&app) {
                        let press = title_cells(app.width, title_height(&app))
                            .into_iter()
                            .find(|(area, _)| inside(*area, x, y))
                            .map(|(_, name)| name.to_string());
                        app.title_press = press;
                        app.title_drag = Some((x, y));
                        app.dirty = true;
                        continue;
                    }
                    app.title_press = None;
                    app.title_drag = None;
                    if app.pick.is_some() {
                        pick_click(&mut app, x, y);
                        continue;
                    }
                    if button == 1 {
                        app.press_at = Some((x, y));
                        app.pressed = hit_at(&app, x, y);
                app.thumb_drag = app.pressed.filter(|&i| app.scene.hits[i].action == "scroll:thumb").map(|_| (y,app.scroll));
                        if app.pressed.is_none() {
                            // Clicking a text box gives it focus, the way the
                            // Windows edit controls take focus on click.
                            let focused = app.scene.fields.iter().position(|field| inside(field.area, x, y)).map(Focus::Field).unwrap_or(Focus::None);
                            let focused = if focused == Focus::None && get(&app.ui, "modal") == &Null && app.scene.draft.is_some() { Focus::Draft } else { focused };
                            set_focus(&mut app, focused);
                        }
                        app.dirty = true;
                    }
                }
                Event::Release { button, x, y } => {
                    if button==1 && app.thumb_drag.take().is_some(){app.pressed=None;app.press_at=None;app.dirty=true;continue;}
                    if app.pick.is_some() {
                        continue;
                    }
                    if button == 1 {
                        if let Some(name) = app.title_press.take() {
                            app.title_drag = None;
                            match name.as_str() {
                                "minimize" => surface.minimize(),
                                "maximize" => surface.toggle_maximize(),
                                _ => {
                                    surface.request_close();
                                    // The protocol message alone may never come
                                    // back on every X stack, so the loop stops
                                    // on the click itself.
                                    running = false;
                                }
                            }
                            app.dirty = true;
                            continue;
                        }
                        app.title_drag = None;
                        let action = {
                            let now = hit_at(&app, x, y);
                            let fire = if now.is_some() && now == app.pressed { now.and_then(|index| app.scene.hits.get(index)).map(|hit| hit.action.clone()) } else { None };
                            app.pressed = None;
                            app.press_at = None;
                            app.dirty = true;
                            fire
                        };
                        if let Some(action) = action {
                            activate(&mut app, action);
                        }
                    } else if button == 3 {
                        let index = hit_at(&app, x, y).and_then(|index| app.scene.hits.get(index)).and_then(|hit| hit.action.strip_prefix("branch:").and_then(|value| value.parse::<usize>().ok()));
                        if let Some(message) = index.and_then(|index| rows(&app.ui, "messages").get(index).cloned()) {
                            let done = copy(&mut app, &mut surface, &text(&message, "content"));
                            toast(&mut app, if done { "Message copied" } else { "The clipboard is busy; the message was not copied" });
                            place(&mut app);
                            app.dirty = true;
                        }
                    }
                }
                Event::Wheel { up, .. } => {
                    let delta = px(64, app.dpi);
                    if app.pick.is_some() {
                        if let Some(pick) = app.pick.as_mut() {
                            if matches!(pick.kind, PickKind::Open(_)) {
                                if up {
                                    pick.top = pick.top.saturating_sub(1);
                                } else if pick.top + 1 < pick.entries.len() {
                                    pick.top += 1;
                                }
                            }
                        }
                        app.dirty = true;
                        continue;
                    }
                    if get(&app.ui, "modal") != &Null {
                        app.modal_scroll = (app.modal_scroll - if up { delta } else { -delta }).clamp(0, app.scene.modal_span);
                    } else if app.scene.view.is_some() {
                        app.stick = false;
                        app.scroll = (app.scroll - if up { delta } else { -delta }).clamp(0, app.scene.content);
                        if text(&app.ui, "page") == "chat" && app.scroll >= app.scene.content {
                            app.stick = true;
                        }
                    }
                    place(&mut app);
                    app.dirty = true;
                }
                Event::Text { text } => {
                    // The lookup reports control characters such as backspace
                    // and return as text; only printable characters are typed.
                    let clean: String = text.chars().filter(|c| !c.is_control()).collect();
                    if clean.is_empty() {
                        continue;
                    }
                    if app.pick.is_some() {
                        pick_text(&mut app, &clean);
                        app.dirty = true;
                    } else if let Some(state) = app.focus_edit() {
                        state.insert(&clean);
                        app.dirty = true;
                    }
                }
                Event::Key { keysym, control, shift, alt } => {
                    if control && matches!(keysym, 0x76 | 0x56) && (app.pick.is_some() || app.focus != Focus::None) {
                        if let Some(value) = surface.clipboard() {
                            if app.pick.is_some() {
                                pick_text(&mut app, &value);
                            } else if let Some(edit) = app.focus_edit() {
                                edit.insert(&value);
                            }
                            app.dirty = true;
                        }
                    } else if key(&mut app, keysym, control, shift, alt) {
                        app.dirty = true;
                    }
                    if let Some(value) = app.clip.take() {
                        surface.set_clipboard(&value);
                    }
                }
            }
        }
        if !running {
            break;
        }
        let now = Instant::now();
        if !app.busy && super::task_host::session::waiting() {
            launch(&mut app,"__linked".into());
        }
        if app.busy && now >= app.tick_at {
            app.tick_at = now + Duration::from_millis(40);
            app.tick += 1;
            if app.tick == 4 {
                place(&mut app);
            }
            if app.tick >= 4 {
                app.dirty = true;
            }
        }
        if let Some(until) = app.note_until {
            if now >= until {
                app.note_until = None;
                app.note.clear();
                place(&mut app);
                app.dirty = true;
            }
        }
        if now >= app.loop_at {
            app.loop_at = now + Duration::from_millis(15_000);
            if !app.busy && super::application::routines::due(&app.state) {
                launch(&mut app, "loop_due".into());
            }
        }
        if let Ok(mut slot) = SHOWN.lock() {
            if let Some(ui) = slot.take() {
                if app.busy {
                    let mut ui = ui;
                    let pending = super::pending_local_steers(&text(&app.state, "active"));
                    if !pending.is_empty() {
                        let mut messages = rows(&ui, "messages");
                        for msg in pending {
                            messages.push(obj(vec![
                                ("role", s("user")),
                                ("speaker", s("You · Queued steer")),
                                ("content", s(&msg)),
                                ("queued_steer", Bool(true)),
                            ]));
                        }
                        put(&mut ui, "messages", super::Arr(messages));
                    }
                    app.busy_live_ui = Some(ui.clone());
                    if app.busy_nav.is_none() {
                        adopt(&mut app, ui, false);
                    }
                }
            }
        }
        if let Ok(mut slot) = FINISHED.lock() {
            if let Some(finished) = slot.take() {
                finish(&mut app, finished);
            }
        }
        if app.pick.is_none() {
            let next = PICKS.lock().map(|mut slot| slot.pop_front()).unwrap_or(None);
            if let Some(pick) = next {
                start_pick(&mut app, pick);
            }
        }
        if app.dirty {
            paint(&mut app, &mut surface);
            app.dirty = false;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    // A dialog still open when the window closes answers nothing.
    if let Ok(mut slot) = PICKS.lock() {
        for pick in slot.drain(..) {
            let _ = pick.reply.send(Ok(None));
        }
    }
    OPENED.store(false, Ordering::Relaxed);
    Ok(())
}
