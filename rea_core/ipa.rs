//! Package member reader for stored and deflated single-volume archives,
//! and for ordinary directories. Symlinks are not followed.
//! Checksums and compressed bodies run across the available cores.
#![allow(dead_code)]

use std::cell::{Cell, RefCell};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

pub const TOOLS: &[&str] = &[];
// Published single-volume bundle ceiling. Uncompressed ZIP members use the expansion budget.
const MAX_ARCHIVE: u64 = 4 * 1024 * 1024 * 1024;
const MAX_MEMBER: u64 = 4 * 1024 * 1024 * 1024;
const EXPANSION_FLOOR: u64 = 256 * 1024 * 1024;
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const FLAG_DATA_DESCRIPTOR: u16 = 0x8;
const DATA_DESCRIPTOR_SIGNATURE: u32 = 0x0807_4b50;
const MAX_ENTRIES: usize = 262_144;
const MAX_DEPTH: usize = 64;
// Resident ceiling on a 32 GiB host. The archive buffer, expanded names, and member bytes share it.
// Larger hosts use half of physical RAM, the shared resident-budget rule.
const RESIDENT_BUDGET: u64 = 16 * 1024 * 1024 * 1024;
const PIPE_NONBLOCK_LINUX: i32 = 0x800;
const PIPE_NONBLOCK_POSIX: i32 = 0x4;

fn unfollowed_open_flags(linux_family: bool) -> i32 {
    if linux_family {
        0x20000 | PIPE_NONBLOCK_LINUX
    } else {
        0x100 | PIPE_NONBLOCK_POSIX
    }
}

fn directory_entry_flags(linux_family: bool) -> i32 {
    if linux_family {
        0x80000 | 0x20000 | PIPE_NONBLOCK_LINUX
    } else {
        0x0100_0000 | 0x100 | PIPE_NONBLOCK_POSIX
    }
}

fn past_limit(len: usize, limit: u64) -> bool {
    (len as u64) > limit
}

fn expansion_budget(archive_len: usize) -> u64 {
    (archive_len as u64).saturating_mul(500).min(MAX_SAFE_INTEGER).max(EXPANSION_FLOOR)
}

fn expansion_refusal(budget: u64, required: u128) -> String {
    let maximum = MAX_SAFE_INTEGER as u128;
    let recovery = if (budget as u128) < maximum && required <= maximum {
        format!("Select a larger artifact_limits.expanded_bytes (1..{} bytes) and retry the same complete artifact. Changes apply on the next call without restarting REA.", MAX_SAFE_INTEGER)
    } else {
        format!("No supported increase to artifact_limits.expanded_bytes can admit this observation; the maximum is {} bytes. Keep the complete input and inspect its declared dimensions and validity. If those declarations are valid, use an explicitly selected format-specific reader that supports the required representation.", MAX_SAFE_INTEGER)
    };
    format!("Artifact admission reached artifact_limits.expanded_bytes ({budget} bytes); requires {required} bytes. {recovery} Delivery paging does not raise this producer admission.")
}

pub(crate) fn resident_budget() -> u64 {
    // Hosts at or under 32 GiB stay on today's ceiling. The helper already
    // returns half of physical RAM, which is that ceiling at 32 GiB.
    crate::spectral::resident_budget_bytes().max(RESIDENT_BUDGET)
}

fn resident_error() -> String {
    format!("Package exceeds the {}-byte resident allowance", resident_budget())
}

struct Resident {
    live: u64,
}

impl Resident {
    fn charge(&mut self, extra: u64) -> Result<(), String> {
        let next = self.live.checked_add(extra).ok_or_else(resident_error)?;
        if next > resident_budget() {
            return Err(resident_error());
        }
        self.live = next;
        Ok(())
    }

    fn release(&mut self, extra: u64) {
        self.live = self.live.saturating_sub(extra);
    }
}

fn os_bytes(name: &std::ffi::OsStr) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        name.as_bytes().len() as u64
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let mut count = 0u64;
        for _ in name.encode_wide() {
            count = count.saturating_add(2);
        }
        count
    }
    #[cfg(not(any(unix, windows)))]
    {
        name.to_string_lossy().len() as u64
    }
}
static DECODE_WORKERS: AtomicUsize = AtomicUsize::new(1);

const FLAG_ENCRYPTED: u16 = 0x1;
const FLAG_PATCHED: u16 = 0x20;
const FLAG_STRONG_ENCRYPTION: u16 = 0x40;
const FLAG_UTF8: u16 = 0x800;
const FLAG_MASKED_HEADER: u16 = 0x2000;
const DEADLINE_MESSAGE: &str = "native_command_timeout_ms elapsed before the inspection finished";

thread_local! {
    static HALT: RefCell<Option<Arc<AtomicBool>>> = const { RefCell::new(None) };
    static WORKER: Cell<bool> = const { Cell::new(false) };
    static MIRROR: RefCell<Option<crate::plist::Deadline>> = const { RefCell::new(None) };
}

fn bind_halt(flag: Option<Arc<AtomicBool>>) {
    HALT.with(|slot| *slot.borrow_mut() = flag);
}

fn halt_flag() -> Option<Arc<AtomicBool>> {
    HALT.with(|slot| slot.borrow().clone())
}

fn halt_is_set() -> bool {
    HALT.with(|slot| slot.borrow().as_ref().is_some_and(|flag| flag.load(Ordering::Acquire)))
}

fn raise_halt() {
    if let Some(flag) = halt_flag() {
        flag.store(true, Ordering::Release);
    }
}

fn worker_thread() -> bool {
    WORKER.with(|slot| slot.get())
}

fn mirror_expired_deadline() {
    MIRROR.with(|slot| {
        if slot.borrow().is_some() {
            return;
        }
        let mut map = std::collections::BTreeMap::new();
        map.insert("native_command_timeout_ms".to_string(), crate::Json::Num("1".to_string()));
        let Ok(guard) = crate::plist::begin_deadline(&crate::Json::Obj(map.into())) else {
            return;
        };
        let start = std::time::Instant::now();
        while crate::plist::check_deadline().is_ok() && start.elapsed() < std::time::Duration::from_millis(20) {
            std::thread::yield_now();
        }
        *slot.borrow_mut() = Some(guard);
    });
}

fn obey_deadline() -> Result<(), String> {
    if halt_is_set() {
        if worker_thread() {
            mirror_expired_deadline();
        }
        return Err(DEADLINE_MESSAGE.to_string());
    }
    crate::plist::check_deadline()
}

struct CallerHalt {
    previous: Option<Arc<AtomicBool>>,
}

impl CallerHalt {
    fn arm() -> Self {
        let previous = halt_flag();
        bind_halt(Some(Arc::new(AtomicBool::new(false))));
        Self { previous }
    }
}

impl Drop for CallerHalt {
    fn drop(&mut self) {
        bind_halt(self.previous.clone());
    }
}

struct WorkerBind;

impl WorkerBind {
    fn enter(flag: Arc<AtomicBool>) -> Self {
        bind_halt(Some(flag));
        WORKER.with(|slot| slot.set(true));
        Self
    }
}

impl Drop for WorkerBind {
    fn drop(&mut self) {
        MIRROR.with(|slot| {
            slot.borrow_mut().take();
        });
        WORKER.with(|slot| slot.set(false));
        bind_halt(None);
    }
}

#[derive(Debug)]
pub struct Member {
    pub path: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug)]
pub struct ZipMember {
    pub path: String,
    pub source_path: Option<String>,
    pub bytes: Vec<u8>,
    pub kind: &'static str,
    pub declared_size: Option<u64>,
    pub compressed_size: Option<u64>,
    pub encrypted: bool,
    pub executable: bool,
    pub external_attributes: u32,
    pub limitations: Vec<String>,
}

pub fn call(tool: &str, _args: &crate::Json) -> Result<crate::Json, String> {
    Err(format!(
        "{tool} is not a package-member tool; interface and asset readers consume package members directly"
    ))
}

pub fn read_members(path: &str) -> Result<Vec<Member>, String> {
    obey_deadline()?;
    let file_path = Path::new(path);
    // One open classifies the object. A later replacement cannot be followed.
    let file = open_unfollowed(file_path)?;
    let meta = file.metadata().map_err(|error| format!("{path}: {error}"))?;
    if is_unfollowed_link(&meta) {
        return Err(format!("{path} is a symlink and was not followed"));
    }
    if meta.is_dir() {
        let mut out = Vec::new();
        let mut resident = Resident { live: 0 };
        walk(&file, Path::new(""), &mut out, &mut 0usize, &mut 0usize, 0, &mut resident)?;
        return Ok(out);
    }
    if !plist_regular(&meta.file_type()) {
        return Err(format!("{path} is not a regular file"));
    }
    if meta.len() > MAX_ARCHIVE {
        return Err(format!("{path} exceeds the {MAX_ARCHIVE}-byte input allowance"));
    }
    let declared = usize::try_from(meta.len()).map_err(|_| format!("{path} exceeds the {MAX_ARCHIVE}-byte input allowance"))?;
    let bytes = read_handle(file_path, file, declared)?;
    if is_zip(&bytes) {
        return read_zip(&bytes);
    }
    let name = file_path.file_name().ok_or_else(|| format!("{path} has no member name"))?;
    let label = member_label(Path::new(name))?;
    let mut resident = Resident { live: 0 };
    resident.charge(bytes.len() as u64)?;
    resident.charge(label.len() as u64)?;
    Ok(vec![Member { path: label, bytes }])
}

fn plist_regular(kind: &fs::FileType) -> bool {
    crate::plist::is_regular_file(kind)
}

fn open_unfollowed(path: &Path) -> Result<File, String> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Do not follow a link, and do not wait on a pipe. The link bit is 0x20000 on one host family and 0x100 on the others.
        options.custom_flags(unfollowed_open_flags(cfg!(any(target_os = "linux", target_os = "android"))));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Open the reparse point itself, including when the object is a directory.
        options.custom_flags(0x0020_0000 | 0x0200_0000);
    }
    match options.open(path) {
        Ok(file) => Ok(file),
        Err(error) if is_unfollowed_loop(&error) => Err(format!("{} is a symlink and was not followed", path.display())),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

fn is_unfollowed_loop(error: &std::io::Error) -> bool {
    // A refused link reports this operating-system code on the hosts that fail the open.
    matches!(error.raw_os_error(), Some(40 | 62 | 90))
}

fn is_unfollowed_link(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    false
}

fn read_handle(path: &Path, mut file: File, declared: usize) -> Result<Vec<u8>, String> {
    let mut buf = [0u8; 8192];
    let ceiling = declared.saturating_add(1);
    let mut bytes = Vec::with_capacity(ceiling);
    loop {
        obey_deadline()?;
        if bytes.len() >= ceiling {
            break;
        }
        let read = file.read(&mut buf).map_err(|error| format!("{}: {error}", path.display()))?;
        if read == 0 {
            break;
        }
        let room = ceiling - bytes.len();
        let take = read.min(room);
        bytes.extend_from_slice(&buf[..take]);
        if take < read {
            break;
        }
    }
    let observed = file.metadata().map_err(|error| format!("{}: {error}", path.display()))?.len();
    if bytes.len() != declared || observed != declared as u64 {
        return Err(format!("{} changed size while it was being read", path.display()));
    }
    Ok(bytes)
}

fn walk(dir_file: &File, relative: &Path, out: &mut Vec<Member>, total: &mut usize, visited: &mut usize, depth: usize, resident: &mut Resident) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err(format!("Package directory nesting exceeds {MAX_DEPTH}"));
    }
    let remaining = MAX_ENTRIES.checked_sub(*visited).ok_or_else(|| format!("Package exceeds {MAX_ENTRIES} entries"))?;
    let names = directory_children(dir_file, remaining)?;
    let listed = names.iter().try_fold(0u64, |sum, name| sum.checked_add(os_bytes(name)).ok_or_else(resident_error))?;
    resident.charge(listed)?;
    let result = (|| -> Result<(), String> {
        for name in names {
            obey_deadline()?;
            *visited = visited.checked_add(1).ok_or_else(|| format!("Package exceeds {MAX_ENTRIES} entries"))?;
            if *visited > MAX_ENTRIES {
                return Err(format!("Package exceeds {MAX_ENTRIES} entries"));
            }
            let text = name.to_str().ok_or_else(|| format!("Package member path is not admitted: {}", name.to_string_lossy()))?;
            admit_member_component(text)?;
            let child_relative = relative.join(&name);
            let label = member_label(&child_relative)?;
            let child = match open_child(dir_file, &name) {
                Ok(file) => file,
                // A refused link is the operating-system status from the open, not a word in the path or the error text.
                Err(ChildOpenError::UnfollowedLink) => continue,
                Err(ChildOpenError::Failed(error)) => return Err(error),
            };
            let meta = child.metadata().map_err(|error| format!("{label}: {error}"))?;
            if is_unfollowed_link(&meta) {
                continue;
            }
            if meta.is_dir() {
                walk(&child, &child_relative, out, total, visited, depth + 1, resident)?;
                continue;
            }
            if !plist_regular(&meta.file_type()) {
                continue;
            }
            let len = meta.len();
            if len > MAX_MEMBER {
                return Err(format!("{label} exceeds the {MAX_MEMBER}-byte member allowance"));
            }
            let next = (*total as u64).checked_add(len).ok_or("Package members exceed the input allowance")?;
            if next > MAX_ARCHIVE {
                return Err(format!("Package members exceed the {MAX_ARCHIVE}-byte input allowance"));
            }
            let declared = usize::try_from(len).map_err(|_| format!("{label} exceeds the {MAX_MEMBER}-byte member allowance"))?;
            let bytes = read_handle(Path::new(&label), child, declared)?;
            resident.charge(label.len() as u64)?;
            resident.charge(bytes.len() as u64)?;
            *total = total.checked_add(bytes.len()).ok_or("Package members exceed the input allowance")?;
            if out.len() >= MAX_ENTRIES {
                return Err(format!("Package exceeds {MAX_ENTRIES} entries"));
            }
            out.push(Member { path: label, bytes });
        }
        Ok(())
    })();
    resident.release(listed);
    result
}

fn directory_children(dir: &File, max_names: usize) -> Result<Vec<std::ffi::OsString>, String> {
    #[cfg(windows)]
    {
        directory_children_handle(dir, max_names)
    }
    #[cfg(not(windows))]
    {
        directory_children_fd(dir, max_names)
    }
}

enum ChildOpenError {
    UnfollowedLink,
    Failed(String),
}

fn open_child(dir: &File, name: &std::ffi::OsStr) -> Result<File, ChildOpenError> {
    #[cfg(windows)]
    {
        open_child_handle(dir, name)
    }
    #[cfg(not(windows))]
    {
        open_child_fd(dir, name)
    }
}

#[cfg(windows)]
#[repr(C)]
struct FullDirRecord {
    next: u32,
    index: u32,
    creation: i64,
    access: i64,
    write: i64,
    change: i64,
    end_of_file: i64,
    allocation: i64,
    attributes: u32,
    name_len: u32,
    ea_size: u32,
    name: u16,
}

#[cfg(windows)]
#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[cfg(windows)]
#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: *mut std::ffi::c_void,
    object_name: *mut UnicodeString,
    attributes: u32,
    security_descriptor: *mut std::ffi::c_void,
    security_quality_of_service: *mut std::ffi::c_void,
}

#[cfg(windows)]
#[repr(C)]
struct IoStatusBlock {
    status: usize,
    information: usize,
}

#[cfg(windows)]
fn directory_children_handle(dir: &File, max_names: usize) -> Result<Vec<std::ffi::OsString>, String> {
    use std::os::windows::io::AsRawHandle;
    unsafe extern "system" {
        fn GetFileInformationByHandleEx(handle: *mut std::ffi::c_void, class: i32, buffer: *mut u8, size: u32) -> i32;
        fn GetLastError() -> u32;
    }
    let mut storage = vec![0u64; 8 * 1024];
    let mut names = Vec::new();
    let mut restart = true;
    loop {
        obey_deadline()?;
        let class = if restart { 15 } else { 14 };
        let ok = unsafe {
            GetFileInformationByHandleEx(dir.as_raw_handle(), class, storage.as_mut_ptr() as *mut u8, (storage.len() * 8) as u32)
        };
        if ok == 0 {
            let error = unsafe { GetLastError() };
            if error == 18 {
                break;
            }
            if error == 234 {
                let next = storage.len().saturating_mul(2).max(storage.len().saturating_add(1));
                if next <= storage.len() || next.saturating_mul(8) > 8 * 1024 * 1024 {
                    return Err("Package directory record exceeds the input allowance".into());
                }
                storage.resize(next, 0);
                continue;
            }
            return Err(format!("Package directory was not listed ({error})"));
        }
        restart = false;
        let bytes = unsafe { std::slice::from_raw_parts(storage.as_ptr() as *const u8, storage.len() * 8) };
        let found = read_directory_page(bytes)?;
        if found.is_empty() {
            break;
        }
        for name in found {
            if names.len() >= max_names {
                return Err(format!("Package exceeds {MAX_ENTRIES} entries"));
            }
            names.push(name);
        }
    }
    Ok(names)
}

#[cfg(windows)]
fn read_directory_page(bytes: &[u8]) -> Result<Vec<std::ffi::OsString>, String> {
    use std::os::windows::ffi::OsStringExt;
    let name_len_at = std::mem::offset_of!(FullDirRecord, name_len);
    let name_at = std::mem::offset_of!(FullDirRecord, name);
    let mut offset = 0usize;
    let mut names = Vec::new();
    loop {
        obey_deadline()?;
        if offset.checked_add(name_at).map(|end| end > bytes.len()).unwrap_or(true) {
            return Err("Package directory record is truncated".into());
        }
        let next = directory_u32(bytes, offset)? as usize;
        let name_len_off = offset.checked_add(name_len_at).ok_or("Package directory record is truncated")?;
        let name_len = directory_u32(bytes, name_len_off)? as usize;
        if name_len % 2 != 0 {
            return Err("Package directory record is truncated".into());
        }
        let start = offset.checked_add(name_at).ok_or("Package directory record is truncated")?;
        let end = start.checked_add(name_len).ok_or("Package directory record is truncated")?;
        if end > bytes.len() {
            return Err("Package directory record is truncated".into());
        }
        let wide = bytes[start..end].chunks_exact(2).map(|unit| u16::from_le_bytes([unit[0], unit[1]])).collect::<Vec<_>>();
        if !wide.is_empty() {
            let name = std::ffi::OsString::from_wide(&wide);
            if name != "." && name != ".." {
                names.push(name);
            }
        }
        if next == 0 {
            break;
        }
        let next_offset = offset.checked_add(next).ok_or("Package directory record is truncated")?;
        if next_offset <= offset || next_offset > bytes.len() {
            return Err("Package directory record is truncated".into());
        }
        offset = next_offset;
    }
    Ok(names)
}

#[cfg(windows)]
fn directory_u32(bytes: &[u8], offset: usize) -> Result<u32, String> {
    let end = offset.checked_add(4).ok_or("Package directory record is truncated")?;
    let raw = bytes.get(offset..end).ok_or("Package directory record is truncated")?;
    Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

#[cfg(windows)]
pub(crate) fn child_open_status_is_refused_link(status: usize) -> bool {
    status == 0xC000_0279 || status == 0x8000_002D
}

#[cfg(windows)]
fn open_child_handle(dir: &File, name: &std::ffi::OsStr) -> Result<File, ChildOpenError> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    let mut wide = name.encode_wide().collect::<Vec<u16>>();
    if wide.is_empty() || wide.iter().any(|unit| *unit == 0 || *unit == u16::from(b'\\') || *unit == u16::from(b'/')) || wide.len() > 255 {
        return Err(ChildOpenError::Failed(format!("Package member path is not admitted: {}", name.to_string_lossy())));
    }
    let mut unicode = UnicodeString {
        length: (wide.len() * 2) as u16,
        maximum_length: (wide.len() * 2) as u16,
        buffer: wide.as_mut_ptr(),
    };
    let mut attributes = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: dir.as_raw_handle(),
        object_name: &mut unicode,
        attributes: 0x40,
        security_descriptor: std::ptr::null_mut(),
        security_quality_of_service: std::ptr::null_mut(),
    };
    let mut io = IoStatusBlock { status: 0, information: 0 };
    let mut handle = std::ptr::null_mut();
    let status = nt_create_file(&mut handle, 0x0012_0089, &mut attributes, &mut io, std::ptr::null_mut(), 0, 0x7, 1, 0x0020_0020, std::ptr::null_mut(), 0).map_err(ChildOpenError::Failed)?;
    if (status as i32) < 0 || handle.is_null() {
        if !handle.is_null() {
            close_handle(handle);
        }
        if child_open_status_is_refused_link(status) {
            return Err(ChildOpenError::UnfollowedLink);
        }
        return Err(ChildOpenError::Failed(format!("{}: directory entry was not opened ({status:#x})", name.to_string_lossy())));
    }
    Ok(unsafe { File::from_raw_handle(handle) })
}

#[cfg(windows)]
fn nt_create_file(
    handle: *mut *mut std::ffi::c_void,
    access: u32,
    attributes: *mut ObjectAttributes,
    io: *mut IoStatusBlock,
    allocation: *mut i64,
    file_attributes: u32,
    share: u32,
    disposition: u32,
    options: u32,
    ea: *mut u8,
    ea_len: u32,
) -> Result<usize, String> {
    use std::sync::OnceLock;
    type NtCreateFileFn = unsafe extern "system" fn(
        *mut *mut std::ffi::c_void,
        u32,
        *mut ObjectAttributes,
        *mut IoStatusBlock,
        *mut i64,
        u32,
        u32,
        u32,
        u32,
        *mut u8,
        u32,
    ) -> i32;
    static OPEN: OnceLock<Option<NtCreateFileFn>> = OnceLock::new();
    let open = OPEN.get_or_init(|| {
        unsafe extern "system" {
            fn LoadLibraryW(name: *const u16) -> *mut std::ffi::c_void;
            fn GetProcAddress(module: *mut std::ffi::c_void, name: *const u8) -> *mut std::ffi::c_void;
        }
        let library = "ntdll.dll".encode_utf16().chain(std::iter::once(0)).collect::<Vec<_>>();
        let module = unsafe { LoadLibraryW(library.as_ptr()) };
        if module.is_null() {
            return None;
        }
        let address = unsafe { GetProcAddress(module, b"NtCreateFile\0".as_ptr()) };
        if address.is_null() {
            return None;
        }
        Some(unsafe { std::mem::transmute::<_, NtCreateFileFn>(address) })
    });
    let Some(open) = *open else {
        return Err("Package directory entry was not opened".into());
    };
    let status = unsafe { open(handle, access, attributes, io, allocation, file_attributes, share, disposition, options, ea, ea_len) };
    Ok(status as u32 as usize)
}

#[cfg(windows)]
fn close_handle(handle: *mut std::ffi::c_void) {
    unsafe extern "system" {
        fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
    }
    unsafe { CloseHandle(handle) };
}

#[cfg(not(windows))]
struct DirStream(*mut std::ffi::c_void);

#[cfg(not(windows))]
impl Drop for DirStream {
    fn drop(&mut self) {
        if self.0.is_null() {
            return;
        }
        let stream = std::mem::replace(&mut self.0, std::ptr::null_mut());
        close_directory_stream(stream);
    }
}

#[cfg(not(windows))]
fn close_directory_stream(stream: *mut std::ffi::c_void) {
    unsafe extern "C" {
        fn closedir(dirp: *mut std::ffi::c_void) -> i32;
    }
    unsafe { closedir(stream) };
}

#[cfg(not(windows))]
fn directory_children_fd(dir: &File, max_names: usize) -> Result<Vec<std::ffi::OsString>, String> {
    use std::os::fd::AsRawFd;
    unsafe extern "C" {
        fn dup(fd: i32) -> i32;
        fn close(fd: i32) -> i32;
        fn fdopendir(fd: i32) -> *mut std::ffi::c_void;
        fn readdir(dirp: *mut std::ffi::c_void) -> *mut u8;
    }
    let copy = unsafe { dup(dir.as_raw_fd()) };
    if copy < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let opened = unsafe { fdopendir(copy) };
    if opened.is_null() {
        unsafe { close(copy) };
        return Err(std::io::Error::last_os_error().to_string());
    }
    // fdopendir owns the duplicated descriptor. Drop closes it on every return, including an elapsed deadline.
    let stream = DirStream(opened);
    clear_errno();
    let mut names = Vec::new();
    loop {
        obey_deadline()?;
        let entry = unsafe { readdir(stream.0) };
        if entry.is_null() {
            let error = last_errno();
            if error != 0 {
                return Err(std::io::Error::from_raw_os_error(error).to_string());
            }
            break;
        }
        let name = dirent_name(entry);
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        if names.len() >= max_names {
            return Err(format!("Package exceeds {MAX_ENTRIES} entries"));
        }
        names.push(name);
    }
    Ok(names)
}

#[cfg(not(windows))]
fn dirent_name(entry: *mut u8) -> std::ffi::OsString {
    use std::os::unix::ffi::OsStringExt;
    let name_off = if cfg!(any(target_os = "linux", target_os = "android")) { 19 } else { 21 };
    let bytes = unsafe { std::ffi::CStr::from_ptr(entry.add(name_off) as *const std::ffi::c_char) }.to_bytes();
    std::ffi::OsString::from_vec(bytes.to_vec())
}

#[cfg(not(windows))]
fn clear_errno() {
    if let Some(slot) = errno_slot() {
        unsafe { *slot = 0 };
    }
}

#[cfg(not(windows))]
fn last_errno() -> i32 {
    errno_slot().map(|slot| unsafe { *slot }).unwrap_or(0)
}

#[cfg(not(windows))]
fn errno_slot() -> Option<*mut i32> {
    unsafe extern "C" {
        #[cfg(target_os = "linux")]
        fn __errno_location() -> *mut i32;
        #[cfg(target_os = "android")]
        fn __errno() -> *mut i32;
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        fn __error() -> *mut i32;
        #[cfg(any(target_os = "freebsd", target_os = "netbsd", target_os = "openbsd"))]
        fn __errno() -> *mut i32;
    }
    #[cfg(target_os = "linux")]
    return Some(unsafe { __errno_location() });
    #[cfg(target_os = "android")]
    return Some(unsafe { __errno() });
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    return Some(unsafe { __error() });
    #[cfg(any(target_os = "freebsd", target_os = "netbsd", target_os = "openbsd"))]
    return Some(unsafe { __errno() });
    #[allow(unreachable_code)]
    None
}

#[cfg(not(windows))]
fn open_child_fd(dir: &File, name: &std::ffi::OsStr) -> Result<File, ChildOpenError> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.contains(&0) || bytes.contains(&b'/') {
        return Err(ChildOpenError::Failed(format!("Package member path is not admitted: {}", name.to_string_lossy())));
    }
    let c_name = std::ffi::CString::new(bytes).map_err(|_| ChildOpenError::Failed(format!("Package member path is not admitted: {}", name.to_string_lossy())))?;
    let flags = directory_entry_flags(cfg!(any(target_os = "linux", target_os = "android")));
    unsafe extern "C" {
        fn openat(fd: i32, path: *const std::ffi::c_char, flags: i32, ...) -> i32;
    }
    let fd = unsafe { openat(dir.as_raw_fd(), c_name.as_ptr(), flags, 0) };
    if fd < 0 {
        let error = std::io::Error::last_os_error();
        if is_unfollowed_loop(&error) {
            return Err(ChildOpenError::UnfollowedLink);
        }
        return Err(ChildOpenError::Failed(format!("{}: {error}", name.to_string_lossy())));
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn is_zip(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0x50, 0x4b, 0x03, 0x04])
        || bytes.starts_with(&[0x50, 0x4b, 0x05, 0x06])
        || bytes.starts_with(&[0x50, 0x4b, 0x06, 0x06])
        || bytes.starts_with(&[0x50, 0x4b, 0x07, 0x08])
}

pub fn read_zip(bytes: &[u8]) -> Result<Vec<Member>, String> {
    Ok(read_zip_entries(bytes)?.into_iter().map(|entry| Member { path: entry.path, bytes: entry.bytes }).collect())
}

pub fn read_zip_entries(bytes: &[u8]) -> Result<Vec<ZipMember>, String> {
    obey_deadline()?;
    if past_limit(bytes.len(), MAX_ARCHIVE) {
        return Err(format!("Package exceeds the {MAX_ARCHIVE}-byte input allowance"));
    }
    let mut resident = Resident { live: 0 };
    resident.charge(bytes.len() as u64)?;
    let eocd = find_eocd(bytes)?;
    let disk16 = u16_at(bytes, plus(eocd, 4)?)?;
    let cd_disk16 = u16_at(bytes, plus(eocd, 6)?)?;
    let here16 = u16_at(bytes, plus(eocd, 8)?)?;
    let entries16 = u16_at(bytes, plus(eocd, 10)?)?;
    let directory_size32 = u32_at(bytes, plus(eocd, 12)?)?;
    let directory_offset32 = u32_at(bytes, plus(eocd, 16)?)?;
    let (entries, directory_size, directory_offset, directory_limit) = if entries16 == 0xffff
        || here16 == 0xffff
        || directory_size32 == 0xffff_ffff
        || directory_offset32 == 0xffff_ffff
        || disk16 == 0xffff
        || cd_disk16 == 0xffff
    {
        let resolved = zip64_directory(bytes, eocd)?;
        (resolved.entries, resolved.size, resolved.offset, resolved.end_limit)
    } else if disk16 != 0 || cd_disk16 != 0 || here16 != entries16 {
        return Err("Package spans more than one volume; only a single volume is read".into());
    } else {
        (entries16 as u64, directory_size32 as u64, directory_offset32 as u64, eocd)
    };
    if entries > MAX_ENTRIES as u64 {
        return Err(format!("Package exceeds {MAX_ENTRIES} central-directory entries"));
    }
    let entries = entries as usize;
    let directory_size = usize::try_from(directory_size).map_err(|_| "Central directory is outside the package".to_string())?;
    let directory_offset = usize::try_from(directory_offset).map_err(|_| "Central directory is outside the package".to_string())?;
    let directory_end = directory_offset.checked_add(directory_size).ok_or("Central directory is outside the package")?;
    if directory_end > bytes.len() {
        return Err("Central directory is outside the package".into());
    }
    // The central directory ends before the Zip64 end record when one is present, and always before the end-of-central-directory record. Bytes after that record, including its comment, are not members.
    if directory_end > directory_limit {
        return Err("Central directory extends into the archive end records".into());
    }
    let mut at = directory_offset;
    let mut jobs = Vec::new();
    let mut compressed_total = 0usize;
    let mut plain_total = 0u128;
    let mut occupied: Vec<(u64, u64)> = Vec::new();
    let budget = expansion_budget(bytes.len());
    for _ in 0..entries {
        obey_deadline()?;
        let header_end = at.checked_add(46).ok_or("Central directory entry is truncated or unsigned")?;
        if header_end > directory_end || u32_at(bytes, at)? != 0x0201_4b50 {
            return Err("Central directory entry is truncated or unsigned".into());
        }
        let flags = u16_at(bytes, plus(at, 8)?)?;
        let method = u16_at(bytes, plus(at, 10)?)?;
        let encrypted = flags & (FLAG_ENCRYPTED | FLAG_STRONG_ENCRYPTION) != 0;
        let made_by = u16_at(bytes, plus(at, 4)?)?;
        let creator_os = made_by >> 8;
        let crc = u32_at(bytes, plus(at, 16)?)?;
        let mut compressed = u32_at(bytes, plus(at, 20)?)? as u64;
        let mut uncompressed = u32_at(bytes, plus(at, 24)?)? as u64;
        let name_len = u16_at(bytes, plus(at, 28)?)? as usize;
        let extra_len = u16_at(bytes, plus(at, 30)?)? as usize;
        let comment_len = u16_at(bytes, plus(at, 32)?)? as usize;
        let mut start_disk = u16_at(bytes, plus(at, 34)?)? as u32;
        let mut local_offset = u32_at(bytes, plus(at, 42)?)? as u64;
        let external_attributes = u32_at(bytes, plus(at, 38)?)?;
        let name_at = header_end;
        let name_end = name_at.checked_add(name_len).ok_or("Central directory name is truncated")?;
        let name_bytes = bytes.get(name_at..name_end).ok_or("Central directory name is truncated")?;
        let extra_end = name_end.checked_add(extra_len).ok_or("Central directory extra field is truncated")?;
        let extra = bytes.get(name_end..extra_end).ok_or("Central directory extra field is truncated")?;
        let (name, source_path) = member_name(name_bytes, flags, extra, &mut resident)?;
        if compressed == 0xffff_ffff || uncompressed == 0xffff_ffff || local_offset == 0xffff_ffff || start_disk == 0xffff {
            (uncompressed, compressed, local_offset, start_disk) = zip64_member(extra, uncompressed, compressed, local_offset, start_disk)?;
        }
        let next = extra_end.checked_add(comment_len).ok_or("Central directory entry extends outside the directory")?;
        if next > directory_end {
            return Err("Central directory entry extends outside the directory".into());
        }
        at = next;
        if start_disk != 0 {
            return Err(format!("Package member {name} starts on another volume; only a single volume is read"));
        }
        let unix_mode = (external_attributes >> 16) as u16;
        let unix_kind = unix_mode & 0o170000;
        let dos_attributes = (external_attributes & 0xff) as u8;
        let symlink_entry = creator_os == 3 && unix_kind == 0o120000;
        let directory_entry = name.ends_with('/')
            || (creator_os == 3 && unix_kind == 0o040000)
            || dos_attributes & 0x10 != 0;
        let kind = if directory_entry { "directory" } else if symlink_entry { "symlink" } else { "file" };
        let executable = !symlink_entry
            && if creator_os == 3 {
                unix_mode & 0o111 != 0
            } else {
                dos_attributes & 0x40 != 0
            };
        let limitations = member_limitations(source_path.as_deref(), symlink_entry, &name);
        if directory_entry {
            check_directory_name(&name)?;
        } else {
            check_name(&name)?;
        }
        reject_member_flags(flags, &name)?;
        let compressed = usize::try_from(compressed).map_err(|_| format!("{name} compressed size does not fit"))?;
        let declared_size = uncompressed;
        let uncompressed = if encrypted || symlink_entry {
            0
        } else {
            usize::try_from(uncompressed).map_err(|_| format!("{name} exceeds the {MAX_MEMBER}-byte member allowance"))?
        };
        let local_offset = usize::try_from(local_offset).map_err(|_| format!("{name} local header is outside the package"))?;
        compressed_total = compressed_total.checked_add(compressed).ok_or_else(|| format!("Package members exceed the {MAX_ARCHIVE}-byte input allowance"))?;
        if past_limit(compressed_total, MAX_ARCHIVE) {
            return Err(format!("Package members exceed the {MAX_ARCHIVE}-byte input allowance"));
        }
        if directory_entry {
            // Directory records are names only. A payload, a bad local header, or a bad checksum is an error, not a skipped member.
            // Their bytes are not opened, so they are not part of the overlap set.
            if !encrypted {
                let payload = local_data(bytes, local_offset, &name, name_bytes, method, compressed, directory_offset)?;
                let (local_compressed, local_plain) = local_payload_sizes(bytes, local_offset, &name)?;
                if compressed != 0 || uncompressed != 0 || local_compressed != 0 || local_plain != 0 {
                    return Err(format!("{name} is a directory entry and contains file data"));
                }
                if method != 0 && method != 8 && method != 93 {
                    return Err(format!("{name} uses compression method {method}, which is not decoded"));
                }
                if crc32_checked(payload.data)? != crc {
                    return Err(format!("{name} failed its checksum"));
                }
            }
            jobs.push(Job {
                path: name.trim_end_matches('/').to_owned(),
                source_path: source_path.clone(),
                method,
                crc,
                data: &[],
                uncompressed: 0,
                is_directory: true,
                is_symlink: false,
                encrypted,
                kind,
                declared_size,
                compressed_size: None,
                executable,
                external_attributes,
                limitations: limitations.clone(),
            });
            continue;
        }
        if encrypted {
            jobs.push(Job {
                path: name,
                source_path: source_path.clone(),
                method,
                crc,
                data: &[],
                uncompressed: 0,
                is_directory: false,
                is_symlink: symlink_entry,
                encrypted: true,
                kind,
                declared_size,
                compressed_size: Some(compressed as u64),
                executable,
                external_attributes,
                limitations: limitations.clone(),
            });
            continue;
        }
        if !symlink_entry && declared_size <= MAX_SAFE_INTEGER {
            let next = plain_total.saturating_add(declared_size as u128);
            if next > budget as u128 {
                return Err(expansion_refusal(budget, next));
            }
            plain_total = next;
        }
        let payload = local_data(bytes, local_offset, &name, name_bytes, method, compressed, directory_offset)?;
        let tail = descriptor_tail(bytes, payload.data_start, compressed, crc, declared_size, payload.local_flags, flags, extra, payload.local_extra);
        let range_start = local_offset as u64;
        let range_end = (payload.data_start as u64).saturating_add(compressed as u64).saturating_add(tail);
        if symlink_entry {
            if occupied.iter().any(|&(other_start, other_end)| range_start < other_end && other_start < range_end) {
                return Err("ZIP archive is malformed: Overlapping entry found".into());
            }
            occupied.push((range_start, range_end));
            jobs.push(Job {
                path: name,
                source_path: source_path.clone(),
                method,
                crc,
                data: &[],
                uncompressed: 0,
                is_directory: false,
                is_symlink: true,
                encrypted: false,
                kind,
                declared_size,
                compressed_size: Some(compressed as u64),
                executable: false,
                external_attributes,
                limitations,
            });
            continue;
        }
        if method != 0 && method != 8 && method != 93 {
            return Err(format!("{name} uses compression method {method}, which is not decoded"));
        }
        if occupied.iter().any(|&(other_start, other_end)| range_start < other_end && other_start < range_end) {
            return Err("ZIP archive is malformed: Overlapping entry found".into());
        }
        occupied.push((range_start, range_end));
        jobs.push(Job {
            path: name,
            source_path,
            method,
            crc,
            data: payload.data,
            uncompressed,
            is_directory: false,
            is_symlink: false,
            encrypted: false,
            kind,
            declared_size,
            compressed_size: Some(compressed as u64),
            executable,
            external_attributes,
            limitations,
        });
    }
    if at.checked_add(4).map(|end| end <= directory_end).unwrap_or(false) && u32_at(bytes, at)? == 0x0201_4b50 {
        return Err("Central directory contains entries past the declared count".into());
    }
    decode_members(jobs, &mut resident)
}

struct Job<'a> {
    path: String,
    source_path: Option<String>,
    method: u16,
    crc: u32,
    data: &'a [u8],
    uncompressed: usize,
    is_directory: bool,
    is_symlink: bool,
    encrypted: bool,
    kind: &'static str,
    declared_size: u64,
    compressed_size: Option<u64>,
    executable: bool,
    external_attributes: u32,
    limitations: Vec<String>,
}

const PARALLEL_CHUNK: usize = 64 * 1024;

fn available_workers() -> usize {
    std::thread::available_parallelism().map(|count| count.get()).unwrap_or(1).max(1)
}

fn planned_workers(jobs: &[Job<'_>]) -> usize {
    let cores = available_workers();
    if jobs.len() > 1 {
        return cores.min(jobs.len()).max(1);
    }
    let Some(job) = jobs.first() else {
        return 1;
    };
    let bytes = job.uncompressed.max(job.data.len());
    if bytes < PARALLEL_CHUNK {
        return 1;
    }
    cores.min(bytes.div_ceil(PARALLEL_CHUNK)).max(1)
}

fn assign_groups(jobs: &[Job<'_>], workers: usize) -> Vec<Vec<usize>> {
    let mut groups = vec![Vec::new(); workers];
    let mut load = vec![0usize; workers];
    for (index, job) in jobs.iter().enumerate() {
        let worker = load.iter().enumerate().min_by_key(|(_, used)| *used).map(|(slot, _)| slot).unwrap_or(0);
        let weight = job.data.len().saturating_add(job.uncompressed).max(1);
        load[worker] = load[worker].saturating_add(weight);
        groups[worker].push(index);
    }
    groups
}

fn decode_members(mut jobs: Vec<Job<'_>>, resident: &mut Resident) -> Result<Vec<ZipMember>, String> {
    let _caller_halt = CallerHalt::arm();
    obey_deadline()?;
    let mut compressed_total = 0usize;
    for job in &jobs {
        obey_deadline()?;
        resident.charge(job.uncompressed as u64)?;
        compressed_total = compressed_total.checked_add(job.data.len()).ok_or_else(|| format!("Package members exceed the {MAX_ARCHIVE}-byte input allowance"))?;
        if past_limit(compressed_total, MAX_ARCHIVE) {
            return Err(format!("Package members exceed the {MAX_ARCHIVE}-byte input allowance"));
        }
    }
    let workers = planned_workers(&jobs);
    DECODE_WORKERS.store(workers, Ordering::Relaxed);
    if jobs.len() > 1 && workers > 1 {
        let inflight = (workers as u64).saturating_mul(2).saturating_mul(PARALLEL_CHUNK as u64);
        resident.charge(inflight)?;
    }
    if jobs.len() <= 1 || workers == 1 {
        let per_job = if jobs.len() == 1 { workers } else { 1 };
        let mut members = Vec::with_capacity(jobs.len());
        for job in &mut jobs {
            obey_deadline()?;
            let bytes = decode_job(job, per_job)?;
            members.push(member_from_job(job, bytes));
        }
        return Ok(members);
    }
    let groups = assign_groups(&jobs, workers);
    let mut decoded: Vec<Option<Result<Vec<u8>, String>>> = (0..jobs.len()).map(|_| None).collect();
    let failed = std::thread::scope(|scope| {
        let jobs = &jobs;
        let mut handles = Vec::new();
        for group in &groups {
            if group.is_empty() {
                continue;
            }
            let indexes = group.clone();
            match spawn_halted(scope, move || {
                indexes.into_iter().map(|index| (index, decode_job(&jobs[index], 1))).collect::<Vec<_>>()
            }) {
                Ok(handle) => handles.push(handle),
                Err(_) => {
                    for index in group {
                        decoded[*index] = Some(decode_job(&jobs[*index], 1));
                    }
                }
            }
        }
        if let Err(error) = wait_for_workers(&handles) {
            for handle in handles {
                let _ = handle.join();
            }
            return Err(error);
        }
        let mut failed = false;
        for handle in handles {
            match handle.join() {
                Ok(parts) => {
                    for (index, part) in parts {
                        if let Err(error) = &part {
                            if error.contains("native_command_timeout_ms") {
                                return Err(error.clone());
                            }
                        }
                        decoded[index] = Some(part);
                    }
                }
                Err(_) => failed = true,
            }
        }
        if failed {
            return Err("Package member decode failed".into());
        }
        Ok(())
    });
    failed?;
    obey_deadline()?;
    let mut members = Vec::with_capacity(jobs.len());
    for (job, item) in jobs.iter_mut().zip(decoded) {
        let bytes = item.ok_or_else(|| "Package member decode failed".to_string())??;
        members.push(member_from_job(job, bytes));
    }
    Ok(members)
}

fn member_from_job(job: &mut Job<'_>, bytes: Vec<u8>) -> ZipMember {
    ZipMember {
        path: std::mem::take(&mut job.path),
        source_path: job.source_path.take(),
        bytes,
        kind: job.kind,
        declared_size: (job.kind != "directory").then_some(job.declared_size),
        compressed_size: job.compressed_size,
        encrypted: job.encrypted,
        executable: job.executable,
        external_attributes: job.external_attributes,
        limitations: std::mem::take(&mut job.limitations),
    }
}

fn decode_job(job: &Job<'_>, workers: usize) -> Result<Vec<u8>, String> {
    obey_deadline()?;
    if job.is_directory || job.is_symlink || job.encrypted {
        return Ok(Vec::new());
    }
    let (plain, sum) = match job.method {
        0 => decode_stored(job, workers)?,
        8 => decode_deflated(job, workers)?,
        93 => decode_zstd(job)?,
        other => return Err(format!("{} uses compression method {other}, which is not decoded", job.path)),
    };
    if sum != job.crc {
        return Err(format!("{} failed its checksum", job.path));
    }
    Ok(plain)
}

fn decode_zstd(job: &Job<'_>) -> Result<(Vec<u8>, u32), String> {
    if job.data.is_empty() { return Err(format!("{}: Zstandard frame is empty", job.path)); }
    let budget = crate::zstd_codec::Budget::new(job.uncompressed).with_window(job.uncompressed.max(1024));
    let plain = crate::zstd_codec::decode_exact_tick(job.data, job.uncompressed, budget, &mut || obey_deadline())
        .map_err(|error| format!("{}: {error}", job.path))?;
    let checksum = crc32_checked(&plain)?;
    Ok((plain, checksum))
}

fn decode_stored(job: &Job<'_>, workers: usize) -> Result<(Vec<u8>, u32), String> {
    obey_deadline()?;
    if job.data.len() != job.uncompressed {
        return Err(format!("{} stored size does not match the central directory", job.path));
    }
    if workers <= 1 || job.data.len() < PARALLEL_CHUNK {
        let plain = job.data.to_vec();
        let sum = crc32_checked(&plain)?;
        return Ok((plain, sum));
    }
    copy_and_crc(job.data, workers)
}

fn spawn_worker<'scope, T>(
    scope: &'scope std::thread::Scope<'scope, '_>,
    work: impl FnOnce() -> T + Send + 'scope,
) -> Result<std::thread::ScopedJoinHandle<'scope, T>, std::io::Error>
where
    T: Send + 'scope,
{
    std::thread::Builder::new().spawn_scoped(scope, work)
}

fn spawn_halted<'scope, T>(
    scope: &'scope std::thread::Scope<'scope, '_>,
    work: impl FnOnce() -> T + Send + 'scope,
) -> Result<std::thread::ScopedJoinHandle<'scope, T>, std::io::Error>
where
    T: Send + 'scope,
{
    let flag = halt_flag();
    spawn_worker(scope, move || {
        let _bound = flag.map(WorkerBind::enter);
        work()
    })
}

fn wait_for_workers<T>(handles: &[std::thread::ScopedJoinHandle<'_, T>]) -> Result<(), String> {
    while handles.iter().any(|handle| !handle.is_finished()) {
        if let Err(error) = crate::plist::check_deadline() {
            raise_halt();
            return Err(error);
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    match crate::plist::check_deadline() {
        Ok(()) => Ok(()),
        Err(error) => {
            raise_halt();
            Err(error)
        }
    }
}

enum WorkerFault {
    Unavailable,
    Failed(String),
}

fn decode_deflated(job: &Job<'_>, workers: usize) -> Result<(Vec<u8>, u32), String> {
    if workers > 1 {
        match decode_deflated_parallel(job, workers) {
            Ok(decoded) => return Ok(decoded),
            Err(WorkerFault::Unavailable) => {}
            Err(WorkerFault::Failed(message)) => return Err(message),
        }
    }
    let plain = inflate(&job.data, job.uncompressed).map_err(|error| format!("{}: {error}", job.path))?;
    let sum = crc32_checked(&plain)?;
    Ok((plain, sum))
}

fn decode_deflated_parallel(job: &Job<'_>, workers: usize) -> Result<(Vec<u8>, u32), WorkerFault> {
    let crc_workers = workers.saturating_sub(1).max(1);
    let mut outgoing = Vec::with_capacity(crc_workers);
    let mut incoming = Vec::with_capacity(crc_workers);
    for _ in 0..crc_workers {
        let (tx, rx) = std::sync::mpsc::sync_channel::<(usize, Vec<u8>)>(2);
        outgoing.push(tx);
        incoming.push(rx);
    }
    let data = job.data;
    let expected = job.uncompressed;
    let path = job.path.as_str();
    std::thread::scope(|scope| {
        let producer = match spawn_halted(scope, move || {
            let mut index = 0usize;
            let plain = inflate_with(data, expected, &mut |chunk| {
                obey_deadline()?;
                if outgoing.is_empty() {
                    return Err("checksum worker stopped".into());
                }
                let slot = index % outgoing.len();
                let current = index;
                index = index.checked_add(1).ok_or("checksum worker stopped")?;
                outgoing[slot].send((current, chunk.to_vec())).map_err(|_| "checksum worker stopped".to_string())
            });
            drop(outgoing);
            plain
        }) {
            Ok(handle) => handle,
            Err(_) => return Err(WorkerFault::Unavailable),
        };
        let mut handles = Vec::with_capacity(incoming.len());
        for rx in incoming {
            match spawn_halted(scope, move || -> Result<Vec<(usize, u32, usize)>, WorkerFault> {
                let mut parts = Vec::new();
                loop {
                    match rx.recv_timeout(std::time::Duration::from_millis(1)) {
                        Ok((index, chunk)) => {
                            obey_deadline().map_err(WorkerFault::Failed)?;
                            let mut crc = 0u32;
                            let mut at = 0usize;
                            while at < chunk.len() {
                                obey_deadline().map_err(WorkerFault::Failed)?;
                                let end = at.saturating_add(8 * 1024).min(chunk.len());
                                crc = crc32_update(crc, &chunk[at..end]);
                                at = end;
                            }
                            parts.push((index, crc, chunk.len()));
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => obey_deadline().map_err(WorkerFault::Failed)?,
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
                Ok(parts)
            }) {
                Ok(handle) => handles.push(handle),
                Err(_) => return Err(WorkerFault::Unavailable),
            }
        }
        while !producer.is_finished() || handles.iter().any(|handle| !handle.is_finished()) {
            if let Err(error) = crate::plist::check_deadline() {
                raise_halt();
                let _ = producer.join();
                for handle in handles {
                    let _ = handle.join();
                }
                return Err(WorkerFault::Failed(error));
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        if let Err(error) = crate::plist::check_deadline() {
            raise_halt();
            let _ = producer.join();
            for handle in handles {
                let _ = handle.join();
            }
            return Err(WorkerFault::Failed(error));
        }
        let plain = match producer.join() {
            Ok(Ok(plain)) => plain,
            Ok(Err(error)) => return Err(deadline_fault(format!("{path}: {error}"))),
            Err(_) => return Err(WorkerFault::Failed("Package member decode failed".into())),
        };
        let mut parts = Vec::new();
        for handle in handles {
            match handle.join() {
                Ok(Ok(worker_parts)) => parts.extend(worker_parts),
                Ok(Err(WorkerFault::Failed(error))) => return Err(deadline_fault(error)),
                Ok(Err(WorkerFault::Unavailable)) => return Err(WorkerFault::Unavailable),
                Err(_) => return Err(WorkerFault::Failed("Package member decode failed".into())),
            }
        }
        parts.sort_by_key(|(index, _, _)| *index);
        let mut covered = 0usize;
        let mut crc = 0xffff_ffffu32;
        for (_, partial, len) in parts {
            crc = crc_shift(crc, len) ^ partial;
            covered = covered.checked_add(len).ok_or_else(|| WorkerFault::Failed(format!("{path} failed its checksum")))?;
        }
        if covered != plain.len() {
            return Err(WorkerFault::Failed(format!("{path} failed its checksum")));
        }
        obey_deadline().map_err(WorkerFault::Failed)?;
        Ok((plain, !crc))
    })
}

fn deadline_fault(error: String) -> WorkerFault {
    if halt_is_set() || error.contains("native_command_timeout_ms") {
        WorkerFault::Failed(DEADLINE_MESSAGE.to_string())
    } else {
        WorkerFault::Failed(error)
    }
}

fn copy_and_crc(data: &[u8], workers: usize) -> Result<(Vec<u8>, u32), String> {
    let mut plain = vec![0u8; data.len()];
    let ranges = chunk_ranges(data.len(), workers);
    let partials = std::thread::scope(|scope| {
        let mut rest = &mut plain[..];
        let mut handles = Vec::new();
        for (index, (start, end)) in ranges.iter().enumerate() {
            obey_deadline().map_err(WorkerFault::Failed)?;
            if *start > *end || *end > data.len() {
                return Err(WorkerFault::Failed("Package member decode failed".into()));
            }
            let len = end - start;
            if len > rest.len() {
                return Err(WorkerFault::Failed("Package member decode failed".into()));
            }
            let (head, tail) = rest.split_at_mut(len);
            rest = tail;
            let src = data.get(*start..*end).ok_or_else(|| WorkerFault::Failed("Package member decode failed".into()))?;
            match spawn_halted(scope, move || -> Result<(usize, u32, usize), WorkerFault> {
                let mut crc = 0u32;
                let mut at = 0usize;
                while at < src.len() {
                    obey_deadline().map_err(WorkerFault::Failed)?;
                    let end = at.saturating_add(8 * 1024).min(src.len());
                    let piece = src.get(at..end).ok_or_else(|| WorkerFault::Failed("Package member decode failed".into()))?;
                    let dst = head.get_mut(at..end).ok_or_else(|| WorkerFault::Failed("Package member decode failed".into()))?;
                    dst.copy_from_slice(piece);
                    crc = crc32_update(crc, piece);
                    at = end;
                }
                Ok((index, crc, src.len()))
            }) {
                Ok(handle) => handles.push(handle),
                Err(_) => return Err(WorkerFault::Unavailable),
            }
        }
        if let Err(error) = wait_for_workers(&handles) {
            for handle in handles {
                let _ = handle.join();
            }
            return Err(WorkerFault::Failed(error));
        }
        let mut partials = vec![(0u32, 0usize); ranges.len()];
        for handle in handles {
            match handle.join() {
                Ok(Ok((index, sum, len))) => {
                    if index >= partials.len() {
                        return Err(WorkerFault::Failed("Package member decode failed".into()));
                    }
                    partials[index] = (sum, len);
                }
                Ok(Err(WorkerFault::Failed(error))) => return Err(deadline_fault(error)),
                Ok(Err(WorkerFault::Unavailable)) => return Err(WorkerFault::Unavailable),
                Err(_) => return Err(WorkerFault::Failed("Package member decode failed".into())),
            }
        }
        Ok(partials)
    });
    match partials {
        Ok(partials) => {
            let covered = partials.iter().try_fold(0usize, |total, (_, len)| total.checked_add(*len));
            if covered != Some(plain.len()) {
                return Err("Package member decode failed".into());
            }
            obey_deadline()?;
            Ok((plain, combine_crcs(&partials)))
        }
        Err(WorkerFault::Unavailable) => {
            obey_deadline()?;
            plain.copy_from_slice(data);
            let sum = crc32_checked(&plain)?;
            Ok((plain, sum))
        }
        Err(WorkerFault::Failed(message)) => Err(message),
    }
}

fn chunk_ranges(len: usize, workers: usize) -> Vec<(usize, usize)> {
    let workers = workers.max(1).min(len.max(1));
    let mut ranges = Vec::with_capacity(workers);
    let mut start = 0usize;
    for index in 0..workers {
        let end = if index + 1 == workers {
            len
        } else {
            (index + 1).checked_mul(len).and_then(|value| value.checked_div(workers)).unwrap_or(len)
        };
        if end > start {
            ranges.push((start, end.min(len)));
        }
        start = end.min(len);
    }
    ranges
}

fn combine_crcs(parts: &[(u32, usize)]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for (partial, len) in parts {
        crc = crc_shift(crc, *len) ^ *partial;
    }
    !crc
}

struct VolumeDirectory {
    entries: u64,
    size: u64,
    offset: u64,
    /// First byte that is not part of the central directory. This is the Zip64 end record.
    end_limit: usize,
}

fn zip64_directory(bytes: &[u8], eocd: usize) -> Result<VolumeDirectory, String> {
    let locator = eocd.checked_sub(20).ok_or("Zip64 central directory locator was not found; the archive was not returned partially")?;
    if u32_at(bytes, locator)? != 0x0706_4b50 {
        return Err("Zip64 central directory locator was not found; the archive was not returned partially".into());
    }
    let locator_disk = u32_at(bytes, plus(locator, 4)?)?;
    let record = u64_at(bytes, plus(locator, 8)?)?;
    let total_disks = u32_at(bytes, plus(locator, 16)?)?;
    if locator_disk != 0 || total_disks != 1 {
        return Err("Zip64 locator does not describe one volume; the archive was not returned partially".into());
    }
    let at = usize::try_from(record).map_err(|_| "Zip64 end of central directory is outside the package".to_string())?;
    if at.checked_add(12).map(|end| end > bytes.len()).unwrap_or(true) || u32_at(bytes, at)? != 0x0606_4b50 {
        return Err("Zip64 end of central directory was not found".into());
    }
    let record_size = u64_at(bytes, plus(at, 4)?)?;
    if record_size < 44 {
        return Err("Zip64 end of central directory record is shorter than its fixed fields".into());
    }
    let record_size = usize::try_from(record_size).map_err(|_| "Zip64 end of central directory is outside the package".to_string())?;
    let record_end = at.checked_add(12).and_then(|base| base.checked_add(record_size)).ok_or("Zip64 end of central directory is outside the package")?;
    if record_end > bytes.len() {
        return Err("Zip64 end of central directory is outside the package".into());
    }
    if at >= locator || record_end > locator {
        return Err("Zip64 end of central directory overlaps the locator".into());
    }
    let disk = u32_at(bytes, plus(at, 16)?)?;
    let cd_disk = u32_at(bytes, plus(at, 20)?)?;
    let here = u64_at(bytes, plus(at, 24)?)?;
    let entries = u64_at(bytes, plus(at, 32)?)?;
    if disk != 0 || cd_disk != 0 || here != entries {
        return Err("Package spans more than one volume; only a single volume is read".into());
    }
    Ok(VolumeDirectory {
        entries,
        size: u64_at(bytes, plus(at, 40)?)?,
        offset: u64_at(bytes, plus(at, 48)?)?,
        end_limit: at,
    })
}

fn zip64_member(extra: &[u8], uncompressed: u64, compressed: u64, local_offset: u64, start_disk: u32) -> Result<(u64, u64, u64, u32), String> {
    let mut cursor = 0usize;
    while let Some(header_end) = cursor.checked_add(4) {
        obey_deadline()?;
        if header_end > extra.len() {
            break;
        }
        let header = extra.get(cursor..header_end).ok_or("Zip64 extra field is truncated")?;
        let id = u16::from_le_bytes([header[0], header[1]]);
        let size = u16::from_le_bytes([header[2], header[3]]) as usize;
        let end = header_end.checked_add(size).ok_or("Zip64 extra field is truncated")?;
        let data = extra.get(header_end..end).ok_or("Zip64 extra field is truncated")?;
        if id == 1 {
            let mut at = 0usize;
            let mut take = |needed: bool, current: u64| -> Result<u64, String> {
                if !needed {
                    return Ok(current);
                }
                let next = at.checked_add(8).ok_or("Zip64 extra field is missing a 64-bit value")?;
                let raw = data.get(at..next).ok_or("Zip64 extra field is missing a 64-bit value")?;
                at = next;
                Ok(u64::from_le_bytes([raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7]]))
            };
            let uncompressed = take(uncompressed == 0xffff_ffff, uncompressed)?;
            let compressed = take(compressed == 0xffff_ffff, compressed)?;
            let local_offset = take(local_offset == 0xffff_ffff, local_offset)?;
            let start_disk = if start_disk == 0xffff {
                let raw = data.get(at..at.checked_add(4).ok_or("Zip64 extra field is missing a disk number")?).ok_or("Zip64 extra field is missing a disk number")?;
                u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])
            } else {
                start_disk
            };
            return Ok((uncompressed, compressed, local_offset, start_disk));
        }
        cursor = end;
    }
    Err("Zip64 member fields were declared but the extra field did not contain them".into())
}

fn member_name(name_bytes: &[u8], flags: u16, extra: &[u8], resident: &mut Resident) -> Result<(String, Option<String>), String> {
    // Bit 11 selects the archive language encoding: the name field is UTF-8.
    // The expanded name is charged before it is allocated. One owned copy is kept.
    let name = if flags & FLAG_UTF8 != 0 {
        let text = std::str::from_utf8(name_bytes).map_err(|_| "Package member name is not UTF-8".to_string())?;
        resident.charge(text.len() as u64)?;
        text.to_string()
    } else if let Some(text) = unicode_path_name(extra, name_bytes) {
        resident.charge(text.len() as u64)?;
        text.to_string()
    } else {
        let len = legacy_utf8_len(name_bytes)?;
        resident.charge(len as u64)?;
        legacy_name(name_bytes)
    };
    if name.contains('\0') {
        return Err(format!("Package member path is not admitted: {name}"));
    }
    let mut logical_name = name.as_str();
    while let Some(stripped) = logical_name.strip_prefix("./") {
        logical_name = stripped;
    }
    let source_path = (logical_name.len() != name.len()).then(|| name.clone());
    Ok((logical_name.to_owned(), source_path))
}

fn member_limitations(source_path: Option<&str>, symlink: bool, name: &str) -> Vec<String> {
    let mut limitations = Vec::new();
    if let Some(source_path) = source_path {
        limitations.push(format!(
            "ZIP member name {source_path:?} has a leading current-directory prefix omitted from its logical path."
        ));
    }
    if symlink {
        limitations.push("Archive symlink target was not read.".into());
    }
    // A colon is a legal character of an archive-internal member path: the Kotlin
    // module-metadata convention names a member "META-INF/<module>:download.kotlin_module".
    // The read-only inventory admits such a name because it never becomes a host
    // path there. The admission is recorded here so it is never silent, and it
    // names the place where the member is still refused.
    if name.contains(':') {
        limitations.push(format!(
            "ZIP member name {name:?} contains a colon, which is a legal character of an archive member name; it is admitted for the read-only inventory and is refused when the member is written to a host path."
        ));
    }
    limitations
}

fn unicode_path_name<'a>(extra: &'a [u8], name_bytes: &[u8]) -> Option<&'a str> {
    let mut cursor = 0usize;
    while let Some(header_end) = cursor.checked_add(4) {
        if header_end > extra.len() {
            return None;
        }
        let id = u16::from_le_bytes([extra[cursor], extra[cursor + 1]]);
        let size = u16::from_le_bytes([extra[cursor + 2], extra[cursor + 3]]) as usize;
        let end = header_end.checked_add(size)?;
        if end > extra.len() {
            return None;
        }
        if id == 0x7075 {
            let data = extra.get(header_end..end)?;
            if data.first().copied() == Some(1) && data.len() >= 5 {
                let crc = u32::from_le_bytes([data[1], data[2], data[3], data[4]]);
                if crc == crc32(name_bytes) {
                    if let Ok(text) = std::str::from_utf8(&data[5..]) {
                        return Some(text);
                    }
                }
            }
        }
        cursor = end;
    }
    None
}

fn legacy_scalar(byte: u8) -> char {
    let point = if byte < 0x80 {
        byte as u32
    } else {
        LEGACY_NAME_PAGE[byte as usize - 0x80]
    };
    char::from_u32(point).unwrap_or('\u{FFFD}')
}

fn legacy_utf8_len(bytes: &[u8]) -> Result<usize, String> {
    let mut total = 0usize;
    for &byte in bytes {
        total = total.checked_add(legacy_scalar(byte).len_utf8()).ok_or_else(resident_error)?;
    }
    Ok(total)
}

fn legacy_name(bytes: &[u8]) -> String {
    let mut out = String::new();
    if let Ok(capacity) = legacy_utf8_len(bytes) {
        out.reserve_exact(capacity);
    }
    for &byte in bytes {
        out.push(legacy_scalar(byte));
    }
    out
}

const LEGACY_NAME_PAGE: [u32; 128] = [
    0x00C7, 0x00FC, 0x00E9, 0x00E2, 0x00E4, 0x00E0, 0x00E5, 0x00E7, 0x00EA, 0x00EB, 0x00E8, 0x00EF, 0x00EE, 0x00EC, 0x00C4, 0x00C5,
    0x00C9, 0x00E6, 0x00C6, 0x00F4, 0x00F6, 0x00F2, 0x00FB, 0x00F9, 0x00FF, 0x00D6, 0x00DC, 0x00A2, 0x00A3, 0x00A5, 0x20A7, 0x0192,
    0x00E1, 0x00ED, 0x00F3, 0x00FA, 0x00F1, 0x00D1, 0x00AA, 0x00BA, 0x00BF, 0x2310, 0x00AC, 0x00BD, 0x00BC, 0x00A1, 0x00AB, 0x00BB,
    0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x2561, 0x2562, 0x2556, 0x2555, 0x2563, 0x2551, 0x2557, 0x255D, 0x255C, 0x255B, 0x2510,
    0x2514, 0x2534, 0x252C, 0x251C, 0x2500, 0x253C, 0x255E, 0x255F, 0x255A, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550, 0x256C, 0x2567,
    0x2568, 0x2564, 0x2565, 0x2559, 0x2558, 0x2552, 0x2553, 0x256B, 0x256A, 0x2518, 0x250C, 0x2588, 0x2584, 0x258C, 0x2590, 0x2580,
    0x03B1, 0x00DF, 0x0393, 0x03C0, 0x03A3, 0x03C3, 0x00B5, 0x03C4, 0x03A6, 0x0398, 0x03A9, 0x03B4, 0x221E, 0x03C6, 0x03B5, 0x2229,
    0x2261, 0x00B1, 0x2265, 0x2264, 0x2320, 0x2321, 0x00F7, 0x2248, 0x00B0, 0x2219, 0x00B7, 0x221A, 0x207F, 0x00B2, 0x25A0, 0x00A0,
];

fn check_directory_name(name: &str) -> Result<(), String> {
    let body = name.strip_suffix('/').unwrap_or(name);
    if body.is_empty() || body.ends_with('/') {
        return Err(format!("Package member path is not admitted: {name}"));
    }
    check_name(body)
}

// A member name is an archive-internal path, and a colon is a legal character
// in one: the Kotlin module-metadata convention names a member
// "META-INF/<module>:download.kotlin_module". This check therefore admits a
// colon and refuses only the shapes that are not member paths at all. Names
// that have to become a host path are refused where they are used as one:
// admit_member_component for a member of a directory package, and
// safe_member_path when a member is written to an output root.
fn check_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.starts_with('/') || name.contains('\\') || name.contains('\0') {
        return Err(format!("Package member path is not admitted: {name}"));
    }
    if name.split('/').any(|part| part.is_empty() || part == ".." || part == ".") {
        return Err(format!("Package member path is not admitted: {name}"));
    }
    Ok(())
}

fn admit_member_component(text: &str) -> Result<(), String> {
    if text.is_empty()
        || text.chars().any(|unit| unit == '\0' || unit == '/' || unit == '\\' || unit == ':')
        || text == "."
        || text == ".."
    {
        return Err(format!("Package member path is not admitted: {text}"));
    }
    Ok(())
}

fn member_label(relative: &Path) -> Result<String, String> {
    let mut parts = Vec::new();
    for component in relative.components() {
        match component {
            std::path::Component::Normal(part) => {
                let text = part.to_str().ok_or_else(|| format!("Package member path is not admitted: {}", relative.display()))?;
                admit_member_component(text)?;
                parts.push(text);
            }
            _ => return Err(format!("Package member path is not admitted: {}", relative.display())),
        }
    }
    if parts.is_empty() {
        return Err(format!("Package member path is not admitted: {}", relative.display()));
    }
    let label = parts.join("/");
    check_name(&label)?;
    Ok(label)
}

fn reject_member_flags(flags: u16, name: &str) -> Result<(), String> {
    if flags & FLAG_PATCHED != 0 {
        return Err(format!("Patched package member {name} is not decoded"));
    }
    if flags & FLAG_MASKED_HEADER != 0 {
        return Err(format!("Masked package member {name} is not decoded"));
    }
    Ok(())
}

fn local_payload_sizes(bytes: &[u8], offset: usize, name: &str) -> Result<(u32, u32), String> {
    let compressed_at = offset.checked_add(18).ok_or_else(|| format!("{name} local header is outside the package"))?;
    let plain_at = offset.checked_add(22).ok_or_else(|| format!("{name} local header is outside the package"))?;
    Ok((u32_at(bytes, compressed_at)?, u32_at(bytes, plain_at)?))
}

struct LocalPayload<'a> {
    data: &'a [u8],
    local_flags: u16,
    data_start: usize,
    local_extra: &'a [u8],
}

fn local_data<'a>(bytes: &'a [u8], offset: usize, name: &str, central_name: &[u8], method: u16, compressed: usize, directory_offset: usize) -> Result<LocalPayload<'a>, String> {
    if offset >= directory_offset {
        return Err(format!("{name} local header overlaps the central directory"));
    }
    let header_end = match offset.checked_add(30) {
        Some(end) if end <= bytes.len() && end <= directory_offset => end,
        _ => return Err(format!("{name} local header overlaps the central directory")),
    };
    if u32_at(bytes, offset)? != 0x0403_4b50 {
        return Err(format!("{name} local header is missing"));
    }
    let flags = u16_at(bytes, offset.checked_add(6).ok_or_else(|| format!("{name} local header is outside the package"))?)?;
    reject_member_flags(flags, name)?;
    let local_method = u16_at(bytes, offset.checked_add(8).ok_or_else(|| format!("{name} local header is outside the package"))?)?;
    if local_method != method {
        return Err(format!("{name} local compression method does not match the central directory"));
    }
    let name_len = u16_at(bytes, offset.checked_add(26).ok_or_else(|| format!("{name} local header is outside the package"))?)? as usize;
    let extra_len = u16_at(bytes, offset.checked_add(28).ok_or_else(|| format!("{name} local header is outside the package"))?)? as usize;
    let name_end = header_end.checked_add(name_len).ok_or_else(|| format!("{name} data is outside the package"))?;
    let start = name_end.checked_add(extra_len).ok_or_else(|| format!("{name} data is outside the package"))?;
    let end = start.checked_add(compressed).ok_or_else(|| format!("{name} data is outside the package"))?;
    if end > directory_offset {
        return Err(format!("{name} data overlaps the central directory"));
    }
    let local_name = bytes.get(header_end..name_end).ok_or_else(|| format!("{name} local name is outside the package"))?;
    if local_name != central_name {
        return Err(format!("{name} local name does not match the central directory"));
    }
    let data = bytes.get(start..end).ok_or_else(|| format!("{name} data is outside the package"))?;
    let local_extra = bytes.get(name_end..start).unwrap_or(&[]);
    Ok(LocalPayload { data, local_flags: flags, data_start: start, local_extra })
}

fn extra_has_zip64(extra: &[u8]) -> bool {
    let mut cursor = 0usize;
    while cursor.saturating_add(4) <= extra.len() {
        let id = u16::from_le_bytes([extra[cursor], extra[cursor + 1]]);
        let size = u16::from_le_bytes([extra[cursor + 2], extra[cursor + 3]]) as usize;
        if id == 1 {
            return true;
        }
        match cursor.checked_add(4usize.saturating_add(size)) {
            Some(next) if next > cursor => cursor = next,
            _ => return false,
        }
    }
    false
}

fn descriptor_tail(bytes: &[u8], data_start: usize, compressed: usize, crc: u32, uncompressed: u64, local_flags: u16, central_flags: u16, central_extra: &[u8], local_extra: &[u8]) -> u64 {
    if central_flags & FLAG_DATA_DESCRIPTOR == 0 && local_flags & FLAG_DATA_DESCRIPTOR == 0 {
        return 0;
    }
    let zip64 = extra_has_zip64(central_extra) || extra_has_zip64(local_extra);
    let mut length = if zip64 { 20usize } else { 12 };
    let at = data_start.saturating_add(compressed);
    let want = length.saturating_add(4);
    let got = bytes.len().saturating_sub(at).min(want);
    if got == want {
        if let Some(slice) = bytes.get(at..at + got) {
            let signature = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
            if signature == DATA_DESCRIPTOR_SIGNATURE {
                if let Some((found_crc, found_compressed, found_plain)) = read_descriptor(&slice[4..], zip64) {
                    if found_crc == crc && found_compressed == compressed as u64 && found_plain == uncompressed {
                        length = length.saturating_add(4);
                    }
                }
            }
        }
    }
    length as u64
}

fn read_descriptor(data: &[u8], zip64: bool) -> Option<(u32, u64, u64)> {
    if zip64 {
        if data.len() < 20 {
            return None;
        }
        let crc = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let compressed = u64::from_le_bytes(data[4..12].try_into().ok()?);
        let plain = u64::from_le_bytes(data[12..20].try_into().ok()?);
        return Some((crc, compressed, plain));
    }
    if data.len() < 12 {
        return None;
    }
    let crc = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let compressed = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as u64;
    let plain = u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as u64;
    Some((crc, compressed, plain))
}

fn find_eocd(bytes: &[u8]) -> Result<usize, String> {
    if bytes.len() < 22 {
        return Err("Package is too small to contain a central directory".into());
    }
    let start = bytes.len().saturating_sub(22 + 65_535);
    let mut index = bytes.len() - 22;
    let mut found: Option<usize> = None;
    loop {
        obey_deadline()?;
        if bytes[index..].starts_with(&[0x50, 0x4b, 0x05, 0x06]) {
            let comment_at = match index.checked_add(20) {
                Some(at) => at,
                None => break,
            };
            let comment = u16_at(bytes, comment_at)? as usize;
            if index.checked_add(22).and_then(|at| at.checked_add(comment)) == Some(bytes.len()) {
                // A comment can contain another end record that also reaches the buffer end.
                // Both cannot be the single end record, so the archive is ambiguous.
                if found.is_some() {
                    return Err("Package end of central directory is ambiguous".into());
                }
                found = Some(index);
            }
        }
        if index == start {
            break;
        }
        index -= 1;
    }
    found.ok_or_else(|| "Package central directory was not found".into())
}

fn plus(base: usize, delta: usize) -> Result<usize, String> {
    base.checked_add(delta).ok_or_else(|| "Truncated package field".to_string())
}

fn field<'a>(bytes: &'a [u8], offset: usize, width: usize) -> Result<&'a [u8], String> {
    let end = offset.checked_add(width).ok_or("Truncated package field")?;
    bytes.get(offset..end).ok_or_else(|| "Truncated package field".to_string())
}

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16, String> {
    let raw = field(bytes, offset, 2)?;
    Ok(u16::from_le_bytes([raw[0], raw[1]]))
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, String> {
    let raw = field(bytes, offset, 4)?;
    Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn u64_at(bytes: &[u8], offset: usize) -> Result<u64, String> {
    let raw = field(bytes, offset, 8)?;
    Ok(u64::from_le_bytes([raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7]]))
}

fn crc32(data: &[u8]) -> u32 {
    !crc32_update(0xffff_ffff, data)
}

fn crc32_checked(data: &[u8]) -> Result<u32, String> {
    let mut crc = 0xffff_ffffu32;
    if data.is_empty() {
        obey_deadline()?;
        return Ok(!crc);
    }
    for chunk in data.chunks(8 * 1024) {
        obey_deadline()?;
        crc = crc32_update(crc, chunk);
    }
    Ok(!crc)
}

fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for byte in data {
        crc = crc_byte(crc, *byte as u32);
    }
    crc
}

fn crc_byte(mut crc: u32, byte: u32) -> u32 {
    crc ^= byte;
    for _ in 0..8 {
        let mask = (crc & 1).wrapping_neg();
        crc = (crc >> 1) ^ (0xedb8_8320 & mask);
    }
    crc
}

fn crc_shift(crc: u32, len: usize) -> u32 {
    if len == 0 || crc == 0 {
        return crc;
    }
    let ops = shift_operators();
    let mut crc = crc;
    let mut bit = 0usize;
    let mut remaining = len;
    while remaining > 0 && bit < ops.len() {
        if remaining & 1 == 1 {
            crc = apply_crc_op(&ops[bit], crc);
        }
        remaining >>= 1;
        bit += 1;
    }
    crc
}

fn apply_crc_op(op: &[u32; 32], mut crc: u32) -> u32 {
    let mut out = 0u32;
    let mut bit = 0usize;
    while crc != 0 {
        if crc & 1 == 1 {
            out ^= op[bit];
        }
        crc >>= 1;
        bit += 1;
    }
    out
}

fn shift_operators() -> &'static [[u32; 32]; 32] {
    use std::sync::OnceLock;
    static OPS: OnceLock<[[u32; 32]; 32]> = OnceLock::new();
    OPS.get_or_init(|| {
        let mut ops = [[0u32; 32]; 32];
        for bit in 0..32 {
            ops[0][bit] = crc_byte(1u32 << bit, 0);
        }
        for level in 1..32 {
            for bit in 0..32 {
                ops[level][bit] = apply_crc_op(&ops[level - 1], ops[level - 1][bit]);
            }
        }
        ops
    })
}

fn inflate(bytes: &[u8], expected: usize) -> Result<Vec<u8>, String> {
    inflate_with(bytes, expected, &mut |_| Ok(()))
}

fn inflate_with(bytes: &[u8], expected: usize, emit: &mut impl FnMut(&[u8]) -> Result<(), String>) -> Result<Vec<u8>, String> {
    obey_deadline()?;
    if past_limit(expected, MAX_MEMBER) || past_limit(bytes.len(), MAX_MEMBER) {
        return Err("Compressed member exceeds resource limit".into());
    }
    let mut bits = Bits { bytes, at: 0 };
    let mut out = Vec::new();
    let mut emitted = 0usize;
    let mut lengths = [8usize; 288];
    lengths[144..256].fill(9);
    lengths[256..280].fill(7);
    let fixed = (Codes::new(&lengths, true, false)?, Codes::new(&[5; 32], true, true)?);
    loop {
        obey_deadline()?;
        let final_block = bits.take(1)? != 0;
        match bits.take(2)? {
            0 => {
                bits.at = bits.at.checked_add(7).ok_or("Truncated compressed member")? & !7;
                let length = bits.take(16)?;
                if length ^ bits.take(16)? != 0xffff {
                    return Err("Compressed stored length mismatch".into());
                }
                if out.len().checked_add(length).map(|end| end > expected).unwrap_or(true) {
                    return Err("Compressed member exceeds declared size".into());
                }
                reserve_output(&mut out, length, expected)?;
                let start = bits.at / 8;
                let data_end = start.checked_add(length).ok_or("Truncated compressed stored block")?;
                let data = bytes.get(start..data_end).ok_or("Truncated compressed stored block")?;
                out.extend_from_slice(data);
                bits.at = bits.at.checked_add(length.checked_mul(8).ok_or("Truncated compressed stored block")?).ok_or("Truncated compressed stored block")?;
                emit_ready(&out, &mut emitted, emit, false)?;
            }
            kind @ (1 | 2) => {
                let dynamic;
                let (literal, distance) = if kind == 1 {
                    (&fixed.0, &fixed.1)
                } else {
                    dynamic = tables(&mut bits)?;
                    (&dynamic.0, &dynamic.1)
                };
                let mut symbols = 0usize;
                loop {
                    symbols = symbols.wrapping_add(1);
                    if symbols & 1023 == 0 {
                        obey_deadline()?;
                    }
                    match literal.symbol(&mut bits)? {
                        symbol @ 0..=255 => {
                            if out.len() == expected {
                                return Err("Compressed member exceeds declared size".into());
                            }
                            reserve_output(&mut out, 1, expected)?;
                            out.push(symbol as u8);
                            emit_ready(&out, &mut emitted, emit, false)?;
                        }
                        256 => break,
                        symbol @ 257..=285 => {
                            const BASE: [usize; 29] = [
                                3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99,
                                115, 131, 163, 195, 227, 258,
                            ];
                            const EXTRA: [usize; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
                            let length = BASE[symbol - 257] + bits.take(EXTRA[symbol - 257])?;
                            let symbol = distance.symbol(&mut bits)?;
                            if symbol > 29 {
                                return Err("Reserved compressed distance".into());
                            }
                            let extra = if symbol < 4 { 0 } else { symbol / 2 - 1 };
                            let base = if symbol < 4 { symbol + 1 } else { (2 + symbol % 2) * (1 << extra) + 1 };
                            let offset = base + bits.take(extra)?;
                            let end_len = out.len().checked_add(length).ok_or("Compressed back-reference outside member bounds")?;
                            if offset == 0 || offset > out.len() || end_len > expected {
                                return Err("Compressed back-reference outside member bounds".into());
                            }
                            reserve_output(&mut out, length, expected)?;
                            for _ in 0..length {
                                out.push(out[out.len() - offset]);
                            }
                            emit_ready(&out, &mut emitted, emit, false)?;
                        }
                        _ => return Err("Reserved compressed literal".into()),
                    }
                }
            }
            _ => return Err("Reserved compressed block type".into()),
        }
        if final_block {
            break;
        }
    }
    if out.len() != expected {
        return Err("Compressed member size mismatch".into());
    }
    emit_ready(&out, &mut emitted, emit, true)?;
    Ok(out)
}

fn reserve_output(out: &mut Vec<u8>, additional: usize, expected: usize) -> Result<(), String> {
    if additional == 0 {
        return Ok(());
    }
    let len = out.len();
    let end = len.checked_add(additional).ok_or("Compressed member exceeds declared size")?;
    if end > expected {
        return Err("Compressed member exceeds declared size".into());
    }
    let room = out.capacity().saturating_sub(len);
    if room >= additional {
        return Ok(());
    }
    let remaining = expected - len;
    let want = additional.max(PARALLEL_CHUNK.min(remaining));
    let extra = want.saturating_sub(room);
    if extra > 0 {
        out.reserve_exact(extra);
    }
    Ok(())
}

fn emit_ready(out: &[u8], emitted: &mut usize, emit: &mut impl FnMut(&[u8]) -> Result<(), String>, force: bool) -> Result<(), String> {
    loop {
        let ready = out.len().checked_sub(*emitted).ok_or("Compressed member size mismatch")?;
        if ready < PARALLEL_CHUNK {
            break;
        }
        obey_deadline()?;
        let start = *emitted;
        let end = start.checked_add(PARALLEL_CHUNK).ok_or("Compressed member size mismatch")?;
        emit(out.get(start..end).ok_or("Compressed member size mismatch")?)?;
        *emitted = end;
    }
    if force && *emitted < out.len() {
        obey_deadline()?;
        emit(out.get(*emitted..).ok_or("Compressed member size mismatch")?)?;
        *emitted = out.len();
    }
    Ok(())
}

struct Bits<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Bits<'_> {
    fn take(&mut self, count: usize) -> Result<usize, String> {
        if count > 16 || self.at.checked_add(count).ok_or("Compressed offset overflow")? > self.bytes.len() * 8 {
            return Err("Truncated compressed member".into());
        }
        let mut value = 0;
        for shift in 0..count {
            value |= (((self.bytes[self.at / 8] >> (self.at % 8)) & 1) as usize) << shift;
            self.at += 1;
        }
        Ok(value)
    }
}

struct Codes {
    counts: [usize; 16],
    first: [usize; 16],
    offsets: [usize; 16],
    symbols: Vec<usize>,
}

impl Codes {
    fn new(lengths: &[usize], single: bool, empty: bool) -> Result<Self, String> {
        let mut counts = [0usize; 16];
        for &length in lengths {
            if length > 15 {
                return Err("Invalid compressed code length".into());
            }
            if length != 0 {
                counts[length] += 1;
            }
        }
        let size: usize = counts.iter().sum();
        let mut left = 1isize;
        for &count in &counts[1..] {
            left = (left << 1) - count as isize;
            if left < 0 {
                return Err("Oversubscribed compressed codes".into());
            }
        }
        if left != 0 && !(single && size == 1 && counts[1] == 1) && !(empty && size == 0) {
            return Err("Incomplete compressed codes".into());
        }
        let mut first = [0usize; 16];
        let mut offsets = [0usize; 16];
        for length in 1..16 {
            let base = first[length - 1].checked_add(counts[length - 1]).ok_or("Invalid compressed code length")?;
            first[length] = base.checked_mul(2).ok_or("Invalid compressed code length")?;
            offsets[length] = offsets[length - 1].checked_add(counts[length - 1]).ok_or("Invalid compressed code length")?;
        }
        let mut symbols = vec![0; size];
        let mut next = offsets;
        for (symbol, &length) in lengths.iter().enumerate() {
            if length != 0 {
                let slot = next[length];
                if slot >= symbols.len() {
                    return Err("Invalid compressed code length".into());
                }
                symbols[slot] = symbol;
                next[length] = slot.checked_add(1).ok_or("Invalid compressed code length")?;
            }
        }
        Ok(Self { counts, first, offsets, symbols })
    }

    fn symbol(&self, bits: &mut Bits<'_>) -> Result<usize, String> {
        let mut code = 0;
        for length in 1..16 {
            code = (code << 1) | bits.take(1)?;
            if code >= self.first[length] {
                let index = code - self.first[length];
                if index < self.counts[length] {
                    let pos = self.offsets[length].checked_add(index).ok_or("Invalid compressed symbol")?;
                    return self.symbols.get(pos).copied().ok_or_else(|| "Invalid compressed symbol".to_string());
                }
            }
        }
        Err("Invalid compressed symbol".into())
    }
}

fn tables(bits: &mut Bits<'_>) -> Result<(Codes, Codes), String> {
    let literals = bits.take(5)? + 257;
    let distances = bits.take(5)? + 1;
    if literals > 286 {
        return Err("Reserved compressed literal count".into());
    }
    let count = bits.take(4)? + 4;
    let order = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
    if count > order.len() {
        return Err("Reserved compressed literal count".into());
    }
    let mut lengths = [0usize; 19];
    for &symbol in &order[..count] {
        lengths[symbol] = bits.take(3)?;
    }
    let code = Codes::new(&lengths, false, false)?;
    let mut lengths = Vec::new();
    while lengths.len() < literals + distances {
        obey_deadline()?;
        let symbol = code.symbol(bits)?;
        let (value, repeat) = match symbol {
            0..=15 => (symbol, 1),
            16 => (*lengths.last().ok_or("Compressed repeat has no previous length")?, bits.take(2)? + 3),
            17 => (0, bits.take(3)? + 3),
            18 => (0, bits.take(7)? + 11),
            _ => return Err("Invalid compressed length symbol".into()),
        };
        if lengths.len().checked_add(repeat).map(|end| end > literals + distances).unwrap_or(true) {
            return Err("Compressed length repeat overflow".into());
        }
        lengths.resize(lengths.len() + repeat, value);
    }
    if lengths[256] == 0 {
        return Err("Compressed member lacks end symbol".into());
    }
    Ok((Codes::new(&lengths[..literals], true, false)?, Codes::new(&lengths[literals..], true, true)?))
}
