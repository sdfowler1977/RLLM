//! Spool directory and spool file publish that does not follow a symlink.
//! Callers pass one directory path. Every component is opened from the parent
//! fd with the no-follow flag. A symlink is left in place and the publish returns
//! an error before any payload byte is written. A regular file may still be
//! replaced by a rename that refuses an existing destination name.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Component, Path};
use std::sync::atomic::{AtomicU64, Ordering};

const REFUSED: &str = "Pending payload could not be retained";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Absent,
    Symlink,
    File,
    Directory,
    Other,
}

pub fn open_dir(path: &Path) -> Result<File, String> {
    sys::open_dir(path)
}

pub fn classify(dir: &File, name: &str) -> Result<Kind, String> {
    segment(name)?;
    sys::classify(dir, name)
}

pub fn tighten(path: &Path) -> Result<(), String> {
    sys::tighten(path)
}

pub fn discard(dir: &Path, name: &str) -> Result<(), String> {
    segment(name)?;
    let parent = open_dir(dir)?;
    match classify(&parent, name)? {
        Kind::Absent => Ok(()),
        Kind::File => retire_regular(&parent, name),
        Kind::Symlink | Kind::Directory | Kind::Other => Err(REFUSED.into()),
    }
}

pub fn read_spool(dir: &Path, name: &str, limit: u64) -> Result<Vec<u8>, String> {
    segment(name)?;
    let parent = open_dir(dir)?;
    if classify(&parent, name)? != Kind::File {
        return Err(REFUSED.into());
    }
    let mut file = sys::open_read(&parent, name)?;
    let meta = file.metadata().map_err(|error| error.to_string())?;
    if !meta.is_file() || meta.len() > limit {
        return Err(REFUSED.into());
    }
    let mut body = Vec::new();
    file.read_to_end(&mut body).map_err(|error| error.to_string())?;
    if body.len() as u64 != meta.len() {
        return Err(REFUSED.into());
    }
    Ok(body)
}

pub fn write_spool(
    dir: &Path,
    name: &str,
    bytes: &[u8],
    mut check: impl FnMut() -> Result<(), String>,
) -> Result<(), String> {
    segment(name)?;
    let partial = format!("{name}.partial");
    segment(&partial)?;
    let parent = open_dir(dir)?;
    // A symlink at the final name or the partial name is not moved and not followed.
    reject_link(&parent, name)?;
    reject_link(&parent, &partial)?;
    if classify(&parent, &partial)? == Kind::File {
        retire_regular(&parent, &partial)?;
    }
    let mut file = sys::create_exclusive(&parent, &partial)?;
    let written = (|| -> Result<(), String> {
        check()?;
        let mut offset = 0usize;
        while offset < bytes.len() {
            check()?;
            let end = offset.saturating_add(65536).min(bytes.len());
            file.write_all(&bytes[offset..end])
                .map_err(|error| format!("Pending payload could not be retained: {error}"))?;
            offset = end;
        }
        file.sync_all().map_err(|error| error.to_string())?;
        Ok(())
    })();
    drop(file);
    if let Err(error) = written {
        let _ = remove_regular(&parent, &partial);
        return Err(error);
    }
    publish(&parent, &partial, name)
}

fn reject_link(dir: &File, name: &str) -> Result<(), String> {
    match classify(dir, name)? {
        Kind::Symlink | Kind::Directory | Kind::Other => Err(REFUSED.into()),
        Kind::Absent | Kind::File => Ok(()),
    }
}

fn retire_regular(dir: &File, name: &str) -> Result<(), String> {
    if classify(dir, name)? != Kind::File {
        return Err(REFUSED.into());
    }
    let review = sys::review_dir(dir)?;
    let dest = fresh_name(name);
    sys::rename_new(dir, name, &review, &dest)
}

fn remove_regular(dir: &File, name: &str) -> Result<(), String> {
    if classify(dir, name)? != Kind::File {
        return Err(REFUSED.into());
    }
    sys::unlink_file(dir, name)
}

fn publish(dir: &File, partial: &str, final_name: &str) -> Result<(), String> {
    match classify(dir, final_name)? {
        Kind::Symlink | Kind::Directory | Kind::Other => {
            let _ = remove_regular(dir, partial);
            return Err(REFUSED.into());
        }
        Kind::File => {
            if let Err(error) = retire_regular(dir, final_name) {
                let _ = remove_regular(dir, partial);
                return Err(error);
            }
        }
        Kind::Absent => {}
    }
    if classify(dir, final_name)? != Kind::Absent {
        let _ = remove_regular(dir, partial);
        return Err(REFUSED.into());
    }
    if let Err(error) = sys::rename_new(dir, partial, dir, final_name) {
        let _ = remove_regular(dir, partial);
        return Err(error);
    }
    Ok(())
}

fn segment(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 200
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(REFUSED.into());
    }
    Ok(())
}

fn fresh_name(name: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let raw = format!("{name}-{}-{nanos}-{n}", std::process::id());
    if raw.len() > 200 {
        format!("retired-{}-{nanos}-{n}", std::process::id())
    } else {
        raw
    }
}

fn components(path: &Path) -> Result<(bool, Vec<String>), String> {
    let mut absolute = false;
    let mut names = Vec::new();
    for part in path.components() {
        match part {
            Component::RootDir => absolute = true,
            Component::Prefix(_) => absolute = true,
            Component::CurDir => {}
            Component::ParentDir => return Err(REFUSED.into()),
            Component::Normal(name) => {
                let text = name.to_str().ok_or_else(|| REFUSED.to_string())?;
                segment(text)?;
                names.push(text.to_string());
            }
        }
    }
    if names.is_empty() {
        return Err(REFUSED.into());
    }
    Ok((absolute, names))
}

#[cfg(unix)]
pub(crate) mod sys {
    use super::{components, segment, Kind, REFUSED};
    use std::ffi::{CString, c_char};
    use std::fs::File;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::path::Path;

    const RDONLY: i32 = 0;
    const RDWR: i32 = 2;
    const CREAT: i32 = 0x40;
    const EXCL: i32 = 0x80;
    const NONBLOCK: i32 = 0x800;
    const DIRECTORY: i32 = 0x10000;
    const NOFOLLOW: i32 = 0x20000;
    const CLOEXEC: i32 = 0x80000;
    const AT_FDCWD: i32 = -100;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const ELOOP: i32 = 40;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const ELOOP: i32 = 62;

    pub fn open_dir(path: &Path) -> Result<File, String> {
        let (absolute, names) = components(path)?;
        let mut dir = if absolute { open_root()? } else { open_cwd()? };
        for name in &names {
            match classify(&dir, name)? {
                Kind::Symlink | Kind::File | Kind::Other => return Err(REFUSED.into()),
                Kind::Absent => mkdir_at(&dir, name)?,
                Kind::Directory => {}
            }
            dir = open_subdir(&dir, name)?;
        }
        fchmod_fd(&dir, 0o700)?;
        Ok(dir)
    }

    pub fn classify(dir: &File, name: &str) -> Result<Kind, String> {
        match open_at(dir.as_raw_fd(), name, RDONLY | NOFOLLOW | CLOEXEC | NONBLOCK) {
            Ok(file) => kind_of(&file),
            Err(error) if is_loop(&error) => Ok(Kind::Symlink),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Kind::Absent),
            Err(error) => Err(format!("{REFUSED}: {error}")),
        }
    }

    pub fn tighten(path: &Path) -> Result<(), String> {
        let parent = path.parent().filter(|dir| !dir.as_os_str().is_empty()).ok_or_else(|| REFUSED.to_string())?;
        let name = path.file_name().and_then(|name| name.to_str()).ok_or_else(|| REFUSED.to_string())?;
        segment(name)?;
        let dir = open_dir(parent)?;
        match classify(&dir, name)? {
            Kind::File => fchmod_fd(&open_read(&dir, name)?, 0o600),
            Kind::Directory => fchmod_fd(&open_subdir(&dir, name)?, 0o700),
            Kind::Symlink | Kind::Other | Kind::Absent => Err(REFUSED.into()),
        }
    }

    pub fn open_read(dir: &File, name: &str) -> Result<File, String> {
        open_at(dir.as_raw_fd(), name, RDONLY | NOFOLLOW | CLOEXEC).map_err(|error| {
            if is_loop(&error) { REFUSED.into() } else { format!("{REFUSED}: {error}") }
        })
    }

    pub fn create_exclusive(dir: &File, name: &str) -> Result<File, String> {
        if classify(dir, name)? != Kind::Absent {
            return Err(REFUSED.into());
        }
        let file = open_at(dir.as_raw_fd(), name, RDWR | CREAT | EXCL | NOFOLLOW | CLOEXEC).map_err(|error| {
            format!("Pending payload could not be retained: {error}")
        })?;
        fchmod_fd(&file, 0o600)?;
        if kind_of(&file)? != Kind::File {
            return Err(REFUSED.into());
        }
        Ok(file)
    }

    pub fn review_dir(dir: &File) -> Result<File, String> {
        match classify(dir, "review")? {
            Kind::Symlink | Kind::File | Kind::Other => return Err(REFUSED.into()),
            Kind::Absent => mkdir_at(dir, "review")?,
            Kind::Directory => {}
        }
        open_subdir(dir, "review")
    }

    pub fn rename_new(from_dir: &File, from: &str, to_dir: &File, to: &str) -> Result<(), String> {
        let old = c_name(from)?;
        let new = c_name(to)?;
        let rc = unsafe {
            rename_noreplace(from_dir.as_raw_fd(), old.as_ptr(), to_dir.as_raw_fd(), new.as_ptr())
        };
        if rc == 0 { Ok(()) } else { Err(format!("{REFUSED}: {}", io::Error::last_os_error())) }
    }

    pub fn unlink_file(dir: &File, name: &str) -> Result<(), String> {
        let owned = c_name(name)?;
        let rc = unsafe { unlinkat(dir.as_raw_fd(), owned.as_ptr(), 0) };
        if rc == 0 { Ok(()) } else { Err(format!("{REFUSED}: {}", io::Error::last_os_error())) }
    }

    fn open_root() -> Result<File, String> {
        open_at(AT_FDCWD, "/", RDONLY | DIRECTORY | NOFOLLOW | CLOEXEC).map_err(|error| format!("{REFUSED}: {error}"))
    }

    fn open_cwd() -> Result<File, String> {
        open_at(AT_FDCWD, ".", RDONLY | DIRECTORY | NOFOLLOW | CLOEXEC).map_err(|error| format!("{REFUSED}: {error}"))
    }

    fn open_subdir(dir: &File, name: &str) -> Result<File, String> {
        open_at(dir.as_raw_fd(), name, RDONLY | DIRECTORY | NOFOLLOW | CLOEXEC).map_err(|error| {
            if is_loop(&error) { REFUSED.into() } else { format!("{REFUSED}: {error}") }
        })
    }

    fn mkdir_at(dir: &File, name: &str) -> Result<(), String> {
        let owned = c_name(name)?;
        let rc = unsafe { mkdirat(dir.as_raw_fd(), owned.as_ptr(), 0o700) };
        if rc == 0 {
            let created = open_subdir(dir, name)?;
            return fchmod_fd(&created, 0o700);
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::AlreadyExists {
            return match classify(dir, name)? {
                Kind::Directory => Ok(()),
                _ => Err(REFUSED.into()),
            };
        }
        Err(format!("{REFUSED}: {error}"))
    }

    fn kind_of(file: &File) -> Result<Kind, String> {
        let meta = file.metadata().map_err(|error| error.to_string())?;
        if meta.file_type().is_symlink() {
            Ok(Kind::Symlink)
        } else if meta.is_file() {
            Ok(Kind::File)
        } else if meta.is_dir() {
            Ok(Kind::Directory)
        } else {
            Ok(Kind::Other)
        }
    }

    fn fchmod_fd(file: &File, mode: u32) -> Result<(), String> {
        let rc = unsafe { fchmod(file.as_raw_fd(), mode) };
        if rc == 0 { Ok(()) } else { Err(format!("{REFUSED}: {}", io::Error::last_os_error())) }
    }

    fn open_at(dirfd: i32, name: &str, flags: i32) -> io::Result<File> {
        let owned = CString::new(name).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, REFUSED))?;
        let fd = unsafe { openat(dirfd, owned.as_ptr(), translate(flags), 0o600u32) };
        if fd < 0 { Err(io::Error::last_os_error()) } else { Ok(unsafe { File::from_raw_fd(fd) }) }
    }

    fn c_name(name: &str) -> Result<CString, String> {
        CString::new(name).map_err(|_| REFUSED.to_string())
    }

    fn is_loop(error: &io::Error) -> bool {
        error.raw_os_error() == Some(ELOOP)
    }

    // Desktop `rename_leaf` calls this on Android. Bionic at API 26 does not
    // export `renameat2` (it arrives at API 30), so the Android arm issues
    // SYS_RENAMEAT2 with RENAME_NOREPLACE and never falls back to `rename`.
    pub(crate) unsafe fn rename_noreplace(from_dir: i32, from: *const c_char, to_dir: i32, to: *const c_char) -> i32 {
        #[cfg(target_os = "linux")]
        unsafe {
            return renameat2(from_dir, from, to_dir, to, 1);
        }
        // The minimum platform C library does not export renameat2. The seal
        // still has to refuse a replacement, so the kernel call is issued here.
        #[cfg(target_os = "android")]
        unsafe {
            return android_rename_noreplace(from_dir, from, to_dir, to);
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        unsafe {
            return renameatx_np(from_dir, from, to_dir, to, 4);
        }
    }

    #[cfg(target_os = "android")]
    unsafe fn android_rename_noreplace(from_dir: i32, from: *const c_char, to_dir: i32, to: *const c_char) -> i32 {
        #[cfg(target_arch = "aarch64")]
        const SYS_RENAMEAT2: usize = 276;
        #[cfg(target_arch = "x86_64")]
        const SYS_RENAMEAT2: usize = 316;
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        compile_error!("android renameat2 supports aarch64 and x86_64");
        let rc = unsafe {
            android_syscall(SYS_RENAMEAT2, from_dir as usize, from as usize, to_dir as usize, to as usize, 1)
        };
        if rc < 0 {
            unsafe { *__errno() = (-rc) as i32; }
            -1
        } else {
            rc as i32
        }
    }

    #[cfg(all(target_os = "android", target_arch = "x86_64"))]
    unsafe fn android_syscall(number: usize, a: usize, b: usize, c: usize, d: usize, e: usize) -> isize {
        let rc: isize;
        unsafe {
            std::arch::asm!(
                "syscall",
                inlateout("rax") number => rc,
                in("rdi") a,
                in("rsi") b,
                in("rdx") c,
                in("r10") d,
                in("r8") e,
                lateout("rcx") _,
                lateout("r11") _,
                options(nostack),
            );
        }
        rc
    }

    #[cfg(all(target_os = "android", target_arch = "aarch64"))]
    unsafe fn android_syscall(number: usize, a: usize, b: usize, c: usize, d: usize, e: usize) -> isize {
        let rc: isize;
        unsafe {
            std::arch::asm!(
                "svc #0",
                in("x8") number,
                inlateout("x0") a => rc,
                in("x1") b,
                in("x2") c,
                in("x3") d,
                in("x4") e,
                options(nostack),
            );
        }
        rc
    }

    unsafe extern "C" {
        fn openat(fd: i32, path: *const c_char, flags: i32, ...) -> i32;
        fn mkdirat(fd: i32, path: *const c_char, mode: u32) -> i32;
        fn fchmod(fd: i32, mode: u32) -> i32;
        fn unlinkat(fd: i32, path: *const c_char, flags: i32) -> i32;
        #[cfg(target_os = "linux")]
        fn renameat2(oldfd: i32, old: *const c_char, newfd: i32, new: *const c_char, flags: u32) -> i32;
        #[cfg(target_os = "android")]
        fn __errno() -> *mut i32;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        fn renameatx_np(oldfd: i32, old: *const c_char, newfd: i32, new: *const c_char, flags: u32) -> i32;
    }

    fn translate(flags: i32) -> i32 {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            return translate_linux(flags);
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            macos_flags(flags)
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn translate_linux(flags: i32) -> i32 {
        #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
        {
            return swap_dir_bits(flags, 0x4000, 0x8000, 0x10000, 0x20000);
        }
        #[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
        {
            return swap_dir_bits(flags, 0x4000, 0x8000, 0x20000, 0x10000);
        }
        #[cfg(not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )))]
        {
            flags
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[cfg_attr(
        not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )),
        allow(dead_code)
    )]
    fn swap_dir_bits(flags: i32, directory: i32, nofollow: i32, direct: i32, largefile: i32) -> i32 {
        let mut bits = flags & !(DIRECTORY | NOFOLLOW | 0x4000 | 0x8000);
        if flags & DIRECTORY != 0 {
            bits |= directory;
        }
        if flags & NOFOLLOW != 0 {
            bits |= nofollow;
        }
        if flags & 0x4000 != 0 {
            bits |= direct;
        }
        if flags & 0x8000 != 0 {
            bits |= largefile;
        }
        bits
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn macos_flags(flags: i32) -> i32 {
        let mut bits = flags & 0x3;
        if flags & CREAT != 0 {
            bits |= 0x200;
        }
        if flags & EXCL != 0 {
            bits |= 0x800;
        }
        if flags & NONBLOCK != 0 {
            bits |= 0x4;
        }
        if flags & DIRECTORY != 0 {
            bits |= 0x100000;
        }
        if flags & NOFOLLOW != 0 {
            bits |= 0x100;
        }
        if flags & CLOEXEC != 0 {
            bits |= 0x1000000;
        }
        bits
    }
}

#[cfg(windows)]
mod sys {
    use super::{components, segment, Kind, REFUSED};
    use std::fs::{self, File, OpenOptions};
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};

    const OPEN_REPARSE: u32 = 0x0020_0000;
    const BACKUP: u32 = 0x0200_0000;
    const REPARSE: u32 = 0x400;

    pub fn open_dir(path: &Path) -> Result<File, String> {
        let (_absolute, names) = components(path)?;
        let mut built = if path.is_absolute() {
            let mut root = PathBuf::new();
            root.push(path.components().next().ok_or_else(|| REFUSED.to_string())?);
            if path.components().nth(1).is_some() {
                // Disk and UNC prefixes need the root separator that Component::RootDir carries.
                if !root.as_os_str().to_string_lossy().ends_with('\\') && !root.as_os_str().to_string_lossy().ends_with('/') {
                    root.push(std::path::Component::RootDir);
                }
            }
            root
        } else {
            std::env::current_dir().map_err(|error| format!("{REFUSED}: {error}"))?
        };
        for name in &names {
            let next = built.join(name);
            match kind_at(&next)? {
                Kind::Symlink | Kind::File | Kind::Other => return Err(REFUSED.into()),
                Kind::Absent => {
                    fs::create_dir(&next).map_err(|error| format!("{REFUSED}: {error}"))?;
                }
                Kind::Directory => {}
            }
            built = next;
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(OPEN_REPARSE | BACKUP)
            .open(&built)
            .map_err(|error| format!("{REFUSED}: {error}"))?;
        if is_reparse(&file)? {
            return Err(REFUSED.into());
        }
        Ok(file)
    }

    pub fn classify(dir: &File, name: &str) -> Result<Kind, String> {
        kind_at(&directory_path(dir)?.join(name))
    }

    pub fn tighten(path: &Path) -> Result<(), String> {
        segment(path.file_name().and_then(|name| name.to_str()).unwrap_or(""))?;
        match kind_at(path)? {
            Kind::Symlink | Kind::Other | Kind::Absent => Err(REFUSED.into()),
            Kind::File | Kind::Directory => {
                // The directory walk already refused a symlink. The ACL step stays with the caller
                // when it has one. Mode bits on this host are not the Unix owner mask.
                let _ = path;
                Ok(())
            }
        }
    }

    pub fn open_read(dir: &File, name: &str) -> Result<File, String> {
        let path = directory_path(dir)?.join(name);
        if kind_at(&path)? == Kind::Symlink {
            return Err(REFUSED.into());
        }
        OpenOptions::new()
            .read(true)
            .custom_flags(OPEN_REPARSE)
            .open(&path)
            .map_err(|error| format!("{REFUSED}: {error}"))
    }

    pub fn create_exclusive(dir: &File, name: &str) -> Result<File, String> {
        let path = directory_path(dir)?.join(name);
        if kind_at(&path)? != Kind::Absent {
            return Err(REFUSED.into());
        }
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .custom_flags(OPEN_REPARSE)
            .open(&path)
            .map_err(|error| format!("Pending payload could not be retained: {error}"))
    }

    pub fn review_dir(dir: &File) -> Result<File, String> {
        let path = directory_path(dir)?.join("review");
        match kind_at(&path)? {
            Kind::Symlink | Kind::File | Kind::Other => return Err(REFUSED.into()),
            Kind::Absent => {
                fs::create_dir(&path).map_err(|error| format!("{REFUSED}: {error}"))?;
            }
            Kind::Directory => {}
        }
        OpenOptions::new()
            .read(true)
            .custom_flags(OPEN_REPARSE | BACKUP)
            .open(&path)
            .map_err(|error| format!("{REFUSED}: {error}"))
    }

    pub fn rename_new(from_dir: &File, from: &str, to_dir: &File, to: &str) -> Result<(), String> {
        let source = directory_path(from_dir)?.join(from);
        let dest = directory_path(to_dir)?.join(to);
        if kind_at(&dest)? != Kind::Absent {
            return Err(REFUSED.into());
        }
        fs::rename(&source, &dest).map_err(|error| format!("{REFUSED}: {error}"))
    }

    pub fn unlink_file(dir: &File, name: &str) -> Result<(), String> {
        let path = directory_path(dir)?.join(name);
        if kind_at(&path)? != Kind::File {
            return Err(REFUSED.into());
        }
        fs::remove_file(&path).map_err(|error| format!("{REFUSED}: {error}"))
    }

    fn kind_at(path: &Path) -> Result<Kind, String> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() || meta.file_attributes() & REPARSE != 0 => Ok(Kind::Symlink),
            Ok(meta) if meta.is_file() => Ok(Kind::File),
            Ok(meta) if meta.is_dir() => Ok(Kind::Directory),
            Ok(_) => Ok(Kind::Other),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Kind::Absent),
            Err(error) => Err(format!("{REFUSED}: {error}")),
        }
    }

    fn is_reparse(file: &File) -> Result<bool, String> {
        let meta = file.metadata().map_err(|error| error.to_string())?;
        Ok(meta.file_attributes() & REPARSE != 0)
    }

    fn directory_path(dir: &File) -> Result<PathBuf, String> {
        use std::os::windows::io::AsRawHandle as _;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetFinalPathNameByHandleW(handle: *mut std::ffi::c_void, buf: *mut u16, len: u32, flags: u32) -> u32;
        }
        let mut buf = vec![0u16; 512];
        loop {
            let written = unsafe { GetFinalPathNameByHandleW(dir.as_raw_handle(), buf.as_mut_ptr(), buf.len() as u32, 0) };
            if written == 0 {
                return Err(format!("{REFUSED}: {}", std::io::Error::last_os_error()));
            }
            if (written as usize) < buf.len() {
                buf.truncate(written as usize);
                break;
            }
            buf.resize(written as usize + 1, 0);
        }
        let text = String::from_utf16(&buf).map_err(|_| REFUSED.to_string())?;
        Ok(PathBuf::from(text))
    }
}
