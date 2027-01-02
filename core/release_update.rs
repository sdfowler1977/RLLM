//! Staging and verifying GitHub release assets is independent of the installer.
use super::{Json, Result};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

pub const FEED: &str = "https://api.github.com/repos/sdfowler1977/RLLM/releases?per_page=100";
const PREFIX: &str = "https://github.com/sdfowler1977/RLLM/releases/download/";
pub const LIMIT: u64 = 512 * 1024 * 1024;
const META_LIMIT: u64 = 4 * 1024 * 1024;
#[path = "incremental_digest.rs"]
mod hashing;

pub fn valid_utc_stamp(stamp: &str) -> bool {
    let pattern = b"0000-00-00__00-00-00Z";
    stamp.len() == pattern.len()
        && stamp.bytes().zip(pattern).all(|(a, &b)| {
            if b == b'0' {
                a.is_ascii_digit()
            } else {
                a == b
            }
        })
}

pub fn release_stamp<'a>(tag: &'a str, os: &str) -> Option<&'a str> {
    let legacy_prefix = match os {
        "android" => "RLLM__Android-Lab__",
        "windows" => "RLLM__Windows-Desktop__",
        "linux" => "RLLM__Linux-Desktop__",
        _ => return None,
    };
    let stamp = tag
        .strip_prefix(legacy_prefix)
        .or_else(|| tag.strip_prefix("RLLM__"))?;
    valid_utc_stamp(stamp).then_some(stamp)
}

fn android_apk_version(name: &str) -> Option<u64> {
    name.strip_prefix("RLLM-Lab-")
        .and_then(|s| s.strip_suffix(".apk"))
        .and_then(|s| s.parse::<u64>().ok())
}

#[derive(Clone)]
pub struct Release {
    pub tag: String,
    pub name: String,
    pub digest: String,
    pub size: u64,
}
impl Release {
    fn from_json(row: &Json) -> Option<Self> {
        let string = |key| row.get(key).ok()?.text().ok().map(str::to_owned);
        Some(Self {
            tag: string("tag")?,
            name: string("name")?,
            digest: string("digest")?,
            size: row.get("size").ok()?.string().parse().ok()?,
        })
    }
    fn json(&self) -> Json {
        super::obj(vec![
            ("tag", super::s(&self.tag)),
            ("name", super::s(&self.name)),
            ("digest", super::s(&self.digest)),
            ("size", Json::Num(self.size.to_string())),
        ])
    }
    fn eligible(&self, os: &str, arch: &str, floor: &str, version: u64) -> bool {
        let Some(stamp) = release_stamp(&self.tag, os) else {
            return false;
        };
        if self.size == 0
            || self.size > LIMIT
            || self.digest.len() != 64
            || !self.digest.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return false;
        }
        if os == "android" {
            android_apk_version(&self.name).is_some_and(|v| v > version)
        } else {
            let name = match (os, arch) {
                ("windows", "x86_64") => "RLLM-Setup-x64.exe",
                ("windows", "aarch64") => "RLLM-Setup.exe",
                ("linux", "x86_64") => "RLLM-Desktop-linux-x86_64",
                ("linux", "aarch64") => "RLLM-Desktop-linux-aarch64",
                _ => return false,
            };
            stamp > floor && self.name == name
        }
    }
}

fn releases(feed: &[u8]) -> Result<Vec<Release>> {
    let doc = super::parse(std::str::from_utf8(feed).map_err(|e| e.to_string())?)?;
    let mut releases = Vec::new();
    for row in doc.array()? {
        if row.get("draft") != Ok(&Json::Bool(false))
            || row.get("prerelease") != Ok(&Json::Bool(false))
        {
            continue;
        }
        let tag = row.get("tag_name")?.text()?;
        for item in row.get("assets")?.array()? {
            let Some(digest) = item
                .get("digest")
                .ok()
                .and_then(|j| j.text().ok())
                .and_then(|s| s.strip_prefix("sha256:"))
            else {
                continue;
            };
            let asset = Release {
                tag: tag.into(),
                name: item.get("name")?.text()?.into(),
                size: item
                    .get("size")?
                    .string()
                    .parse()
                    .map_err(|_| "Invalid release size")?,
                digest: digest.to_ascii_lowercase(),
            };
            releases.push(asset);
        }
    }
    Ok(releases)
}

// A browser inserts " (1)" before the extension when downloading another copy.
fn original_name(name: &str) -> String {
    let (stem, extension) = name.rsplit_once('.').unwrap_or((name, ""));
    let stem = stem.rsplit_once(" (").and_then(|(base, suffix)| {
        let digits = suffix.strip_suffix(')')?;
        (!digits.is_empty() && digits.bytes().all(|c| c.is_ascii_digit())).then_some(base)
    }).unwrap_or(stem);
    if extension.is_empty() { stem.to_owned() } else { format!("{stem}.{extension}") }
}
fn io(e: std::io::Error) -> String {
    e.to_string()
}

fn lock_note(message: &str) {
    #[cfg(target_os = "android")]
    {
        let bytes = message.as_bytes();
        let count = bytes.len().min(900);
        let mut buffer = [0u8; 901];
        buffer[..count].copy_from_slice(&bytes[..count]);
        let priority = if message.contains("failed") || message.contains("would block") { 6 } else { 4 };
        unsafe extern "C" {
            fn __android_log_write(priority: i32, tag: *const u8, text: *const u8) -> i32;
        }
        unsafe { __android_log_write(priority, b"RLLM\0".as_ptr(), buffer.as_ptr()); }
    }
    #[cfg(not(target_os = "android"))]
    { let _ = message; }
}

fn lock_failure(path: &Path, error: &std::fs::TryLockError) -> String {
    let detail = match error {
        std::fs::TryLockError::WouldBlock => "file lock would block".to_owned(),
        std::fs::TryLockError::Error(cause) => match cause.raw_os_error() {
            Some(code) => format!("{cause} (os error {code})"),
            None => format!("{cause} ({:?})", cause.kind()),
        },
    };
    // Only a real non-blocking refusal is another check. Permission, unsupported
    // locking, and I/O failures keep their own cause.
    if matches!(error, std::fs::TryLockError::WouldBlock) {
        format!("Another update check is in progress: {detail} ({})", path.display())
    } else {
        format!("Update lock failed at {}: {detail}", path.display())
    }
}

fn locking_unsupported(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::Unsupported || matches!(error.raw_os_error(), Some(38 | 95))
}

pub(crate) fn process_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        unsafe extern "C" { fn kill(pid: i32, signal: i32) -> i32; }
        let pid = pid as i32;
        if pid <= 0 { return false; }
        if unsafe { kill(pid, 0) } == 0 { return true; }
        return std::io::Error::last_os_error().raw_os_error() == Some(1);
    }
    #[cfg(windows)]
    {
        unsafe extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
            fn CloseHandle(handle: isize) -> i32;
        }
        if pid == 0 { return false; }
        let handle = unsafe { OpenProcess(0x1000, 0, pid) };
        if handle == 0 { return std::io::Error::last_os_error().raw_os_error() == Some(5); }
        unsafe { CloseHandle(handle); }
        true
    }
    #[cfg(not(any(unix, windows)))]
    { let _ = pid; true }
}

// Guards currently reserving or holding update.lock in this process.
// A WouldBlock with none of them is a descriptor leaked past Drop, not a live check.
fn held_locks() -> &'static std::sync::atomic::AtomicU32 {
    static HELD: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    &HELD
}

#[cfg(unix)]
fn reclaim_same_process(path: &Path, own: i32) -> usize {
    let Ok(entries) = fs::read_dir("/proc/self/fd") else { return 0 };
    let wanted = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut fds = Vec::new();
    for entry in entries.flatten() {
        let Ok(number) = entry.file_name().to_string_lossy().parse::<i32>() else { continue };
        if number == own { continue; }
        let Ok(linked) = fs::read_link(entry.path()) else { continue };
        let same = linked == path || linked == wanted || fs::canonicalize(&linked).ok().as_ref() == Some(&wanted);
        if same { fds.push(number); }
    }
    unsafe extern "C" { fn flock(fd: i32, operation: i32) -> i32; }
    let mut released = 0usize;
    for fd in fds {
        // LOCK_UN releases this open-file description even when a duplicate remains.
        if unsafe { flock(fd, 8) } == 0 { released += 1; }
    }
    released
}

pub struct UpdateLock {
    path: PathBuf,
    file: Option<fs::File>,
    held: bool,
}
impl UpdateLock {
    fn release(&mut self) {
        let Some(file) = self.file.take() else { return };
        if self.held {
            self.held = false;
            let _ = file.unlock();
            held_locks().fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            lock_note(&format!("Update lock released {}", self.path.display()));
        }
    }
    /// Drop the exclusive lock for the duration of a network transfer.
    pub fn pause(&mut self) { self.release(); }
    pub fn resume(&mut self) -> Result<()> {
        if self.file.is_some() { return Ok(()); }
        let (file, held) = acquire_lock(&self.path)?;
        self.file = Some(file);
        self.held = held;
        Ok(())
    }
}
impl Drop for UpdateLock {
    fn drop(&mut self) { self.release(); }
}

fn acquire_lock(path: &Path) -> Result<(fs::File, bool)> {
    let file = match fs::OpenOptions::new().create(true).truncate(false).read(true).write(true).open(path) {
        Ok(file) => file,
        Err(error) => {
            let message = format!("Update lock open: {} ({error})", path.display());
            lock_note(&message);
            return Err(message);
        }
    };
    // Count this attempt before try_lock so a peer does not treat the winner as a leak.
    held_locks().fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    match file.try_lock() {
        Ok(()) => {
            lock_note(&format!("Update lock acquired {}", path.display()));
            Ok((file, true))
        }
        Err(ref error) => {
            held_locks().fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            if let std::fs::TryLockError::Error(cause) = error {
                if locking_unsupported(cause) {
                    let message = format!("Update lock unavailable at {}: {cause}; check continues", path.display());
                    lock_note(&message);
                    return Ok((file, false));
                }
            }
            let message = lock_failure(path, error);
            lock_note(&message);
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                if matches!(error, std::fs::TryLockError::WouldBlock) && held_locks().load(std::sync::atomic::Ordering::SeqCst) == 0 {
                    let released = reclaim_same_process(path, file.as_raw_fd());
                    if released > 0 {
                        lock_note(&format!(
                            "Update lock released {released} same-process holder(s) at {} after file lock would block",
                            path.display()
                        ));
                        held_locks().fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        match file.try_lock() {
                            Ok(()) => {
                                lock_note(&format!("Update lock acquired {}", path.display()));
                                return Ok((file, true));
                            }
                            Err(again) => {
                                held_locks().fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                                let message = lock_failure(path, &again);
                                lock_note(&message);
                                return Err(message);
                            }
                        }
                    }
                }
            }
            Err(message)
        }
    }
}

fn without_lock<T>(lock: &mut UpdateLock, body: impl FnOnce() -> Result<T>) -> Result<T> {
    lock.pause();
    let outcome = body();
    if let Err(error) = lock.resume() {
        lock_note(&format!("Update lock resume failed: {error}"));
        if outcome.is_ok() { return Err(error); }
    }
    outcome
}

const PARTIAL_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(7 * 24 * 60 * 60);

fn digest_partial_path(directory: &Path, digest: &str) -> PathBuf {
    directory.join(format!("download.{digest}.part"))
}

fn is_hex_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn stale_partial(name: &str, path: &Path, keep_digest: Option<&str>) -> bool {
    if matches!(name, "download.part" | "record.part") {
        return true;
    }
    let Some(rest) = name.strip_prefix("download.").and_then(|s| s.strip_suffix(".part")) else {
        return false;
    };
    if is_hex_digest(rest) {
        if let Some(target) = keep_digest {
            return !rest.eq_ignore_ascii_case(target);
        }
        let Ok(meta) = fs::metadata(path) else { return true; };
        if meta.len() == 0 || meta.len() > LIMIT {
            return true;
        }
        return meta
            .modified()
            .ok()
            .and_then(|m| m.elapsed().ok())
            .is_some_and(|age| age > PARTIAL_MAX_AGE);
    }
    let Some((pid, _)) = rest.split_once('.') else {
        return true;
    };
    let Ok(pid) = pid.parse::<u32>() else {
        return true;
    };
    !process_alive(pid)
}

pub(crate) fn file_sha256(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path).map_err(io)?;
    let mut hash = hashing::Digest::new();
    let mut buffer = [0; 65536];
    loop {
        let count = file.read(&mut buffer).map_err(io)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count])?;
    }
    Ok(hash.finish())
}

fn hash_file(path: &Path, size: u64) -> Result<String> {
    let mut file = fs::File::open(path).map_err(io)?;
    if file.metadata().map_err(io)?.len() != size {
        return Err("Update size mismatch".into());
    }
    let mut hash = hashing::Digest::new();
    let mut buffer = [0; 65536];
    loop {
        let count = file.read(&mut buffer).map_err(io)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count])?;
    }
    Ok(hash.finish())
}

fn select_latest_release(assets: Vec<Release>, os: &str, arch: &str, floor: &str, version: u64) -> Option<Release> {
    assets
        .into_iter()
        .filter(|r| r.eligible(os, arch, floor, version))
        .max_by(|a, b| {
            if os == "android" {
                android_apk_version(&a.name)
                    .unwrap_or(0)
                    .cmp(&android_apk_version(&b.name).unwrap_or(0))
            } else {
                release_stamp(&a.tag, os)
                    .unwrap_or("")
                    .cmp(release_stamp(&b.tag, os).unwrap_or(""))
            }
        })
}

pub struct Cache<'a> {
    pub directory: &'a Path,
    pub os: &'a str,
    pub arch: &'a str,
    pub floor: &'a str,
    pub version: u64,
}
impl Cache<'_> {
    pub fn lock(&self) -> Result<UpdateLock> {
        if let Err(error) = fs::create_dir_all(self.directory) {
            let message = format!("Update lock directory: {} ({error})", self.directory.display());
            lock_note(&message);
            return Err(message);
        }
        let path = self.directory.join("update.lock");
        let (file, held) = acquire_lock(&path)?;
        Ok(UpdateLock { path, file: Some(file), held })
    }
    fn record(&self) -> PathBuf {
        self.directory.join("ready.json")
    }
    fn payload(&self, asset: &Release) -> PathBuf {
        self.directory
            .join(format!("{}-{}", asset.digest, asset.name))
    }
    pub fn ready(&self) -> Result<Option<(PathBuf, Release)>> {
        let data = match fs::read_to_string(self.record()) {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io(e)),
        };
        let asset = Release::from_json(&super::parse(&data)?).ok_or("Unreadable update record")?;
        if !asset.eligible(self.os, self.arch, self.floor, self.version) {
            return Ok(None);
        }
        if fs::read_to_string(self.directory.join("offered"))
            .ok()
            .as_deref()
            == Some(&asset.digest)
        {
            return Ok(None);
        }
        let path = self.payload(&asset);
        if hash_file(&path, asset.size)? != asset.digest {
            let _ = fs::remove_file(&path);
            let _ = fs::remove_file(self.record());
            return Err("The saved update failed SHA-256 verification".into());
        }
        Ok(Some((path, asset)))
    }
    pub fn clear_ready(&self) -> Result<()> {
        let _ = fs::remove_file(self.record());
        self.clean()
    }
    pub fn accepted(&self, asset: &Release) -> Result<()> {
        // Launching an installer does not prove installation. Keep the ready
        // record until the running version confirms that it was replaced.
        fs::write(self.directory.join("offered"), &asset.digest).map_err(io)
    }
    fn clean_partials(&self, keep_digest: Option<&str>) -> Result<()> {
        let Ok(entries) = fs::read_dir(self.directory) else {
            return Ok(());
        };
        for entry in entries {
            let entry = entry.map_err(io)?;
            if !entry.file_type().map_err(io)?.is_file() {
                continue;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if stale_partial(name, &entry.path(), keep_digest) {
                let _ = fs::remove_file(entry.path());
            }
        }
        Ok(())
    }
    /// Called with update.lock held. Only inspect direct children of our private cache.
    pub fn clean(&self) -> Result<()> {
        let (keep, keep_partial_digest) = match fs::read_to_string(self.record()) {
            Ok(record) => {
                let asset = Release::from_json(&super::parse(&record)?).ok_or("Unreadable update record")?;
                if !asset.eligible(self.os, self.arch, "", 0) {
                    let _ = fs::remove_file(self.record());
                    (None, None)
                } else if self.floor == "unstamped" || asset.eligible(self.os, self.arch, self.floor, self.version) {
                    let path = self.payload(&asset);
                    if path.is_file() {
                        (Some(path), None)
                    } else {
                        let _ = fs::remove_file(self.record());
                        (None, None)
                    }
                } else {
                    fs::remove_file(self.record()).map_err(io)?;
                    (None, None)
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, None),
            Err(e) => return Err(io(e)),
        };
        for entry in fs::read_dir(self.directory).map_err(io)? {
            let entry = entry.map_err(io)?;
            if Some(&entry.path()) == keep.as_ref() || !entry.file_type().map_err(io)?.is_file() { continue; }
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let owned = name.split_once('-').is_some_and(|(digest, file)| {
                digest.len() == 64 && digest.bytes().all(|c| c.is_ascii_hexdigit())
                    && match self.os {
                        "windows" => matches!(file, "RLLM-Setup.exe" | "RLLM-Setup-x64.exe"),
                        "linux" => matches!(file, "RLLM-Desktop-linux-x86_64" | "RLLM-Desktop-linux-aarch64"),
                        "android" => android_apk_version(file).is_some(),
                        _ => false,
                    }
            });
            if owned || stale_partial(name, &entry.path(), keep_partial_digest) {
                fs::remove_file(entry.path()).map_err(io)?;
            }
        }
        Ok(())
    }
    fn obsolete_downloads(&self, directory: &Path, assets: &[Release]) -> Result<()> {
        let (older, current_or_newer): (Vec<_>, Vec<_>) = assets.iter()
            .filter(|r| r.eligible(self.os, self.arch, "", 0)).partition(|r| {
            if self.os == "android" {
                android_apk_version(&r.name).is_some_and(|v| v < self.version)
            } else {
                self.floor != "unstamped"
                    && release_stamp(&r.tag, self.os).is_some_and(|t| t < self.floor)
            }
        });
        if older.is_empty() { return Ok(()); }
        let current = std::env::current_exe().ok().and_then(|p| p.canonicalize().ok());
        for entry in fs::read_dir(directory).map_err(io)? {
            let entry = entry.map_err(io)?;
            let name = entry.file_name();
            let Some(name) = name.to_str().filter(|n| n.starts_with("RLLM")) else { continue };
            let name = original_name(name);
            if !entry.file_type().map_err(io)?.is_file() { continue; }
            let path = entry.path();
            let before = entry.metadata().map_err(io)?;
            let size = before.len();
            let mut matches = older.iter().filter(|r| r.name == name && r.size == size).peekable();
            if matches.peek().is_none() || current.as_ref().is_some_and(|p| path.canonicalize().as_ref().ok() == Some(p)) { continue; }
            let digest = hash_file(&path, size)?;
            let after = fs::symlink_metadata(&path).map_err(io)?;
            if matches.any(|r| r.digest == digest) && !current_or_newer.iter().any(|r| r.digest == digest)
                && after.is_file() && before.len() == after.len() && before.modified().map_err(io)? == after.modified().map_err(io)? {
                fs::remove_file(path).map_err(io)?;
            }
        }
        Ok(())
    }
    pub fn stage_resumable_with_downloads(
        &self,
        lock: &mut UpdateLock,
        mut fetch_feed: impl FnMut(&str, u64, &mut dyn Write) -> Result<()>,
        mut fetch_asset: impl FnMut(&str, u64, &Path) -> Result<()>,
        downloads: Option<&Path>,
        installed_digest: Option<&str>,
        mut on_progress: impl FnMut(&str),
    ) -> Result<String> {
        let feed = without_lock(lock, || {
            let mut feed = Vec::new();
            fetch_feed(FEED, META_LIMIT, &mut feed)?;
            Ok(feed)
        })?;
        self.stage_feed_resumable(
            lock,
            &feed,
            &mut fetch_asset,
            downloads,
            installed_digest,
            &mut on_progress,
        )
    }
    fn stage_feed_resumable(
        &self,
        lock: &mut UpdateLock,
        feed: &[u8],
        fetch_asset: &mut dyn FnMut(&str, u64, &Path) -> Result<()>,
        downloads: Option<&Path>,
        installed_digest: Option<&str>,
        on_progress: &mut dyn FnMut(&str),
    ) -> Result<String> {
        let assets = releases(feed)?;
        let cleanup = downloads
            .filter(|d| d.is_dir())
            .and_then(|dir| self.obsolete_downloads(dir, &assets).err());
        let message = |status: &str| match &cleanup {
            Some(error) => format!("{status}. Downloads cleanup: {error}"),
            None => status.to_owned(),
        };
        let Some(asset) = select_latest_release(assets, self.os, self.arch, self.floor, self.version) else {
            let _ = self.clean_partials(Some(""));
            return Ok(message("Up to date"));
        };
        if installed_digest.is_some_and(|digest| digest.eq_ignore_ascii_case(&asset.digest)) {
            let _ = self.clean_partials(Some(""));
            return Ok(message("Up to date"));
        }
        if fs::read_to_string(self.directory.join("offered"))
            .ok()
            .as_deref()
            == Some(&asset.digest)
        {
            return Ok(message("Update already offered"));
        }
        if self
            .ready()
            .ok()
            .flatten()
            .is_some_and(|(_, previous)| previous.digest == asset.digest)
        {
            let _ = self.clean_partials(Some(""));
            return Ok(message("Update ready for next opening"));
        }
        // Clean stale legacy partials and any partial from an older release digest.
        self.clean_partials(Some(&asset.digest))?;
        let partial = digest_partial_path(self.directory, &asset.digest);
        let size = asset.size;
        let existing_len = fs::metadata(&partial)
            .ok()
            .filter(|m| m.is_file())
            .map(|m| m.len())
            .unwrap_or(0);
        if existing_len > size {
            let _ = fs::remove_file(&partial);
        }
        let already_complete = existing_len == size
            && hash_file(&partial, size)
                .ok()
                .is_some_and(|digest| digest == asset.digest);
        if !already_complete {
            if existing_len == size {
                let _ = fs::remove_file(&partial);
            }
            let resuming = existing_len > 0 && existing_len < size;
            on_progress(&if resuming {
                format!(
                    "Resuming update download ({}) from {} bytes…",
                    asset.tag, existing_len
                )
            } else {
                format!("Downloading update ({})…", asset.tag)
            });
            let url = format!("{PREFIX}{}/{}", asset.tag, asset.name);
            let fetched = without_lock(lock, || fetch_asset(&url, size, &partial));
            if let Err(error) = fetched {
                let kept = fs::metadata(&partial)
                    .ok()
                    .filter(|m| m.is_file())
                    .map(|m| m.len())
                    .unwrap_or(0);
                if kept == 0 || kept >= size {
                    let _ = fs::remove_file(&partial);
                }
                return Err(error);
            }
            if hash_file(&partial, size)? != asset.digest {
                let _ = fs::remove_file(&partial);
                return Err("Downloaded update failed SHA-256 verification".into());
            }
        }
        let path = self.payload(&asset);
        fs::rename(&partial, path).map_err(io)?;
        let record = self.directory.join("record.part");
        fs::write(&record, asset.json().string()).map_err(io)?;
        fs::rename(record, self.record()).map_err(io)?;
        self.clean_partials(Some(""))?;
        self.clean()?;
        Ok(message("Update ready for next opening"))
    }
}

#[cfg(target_os = "android")]
pub fn android(request: &Json) -> Result<Json> {
    match android_check(request) {
        Ok(value) => Ok(value),
        Err(error) => {
            lock_note(&format!("Update: {error}"));
            Err(error)
        }
    }
}

#[cfg(target_os = "android")]
fn android_check(request: &Json) -> Result<Json> {
    let dir = Path::new(request.get("directory")?.text()?);
    let version = request
        .get("version")?
        .string()
        .parse()
        .map_err(|_| "Invalid installed version")?;
    let cache = Cache {
        directory: dir,
        os: "android",
        arch: std::env::consts::ARCH,
        floor: "",
        version,
    };
    let mut held = cache.lock()?;
    match request.get("action")?.text()? {
        "clean" => { cache.clean()?; Ok(Json::Null) }
        "ready" => Ok(match cache.ready()? {
            Some((path, _)) => super::s(path.to_str().ok_or("Invalid update path")?),
            None => Json::Null,
        }),
        "stage" | "enable" => {
            if request.get("action")?.text()? == "enable" {
                let _ = fs::remove_file(dir.join("offered"));
            }
            let downloads = request.get("downloads").ok().and_then(|v| v.text().ok()).map(Path::new);
            let status = cache.stage_resumable_with_downloads(
                &mut held,
                crate::release_https::download,
                |url, size, partial| {
                    crate::release_https::download_resumable(
                        url,
                        size,
                        partial,
                        crate::release_https::DOWNLOAD_TIMEOUT,
                    )
                },
                downloads,
                None,
                |note| lock_note(note),
            )?;
            lock_note(&format!("Update status: {status}"));
            Ok(super::s(&status))
        }
        "accepted" => {
            if let Some((_, asset)) = cache.ready()? {
                if asset.digest == request.get("digest")?.text()? {
                    cache.accepted(&asset)?
                }
            }
            Ok(Json::Null)
        }
        _ => Err("Unknown update operation".into()),
    }
}
