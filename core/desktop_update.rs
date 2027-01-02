use super::{
    release_https,
    release_update::{self, Cache, Release},
    Json, Result,
};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

const CHECKING_STATUS: &str = "Checking for updates…";
const CHECK_MARKER: &str = "checking.json";
const STALE_CHECK_SECS: u64 = 15 * 60;
const STALE_INTERRUPTED_MSG: &str =
    "Previous update check did not finish (stopped or timed out). Reopen RLLM or toggle Automatic updates to retry.";
const STALE_TIMEOUT_MSG: &str =
    "Update check timed out before completing. Reopen RLLM or toggle Automatic updates to retry.";
const UNEXPECTED_STOP_MSG: &str =
    "Update check stopped unexpectedly. Reopen RLLM or toggle Automatic updates to retry.";

static ENABLED: AtomicBool = AtomicBool::new(false);
static CHECK_ACTIVE: AtomicBool = AtomicBool::new(false);

fn directory() -> PathBuf {
    super::data_directory().join("release-updates")
}

#[cfg(windows)]
fn downloads() -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    // FOLDERID_Downloads through the Windows known-folder API also resolves redirection.
    #[repr(C)]
    struct Guid(u32, u16, u16, [u8; 8]);
    #[link(name = "shell32")]
    extern "system" {
        fn SHGetKnownFolderPath(id: *const Guid, flags: u32, token: isize, out: *mut *mut u16) -> i32;
    }
    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(ptr: *mut std::ffi::c_void);
    }
    let id = Guid(0x374de290, 0x123f, 0x4565, [0x91, 0x64, 0x39, 0xc4, 0x92, 0x5e, 0x46, 0x7b]);
    let mut raw = std::ptr::null_mut();
    unsafe {
        if SHGetKnownFolderPath(&id, 0, 0, &mut raw) < 0 || raw.is_null() {
            return None;
        }
        let mut len = 0;
        while *raw.add(len) != 0 {
            len += 1;
        }
        let path = std::ffi::OsString::from_wide(std::slice::from_raw_parts(raw, len));
        CoTaskMemFree(raw.cast());
        Some(path.into())
    }
}

#[cfg(not(windows))]
fn downloads() -> Option<PathBuf> {
    let home = PathBuf::from(std::env::var_os("HOME")?);
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".config"));
    if let Ok(dirs) = fs::read_to_string(config.join("user-dirs.dirs")) {
        if let Some(value) = dirs
            .lines()
            .find_map(|l| l.trim().strip_prefix("XDG_DOWNLOAD_DIR="))
        {
            let value = value.trim().trim_matches('"');
            if matches!(value, "$HOME" | "$HOME/") {
                return None;
            }
            let path = value
                .strip_prefix("$HOME/")
                .map(|s| home.join(s))
                .unwrap_or_else(|| PathBuf::from(value));
            return (path.is_absolute() && path != home).then_some(path);
        }
    }
    Some(home.join("Downloads"))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn format_utc_stamp(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let sod = unix_secs % 86_400;
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}__{hour:02}-{minute:02}-{second:02}Z")
}

pub(crate) struct BuildIdentity {
    pub(crate) floor: String,
    pub(crate) installed_digest: Option<String>,
    pub(crate) source_build: bool,
}

fn sibling_version_identity(exe: &Path, os: &str) -> Option<(String, Option<String>)> {
    let version_path = exe.parent()?.join("version");
    let text = fs::read_to_string(version_path).ok()?;
    let mut parts = text.split_whitespace();
    let tag = parts.next()?;
    let stamp = release_update::release_stamp(tag, os)?;
    let digest = parts
        .next()
        .filter(|d| d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase);
    Some((stamp.to_owned(), digest))
}

pub(crate) fn resolve_build_identity(
    exe: Option<&Path>,
    compile_stamp: Option<&str>,
    os: &str,
) -> Result<BuildIdentity> {
    let exe_digest = || {
        if os == "linux" {
            exe.and_then(|p| release_update::file_sha256(p).ok())
        } else {
            None
        }
    };
    if let Some(stamp) = compile_stamp.filter(|s| release_update::valid_utc_stamp(s)) {
        return Ok(BuildIdentity {
            floor: stamp.to_owned(),
            installed_digest: exe_digest(),
            source_build: false,
        });
    }
    if let Some(path) = exe {
        if let Some((stamp, digest)) = sibling_version_identity(path, os) {
            return Ok(BuildIdentity {
                floor: stamp,
                installed_digest: digest.or_else(exe_digest),
                source_build: false,
            });
        }
        let modified = fs::metadata(path)
            .and_then(|m| m.modified())
            .map_err(|e| format!("Could not read executable build timestamp: {e}"))?;
        let secs = modified
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        return Ok(BuildIdentity {
            floor: format_utc_stamp(secs),
            installed_digest: exe_digest(),
            source_build: true,
        });
    }
    Err("Could not determine the installed executable timestamp for updates".into())
}

fn cache<'a>(path: &'a Path, floor: &'a str) -> Cache<'a> {
    Cache {
        directory: path,
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        floor,
        version: 0,
    }
}

fn is_in_progress_status(status: &str) -> bool {
    let trimmed = status.trim();
    trimmed.starts_with("Checking for updates")
        || trimmed.starts_with("Downloading update")
        || trimmed.starts_with("Resuming update download")
}

fn report(path: &Path, message: &str) {
    let _ = fs::create_dir_all(path);
    let _ = fs::write(path.join("status"), message);
}

fn write_check_marker(dir: &Path, pid: u32, started: u64, deadline: u64) {
    let _ = fs::create_dir_all(dir);
    let doc = super::obj(vec![
        ("pid", Json::Num(pid.to_string())),
        ("started", Json::Num(started.to_string())),
        ("deadline", Json::Num(deadline.to_string())),
    ]);
    let part = dir.join(format!("{CHECK_MARKER}.part.{pid}"));
    if fs::write(&part, doc.string()).is_ok() {
        let _ = fs::rename(&part, dir.join(CHECK_MARKER));
    }
}

fn clear_check_marker(dir: &Path) {
    let _ = fs::remove_file(dir.join(CHECK_MARKER));
}

pub(crate) fn reconcile_stale_status_in(
    dir: &Path,
    active_in_process: bool,
    now_unix: u64,
) -> String {
    let current = fs::read_to_string(dir.join("status")).unwrap_or_default();
    if !is_in_progress_status(&current) || active_in_process {
        return current;
    }
    let marker_path = dir.join(CHECK_MARKER);
    let mut timed_out = false;
    if let Ok(raw) = fs::read_to_string(&marker_path) {
        if let Ok(doc) = super::parse(&raw) {
            let pid = doc
                .get("pid")
                .ok()
                .and_then(|v| v.string().parse::<u32>().ok())
                .unwrap_or(0);
            let deadline = doc
                .get("deadline")
                .ok()
                .and_then(|v| v.string().parse::<u64>().ok())
                .unwrap_or(0);
            if pid != 0 && pid != std::process::id() && release_update::process_alive(pid) {
                if now_unix < deadline {
                    return current;
                }
                timed_out = true;
            } else if deadline > 0 && now_unix >= deadline {
                timed_out = true;
            }
        }
    }
    let _ = fs::remove_file(&marker_path);
    let replacement = if timed_out {
        STALE_TIMEOUT_MSG
    } else {
        STALE_INTERRUPTED_MSG
    };
    report(dir, replacement);
    replacement.to_owned()
}

pub fn status() -> String {
    reconcile_stale_status_in(
        &directory(),
        CHECK_ACTIVE.load(Ordering::Acquire),
        unix_now(),
    )
}

pub fn enabled(on: bool) {
    ENABLED.store(on, Ordering::Release);
    if on {
        let _ = fs::remove_file(directory().join("offered"));
        background();
    } else {
        let _ = reconcile_stale_status_in(
            &directory(),
            CHECK_ACTIVE.load(Ordering::Acquire),
            unix_now(),
        );
    }
}

struct CheckGuard {
    dir: PathBuf,
    clear_active: bool,
    finished: bool,
}

impl Drop for CheckGuard {
    fn drop(&mut self) {
        clear_check_marker(&self.dir);
        if !self.finished {
            report(&self.dir, UNEXPECTED_STOP_MSG);
        }
        if self.clear_active {
            CHECK_ACTIVE.store(false, Ordering::Release);
        }
    }
}

pub(crate) fn run_check_in(
    dir: &Path,
    os: &str,
    arch: &str,
    identity: &BuildIdentity,
    downloads_dir: Option<&Path>,
    fetch_feed: impl FnMut(&str, u64, &mut dyn Write) -> Result<()>,
    fetch_asset: impl FnMut(&str, u64, &Path) -> Result<()>,
) -> String {
    let c = Cache {
        directory: dir,
        os,
        arch,
        floor: &identity.floor,
        version: 0,
    };
    let mut held = match c.lock() {
        Ok(lock) => lock,
        Err(error) => {
            let msg = format!("Update check: {error}");
            report(dir, &msg);
            return msg;
        }
    };
    let now = unix_now();
    write_check_marker(dir, std::process::id(), now, now.saturating_add(STALE_CHECK_SECS));
    report(dir, CHECKING_STATUS);
    let outcome = c.stage_resumable_with_downloads(
        &mut held,
        fetch_feed,
        fetch_asset,
        downloads_dir,
        identity.installed_digest.as_deref(),
        |progress| report(dir, progress),
    );
    clear_check_marker(dir);
    let final_status = match outcome {
        Ok(status) => {
            if identity.source_build && status == "Up to date" {
                format!(
                    "Up to date (local build {}; newer official releases will install automatically)",
                    identity.floor
                )
            } else {
                status
            }
        }
        Err(e) => format!("Update check: {e}"),
    };
    report(dir, &final_status);
    final_status
}

fn background() {
    if CHECK_ACTIVE
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    std::thread::spawn(|| {
        let dir = directory();
        let mut guard = CheckGuard {
            dir: dir.clone(),
            clear_active: true,
            finished: false,
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if !ENABLED.load(Ordering::Acquire) {
                let _ = reconcile_stale_status_in(&dir, false, unix_now());
                return;
            }
            let exe = std::env::current_exe().ok();
            let identity = match resolve_build_identity(
                exe.as_deref(),
                option_env!("RLLM_BUILD_UTC"),
                std::env::consts::OS,
            ) {
                Ok(id) => id,
                Err(error) => {
                    report(&dir, &format!("Update check: {error}"));
                    return;
                }
            };
            let _ = run_check_in(
                &dir,
                std::env::consts::OS,
                std::env::consts::ARCH,
                &identity,
                downloads().as_deref(),
                release_https::download,
                |url, size, partial| {
                    release_https::download_resumable(
                        url,
                        size,
                        partial,
                        release_https::DOWNLOAD_TIMEOUT,
                    )
                },
            );
        }));
        if result.is_ok() {
            guard.finished = true;
        }
    });
}

pub fn opening(enabled: bool) {
    let dir = directory();
    let exe = std::env::current_exe().ok();
    let identity = resolve_build_identity(
        exe.as_deref(),
        option_env!("RLLM_BUILD_UTC"),
        std::env::consts::OS,
    );
    if dir.is_dir() {
        let floor = identity
            .as_ref()
            .map(|id| id.floor.as_str())
            .unwrap_or("unstamped");
        let c = cache(&dir, floor);
        match c.lock() {
            Ok(_held) => {
                if let Err(e) = c.clean() {
                    report(&dir, &format!("Update cleanup: {e}"));
                }
            }
            Err(e) => report(&dir, &format!("Update cleanup: {e}")),
        }
    }
    let _ = reconcile_stale_status_in(&dir, CHECK_ACTIVE.load(Ordering::Acquire), unix_now());
    if !enabled {
        return;
    }
    ENABLED.store(true, Ordering::Release);
    let identity = match identity {
        Ok(id) => id,
        Err(error) => {
            report(&dir, &format!("Update check: {error}"));
            return;
        }
    };
    let c = cache(&dir, &identity.floor);
    match c.lock() {
        Ok(_held) => match c.ready() {
            Ok(Some((file, asset))) => {
                if identity
                    .installed_digest
                    .as_deref()
                    .is_some_and(|d| d.eq_ignore_ascii_case(&asset.digest))
                {
                    let _ = c.clear_ready();
                    report(&dir, "Up to date");
                } else if let Err(e) = install(&c, &file, &asset) {
                    report(&dir, &format!("Update installation: {e}"));
                    return;
                }
            }
            Err(e) => report(&dir, &format!("Update verification: {e}")),
            Ok(None) => {}
        },
        Err(e) => report(&dir, &format!("Update check: {e}")),
    }
    background();
}

#[cfg(windows)]
fn install(cache: &Cache<'_>, file: &Path, asset: &Release) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: isize,
            op: *const u16,
            file: *const u16,
            params: *const u16,
            dir: *const u16,
            show: i32,
        ) -> isize;
    }
    // Preserve the downloaded installer's Internet-zone origin for the Windows shell.
    let mut zone = file.as_os_str().to_owned();
    zone.push(":Zone.Identifier");
    fs::write(
        PathBuf::from(zone),
        b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://github.com/sdfowler1977/RLLM/releases\r\n",
    )
    .map_err(|e| e.to_string())?;
    let name: Vec<u16> = file.as_os_str().encode_wide().chain(Some(0)).collect();
    let result = unsafe {
        ShellExecuteW(
            0,
            std::ptr::null(),
            name.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
        )
    };
    if result <= 32 {
        return Err(format!(
            "Windows could not open the verified installer ({result})"
        ));
    }
    cache.accepted(asset)?;
    report(
        cache.directory,
        &format!("Launching verified installer for {}…", asset.tag),
    );
    std::process::exit(0)
}

#[cfg(target_os = "linux")]
pub(crate) fn apply_linux_binary(current: &Path, staged: &Path, asset: &Release) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let dir = current.parent().ok_or("Missing installation directory")?;
    let path = dir.join(format!(".rllm-update-{}", std::process::id()));
    let outcome = (|| -> Result<()> {
        let mut dst = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .map_err(|e| e.to_string())?;
        std::io::copy(
            &mut fs::File::open(staged).map_err(|e| e.to_string())?,
            &mut dst,
        )
        .map_err(|e| e.to_string())?;
        dst.set_permissions(fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;
        dst.sync_all().map_err(|e| e.to_string())?;
        drop(dst);
        let probe = std::process::Command::new(&path)
            .arg("--tls-self-check")
            .output()
            .map_err(|e| format!("Downloaded build could not start on this system: {e}"))?;
        if !probe.status.success() || !probe.stdout.starts_with(b"tls primitives ok") {
            return Err(format!(
                "Downloaded build failed its startup self-check: {}",
                String::from_utf8_lossy(&probe.stderr).trim()
            ));
        }
        fs::rename(&path, current).map_err(|e| e.to_string())?;
        let version_file = dir.join("version");
        if version_file.is_file() {
            let tmp_version = dir.join(format!(".rllm-version-{}", std::process::id()));
            let stamp = format!("{} {}\n", asset.tag, asset.digest);
            if fs::write(&tmp_version, stamp.as_bytes()).is_ok() {
                let _ = fs::rename(&tmp_version, &version_file);
                let _ = fs::remove_file(&tmp_version);
            }
        }
        Ok(())
    })();
    if outcome.is_err() {
        let _ = fs::remove_file(&path);
    }
    outcome
}

#[cfg(target_os = "linux")]
fn install(cache: &Cache<'_>, file: &Path, asset: &Release) -> Result<()> {
    use std::os::unix::process::CommandExt;
    let current = std::env::current_exe().map_err(|e| e.to_string())?;
    apply_linux_binary(&current, file, asset)?;
    cache.accepted(asset)?;
    let _ = cache.clear_ready();
    report(cache.directory, &format!("Updated to {}", asset.tag));
    Err(std::process::Command::new(current)
        .args(std::env::args_os().skip(1))
        .exec()
        .to_string())
}

#[cfg(not(any(windows, target_os = "linux")))]
fn install(_: &Cache<'_>, _: &Path, _: &Release) -> Result<()> {
    Err("No release channel for this operating system".into())
}
