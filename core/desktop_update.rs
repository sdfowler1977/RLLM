use super::{
    release_https,
    release_update::{Cache, Release},
    Result,
};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

static ENABLED: AtomicBool = AtomicBool::new(false);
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
    extern "system" { fn SHGetKnownFolderPath(id: *const Guid, flags: u32, token: isize, out: *mut *mut u16) -> i32; }
    #[link(name = "ole32")]
    extern "system" { fn CoTaskMemFree(ptr: *mut std::ffi::c_void); }
    let id = Guid(0x374de290, 0x123f, 0x4565, [0x91,0x64,0x39,0xc4,0x92,0x5e,0x46,0x7b]);
    let mut raw = std::ptr::null_mut();
    unsafe {
        if SHGetKnownFolderPath(&id, 0, 0, &mut raw) < 0 || raw.is_null() { return None; }
        let mut len = 0;
        while *raw.add(len) != 0 { len += 1; }
        let path = std::ffi::OsString::from_wide(std::slice::from_raw_parts(raw, len));
        CoTaskMemFree(raw.cast());
        Some(path.into())
    }
}
#[cfg(not(windows))]
fn downloads() -> Option<PathBuf> {
    let home = PathBuf::from(std::env::var_os("HOME")?);
    let config = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|| home.join(".config"));
    if let Ok(dirs) = fs::read_to_string(config.join("user-dirs.dirs")) {
        if let Some(value) = dirs.lines().find_map(|l| l.trim().strip_prefix("XDG_DOWNLOAD_DIR=")) {
            let value = value.trim().trim_matches('"');
            if matches!(value, "$HOME" | "$HOME/") { return None; }
            let path = value.strip_prefix("$HOME/").map(|s| home.join(s)).unwrap_or_else(|| PathBuf::from(value));
            return (path.is_absolute() && path != home).then_some(path);
        }
    }
    Some(home.join("Downloads"))
}
fn cache(path: &Path) -> Cache<'_> {
    Cache {
        directory: path,
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        floor: option_env!("RLLM_BUILD_UTC").unwrap_or("unstamped"),
        version: 0,
    }
}
pub fn status() -> String {
    fs::read_to_string(directory().join("status")).unwrap_or_default()
}
fn report(path: &Path, message: &str) {
    let _ = fs::write(path.join("status"), message);
}
pub fn enabled(on: bool) {
    ENABLED.store(on, Ordering::Release);
    if on {
        let _ = fs::remove_file(directory().join("offered"));
        background();
    }
}
fn background() {
    std::thread::spawn(|| {
        let dir = directory();
        let c = cache(&dir);
        let mut held = match c.lock() {
            Ok(lock) => lock,
            Err(error) => {
                report(&dir, &format!("Update check: {error}"));
                return;
            }
        };
        if !ENABLED.load(Ordering::Acquire) {
            return;
        }
        if c.floor == "unstamped" {
            report(&dir,"This development build has no release timestamp. Use an official build to receive updates.");
            return;
        }
        report(&dir, "Checking for updates…");
        match c.stage_with_downloads(&mut held, release_https::download, downloads().as_deref()) {
            Ok(status) => report(&dir, &status),
            Err(e) => report(&dir, &format!("Update check: {e}")),
        }
    });
}
pub fn opening(enabled: bool) {
    let dir = directory();
    if dir.is_dir() {
        let c = cache(&dir);
        match c.lock() {
            Ok(_held) => {
                if let Err(e) = c.clean() { report(&dir, &format!("Update cleanup: {e}")); }
            }
            Err(e) => report(&dir, &format!("Update cleanup: {e}")),
        }
    }
    if !enabled { return; }
    ENABLED.store(true, Ordering::Release);
    let c = cache(&dir);
    match c.lock() {
        Ok(_held) => {
            match c.ready() {
                Ok(Some((file, asset))) => {
                    if let Err(e) = install(&c, &file, &asset) {
                        report(&dir, &format!("Update installation: {e}"));
                        return;
                    }
                }
                Err(e) => report(&dir, &e),
                Ok(None) => {}
            }
        }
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
    std::process::exit(0)
}
#[cfg(target_os = "linux")]
fn install(cache: &Cache<'_>, file: &Path, asset: &Release) -> Result<()> {
    use std::os::unix::{fs::PermissionsExt, process::CommandExt};
    let current = std::env::current_exe().map_err(|e| e.to_string())?;
    let dir = current.parent().ok_or("Missing installation directory")?;
    let path = dir.join(format!(".rllm-update-{}", std::process::id()));
    let outcome = (|| -> Result<()> {
        let mut dst = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .map_err(|e| e.to_string())?;
        std::io::copy(
            &mut fs::File::open(file).map_err(|e| e.to_string())?,
            &mut dst,
        )
        .map_err(|e| e.to_string())?;
        dst.set_permissions(fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;
        dst.sync_all().map_err(|e| e.to_string())?;
        drop(dst);
        fs::rename(&path, &current).map_err(|e| e.to_string())?;
        cache.accepted(asset)?;
        Err(std::process::Command::new(current)
            .args(std::env::args_os().skip(1))
            .exec()
            .to_string())
    })();
    let _ = fs::remove_file(path);
    outcome
}
#[cfg(not(any(windows, target_os = "linux")))]
fn install(_: &Cache<'_>, _: &Path, _: &Release) -> Result<()> {
    Err("No release channel for this operating system".into())
}
