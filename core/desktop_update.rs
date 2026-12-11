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
        let Ok(_lock) = c.lock() else { return };
        if !ENABLED.load(Ordering::Acquire) {
            return;
        }
        if c.floor == "unstamped" {
            report(&dir,"This development build has no release timestamp. Use an official build to receive updates.");
            return;
        }
        report(&dir, "Checking for updates…");
        match c.stage(release_https::download) {
            Ok(status) => report(&dir, &status),
            Err(e) => report(&dir, &format!("Update check: {e}")),
        }
    });
}
pub fn opening(enabled: bool) {
    let dir = directory();
    if dir.is_dir() {
        let c = cache(&dir);
        if let Ok(_lock) = c.lock() {
            if let Err(e) = c.clean() { report(&dir, &format!("Update cleanup: {e}")); }
        }
    }
    if !enabled { return; }
    ENABLED.store(true, Ordering::Release);
    let c = cache(&dir);
    if let Ok(_lock) = c.lock() {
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
