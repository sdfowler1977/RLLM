//! Discover optical media using the host mount table. A drive letter alone does
//! not establish that a disc is loaded, readable, encrypted, or contains images.
use std::path::{Path, PathBuf};

fn describe(root: &Path) -> String {
    let name = root.display();
    match std::fs::read_dir(root).and_then(|mut entries| entries.next().transpose()) {
        Ok(first) => {
            let marker = if root.join("DICOMDIR").is_file() { " DICOMDIR is present." } else { "" };
            let status = if first.is_some() { "Readable media" } else { "Readable empty root" };
            format!("{status} at {name}.{marker}")
        }
        Err(error) => format!("Media at {name}: {error}"),
    }
}

#[cfg(windows)]
fn is_usb_volume(drive: &str) -> bool {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    extern "system" {
        fn DeviceIoControl(handle: *mut c_void, code: u32, input: *const c_void, input_size: u32,
            output: *mut c_void, output_size: u32, returned: *mut u32, overlapped: *mut c_void) -> i32;
    }
    // Query the storage descriptor with metadata-only access. Do not open a raw disk for reading.
    let volume = format!(r"\\.\{}", drive.trim_end_matches('\\'));
    let Ok(file) = OpenOptions::new().access_mode(0).share_mode(7).open(volume) else { return false };
    let query = [0u32; 3]; // StorageDeviceProperty, PropertyStandardQuery.
    let mut descriptor = [0u32; 256];
    let mut count = 0;
    let ok = unsafe { DeviceIoControl(file.as_raw_handle(), 0x002d1400, query.as_ptr().cast(), 12,
        descriptor.as_mut_ptr().cast(), std::mem::size_of_val(&descriptor) as u32, &mut count, std::ptr::null_mut()) };
    // BusType is at byte 28 in STORAGE_DEVICE_DESCRIPTOR.
    ok != 0 && count >= 32 && descriptor[7] == 7
}

#[cfg(windows)]
fn windows_inventory() -> Result<String, String> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetLogicalDrives() -> u32;
        fn GetDriveTypeW(root: *const u16) -> u32;
        fn SetThreadErrorMode(mode: u32, previous: *mut u32) -> i32;
        fn GetThreadErrorMode() -> u32;
    }
    // Optical drives with no disc should return their OS error without a dialog.
    struct ThreadErrorMode(u32);
    impl Drop for ThreadErrorMode {
        fn drop(&mut self) { unsafe { SetThreadErrorMode(self.0, std::ptr::null_mut()); } }
    }
    let mut previous = 0;
    let set = unsafe { SetThreadErrorMode(GetThreadErrorMode() | 1, &mut previous) };
    if set == 0 { return Err(std::io::Error::last_os_error().to_string()); }
    let _restore = ThreadErrorMode(previous);
    let mask = unsafe { GetLogicalDrives() };
    if mask == 0 { return Err(std::io::Error::last_os_error().to_string()); }
    let roots = (0..26).filter(|i| mask & (1 << i) != 0).filter_map(|i| {
        let drive = format!("{}:\\", char::from(b'A' + i));
        let wide: Vec<_> = drive.encode_utf16().chain(Some(0)).collect();
        let kind = unsafe { GetDriveTypeW(wide.as_ptr()) };
        (matches!(kind, 2 | 5) || kind == 3 && is_usb_volume(&drive)).then(|| PathBuf::from(drive))
    }).collect::<Vec<_>>();
    describe_roots(&roots)
}

#[cfg(target_os = "linux")]
fn roots() -> Result<Vec<PathBuf>, String> {
    use std::os::unix::ffi::OsStringExt;
    let mounts = std::fs::read("/proc/self/mountinfo").map_err(|e| e.to_string())?;
    let mut roots = Vec::new();
    for line in mounts.split(|b| *b == b'\n') {
        let fields: Vec<_> = line.split(|b| *b == b' ').collect();
        let Some(sep) = fields.iter().position(|s| *s == b"-") else { continue };
        if sep < 6 { continue; }
        let optical = fields.get(sep+1).is_some_and(|fs| *fs == b"iso9660" || *fs == b"udf");
        if !optical {
            let Some(dev) = std::str::from_utf8(fields[2]).ok() else { continue };
            let Ok(path) = std::fs::canonicalize(Path::new("/sys/dev/block").join(dev)) else { continue };
            let external = path.ancestors().any(|part| {
                let usb = part.join("subsystem").read_link().ok().is_some_and(|p| p.ends_with("usb"));
                usb || std::fs::read(part.join("removable")).is_ok_and(|v| v.starts_with(b"1"))
            });
            if !external { continue; }
        }
        let mut path = Vec::new();
        let mut bytes = fields[4];
        while let Some((&c, rest)) = bytes.split_first() {
            if c == b'\\' && rest.len() >= 3 {
                let escaped = match &rest[..3] { b"040"=>Some(b' '), b"011"=>Some(b'\t'), b"012"=>Some(b'\n'), b"134"=>Some(b'\\'), _=>None };
                if let Some(ch) = escaped { path.push(ch); bytes=&rest[3..]; continue; }
            }
            path.push(c); bytes=rest;
        }
        roots.push(PathBuf::from(std::ffi::OsString::from_vec(path)));
    }
    Ok(roots)
}

#[cfg(any(windows, target_os = "linux"))]
fn describe_roots(roots: &[PathBuf]) -> Result<String, String> {
    if roots.is_empty() {
        return Ok(if cfg!(windows) { "Windows reports no optical or removable drive or identifiable USB disk with an assigned drive letter." } else { "Linux reports no mounted optical, USB, or removable media." }.into());
    }
    Ok(roots.iter().map(|root| describe(root)).collect::<Vec<_>>().join("\n"))
}

pub(super) fn inventory() -> Result<String, String> {
    #[cfg(windows)]
    { windows_inventory() }
    #[cfg(target_os = "linux")]
    { describe_roots(&roots()?) }
    #[cfg(not(any(windows, target_os = "linux")))]
    Err("Optical media discovery is available on Windows and Linux desktops.".into())
}
