//! Filesystem identity and directory-relative opens for every host.
//! Linux and Android keep the operating-system traits and `openat`.
//! Windows uses the file index, the volume serial, and reparse-aware opens.
use std::fs::File;
use std::io;
use std::path::Path;
#[cfg(windows)]
use std::fs::OpenOptions;

#[cfg(unix)]
pub use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

/// The identity of one file. Windows reports the serial number of the volume
/// that holds the file and the index of the file record inside it; every other
/// host reports the device and the inode. A creation time is not an identity:
/// two files made in the same moment are two files.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FileIdentity {
    pub volume: u64,
    pub index: u64,
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt as WinOpen;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct ByHandleFileInformation {
        dw_file_attributes: u32,
        ft_creation_time: FileTime,
        ft_last_access_time: FileTime,
        ft_last_write_time: FileTime,
        dw_volume_serial_number: u32,
        n_file_size_high: u32,
        n_file_size_low: u32,
        n_number_of_links: u32,
        n_file_index_high: u32,
        n_file_index_low: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandle(handle: *mut std::ffi::c_void, info: *mut ByHandleFileInformation) -> i32;
    }

    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

    /// The record the operating system keeps for one open file.
    pub struct FileRecord {
        info: ByHandleFileInformation,
    }

    pub trait MetadataExt {
        fn dev(&self) -> u64;
        fn ino(&self) -> u64;
    }

    impl MetadataExt for FileRecord {
        /// The serial number of the volume that holds the file.
        fn dev(&self) -> u64 {
            self.info.dw_volume_serial_number as u64
        }
        /// The index of the file record inside that volume.
        fn ino(&self) -> u64 {
            ((self.info.n_file_index_high as u64) << 32) | self.info.n_file_index_low as u64
        }
    }

    impl FileRecord {
        /// Read the record the operating system keeps for an open handle.
        pub fn of(file: &File) -> io::Result<Self> {
            use std::os::windows::io::AsRawHandle;
            let mut info = ByHandleFileInformation::default();
            let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(FileRecord { info })
        }

        /// True when the handle names a plain file: not a directory, not a link.
        pub fn plain_file(&self) -> bool {
            self.info.dw_file_attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0
        }
    }

    /// Open a name without following a reparse point, so the name itself is judged.
    pub fn open_named(path: &Path) -> io::Result<File> {
        let mut options = OpenOptions::new();
        options.read(true);
        WinOpen::custom_flags(&mut options, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS);
        options.open(path)
    }

    pub trait OpenOptionsExt {
        fn mode(&mut self, mode: u32) -> &mut Self;
        fn custom_flags(&mut self, flags: i32) -> &mut Self;
    }

    impl OpenOptionsExt for OpenOptions {
        fn mode(&mut self, _mode: u32) -> &mut Self {
            self
        }
        fn custom_flags(&mut self, flags: i32) -> &mut Self {
            // Callers pass the Linux flag bits. Map the two that change what
            // is opened: do not follow a reparse point, and allow a directory.
            let mut attributes = 0u32;
            if flags & 0x20000 != 0 {
                attributes |= 0x0020_0000;
            }
            if flags & 0x10000 != 0 {
                attributes |= 0x0200_0000;
            }
            if attributes != 0 {
                WinOpen::custom_flags(self, attributes);
            }
            self
        }
    }
}

#[cfg(windows)]
pub use win::{MetadataExt, OpenOptionsExt};

/// The identity of the file an open handle names.
pub fn identity(file: &File) -> io::Result<FileIdentity> {
    #[cfg(unix)]
    {
        let meta = file.metadata()?;
        Ok(FileIdentity { volume: meta.dev(), index: meta.ino() })
    }
    #[cfg(windows)]
    {
        let record = win::FileRecord::of(file)?;
        Ok(FileIdentity { volume: record.dev(), index: record.ino() })
    }
}

/// True when the name still names the file the open handle has. The name is
/// judged as it stands: a link or a directory never stands in for the written
/// file, and a different file record never shares its identity.
pub fn names_same_file(written: &File, path: &Path) -> io::Result<bool> {
    #[cfg(unix)]
    {
        let current = std::fs::symlink_metadata(path)?;
        if !current.is_file() {
            return Ok(false);
        }
        let named = FileIdentity { volume: current.dev(), index: current.ino() };
        Ok(named == identity(written)?)
    }
    #[cfg(windows)]
    {
        let named = win::open_named(path)?;
        let record = win::FileRecord::of(&named)?;
        if !record.plain_file() {
            return Ok(false);
        }
        let held = identity(written)?;
        Ok(record.dev() == held.volume && record.ino() == held.index)
    }
}

#[cfg(windows)]
pub fn handle_path(file: &File) -> io::Result<std::path::PathBuf> {
    use std::os::windows::io::AsRawHandle;
    unsafe extern "system" {
        fn GetFinalPathNameByHandleW(handle: *mut std::ffi::c_void, buf: *mut u16, len: u32, flags: u32) -> u32;
    }
    let handle = file.as_raw_handle();
    let mut buf = vec![0u16; 512];
    loop {
        let written = unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, 0) };
        if written == 0 {
            return Err(io::Error::last_os_error());
        }
        if (written as usize) < buf.len() {
            buf.truncate(written as usize);
            break;
        }
        buf.resize(written as usize + 1, 0);
    }
    let text = String::from_utf16(&buf).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "path is not Unicode"))?;
    Ok(std::path::PathBuf::from(text))
}

/// Open one path segment under an already opened directory.
/// `flags` uses the same Linux bits the callers already pass.
pub fn open_at(parent: &File, name: &[u8], flags: i32) -> io::Result<File> {
    if name.is_empty() || name.contains(&0) || name.contains(&b'/') || name.contains(&b'\\') || name == b"." || name == b".." {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid path segment"));
    }
    #[cfg(unix)]
    {
        use std::os::fd::{AsRawFd, FromRawFd};
        let c_name = std::ffi::CString::new(name).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid path segment"))?;
        unsafe extern "C" {
            fn openat(fd: i32, path: *const std::ffi::c_char, flags: i32, ...) -> i32;
        }
        let fd = unsafe { openat(parent.as_raw_fd(), c_name.as_ptr(), flags, 0o600u32) };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(unsafe { File::from_raw_fd(fd) })
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as WinOpen;
        let text = std::str::from_utf8(name).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path segment is not Unicode"))?;
        let path = handle_path(parent)?.join(text);
        let mut options = OpenOptions::new();
        match flags & 3 {
            1 => {
                options.write(true);
            }
            2 => {
                options.read(true).write(true);
            }
            _ => {
                options.read(true);
            }
        }
        if flags & 0x80 != 0 {
            options.create_new(true);
        } else if flags & 0x40 != 0 {
            options.create(true);
        }
        let mut attributes = 0x0200_0000u32;
        if flags & 0x20000 != 0 {
            attributes |= 0x0020_0000;
        }
        WinOpen::custom_flags(&mut options, attributes);
        options.open(path)
    }
}
