//! Filesystem identity and directory-relative opens for every host.
//! Linux and Android keep the operating-system traits and `openat`.
//! Windows uses the volume serial, the file index, and handle-relative opens.
use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

/// Extended paths stop at 32,767 UTF-16 units. Longer input is rejected before it is copied.
const WINDOWS_PATH_LIMIT: usize = 32_767;

#[cfg(unix)]
pub use std::os::unix::fs::MetadataExt;

#[cfg(windows)]
mod win {
    use super::*;
    use std::os::windows::fs::MetadataExt as WinMeta;
    use std::os::windows::fs::OpenOptionsExt as WinOpen;

    /// FILETIME is 100 ns ticks since 1601. A value before 1970 is a negative Unix
    /// second with a non-negative fraction, not zero.
    pub(super) fn filetime(ticks: u64) -> (i64, i64) {
        const TICKS_PER_SEC: i128 = 10_000_000;
        const UNIX_EPOCH_SECS: i128 = 11_644_473_600;
        let delta = ticks as i128 - UNIX_EPOCH_SECS * TICKS_PER_SEC;
        let seconds = delta.div_euclid(TICKS_PER_SEC);
        let nanos = delta.rem_euclid(TICKS_PER_SEC) * 100;
        match (i64::try_from(seconds), i64::try_from(nanos)) {
            (Ok(seconds), Ok(nanos)) if seconds != i64::MIN => (seconds, nanos),
            _ => (CHANGE_UNAVAILABLE, CHANGE_UNAVAILABLE_NSEC),
        }
    }

    /// The low 64 bits of a file identifier are not unique on every volume.
    /// A nonzero high half has to change the published pair.
    pub(super) fn publish_identity(volume: u64, file_id: &[u8; 16]) -> (u64, u64) {
        let lo = u64::from_le_bytes(file_id[..8].try_into().unwrap());
        let hi = u64::from_le_bytes(file_id[8..].try_into().unwrap());
        let pair = if hi == 0 {
            (volume, lo)
        } else {
            let mix = hi.rotate_left(17) ^ hi.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            (volume ^ hi, lo ^ mix)
        };
        if pair == (0, 0) { (1, 1) } else { pair }
    }

    pub trait MetadataExt {
        fn dev(&self) -> u64;
        fn ino(&self) -> u64;
        fn mode(&self) -> u32;
        fn mtime(&self) -> i64;
        fn mtime_nsec(&self) -> i64;
        fn ctime(&self) -> i64;
        fn ctime_nsec(&self) -> i64;
    }

    struct Observed {
        volume32: u32,
        index: u64,
        attributes: u32,
        creation: u64,
        access: u64,
        write: u64,
        size: u64,
        volume64: u64,
        file_id: [u8; 16],
        change: Option<u64>,
        access_mode: Option<u32>,
        /// Address and opaque value image from the metadata that published this id.
        /// A later value at the same address with a different image is a different file.
        claimed: Option<ValueClaim>,
    }

    #[derive(Clone, Copy)]
    struct ValueClaim {
        address: usize,
        token: u128,
    }

    /// Observations, directory listings, and find handles share one cap.
    /// A full cache drops entries even when none have been claimed.
    const CACHE_BUDGET: usize = 8192;
    /// Change time was not read from the operating system.
    pub(super) const CHANGE_UNAVAILABLE: i64 = i64::MIN;
    pub(super) const CHANGE_UNAVAILABLE_NSEC: i64 = -1;

    struct Listed {
        attributes: u32,
        creation: u64,
        access: u64,
        write: u64,
        size: u64,
        volume64: u64,
        file_id: [u8; 16],
        change: Option<u64>,
        access_mode: Option<u32>,
        ambiguous: bool,
        /// Path opened when this directory record was read. It is not an id.
        path: Vec<u16>,
    }

    struct FindDir {
        handle: isize,
        directory: Vec<u16>,
    }

    struct IdentityCache {
        observed: Vec<Observed>,
        listed: Vec<Listed>,
        finds: Vec<FindDir>,
    }

    fn identity_cache() -> &'static std::sync::Mutex<IdentityCache> {
        static CACHE: std::sync::OnceLock<std::sync::Mutex<IdentityCache>> = std::sync::OnceLock::new();
        CACHE.get_or_init(|| {
            std::sync::Mutex::new(IdentityCache {
                observed: Vec::with_capacity(64),
                listed: Vec::with_capacity(64),
                finds: Vec::new(),
            })
        })
    }

    fn lock_cache() -> std::sync::MutexGuard<'static, IdentityCache> {
        identity_cache().lock().unwrap_or_else(|poison| poison.into_inner())
    }

    fn cache_len(cache: &IdentityCache) -> usize {
        cache.observed.len() + cache.listed.len() + cache.finds.len()
    }

    fn enforce_budget(cache: &mut IdentityCache) {
        if cache_len(cache) < CACHE_BUDGET {
            return;
        }
        let claimed = cache.observed.iter().filter(|item| item.claimed.is_some()).count();
        if claimed > 0 {
            let drop_count = claimed.min(CACHE_BUDGET / 2).max(1);
            let mut removed = 0;
            cache.observed.retain(|item| {
                if removed < drop_count && item.claimed.is_some() {
                    removed += 1;
                    false
                } else {
                    true
                }
            });
        }
        let mut spins = 0;
        while cache_len(cache) >= CACHE_BUDGET && spins < 8 {
            spins += 1;
            let before = cache_len(cache);
            if cache.observed.len() >= cache.listed.len() && !cache.observed.is_empty() {
                let keep = cache.observed.len() / 2;
                cache.observed.drain(0..cache.observed.len() - keep);
            } else if !cache.listed.is_empty() {
                let keep = cache.listed.len() / 2;
                cache.listed.drain(0..cache.listed.len() - keep);
            } else if !cache.finds.is_empty() {
                let drop_n = (cache.finds.len() / 2).max(1);
                cache.finds.drain(0..drop_n.min(cache.finds.len()));
            } else {
                break;
            }
            if cache_len(cache) >= before {
                if !cache.observed.is_empty() {
                    cache.observed.remove(0);
                } else if !cache.listed.is_empty() {
                    cache.listed.remove(0);
                } else if !cache.finds.is_empty() {
                    cache.finds.remove(0);
                } else {
                    break;
                }
            }
        }
    }

    /// A missing id is stable for one value and is never the shared pair (0, 0).
    /// The mix uses the public fields, the proven file index when the image has one,
    /// and the value address. It does not read bytes the public fields do not cover.
    fn stable_unresolved(meta: &std::fs::Metadata) -> (u64, u64) {
        let address = meta as *const std::fs::Metadata as usize;
        let (volume, index) = embedded_file_index(meta).unwrap_or((0, 0));
        let mut token = 0xcbf2_9ce4_8422_2325u128;
        for part in [
            u64::from(WinMeta::file_attributes(meta)),
            WinMeta::creation_time(meta),
            WinMeta::last_access_time(meta),
            WinMeta::last_write_time(meta),
            WinMeta::file_size(meta),
            u64::from(volume),
            index,
        ] {
            token ^= u128::from(part);
            token = token.wrapping_mul(0x0000_0100_0000_01b3);
        }
        unresolved_identity(token, address)
    }

    /// The host metadata image stores the 64-bit file index and 32-bit volume serial
    /// beside the timestamps and size the public interface already reports.
    /// Those public fields have to match before the index is trusted. A directory
    /// record leaves the index and volume at zero and is not a file id.
    pub(super) fn embedded_file_index(meta: &std::fs::Metadata) -> Option<(u32, u64)> {
        let size = std::mem::size_of::<std::fs::Metadata>();
        if size < 64 {
            return None;
        }
        let bytes = unsafe {
            std::slice::from_raw_parts((meta as *const std::fs::Metadata).cast::<u8>(), size)
        };
        let creation = u64::from_le_bytes(bytes[32..40].try_into().ok()?);
        let access = u64::from_le_bytes(bytes[40..48].try_into().ok()?);
        let write = u64::from_le_bytes(bytes[48..56].try_into().ok()?);
        let recorded_size = u64::from_le_bytes(bytes[56..64].try_into().ok()?);
        if creation != WinMeta::creation_time(meta)
            || access != WinMeta::last_access_time(meta)
            || write != WinMeta::last_write_time(meta)
            || recorded_size != WinMeta::file_size(meta)
        {
            return None;
        }
        let index = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
        let volume = u32::from_le_bytes(bytes[20..24].try_into().ok()?);
        if index == 0 || volume == 0 {
            return None;
        }
        Some((volume, index))
    }

    /// An unresolved identity is stable for one value and is never the shared pair (0, 0).
    /// A different value, including one placed in a recycled address, gets a different pair.
    pub(super) fn unresolved_identity(token: u128, address: usize) -> (u64, u64) {
        let lo = token as u64 ^ (address as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let hi = (token >> 64) as u64 ^ (address as u64).rotate_left(17);
        let dev = lo ^ hi.rotate_left(7) ^ 0xA5A5_A5A5_A5A5_A5A5;
        let ino = hi ^ lo.rotate_left(13) ^ 0x3C6E_F372_FE94_F82B;
        if dev == 0 && ino == 0 { (1, 1) } else { (dev, ino) }
    }

    fn attribute_mode(attributes: u32) -> u32 {
        let mut mode = 0o444;
        if attributes & 0x1 == 0 {
            mode |= 0o222;
        }
        if attributes & 0x10 != 0 {
            mode |= 0o111;
        }
        mode
    }

    fn mode_from_granted(mask: u32) -> u32 {
        let mut mode = 0u32;
        if mask & 0x1 != 0 {
            mode |= 0o400;
        }
        if mask & 0x6 != 0 {
            mode |= 0o200;
        }
        if mask & 0x20 != 0 {
            mode |= 0o100;
        }
        mode
    }

    fn remember_observation(handle: *mut std::ffi::c_void, info: &ByHandleInfo) {
        let Some((volume64, file_id)) = file_id_of(handle) else { return; };
        let change = change_time_of(handle);
        let access_mode = access_mode_of(handle);
        let mut cache = lock_cache();
        enforce_budget(&mut cache);
        cache.observed.push(Observed {
            volume32: info.volume,
            index: info.index(),
            attributes: info.attributes,
            creation: info.creation(),
            access: info.access(),
            write: info.write(),
            size: info.size(),
            volume64,
            file_id,
            change,
            access_mode,
            claimed: None,
        });
    }

    impl Observed {
        fn published(&self) -> (u64, u64) {
            publish_identity(self.volume64, &self.file_id)
        }
    }

    fn same_listing(left: &Listed, right: &Listed) -> bool {
        left.attributes == right.attributes
            && left.creation == right.creation
            && left.access == right.access
            && left.write == right.write
            && left.size == right.size
    }

    fn remember_listed(item: Listed) {
        let mut cache = lock_cache();
        if let Some(found) = cache.listed.iter_mut().find(|existing| same_listing(existing, &item)) {
            if found.volume64 != item.volume64 || found.file_id != item.file_id {
                found.ambiguous = true;
            } else {
                if item.change.is_some() {
                    found.change = item.change;
                }
                found.access_mode = item.access_mode.or(found.access_mode);
            }
            return;
        }
        enforce_budget(&mut cache);
        cache.listed.push(item);
    }

    struct Resolved {
        dev: u64,
        ino: u64,
        change: Option<u64>,
        access_mode: Option<u32>,
    }

    fn published_pair(dev: u64, ino: u64, meta: &std::fs::Metadata) -> (u64, u64) {
        if dev == 0 && ino == 0 {
            stable_unresolved(meta)
        } else {
            (dev, ino)
        }
    }

    fn low_file_index(id: &[u8; 16]) -> u64 {
        u64::from_le_bytes(id[..8].try_into().unwrap())
    }

    fn same_snapshot(item: &Observed, attributes: u32, creation: u64, access: u64, write: u64, size: u64) -> bool {
        item.attributes == attributes && item.creation == creation && item.access == access && item.write == write && item.size == size
    }

    fn cached_snapshot(volume: u32, index: u64, file_id: &[u8; 16], attributes: u32, creation: u64, access: u64, write: u64, size: u64) -> Option<Resolved> {
        let cache = lock_cache();
        let found = cache.observed.iter().rev().find(|item| {
            item.volume32 == volume
                && item.index == index
                && item.file_id == *file_id
                && file_id_usable(&item.file_id)
                && same_snapshot(item, attributes, creation, access, write, size)
        })?;
        let (dev, ino) = found.published();
        if dev == 0 && ino == 0 {
            return None;
        }
        Some(Resolved { dev, ino, change: found.change, access_mode: found.access_mode })
    }

    /// Volume serial plus file index names the file. The visible fields select the
    /// snapshot recorded for this metadata value, so a later read of the same file
    /// does not reuse an older change time. A saved address and a directory listing
    /// are not an id.
    fn identity_for_index(meta: &std::fs::Metadata, volume: u32, index: u64) -> Option<Resolved> {
        let attributes = WinMeta::file_attributes(meta);
        let creation = WinMeta::creation_time(meta);
        let access = WinMeta::last_access_time(meta);
        let write = WinMeta::last_write_time(meta);
        let size = WinMeta::file_size(meta);
        let snapshots = {
            let cache = lock_cache();
            let mut ids = Vec::<[u8; 16]>::new();
            for item in cache.observed.iter().filter(|item| {
                item.volume32 == volume
                    && item.index == index
                    && file_id_usable(&item.file_id)
                    && same_snapshot(item, attributes, creation, access, write, size)
            }) {
                if !ids.contains(&item.file_id) {
                    ids.push(item.file_id);
                }
                if ids.len() > 8 {
                    return None;
                }
            }
            ids
        };
        if snapshots.len() == 1 {
            match extended_present(volume, &snapshots[0]) {
                Some(false) => {
                    let expected_volume = observed_volume64(volume, index, &snapshots[0])?;
                    return open_index(volume, index, Some((expected_volume, snapshots[0])));
                }
                _ => return cached_snapshot(volume, index, &snapshots[0], attributes, creation, access, write, size),
            }
        } else if !snapshots.is_empty() {
            let mut live = Vec::new();
            for id in &snapshots {
                if extended_present(volume, id) == Some(true) {
                    live.push(*id);
                }
            }
            if live.len() == 1 {
                return cached_snapshot(volume, index, &live[0], attributes, creation, access, write, size);
            }
            return None;
        }
        open_by_index(volume, index)
    }

    /// A metadata value publishes a file id when its own volume serial and file
    /// index name that file. A directory record has neither. Callers must not treat
    /// a missing id as some other file.
    fn resolved_identity(meta: &std::fs::Metadata) -> Option<Resolved> {
        ensure_identity_hook();
        let (volume, index) = embedded_file_index(meta)?;
        identity_for_index(meta, volume, index)
    }

    /// A resolved id is the operating-system id. A directory record has no index,
    /// so the path recorded for that record is opened and the id is read from the
    /// file. `(0, 0)` means the operating system gave no id. It is not a stand-in
    /// for a file, and it does not refuse the call.
    fn published_identity_of(meta: &std::fs::Metadata) -> (u64, u64) {
        if let Some(item) = resolved_identity(meta) {
            return published_pair(item.dev, item.ino, meta);
        }
        if embedded_file_index(meta).is_none() {
            if let Some(pair) = identity_from_opened_path(meta) {
                return pair;
            }
        }
        (0, 0)
    }

    fn recorded_path(meta: &std::fs::Metadata) -> Option<Vec<u16>> {
        let attributes = WinMeta::file_attributes(meta);
        let creation = WinMeta::creation_time(meta);
        let access = WinMeta::last_access_time(meta);
        let write = WinMeta::last_write_time(meta);
        let size = WinMeta::file_size(meta);
        let cache = lock_cache();
        let mut found = None;
        for item in cache.listed.iter().filter(|item| {
            item.attributes == attributes
                && item.creation == creation
                && item.access == access
                && item.write == write
                && item.size == size
        }) {
            if item.ambiguous || item.path.is_empty() {
                return None;
            }
            if found.is_some() {
                return None;
            }
            found = Some(item.path.clone());
        }
        found
    }

    fn identity_from_opened_path(meta: &std::fs::Metadata) -> Option<(u64, u64)> {
        let mut path = recorded_path(meta)?;
        path.push(0);
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                0x80,
                0x1 | 0x2 | 0x4,
                std::ptr::null_mut(),
                3,
                0x0200_0000 | 0x0020_0000,
                std::ptr::null_mut(),
            )
        };
        if invalid_handle(handle) {
            return None;
        }
        let id = file_identity_of(handle);
        unsafe { CloseHandle(handle as isize); }
        let (volume, file_id) = id?;
        let pair = publish_identity(volume, &file_id);
        if pair == (0, 0) { None } else { Some(pair) }
    }

    impl MetadataExt for std::fs::Metadata {
        fn dev(&self) -> u64 {
            published_identity_of(self).0
        }
        fn ino(&self) -> u64 {
            published_identity_of(self).1
        }
        fn mode(&self) -> u32 {
            let attributes = WinMeta::file_attributes(self);
            let mut mode = resolved_identity(self).and_then(|item| item.access_mode).unwrap_or_else(|| attribute_mode(attributes));
            if attributes & 0x1 != 0 {
                mode &= !0o222;
            }
            mode
        }
        fn mtime(&self) -> i64 {
            filetime(WinMeta::last_write_time(self)).0
        }
        fn mtime_nsec(&self) -> i64 {
            filetime(WinMeta::last_write_time(self)).1
        }
        fn ctime(&self) -> i64 {
            resolved_identity(self).and_then(|item| item.change).map(|ticks| filetime(ticks).0).unwrap_or(CHANGE_UNAVAILABLE)
        }
        fn ctime_nsec(&self) -> i64 {
            resolved_identity(self).and_then(|item| item.change).map(|ticks| filetime(ticks).1).unwrap_or(CHANGE_UNAVAILABLE_NSEC)
        }
    }

    #[repr(C)]
    struct ByHandleInfo {
        attributes: u32,
        creation_low: u32,
        creation_high: u32,
        access_low: u32,
        access_high: u32,
        write_low: u32,
        write_high: u32,
        volume: u32,
        size_high: u32,
        size_low: u32,
        links: u32,
        index_high: u32,
        index_low: u32,
    }

    impl ByHandleInfo {
        fn creation(&self) -> u64 { u64::from(self.creation_low) | (u64::from(self.creation_high) << 32) }
        fn access(&self) -> u64 { u64::from(self.access_low) | (u64::from(self.access_high) << 32) }
        fn write(&self) -> u64 { u64::from(self.write_low) | (u64::from(self.write_high) << 32) }
        fn size(&self) -> u64 { u64::from(self.size_low) | (u64::from(self.size_high) << 32) }
        fn index(&self) -> u64 { u64::from(self.index_low) | (u64::from(self.index_high) << 32) }
    }

    #[repr(C)]
    struct FileIdDesc { size: u32, kind: u32, data: [u8; 16] }
    #[repr(C)]
    struct FileIdInfo { volume: u64, id: [u8; 16] }
    #[repr(C)]
    struct BasicInfo { creation: i64, access: i64, write: i64, change: i64, attributes: u32 }

    unsafe extern "system" {
        fn GetModuleHandleW(name: *const u16) -> isize;
        fn VirtualProtect(addr: *mut std::ffi::c_void, size: usize, prot: u32, old: *mut u32) -> i32;
        fn GetFileInformationByHandle(handle: *mut std::ffi::c_void, info: *mut ByHandleInfo) -> i32;
        fn GetFileInformationByHandleEx(handle: *mut std::ffi::c_void, class: i32, info: *mut std::ffi::c_void, size: u32) -> i32;
        fn GetVolumeInformationW(root: *const u16, name: *mut u16, name_len: u32, serial: *mut u32, max_comp: *mut u32, flags: *mut u32, fs: *mut u16, fs_len: u32) -> i32;
        fn CreateFileW(name: *const u16, access: u32, share: u32, sec: *mut std::ffi::c_void, disp: u32, flags: u32, template: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
        fn CloseHandle(handle: isize) -> i32;
        fn OpenFileById(hint: *mut std::ffi::c_void, desc: *const FileIdDesc, access: u32, share: u32, sec: *mut std::ffi::c_void, flags: u32) -> *mut std::ffi::c_void;
        fn GetLastError() -> u32;
    }


    fn invalid_handle(handle: *mut std::ffi::c_void) -> bool {
        handle.is_null() || handle == (-1isize as *mut std::ffi::c_void)
    }

    fn change_time_of(handle: *mut std::ffi::c_void) -> Option<u64> {
        let mut info = std::mem::MaybeUninit::<BasicInfo>::zeroed();
        let ok = unsafe {
            GetFileInformationByHandleEx(handle, 0, info.as_mut_ptr().cast(), std::mem::size_of::<BasicInfo>() as u32)
        };
        if ok == 0 { None } else { Some(unsafe { info.assume_init() }.change as u64) }
    }

    /// A 128-bit identifier of all zeros is not a file. Publishing it would make
    /// unrelated files share `(volume, 0)`.
    pub(super) fn file_id_usable(id: &[u8; 16]) -> bool {
        id.iter().any(|byte| *byte != 0)
    }

    /// Kind 2 carries the full 128-bit identifier. Kind 0 carries only 64 bits
    /// and is not used.
    pub(super) fn extended_descriptor(id: &[u8; 16]) -> Option<(u32, [u8; 16])> {
        if !file_id_usable(id) {
            return None;
        }
        Some((2, *id))
    }

    fn extended_record(id: &[u8; 16]) -> Option<FileIdDesc> {
        let (kind, data) = extended_descriptor(id)?;
        Some(FileIdDesc { size: std::mem::size_of::<FileIdDesc>() as u32, kind, data })
    }

    fn file_id_of(handle: *mut std::ffi::c_void) -> Option<(u64, [u8; 16])> {
        let mut info = std::mem::MaybeUninit::<FileIdInfo>::zeroed();
        let ok = unsafe {
            GetFileInformationByHandleEx(handle, 18, info.as_mut_ptr().cast(), std::mem::size_of::<FileIdInfo>() as u32)
        };
        if ok == 0 {
            return None;
        }
        let info = unsafe { info.assume_init() };
        if !file_id_usable(&info.id) {
            return None;
        }
        Some((info.volume, info.id))
    }

    /// FileIdInfo carries the 128-bit id. The older by-handle query is used only
    /// when that query gives no id, and a zero index is still not an id.
    fn file_identity_of(handle: *mut std::ffi::c_void) -> Option<(u64, [u8; 16])> {
        if let Some(id) = file_id_of(handle) {
            return Some(id);
        }
        let mut info = std::mem::MaybeUninit::<ByHandleInfo>::zeroed();
        let ok = unsafe { GetFileInformationByHandle(handle, info.as_mut_ptr()) };
        if ok == 0 {
            return None;
        }
        let info = unsafe { info.assume_init() };
        if info.volume == 0 || info.index() == 0 {
            return None;
        }
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&info.index().to_le_bytes());
        if !file_id_usable(&id) {
            return None;
        }
        Some((u64::from(info.volume), id))
    }

    fn access_mode_of(handle: *mut std::ffi::c_void) -> Option<u32> {
        super::windows_access::file_access_mode(handle).map(mode_from_granted)
    }

    fn volume_hint(serial: u32) -> Option<*mut std::ffi::c_void> {
        static HINTS: std::sync::OnceLock<std::sync::Mutex<Vec<(u32, isize)>>> = std::sync::OnceLock::new();
        let hints = HINTS.get_or_init(|| std::sync::Mutex::new(Vec::new()));
        let mut guard = hints.lock().unwrap_or_else(|poison| poison.into_inner());
        if let Some((_, handle)) = guard.iter().find(|(found, _)| *found == serial) {
            return Some(*handle as *mut std::ffi::c_void);
        }
        for letter in b'A'..=b'Z' {
            let root: Vec<u16> = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0].to_vec();
            let mut got = 0u32;
            if unsafe { GetVolumeInformationW(root.as_ptr(), std::ptr::null_mut(), 0, &mut got, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), 0) } == 0 || got != serial {
                continue;
            }
            let handle = unsafe { CreateFileW(root.as_ptr(), 0x80, 0x1 | 0x2 | 0x4, std::ptr::null_mut(), 3, 0x0200_0000, std::ptr::null_mut()) };
            if invalid_handle(handle) {
                continue;
            }
            if guard.len() >= 32 {
                unsafe { CloseHandle(handle as isize); }
                return None;
            }
            guard.push((serial, handle as isize));
            return Some(handle);
        }
        None
    }

    /// `Some(true)` the 128-bit id opened and came back unchanged.
    /// `Some(false)` the id is gone. `None` the lookup did not prove either.
    fn extended_present(volume32: u32, file_id: &[u8; 16]) -> Option<bool> {
        let desc = extended_record(file_id)?;
        let hint = volume_hint(volume32)?;
        let opened = unsafe {
            OpenFileById(hint, &desc, 0x80, 0x1 | 0x2 | 0x4, std::ptr::null_mut(), 0x0200_0000 | 0x0020_0000)
        };
        if invalid_handle(opened) {
            let code = unsafe { GetLastError() };
            return if matches!(code, 2 | 3 | 87 | 1168) { Some(false) } else { None };
        }
        let got = file_id_of(opened);
        unsafe { CloseHandle(opened as isize); }
        match got {
            Some((_, id)) if id == *file_id => Some(true),
            Some(_) => None,
            None => None,
        }
    }

    pub(super) fn reopen_extended(volume32: u32, file_id: &[u8; 16]) -> Option<(u64, u64, u64)> {
        if extended_present(volume32, file_id) != Some(true) {
            return None;
        }
        let desc = extended_record(file_id)?;
        let hint = volume_hint(volume32)?;
        let opened = unsafe {
            OpenFileById(hint, &desc, 0x80, 0x1 | 0x2 | 0x4, std::ptr::null_mut(), 0x0200_0000 | 0x0020_0000)
        };
        if invalid_handle(opened) {
            return None;
        }
        let id = file_id_of(opened);
        let change = change_time_of(opened);
        unsafe { CloseHandle(opened as isize); }
        let (volume64, got) = id?;
        if got != *file_id {
            return None;
        }
        let change = change?;
        let (dev, ino) = publish_identity(volume64, &got);
        Some((dev, ino, change))
    }

    /// The opened file is the one being resolved only when both the full volume
    /// serial and the full 128-bit id match. A shared low 32 bits of the volume,
    /// or a shared low 64 bits of the id, is not enough.
    pub(super) fn same_opened_identity(expected_volume: u64, expected_id: &[u8; 16], got_volume: u64, got_id: &[u8; 16]) -> bool {
        got_volume == expected_volume && got_id == expected_id && file_id_usable(got_id)
    }

    fn observed_volume64(volume: u32, index: u64, file_id: &[u8; 16]) -> Option<u64> {
        let cache = lock_cache();
        cache.observed.iter().rev().find(|item| {
            item.volume32 == volume && item.index == index && item.file_id == *file_id && file_id_usable(&item.file_id)
        }).map(|item| item.volume64)
    }

    /// Open the current file for this volume and 64-bit index, then read its 128-bit id.
    /// The index alone is not published. When an observed id is supplied, the opened
    /// file is kept only if its full volume serial and full id are that observation.
    fn open_by_index(volume: u32, index: u64) -> Option<Resolved> {
        open_index(volume, index, None)
    }

    fn open_index(volume: u32, index: u64, expected: Option<(u64, [u8; 16])>) -> Option<Resolved> {
        let mut data = [0u8; 16];
        data[..8].copy_from_slice(&index.to_le_bytes());
        let desc = FileIdDesc { size: std::mem::size_of::<FileIdDesc>() as u32, kind: 0, data };
        let hint = volume_hint(volume)?;
        let opened = unsafe {
            OpenFileById(hint, &desc, 0x80, 0x1 | 0x2 | 0x4, std::ptr::null_mut(), 0x0200_0000 | 0x0020_0000)
        };
        if invalid_handle(opened) {
            return None;
        }
        let id = file_id_of(opened);
        let change = change_time_of(opened);
        let access_mode = access_mode_of(opened);
        unsafe { CloseHandle(opened as isize); }
        let (volume64, file_id) = id?;
        let accept = if let Some((expected_volume, expected_id)) = expected {
            same_opened_identity(expected_volume, &expected_id, volume64, &file_id)
        } else {
            (volume64 as u32) == volume && low_file_index(&file_id) == index && file_id_usable(&file_id)
        };
        if !accept {
            return None;
        }
        {
            let mut cache = lock_cache();
            enforce_budget(&mut cache);
            if !cache.observed.iter().any(|item| item.volume32 == volume && item.index == index && item.file_id == file_id) {
                cache.observed.push(Observed {
                    volume32: volume,
                    index,
                    attributes: u32::MAX,
                    creation: u64::MAX,
                    access: u64::MAX,
                    write: u64::MAX,
                    size: u64::MAX,
                    volume64,
                    file_id,
                    change,
                    access_mode,
                    claimed: None,
                });
            }
        }
        let (dev, ino) = publish_identity(volume64, &file_id);
        if dev == 0 && ino == 0 {
            return None;
        }
        Some(Resolved { dev, ino, change, access_mode })
    }

    type ByHandleFn = unsafe extern "system" fn(*mut std::ffi::c_void, *mut ByHandleInfo) -> i32;
    type FindFirstExFn = unsafe extern "system" fn(*const u16, i32, *mut std::ffi::c_void, i32, *mut std::ffi::c_void, u32) -> *mut std::ffi::c_void;
    type FindFirstFn = unsafe extern "system" fn(*const u16, *mut std::ffi::c_void) -> *mut std::ffi::c_void;
    type FindNextFn = unsafe extern "system" fn(*mut std::ffi::c_void, *mut std::ffi::c_void) -> i32;
    type FindCloseFn = unsafe extern "system" fn(*mut std::ffi::c_void) -> i32;
    static ORIGINAL_BY_HANDLE: std::sync::atomic::AtomicPtr<std::ffi::c_void> = std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());
    static ORIGINAL_FIND_FIRST_EX: std::sync::atomic::AtomicPtr<std::ffi::c_void> = std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());
    static ORIGINAL_FIND_FIRST: std::sync::atomic::AtomicPtr<std::ffi::c_void> = std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());
    static ORIGINAL_FIND_NEXT: std::sync::atomic::AtomicPtr<std::ffi::c_void> = std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());
    static ORIGINAL_FIND_CLOSE: std::sync::atomic::AtomicPtr<std::ffi::c_void> = std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());

    fn read_units(text: *const u16) -> Option<Vec<u16>> {
        if text.is_null() {
            return None;
        }
        let mut units = Vec::new();
        let mut index = 0usize;
        while index < WINDOWS_PATH_LIMIT {
            let unit = unsafe { std::ptr::read_unaligned(text.add(index)) };
            if unit == 0 {
                return Some(units);
            }
            units.push(unit);
            index += 1;
        }
        None
    }

    fn directory_from_pattern(name: *const u16) -> Option<Vec<u16>> {
        let mut units = read_units(name)?;
        if units.len() >= 2 {
            let star = u16::from(b'*');
            let last = units.len() - 1;
            if units[last] == star && (units[last - 1] == u16::from(b'\\') || units[last - 1] == u16::from(b'/')) {
                units.truncate(last - 1);
            }
        }
        if units.is_empty() { None } else { Some(units) }
    }

    fn remember_find(handle: *mut std::ffi::c_void, directory: Vec<u16>) {
        let mut cache = lock_cache();
        let key = handle as isize;
        cache.finds.retain(|item| item.handle != key);
        enforce_budget(&mut cache);
        cache.finds.push(FindDir { handle: key, directory });
    }

    fn directory_for_find(handle: *mut std::ffi::c_void) -> Option<Vec<u16>> {
        let cache = lock_cache();
        cache.finds.iter().find(|item| item.handle == handle as isize).map(|item| item.directory.clone())
    }

    fn note_found(directory: &[u16], data: *const u8) {
        if data.is_null() {
            return;
        }
        #[repr(C)]
        struct Head {
            attributes: u32,
            creation_low: u32,
            creation_high: u32,
            access_low: u32,
            access_high: u32,
            write_low: u32,
            write_high: u32,
            size_high: u32,
            size_low: u32,
            reserved0: u32,
            reserved1: u32,
        }
        let head = unsafe { std::ptr::read_unaligned(data.cast::<Head>()) };
        let name_ptr = unsafe { data.add(std::mem::size_of::<Head>()).cast::<u16>() };
        let mut name = Vec::new();
        for index in 0..260 {
            let unit = unsafe { std::ptr::read_unaligned(name_ptr.add(index)) };
            if unit == 0 {
                break;
            }
            name.push(unit);
        }
        if name.is_empty() || name == [u16::from(b'.')] || name == [u16::from(b'.'), u16::from(b'.')] {
            return;
        }
        if name.iter().any(|unit| matches!(*unit, 0 | 0x5C | 0x2F | 0x3A)) {
            return;
        }
        let mut path = Vec::with_capacity(directory.len().saturating_add(name.len()).saturating_add(2));
        path.extend_from_slice(directory);
        if path.last().copied() != Some(u16::from(b'\\')) {
            path.push(u16::from(b'\\'));
        }
        path.extend_from_slice(&name);
        if path.len() > WINDOWS_PATH_LIMIT {
            return;
        }
        let stored_path = path.clone();
        path.push(0);
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                0x80,
                0x1 | 0x2 | 0x4,
                std::ptr::null_mut(),
                3,
                0x0200_0000 | 0x0020_0000,
                std::ptr::null_mut(),
            )
        };
        if invalid_handle(handle) {
            return;
        }
        let id = file_id_of(handle);
        let change = change_time_of(handle);
        let access_mode = access_mode_of(handle);
        unsafe { CloseHandle(handle as isize); }
        let Some((volume64, file_id)) = id else { return; };
        let pack = |low: u32, high: u32| u64::from(low) | (u64::from(high) << 32);
        remember_listed(Listed {
            attributes: head.attributes,
            creation: pack(head.creation_low, head.creation_high),
            access: pack(head.access_low, head.access_high),
            write: pack(head.write_low, head.write_high),
            size: pack(head.size_low, head.size_high),
            volume64,
            file_id,
            change,
            access_mode,
            ambiguous: false,
            path: stored_path,
        });
    }

    fn record_find_entry(directory: &[u16], data: *const u8) {
        thread_local! { static BUSY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
        if BUSY.with(|busy| busy.replace(true)) {
            return;
        }
        note_found(directory, data);
        BUSY.with(|busy| busy.set(false));
    }

    unsafe extern "system" fn hooked_by_handle(handle: *mut std::ffi::c_void, info: *mut ByHandleInfo) -> i32 {
        thread_local! { static BUSY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
        let orig: ByHandleFn = unsafe { std::mem::transmute(ORIGINAL_BY_HANDLE.load(std::sync::atomic::Ordering::Relaxed)) };
        if BUSY.with(|busy| busy.replace(true)) {
            return unsafe { orig(handle, info) };
        }
        let status = unsafe { orig(handle, info) };
        if status != 0 && !info.is_null() {
            remember_observation(handle, unsafe { &*info });
        }
        BUSY.with(|busy| busy.set(false));
        status
    }

    unsafe extern "system" fn hooked_find_first_ex(
        name: *const u16,
        level: i32,
        data: *mut std::ffi::c_void,
        op: i32,
        filter: *mut std::ffi::c_void,
        flags: u32,
    ) -> *mut std::ffi::c_void {
        let orig: FindFirstExFn = unsafe { std::mem::transmute(ORIGINAL_FIND_FIRST_EX.load(std::sync::atomic::Ordering::Relaxed)) };
        let handle = unsafe { orig(name, level, data, op, filter, flags) };
        if !invalid_handle(handle) {
            if let Some(directory) = directory_from_pattern(name) {
                remember_find(handle, directory.clone());
                record_find_entry(&directory, data.cast());
            }
        }
        handle
    }

    unsafe extern "system" fn hooked_find_first(name: *const u16, data: *mut std::ffi::c_void) -> *mut std::ffi::c_void {
        let orig: FindFirstFn = unsafe { std::mem::transmute(ORIGINAL_FIND_FIRST.load(std::sync::atomic::Ordering::Relaxed)) };
        let handle = unsafe { orig(name, data) };
        if !invalid_handle(handle) {
            if let Some(directory) = directory_from_pattern(name) {
                remember_find(handle, directory.clone());
                record_find_entry(&directory, data.cast());
            }
        }
        handle
    }

    unsafe extern "system" fn hooked_find_next(handle: *mut std::ffi::c_void, data: *mut std::ffi::c_void) -> i32 {
        let orig: FindNextFn = unsafe { std::mem::transmute(ORIGINAL_FIND_NEXT.load(std::sync::atomic::Ordering::Relaxed)) };
        let status = unsafe { orig(handle, data) };
        if status != 0 {
            if let Some(directory) = directory_for_find(handle) {
                record_find_entry(&directory, data.cast());
            }
        }
        status
    }

    unsafe extern "system" fn hooked_find_close(handle: *mut std::ffi::c_void) -> i32 {
        {
            let mut cache = lock_cache();
            let key = handle as isize;
            cache.finds.retain(|item| item.handle != key);
        }
        let orig = ORIGINAL_FIND_CLOSE.load(std::sync::atomic::Ordering::Relaxed);
        if orig.is_null() {
            return 0;
        }
        let orig: FindCloseFn = unsafe { std::mem::transmute(orig) };
        unsafe { orig(handle) }
    }

    fn patch_slot(slot: *mut usize, store: &std::sync::atomic::AtomicPtr<std::ffi::c_void>, replacement: usize) -> bool {
        let current = unsafe { *slot };
        if current == 0 {
            return false;
        }
        if current == replacement {
            return true;
        }
        store.store(current as *mut std::ffi::c_void, std::sync::atomic::Ordering::Relaxed);
        let mut old = 0u32;
        if unsafe { VirtualProtect(slot.cast(), std::mem::size_of::<usize>(), 0x40, &mut old) } == 0 {
            return false;
        }
        unsafe { *slot = replacement; }
        unsafe { VirtualProtect(slot.cast(), std::mem::size_of::<usize>(), old, &mut old); }
        true
    }

    fn hook_target(name: &[u8]) -> Option<(&'static std::sync::atomic::AtomicPtr<std::ffi::c_void>, usize)> {
        if name == b"GetFileInformationByHandle" {
            Some((&ORIGINAL_BY_HANDLE, hooked_by_handle as *const () as usize))
        } else if name == b"FindFirstFileExW" {
            Some((&ORIGINAL_FIND_FIRST_EX, hooked_find_first_ex as *const () as usize))
        } else if name == b"FindFirstFileW" {
            Some((&ORIGINAL_FIND_FIRST, hooked_find_first as *const () as usize))
        } else if name == b"FindNextFileW" {
            Some((&ORIGINAL_FIND_NEXT, hooked_find_next as *const () as usize))
        } else if name == b"FindClose" {
            Some((&ORIGINAL_FIND_CLOSE, hooked_find_close as *const () as usize))
        } else {
            None
        }
    }

    unsafe fn import_bytes(base: *mut u8, image: usize, entry: u64) -> Option<Vec<u8>> {
        if entry & (1 << 63) != 0 || image == 0 {
            return None;
        }
        let name_rva = (entry as u32).checked_add(2)? as usize;
        if name_rva >= image {
            return None;
        }
        let mut bytes = Vec::new();
        let mut cursor = name_rva;
        while cursor < image && bytes.len() < 80 {
            let unit = unsafe { *base.add(cursor) };
            if unit == 0 {
                break;
            }
            bytes.push(unit);
            cursor += 1;
        }
        Some(bytes)
    }

    unsafe fn patch_identity_import() -> bool {
        let base = unsafe { GetModuleHandleW(std::ptr::null()) } as *mut u8;
        if base.is_null() {
            return false;
        }
        let lfanew = unsafe { std::ptr::read_unaligned(base.add(0x3c).cast::<i32>()) };
        if lfanew <= 0 || lfanew > 1_048_576 {
            return false;
        }
        let nt = unsafe { base.add(lfanew as usize) };
        let magic = unsafe { std::ptr::read_unaligned(nt.add(24).cast::<u16>()) };
        if magic != 0x20b {
            return false;
        }
        let image = unsafe { std::ptr::read_unaligned(nt.add(80).cast::<u32>()) } as usize;
        if image < 256 || image > 64 * 1024 * 1024 {
            return false;
        }
        let import_rva = unsafe { std::ptr::read_unaligned(nt.add(24 + 120).cast::<u32>()) } as usize;
        if import_rva == 0 || import_rva >= image {
            return false;
        }
        let mut desc_at = import_rva;
        let mut patched_identity = false;
        for _ in 0..256 {
            if desc_at.saturating_add(20) > image {
                break;
            }
            let desc = unsafe { base.add(desc_at) };
            let original = unsafe { std::ptr::read_unaligned(desc.cast::<u32>()) };
            let name_rva = unsafe { std::ptr::read_unaligned(desc.add(12).cast::<u32>()) };
            let thunk_rva = unsafe { std::ptr::read_unaligned(desc.add(16).cast::<u32>()) };
            if original == 0 && name_rva == 0 && thunk_rva == 0 {
                break;
            }
            let mut name_rva_walk = original as usize;
            let mut slot_rva = thunk_rva as usize;
            if name_rva_walk == 0 {
                name_rva_walk = thunk_rva as usize;
            }
            for _ in 0..4096 {
                if name_rva_walk == 0 || slot_rva == 0 || name_rva_walk.saturating_add(8) > image || slot_rva.saturating_add(8) > image {
                    break;
                }
                let entry = unsafe { std::ptr::read_unaligned(base.add(name_rva_walk).cast::<u64>()) };
                if entry == 0 {
                    break;
                }
                if let Some(bytes) = unsafe { import_bytes(base, image, entry) } {
                    if let Some((store, replacement)) = hook_target(&bytes) {
                        let slot = unsafe { base.add(slot_rva).cast::<usize>() };
                        let patched = patch_slot(slot, store, replacement);
                        if bytes == b"GetFileInformationByHandle" {
                            patched_identity = patched;
                        }
                    }
                }
                name_rva_walk = name_rva_walk.saturating_add(8);
                slot_rva = slot_rva.saturating_add(8);
            }
            let Some(next) = desc_at.checked_add(20) else { break; };
            if next >= image {
                break;
            }
            desc_at = next;
        }
        patched_identity
    }

    
    pub(super) unsafe extern "C" fn install_file_identity() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| { unsafe { patch_identity_import(); } });
    }

    fn ensure_identity_hook() {
        unsafe { install_file_identity(); }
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

#[cfg(windows)]
#[used]
#[link_section = ".CRT$XCU"]
static INSTALL_FILE_IDENTITY: unsafe extern "C" fn() = win::install_file_identity;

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
        if written as usize > WINDOWS_PATH_LIMIT + 1 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Path exceeds the extended-path limit"));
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

/// Callers pass Linux open bits. macOS uses different values for the same operations.
#[cfg_attr(
    not(any(
        test,
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
    )),
    allow(dead_code)
)]
fn macos_open_flags(flags: i32) -> io::Result<i32> {
    const KNOWN: i32 = 0x3 | 0x40 | 0x80 | 0x100 | 0x200 | 0x400 | 0x800 | 0x10000 | 0x20000 | 0x80000;
    if flags & !KNOWN != 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "unsupported open flags"));
    }
    let mut native = flags & 0x3;
    if flags & 0x40 != 0 {
        native |= 0x200;
    }
    if flags & 0x80 != 0 {
        native |= 0x800;
    }
    if flags & 0x100 != 0 {
        native |= 0x20000;
    }
    if flags & 0x200 != 0 {
        native |= 0x400;
    }
    if flags & 0x400 != 0 {
        native |= 0x8;
    }
    if flags & 0x800 != 0 {
        native |= 0x4;
    }
    if flags & 0x10000 != 0 {
        native |= 0x100000;
    }
    if flags & 0x20000 != 0 {
        native |= 0x100;
    }
    if flags & 0x80000 != 0 {
        native |= 0x1000000;
    }
    Ok(native)
}

#[derive(Clone, Copy)]
#[allow(dead_code)]
enum LinuxOpenAbi {
    Generic,
    Arm,
    Power,
}

/// Callers pass the generic open bits. ARM and Power use different values for
/// directory, no-follow, direct, and large-file. Other bits stay in place.
const fn translate_linux_open_flags(flags: i32, abi: LinuxOpenAbi) -> i32 {
    const DIRECTORY: i32 = 0x10000;
    const NOFOLLOW: i32 = 0x20000;
    const DIRECT: i32 = 0x4000;
    const LARGEFILE: i32 = 0x8000;
    let (directory, nofollow, direct, largefile) = match abi {
        LinuxOpenAbi::Generic => (DIRECTORY, NOFOLLOW, DIRECT, LARGEFILE),
        LinuxOpenAbi::Arm => (0x4000, 0x8000, 0x10000, 0x20000),
        LinuxOpenAbi::Power => (0x4000, 0x8000, 0x20000, 0x10000),
    };
    if matches!(abi, LinuxOpenAbi::Generic) {
        return flags;
    }
    let mut native = flags & !(DIRECTORY | NOFOLLOW | DIRECT | LARGEFILE);
    if flags & DIRECTORY != 0 {
        native |= directory;
    }
    if flags & NOFOLLOW != 0 {
        native |= nofollow;
    }
    if flags & DIRECT != 0 {
        native |= direct;
    }
    if flags & LARGEFILE != 0 {
        native |= largefile;
    }
    native
}

#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
#[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
const LINUX_OPEN_ABI: LinuxOpenAbi = LinuxOpenAbi::Arm;
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
#[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
const LINUX_OPEN_ABI: LinuxOpenAbi = LinuxOpenAbi::Power;
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
#[cfg(not(any(target_arch = "arm", target_arch = "aarch64", target_arch = "powerpc", target_arch = "powerpc64")))]
const LINUX_OPEN_ABI: LinuxOpenAbi = LinuxOpenAbi::Generic;

#[cfg(all(any(target_os = "linux", target_os = "android"), any(target_arch = "aarch64", target_arch = "arm")))]
const _: () = {
    let native = translate_linux_open_flags(0x10000 | 0x20000, LinuxOpenAbi::Arm);
    assert!(native == 0x4000 | 0x8000);
    assert!(native & 0x10000 == 0);
    assert!(native & 0x20000 == 0);
};

/// Callers pass the generic open bits. Each host rewrites the bits that differ before the open.
#[cfg(unix)]
pub fn native_open_flags(flags: i32) -> io::Result<i32> {
    host_open_flags(flags)
}

#[cfg(unix)]
fn host_open_flags(flags: i32) -> io::Result<i32> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        return Ok(translate_linux_open_flags(flags, LINUX_OPEN_ABI));
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
    ))]
    {
        return macos_open_flags(flags);
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
    )))]
    {
        let _ = flags;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Directory-relative open flags are not mapped for this host",
        ))
    }
}

#[cfg(unix)]
pub trait OpenOptionsExt {
    fn mode(&mut self, mode: u32) -> &mut Self;
    fn custom_flags(&mut self, flags: i32) -> &mut Self;
}

#[cfg(unix)]
impl OpenOptionsExt for OpenOptions {
    fn mode(&mut self, mode: u32) -> &mut Self {
        std::os::unix::fs::OpenOptionsExt::mode(self, mode)
    }
    fn custom_flags(&mut self, flags: i32) -> &mut Self {
        let native = native_open_flags(flags).unwrap_or(-1);
        std::os::unix::fs::OpenOptionsExt::custom_flags(self, native);
        self
    }
}

fn unit_lower(unit: u16) -> u16 {
    if (u16::from(b'A')..=u16::from(b'Z')).contains(&unit) { unit + 32 } else { unit }
}

/// A single path component that names another object: a secondary stream, a reserved
/// device, or a trailing dot or space that the host folds onto a different name.
fn wide_name_aliases(part: &[u16]) -> bool {
    if part.is_empty() || part == [u16::from(b'.')] || part == [u16::from(b'.'), u16::from(b'.')] {
        return false;
    }
    if part.iter().any(|unit| matches!(*unit, 0x22 | 0x2A | 0x3A | 0x3C | 0x3E | 0x3F | 0x7C)) {
        return true;
    }
    if matches!(part.last().copied(), Some(0x20 | 0x2E)) {
        return true;
    }
    let end = part.iter().position(|unit| *unit == u16::from(b'.')).unwrap_or(part.len());
    let base = &part[..end];
    const RESERVED: &[&[u8]] = &[
        b"con", b"prn", b"aux", b"nul", b"conin$", b"conout$",
        b"com1", b"com2", b"com3", b"com4", b"com5", b"com6", b"com7", b"com8", b"com9",
        b"lpt1", b"lpt2", b"lpt3", b"lpt4", b"lpt5", b"lpt6", b"lpt7", b"lpt8", b"lpt9",
    ];
    if RESERVED.iter().any(|name| {
        base.len() == name.len()
            && base.iter().zip(name.iter()).all(|(unit, byte)| unit_lower(*unit) == u16::from(*byte))
    }) {
        return true;
    }
    // Superscript digits ¹ ² ³ are reserved on the same device names. Later superscripts are ordinary characters.
    const SUPERSCRIPT: &[u16] = &[0x00B9, 0x00B2, 0x00B3];
    base.len() == 4
        && SUPERSCRIPT.contains(&base[3])
        && (base[..3].iter().zip(b"com").all(|(unit, byte)| unit_lower(*unit) == u16::from(*byte))
            || base[..3].iter().zip(b"lpt").all(|(unit, byte)| unit_lower(*unit) == u16::from(*byte)))
}

#[cfg_attr(not(windows), allow(dead_code))]
fn file_name_aliases(name: &str) -> bool {
    let units: Vec<u16> = name.encode_utf16().collect();
    wide_name_aliases(&units)
}

fn path_units_alias(units: &[u16]) -> bool {
    let slash = u16::from(b'\\');
    let colon = u16::from(b':');
    let mut body = units;
    let mut unc = false;
    if body.len() >= 4 && body[0] == slash && body[1] == slash && body[2] == u16::from(b'?') && body[3] == slash {
        body = &body[4..];
        let tag = [u16::from(b'U'), u16::from(b'N'), u16::from(b'C'), slash];
        if body.len() >= 4 && body[..4].iter().zip(tag).all(|(unit, expected)| unit_lower(*unit) == unit_lower(expected)) {
            unc = true;
            body = &body[4..];
        }
    } else if body.len() >= 2 && body[0] == slash && body[1] == slash {
        unc = true;
        body = &body[2..];
    }
    let mut parts = body.split(|unit| *unit == slash).filter(|part| !part.is_empty());
    if !unc {
        if let Some(first) = parts.next() {
            let drive = first.len() == 2 && first[0] <= 127 && (first[0] as u8).is_ascii_alphabetic() && first[1] == colon;
            if !drive && wide_name_aliases(first) {
                return true;
            }
        }
    }
    parts.any(wide_name_aliases)
}

fn folder_text_aliases(path: &str) -> bool {
    let units: Vec<u16> = path.encode_utf16().collect();
    path_units_alias(&units)
}

/// Open one path segment under an already opened directory.
/// `flags` uses the Linux bits the callers already pass. Each host maps those bits
/// before the open, and the open stays on the directory handle.
pub fn open_at(parent: &File, name: &[u8], flags: i32) -> io::Result<File> {
    if name.is_empty() || name.len() > WINDOWS_PATH_LIMIT {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid path segment"));
    }
    if name.contains(&0) || name.contains(&b'/') || name.contains(&b'\\') || name == b"." || name == b".." {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid path segment"));
    }
    #[cfg(unix)]
    {
        use std::os::fd::{AsRawFd, FromRawFd};
        let flags = native_open_flags(flags)?;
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
        use std::os::windows::io::{AsRawHandle, FromRawHandle};
        let text = std::str::from_utf8(name).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path segment is not Unicode"))?;
        if file_name_aliases(text) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid path segment"));
        }
        let mut units: Vec<u16> = text.encode_utf16().collect();
        if units.is_empty() || units.len() > 255 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid path segment"));
        }
        units.push(0);
        #[repr(C)]
        struct UnicodeString {
            length: u16,
            maximum_length: u16,
            buffer: *mut u16,
        }
        #[repr(C)]
        struct ObjectAttributes {
            length: u32,
            root_directory: *mut std::ffi::c_void,
            object_name: *mut UnicodeString,
            attributes: u32,
            security_descriptor: *mut std::ffi::c_void,
            security_quality_of_service: *mut std::ffi::c_void,
        }
        #[repr(C)]
        struct IoStatusBlock {
            status: usize,
            information: usize,
        }
        #[link(name = "ntdll")]
        unsafe extern "system" {
            fn NtCreateFile(
                handle: *mut *mut std::ffi::c_void,
                access: u32,
                object: *const ObjectAttributes,
                io: *mut IoStatusBlock,
                allocation: *const i64,
                file_attributes: u32,
                share: u32,
                disposition: u32,
                options: u32,
                ea: *mut std::ffi::c_void,
                ea_length: u32,
            ) -> i32;
            fn RtlNtStatusToDosError(status: i32) -> u32;
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CloseHandle(handle: isize) -> i32;
        }
        let mut unicode = UnicodeString {
            length: ((units.len() - 1) * 2) as u16,
            maximum_length: (units.len() * 2) as u16,
            buffer: units.as_mut_ptr(),
        };
        let object = ObjectAttributes {
            length: std::mem::size_of::<ObjectAttributes>() as u32,
            root_directory: parent.as_raw_handle(),
            object_name: &mut unicode,
            attributes: 0x40,
            security_descriptor: std::ptr::null_mut(),
            security_quality_of_service: std::ptr::null_mut(),
        };
        let mut access = 0x80 | 0x0002_0000 | 0x0010_0000;
        match flags & 3 {
            1 => access |= 0x0002 | 0x0004 | 0x0010 | 0x0100,
            2 => access |= 0x0001 | 0x0008 | 0x0002 | 0x0004 | 0x0010 | 0x0100,
            _ => access |= 0x0001 | 0x0008,
        }
        if flags & 0x10000 != 0 {
            access |= 0x0001 | 0x0020;
        }
        let disposition = if flags & 0x80 != 0 {
            2
        } else if flags & 0x40 != 0 {
            3
        } else {
            1
        };
        let mut options = 0x0000_0020 | 0x0000_4000;
        if flags & 0x20000 != 0 {
            options |= 0x0020_0000;
        }
        if flags & 0x10000 != 0 {
            options |= 0x0000_0001;
        }
        let mut io_status = IoStatusBlock { status: 0, information: 0 };
        let mut handle = std::ptr::null_mut();
        let status = unsafe {
            NtCreateFile(
                &mut handle,
                access,
                &object,
                &mut io_status,
                std::ptr::null(),
                0x80,
                0x1 | 0x2 | 0x4,
                disposition,
                options,
                std::ptr::null_mut(),
                0,
            )
        };
        if status < 0 || handle.is_null() {
            if !handle.is_null() {
                unsafe { CloseHandle(handle as isize); }
            }
            let code = unsafe { RtlNtStatusToDosError(status) };
            return if code == 0 {
                Err(io::Error::other("directory-relative open failed"))
            } else {
                Err(io::Error::from_raw_os_error(code as i32))
            };
        }
        Ok(unsafe { File::from_raw_handle(handle) })
    }
}

/// The Android all-files permission applies to Android storage providers.
pub const ANDROID_STORAGE_PERMISSION: &str = "Enable broad file access in Workspace → Setup → Device folders and scope, or select limited folder browsing";

fn drive_path(path: &str) -> bool {
    matches!(path.as_bytes(), [letter, b':', b'\\', ..] if letter.is_ascii_alphabetic())
}

fn unc_share(path: &str) -> bool {
    let mut parts = path.split('\\');
    [parts.next(), parts.next()].into_iter().all(|part| {
        matches!(part, Some(name) if !name.is_empty() && name != "." && name != ".."
            && !name.contains([':', '*', '?', '"', '<', '>', '|']))
    })
}

fn windows_path_text_ok(path: &str) -> bool {
    let mut units = 0usize;
    for ch in path.chars() {
        if ch.is_control() {
            return false;
        }
        units += ch.len_utf16();
        if units > WINDOWS_PATH_LIMIT {
            return false;
        }
    }
    true
}

/// Windows accepts absolute drive and share paths, including their extended forms.
pub fn windows_folder_path(path: &str) -> bool {
    if !windows_path_text_ok(path) {
        return false;
    }
    let path = path.replace('/', "\\");
    let structural = if let Some(extended) = path.strip_prefix(r"\\?\") {
        drive_path(extended)
            || (extended.get(..4).is_some_and(|prefix| prefix.eq_ignore_ascii_case("UNC\\"))
                && unc_share(&extended[4..]))
    } else {
        drive_path(&path) || path.strip_prefix(r"\\").is_some_and(unc_share)
    };
    structural && !folder_text_aliases(&path)
}

/// True when `path` names Windows's System32 or SysWOW64 directory (or a path inside it).
pub fn is_windows_system_directory(path: &str) -> bool {
    let normalized = path.trim().replace('/', "\\");
    let stripped = normalized
        .strip_prefix(r"\\?\")
        .unwrap_or(&normalized)
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    stripped.ends_with(r"\windows\system32")
        || stripped.ends_with(r"\windows\syswow64")
        || stripped.contains(r"\windows\system32\")
        || stripped.contains(r"\windows\syswow64\")
}

pub fn folder_permission(windows: bool, path: &str, android_granted: bool) -> Result<(), &'static str> {
    if windows {
        return if windows_folder_path(path) { Ok(()) } else { Err("Choose a folder") };
    }
    if cfg!(target_os = "android") {
        return if android_granted || path.starts_with("content://") {
            Ok(())
        } else {
            Err(ANDROID_STORAGE_PERMISSION)
        };
    }
    if path.starts_with('/') && !path.chars().any(char::is_control) {
        Ok(())
    } else {
        Err("Choose a folder")
    }
}

/// Open desktop files using the native path and the access of the current process.
pub fn desktop_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    #[cfg(windows)]
    {
        let _ = windows_access::backup_privileges();
        std::os::windows::fs::OpenOptionsExt::custom_flags(&mut options, 0x0200_0000);
    }
    #[cfg(unix)]
    {
        // A FIFO swapped in between a stat and an open must not hang the host.
        // Regular files ignore O_NONBLOCK.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nonblock = 0x800;
        #[cfg(target_os = "macos")]
        let nonblock = 0x0004;
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        OpenOptionsExt::custom_flags(&mut options, nonblock);
    }
    options
}

#[cfg(windows)]
mod windows_files {
    use super::*;
    use std::ffi::{c_void, OsString};
    use std::os::windows::{ffi::{OsStrExt, OsStringExt}, fs::OpenOptionsExt as WinOpen, io::AsRawHandle};
    use std::path::PathBuf;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandleEx(handle: *mut c_void, class: i32, info: *mut c_void, size: u32) -> i32;
        fn MoveFileExW(source: *const u16, destination: *const u16, flags: u32) -> i32;
    }

    pub fn metadata(path: &Path, follow: bool) -> io::Result<std::fs::Metadata> {
        let flags = 0x0200_0000 | if follow { 0 } else { 0x0020_0000 };
        let mut options = desktop_options();
        WinOpen::custom_flags(&mut options, flags);
        options.access_mode(0x80).open(path)?.metadata()
    }

    // An open directory handle carries the backup access into enumeration.
    pub struct Directory {
        file: File,
        path: PathBuf,
        buffer: Box<[u64; 8192]>,
        offset: Option<usize>,
        restart: bool,
        done: bool,
    }

    impl Directory {
        pub fn open(path: &Path) -> io::Result<Self> {
            let file = desktop_options().access_mode(0x0001).open(path)?;
            if !file.metadata()?.is_dir() {
                return Err(io::Error::new(io::ErrorKind::NotADirectory, "Select a directory"));
            }
            Ok(Self { file, path: path.into(), buffer: Box::new([0; 8192]), offset: None, restart: true, done: false })
        }

        fn next_entry(&mut self) -> io::Result<Option<DesktopEntry>> {
            loop {
                if self.offset.is_none() {
                    let class = if self.restart { 11 } else { 10 };
                    let ok = unsafe {
                        GetFileInformationByHandleEx(self.file.as_raw_handle(), class,
                            self.buffer.as_mut_ptr().cast(), 65536)
                    };
                    self.restart = false;
                    if ok == 0 {
                        let error = io::Error::last_os_error();
                        return if error.raw_os_error() == Some(18) { Ok(None) } else { Err(error) };
                    }
                }

                // FILE_ID_BOTH_DIR_INFO uses fixed-width fields, including the
                // filename byte length, and an inline UTF-16 name.
                let buffer = unsafe { std::slice::from_raw_parts(self.buffer.as_ptr().cast::<u8>(), 65536) };
                let start = self.offset.unwrap_or(0);
                let invalid = || io::Error::new(io::ErrorKind::InvalidData, "Invalid directory record");
                let record = buffer.get(start..).filter(|bytes| bytes.len() >= 104).ok_or_else(invalid)?;
                let field = |offset| u32::from_le_bytes(record[offset..offset + 4].try_into().unwrap());
                let next = field(0) as usize;
                let attributes = field(56);
                let length = field(60) as usize;
                let end = 104usize.checked_add(length).ok_or_else(invalid)?;
                if length == 0 || length % 2 != 0 || end > record.len() || (next != 0 && (next < end || next > record.len())) {
                    return Err(invalid());
                }
                self.offset = if next == 0 { None } else { Some(start + next) };
                let name: Vec<u16> = record[104..end].chunks_exact(2)
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
                let name = OsString::from_wide(&name);
                if name == "." || name == ".." {
                    continue;
                }
                let directory = attributes & 0x10 != 0;
                let link = attributes & 0x400 != 0;
                return Ok(Some(DesktopEntry {
                    path: self.path.join(name),
                    directory: directory && !link,
                    file: !directory && !link,
                }));
            }
        }
    }

    impl Iterator for Directory {
        type Item = io::Result<DesktopEntry>;
        fn next(&mut self) -> Option<Self::Item> {
            if self.done {
                return None;
            }
            match self.next_entry() {
                Ok(Some(entry)) => Some(Ok(entry)),
                result => {
                    self.done = true;
                    result.transpose()
                }
            }
        }
    }

    fn ascii_eq(left: &[u16], right: &[u16]) -> bool {
        left.len() == right.len() && left.iter().zip(right).all(|(left, right)| {
            let fold = |unit: u16| if (b'A' as u16..=b'Z' as u16).contains(&unit) { unit + 32 } else { unit };
            fold(*left) == fold(*right)
        })
    }

    fn is_letter(unit: u16) -> bool {
        unit <= 127 && (unit as u8).is_ascii_alphabetic()
    }

    /// MAX_PATH is 260 UTF-16 units including the terminating NUL, so a path of
    /// 260 units or more is opened with the extended prefix. That does not depend
    /// on a process-wide long-path setting. Shorter ordinary paths are unchanged.
    pub fn widen(path: &Path) -> io::Result<PathBuf> {
        let mut units = Vec::new();
        for unit in path.as_os_str().encode_wide() {
            if units.len() >= WINDOWS_PATH_LIMIT {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "Path exceeds the extended-path limit"));
            }
            if unit == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "Path contains NUL"));
            }
            units.push(if unit == u16::from(b'/') { u16::from(b'\\') } else { unit });
        }
        if super::path_units_alias(&units) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "Path names another object"));
        }
        let slash = u16::from(b'\\');
        let extended = units.len() >= 4 && units[0] == slash && units[1] == slash && units[2] == u16::from(b'?') && units[3] == slash;
        if units.len() < 260 && !extended {
            return Ok(path.to_path_buf());
        }
        verbatim(&units)
    }

    fn verbatim(units: &[u16]) -> io::Result<PathBuf> {
        let slash = u16::from(b'\\');
        let colon = u16::from(b':');
        let mut body = units;
        let mut unc = false;
        if body.len() >= 4 && body[0] == slash && body[1] == slash && body[2] == u16::from(b'?') && body[3] == slash {
            body = &body[4..];
            let tag = [u16::from(b'U'), u16::from(b'N'), u16::from(b'C'), slash];
            if body.len() >= 4 && ascii_eq(&body[..4], &tag) {
                unc = true;
                body = &body[4..];
            }
        } else if body.len() >= 2 && body[0] == slash && body[1] == slash {
            unc = true;
            body = &body[2..];
        }
        let mut out = Vec::<u16>::new();
        if unc {
            out.extend(r"\\?\UNC\".encode_utf16());
        } else {
            if body.len() < 2 || !is_letter(body[0]) || body[1] != colon || (body.len() > 2 && body[2] != slash) {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "An absolute drive or share path is required"));
            }
            out.extend(r"\\?\".encode_utf16());
            out.push(body[0]);
            out.push(colon);
            out.push(slash);
            body = if body.len() > 2 { &body[3..] } else { &[] };
        }
        let mut stack: Vec<&[u16]> = Vec::new();
        for part in body.split(|unit| *unit == slash) {
            if part.is_empty() || part == [u16::from(b'.')] {
                continue;
            }
            if part == [u16::from(b'.'), u16::from(b'.')] {
                if stack.pop().is_none() {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "Path leaves its root"));
                }
                continue;
            }
            stack.push(part);
        }
        if unc && stack.len() < 2 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "An absolute drive or share path is required"));
        }
        for (index, part) in stack.iter().enumerate() {
            if index > 0 {
                out.push(slash);
            }
            out.extend_from_slice(part);
        }
        if out.len() > WINDOWS_PATH_LIMIT {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "Path exceeds the extended-path limit"));
        }
        Ok(PathBuf::from(OsString::from_wide(&out)))
    }

    fn directory_root(wide: &[u16]) -> io::Result<usize> {
        let slash = u16::from(b'\\');
        if wide.len() >= 8 && ascii_eq(&wide[4..8], &[u16::from(b'U'), u16::from(b'N'), u16::from(b'C'), slash]) {
            let mut seps = 0;
            for (offset, unit) in wide.iter().enumerate().skip(8) {
                if *unit == slash {
                    seps += 1;
                    if seps == 2 {
                        return Ok(offset + 1);
                    }
                }
            }
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "An absolute drive or share path is required"));
        }
        if wide.len() >= 7 && wide[5] == u16::from(b':') && wide[6] == slash {
            return Ok(7);
        }
        Err(io::Error::new(io::ErrorKind::InvalidInput, "An absolute drive or share path is required"))
    }

    fn ensure_dir(wide: &[u16]) -> io::Result<()> {
        let slash = u16::from(b'\\');
        let root = directory_root(wide)?;
        let mut end = wide.len();
        if end > root && wide[end - 1] == slash {
            end -= 1;
        }
        if end <= root {
            return Ok(());
        }
        let path = PathBuf::from(OsString::from_wide(&wide[..end]));
        match std::fs::create_dir(&path) {
            Ok(()) => Ok(()),
            Err(error) => match super::desktop_metadata(&path, false) {
                Ok(meta) if meta.is_dir() => Ok(()),
                _ => Err(error),
            },
        }
    }

    pub fn create_directory(path: &Path, parents: bool) -> io::Result<()> {
        let path = widen(path)?;
        let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        let slash = u16::from(b'\\');
        let extended = wide.len() >= 4 && wide[0] == slash && wide[1] == slash && wide[2] == u16::from(b'?') && wide[3] == slash;
        if !parents {
            return std::fs::create_dir(&path);
        }
        if !extended {
            return std::fs::create_dir_all(&path);
        }
        let root = directory_root(&wide)?;
        let mut index = root;
        while index < wide.len() {
            if wide[index] == slash {
                ensure_dir(&wide[..index])?;
            }
            index += 1;
        }
        ensure_dir(&wide)
    }

    fn extended(path: &Path) -> io::Result<Vec<u16>> {
        use std::path::{Component, Prefix};
        let path = super::widen_desktop_path(path)?;
        let prefix_units: Vec<u16> = path.as_os_str().encode_wide().take(4).collect();
        if prefix_units == r"\\?\".encode_utf16().collect::<Vec<_>>() {
            let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
            wide.push(0);
            return Ok(wide);
        }
        // Absolute keeps the final component, so a link is moved rather than its target.
        let absolute = std::path::absolute(&path)?;
        let prefix = match absolute.components().next() {
            Some(Component::Prefix(prefix)) => prefix.kind(),
            _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "An absolute drive or share path is required")),
        };
        let mut wide: Vec<u16> = absolute.as_os_str().encode_wide().collect();
        for unit in &mut wide {
            if *unit == u16::from(b'/') { *unit = u16::from(b'\\'); }
        }
        let mut named = match prefix {
            Prefix::Disk(_) => r"\\?\".encode_utf16().chain(wide).collect::<Vec<_>>(),
            Prefix::UNC(_, _) => r"\\?\UNC\".encode_utf16().chain(wide.into_iter().skip(2)).collect(),
            Prefix::VerbatimDisk(_) | Prefix::VerbatimUNC(_, _) => wide,
            _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "An absolute drive or share path is required")),
        };
        named.push(0);
        Ok(named)
    }

    pub fn move_entry(source: &Path, destination: &Path) -> io::Result<()> {
        let source = extended(source)?;
        let destination = extended(destination)?;
        if unsafe { MoveFileExW(source.as_ptr(), destination.as_ptr(), 0) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

/// Prepare a desktop path. On Windows, a path that does not fit in MAX_PATH
/// gains the extended prefix; an existing extended prefix is preserved.
pub fn widen_desktop_path(path: &Path) -> io::Result<std::path::PathBuf> {
    #[cfg(windows)]
    return windows_files::widen(path);
    #[cfg(not(windows))]
    Ok(path.to_path_buf())
}

/// Create one directory. `parents` creates missing ancestors and accepts an
/// existing directory. A single create still fails when the name exists.
pub fn create_directory(path: &Path, parents: bool) -> io::Result<()> {
    #[cfg(windows)]
    { return windows_files::create_directory(path, parents); }
    #[cfg(not(windows))]
    if parents { std::fs::create_dir_all(path) } else { std::fs::create_dir(path) }
}

pub fn desktop_metadata(path: &Path, follow: bool) -> io::Result<std::fs::Metadata> {
    let path = widen_desktop_path(path)?;
    #[cfg(windows)]
    return windows_files::metadata(&path, follow);
    #[cfg(not(windows))]
    if follow { std::fs::metadata(&path) } else { std::fs::symlink_metadata(&path) }
}

pub struct DesktopEntry {
    pub path: std::path::PathBuf,
    pub directory: bool,
    pub file: bool,
}

pub fn desktop_directory(path: &Path) -> io::Result<Box<dyn Iterator<Item = io::Result<DesktopEntry>>>> {
    let path = widen_desktop_path(path)?;
    #[cfg(windows)]
    {
        // Ordinary enumeration is supported by more network providers.
        // When the ACL refuses it, use the backup-capable directory handle.
        match std::fs::read_dir(&path) {
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                return Ok(Box::new(windows_files::Directory::open(&path)?));
            }
            result => return result.map(directory_entries),
        }
    }
    #[cfg(not(windows))]
    std::fs::read_dir(&path).map(directory_entries)
}

fn directory_entries(entries: std::fs::ReadDir) -> Box<dyn Iterator<Item = io::Result<DesktopEntry>>> {
    Box::new(entries.map(|entry| {
        let entry = entry?;
        let kind = entry.file_type()?;
        Ok(DesktopEntry { path: entry.path(), directory: kind.is_dir(), file: kind.is_file() })
    }))
}

/// Move an entry on its own filesystem, without replacing another entry.
pub fn desktop_move(source: &Path, destination: &Path) -> io::Result<()> {
    let source = widen_desktop_path(source)?;
    let destination = widen_desktop_path(destination)?;
    #[cfg(windows)]
    return windows_files::move_entry(&source, &destination);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use std::ffi::{c_char, CString};
        use std::os::unix::ffi::OsStrExt;
        let path = |value: &Path| CString::new(value.as_os_str().as_bytes()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "Path contains NUL")
        });
        let source = path(&source)?;
        let destination = path(&destination)?;
        #[cfg(target_os = "linux")]
        let status = {
            unsafe extern "C" {
                fn renameat2(oldfd: i32, old: *const c_char, newfd: i32, new: *const c_char, flags: u32) -> i32;
            }
            unsafe { renameat2(-100, source.as_ptr(), -100, destination.as_ptr(), 1) }
        };
        #[cfg(target_os = "macos")]
        let status = {
            unsafe extern "C" {
                fn renamex_np(old: *const c_char, new: *const c_char, flags: u32) -> i32;
            }
            unsafe { renamex_np(source.as_ptr(), destination.as_ptr(), 4) }
        };
        if status == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (source, destination);
        Err(io::Error::new(io::ErrorKind::Unsupported, "A native no-replace move is unavailable on this host"))
    }
}

#[cfg(windows)]
mod windows_access {
    use super::*;
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr::{null, null_mut};

    type Handle = *mut c_void;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
    const TOKEN_ELEVATION: i32 = 20;
    const TOKEN_INTEGRITY_LEVEL: i32 = 25;

    #[repr(C)]
    struct Luid {
        low: u32,
        high: i32,
    }

    #[repr(C)]
    struct Privilege {
        count: u32,
        luid: Luid,
        attributes: u32,
    }

    #[repr(C)]
    struct IntegrityLabel {
        sid: *mut c_void,
        attributes: u32,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
        fn GetTokenInformation(token: Handle, class: i32, info: *mut c_void, len: u32, returned: *mut u32) -> i32;
        fn GetSidSubAuthority(sid: *mut c_void, index: u32) -> *mut u32;
        fn GetSidSubAuthorityCount(sid: *mut c_void) -> *mut u8;
        fn LookupPrivilegeValueW(system: *const u16, name: *const u16, luid: *mut Luid) -> i32;
        fn AdjustTokenPrivileges(token: Handle, disable_all: i32, state: *const Privilege, size: u32, previous: *mut c_void, returned: *mut u32) -> i32;
        fn DuplicateToken(token: Handle, level: i32, out: *mut Handle) -> i32;
        fn AccessCheck(
            descriptor: *const c_void,
            token: Handle,
            desired: u32,
            mapping: *const GenericMapping,
            privilege: *mut u8,
            privilege_len: *mut u32,
            granted: *mut u32,
            status: *mut i32,
        ) -> i32;
    }

    #[repr(C)]
    struct GenericMapping {
        generic_read: u32,
        generic_write: u32,
        generic_execute: u32,
        generic_all: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn CloseHandle(handle: isize) -> i32;
        fn GetLastError() -> u32;
        fn GetKernelObjectSecurity(handle: Handle, info: u32, descriptor: *mut c_void, len: u32, needed: *mut u32) -> i32;
        fn CreateFileW(name: *const u16, access: u32, share: u32, sec: *mut c_void, disp: u32, flags: u32, template: Handle) -> Handle;
        fn GetFinalPathNameByHandleW(handle: Handle, path: *mut u16, cap: u32, flags: u32) -> u32;
    }

    fn handle_open(handle: Handle) -> bool {
        !handle.is_null() && handle != (-1isize as Handle)
    }

    fn security_descriptor(handle: Handle) -> Option<Vec<u8>> {
        if !handle_open(handle) {
            return None;
        }
        let mut needed = 0u32;
        unsafe { GetKernelObjectSecurity(handle, 7, null_mut(), 0, &mut needed); }
        if needed == 0 || needed > 65_536 {
            return None;
        }
        let mut descriptor = vec![0u8; needed as usize];
        if unsafe { GetKernelObjectSecurity(handle, 7, descriptor.as_mut_ptr().cast(), needed, &mut needed) } == 0 {
            None
        } else {
            Some(descriptor)
        }
    }

    /// The metadata handle often carries attributes only. Reading the descriptor
    /// needs the control right, so reopen the same object when the handle lacks it.
    fn descriptor_for(handle: Handle) -> Option<Vec<u8>> {
        if let Some(descriptor) = security_descriptor(handle) {
            return Some(descriptor);
        }
        let mut path = vec![0u16; 512];
        let mut length = unsafe { GetFinalPathNameByHandleW(handle, path.as_mut_ptr(), path.len() as u32, 0) };
        if length == 0 {
            return None;
        }
        if length as usize >= path.len() {
            path.resize(length as usize + 1, 0);
            length = unsafe { GetFinalPathNameByHandleW(handle, path.as_mut_ptr(), path.len() as u32, 0) };
            if length == 0 || length as usize >= path.len() {
                return None;
            }
        }
        let opened = unsafe {
            CreateFileW(path.as_ptr(), 0x0002_0000, 0x1 | 0x2 | 0x4, null_mut(), 3, 0x0200_0000 | 0x0020_0000, null_mut())
        };
        if !handle_open(opened) {
            return None;
        }
        let descriptor = security_descriptor(opened);
        unsafe { CloseHandle(opened as isize); }
        descriptor
    }

    /// One right. The call result only says the check ran. Status says whether
    /// that right was granted, and the granted mask is the bits to keep.
    fn granted_right(descriptor: *const c_void, token: Handle, mapping: *const GenericMapping, desired: u32) -> Option<u32> {
        let mut privilege = [0u8; 256];
        let mut privilege_len = privilege.len() as u32;
        let mut granted = 0u32;
        let mut status = 0i32;
        let ok = unsafe {
            AccessCheck(
                descriptor,
                token,
                desired,
                mapping,
                privilege.as_mut_ptr(),
                &mut privilege_len,
                &mut granted,
                &mut status,
            )
        };
        if ok == 0 {
            None
        } else if status == 0 {
            Some(0)
        } else {
            Some(granted)
        }
    }

    /// Effective read, write, and execute for the current process, in the owner triad.
    pub(super) fn file_access_mode(handle: Handle) -> Option<u32> {
        let descriptor = descriptor_for(handle)?;
        let mut primary = null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | 0x0002, &mut primary) } == 0 {
            return None;
        }
        let mut impersonation = null_mut();
        let duplicated = unsafe { DuplicateToken(primary, 2, &mut impersonation) };
        unsafe { CloseHandle(primary as isize); }
        if duplicated == 0 {
            return None;
        }
        let mapping = GenericMapping {
            generic_read: 0x0001_2089,
            generic_write: 0x0001_2116,
            generic_execute: 0x0001_20A0,
            generic_all: 0x001F_01FF,
        };
        // Read data, write data, append, and execute. Write is either data or append.
        let mut mask = 0u32;
        let mut answered = false;
        for desired in [0x1u32, 0x2, 0x4, 0x20] {
            if let Some(bits) = granted_right(descriptor.as_ptr().cast(), impersonation, &mapping, desired) {
                answered = true;
                mask |= bits;
            }
        }
        unsafe { CloseHandle(impersonation as isize); }
        if answered { Some(mask) } else { None }
    }

    struct Token(Handle);

    impl Token {
        fn open(access: u32) -> io::Result<Self> {
            let mut token = null_mut();
            let ok = unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut token) };
            if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(Self(token)) }
        }

        fn elevated(&self) -> io::Result<bool> {
            let mut elevated = 0u32;
            let mut returned = 0;
            let ok = unsafe {
                GetTokenInformation(self.0, TOKEN_ELEVATION, (&mut elevated as *mut u32).cast(), 4, &mut returned)
            };
            if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(elevated != 0) }
        }

        fn integrity(&self) -> io::Result<u32> {
            // The SID storage returned by the token query shares the label buffer.
            let mut raw = [0usize; 64];
            let mut returned = 0;
            unsafe {
                if GetTokenInformation(self.0, TOKEN_INTEGRITY_LEVEL, raw.as_mut_ptr().cast(),
                    size_of::<[usize; 64]>() as u32, &mut returned) == 0 {
                    return Err(io::Error::last_os_error());
                }
                let sid = (*raw.as_ptr().cast::<IntegrityLabel>()).sid;
                if !sid.is_null() {
                    let count = *GetSidSubAuthorityCount(sid);
                    if count != 0 {
                        return Ok(*GetSidSubAuthority(sid, u32::from(count - 1)));
                    }
                }
            }
            Err(io::Error::new(io::ErrorKind::InvalidData, "Process token has no integrity SID"))
        }

        fn enable(&self, name: &str) -> io::Result<()> {
            let name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
            let mut state = Privilege { count: 1, luid: Luid { low: 0, high: 0 }, attributes: 2 };
            let code = unsafe {
                if LookupPrivilegeValueW(null(), name.as_ptr(), &mut state.luid) == 0 {
                    return Err(io::Error::last_os_error());
                }
                let ok = AdjustTokenPrivileges(self.0, 0, &state, 0, null_mut(), null_mut());
                let code = GetLastError();
                if ok == 0 && code == 0 {
                    return Err(io::Error::other("The process token adjustment failed"));
                }
                code
            };
            if code == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(code as i32)) }
        }
    }

    impl Drop for Token {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0 as isize); }
        }
    }

    pub fn elevated() -> io::Result<bool> {
        Token::open(TOKEN_QUERY)?.elevated()
    }

    pub fn backup_privileges() -> Result<&'static str, String> {
        static PRIVILEGES: std::sync::OnceLock<Result<&'static str, String>> = std::sync::OnceLock::new();
        PRIVILEGES.get_or_init(|| {
            if !elevated().map_err(|error| error.to_string())? {
                return Err("Backup and restore privileges require an elevated process. Use Restart elevated to open the Windows consent prompt.".into());
            }
            let token = Token::open(TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES).map_err(|error| error.to_string())?;
            let backup = token.enable("SeBackupPrivilege");
            let restore = token.enable("SeRestorePrivilege");
            match (backup, restore) {
                (Ok(()), Ok(())) => Ok("Backup and restore privileges enabled."),
                (backup, restore) => {
                    let status = |result: io::Result<()>| match result {
                        Ok(()) => "enabled".into(),
                        Err(error) => error.to_string(),
                    };
                    Err(format!("Backup privilege: {}. Restore privilege: {}.", status(backup), status(restore)))
                }
            }
        }).clone()
    }

    pub fn process_access() -> String {
        let token = match Token::open(TOKEN_QUERY) {
            Ok(token) => token,
            Err(error) => return format!("Process token unavailable: {error}"),
        };
        let integrity = match token.integrity() {
            Ok(rid) => {
                let label = match rid {
                    0x0000..=0x0fff => "Untrusted",
                    0x1000..=0x1fff => "Low",
                    0x2000..=0x20ff => "Medium",
                    0x2100..=0x2fff => "Medium plus",
                    0x3000..=0x3fff => "High",
                    0x4000..=0x4fff => "System",
                    0x5000 => "Protected process",
                    _ => "Unrecognized",
                };
                format!("{label} integrity (0x{rid:04x})")
            }
            Err(error) => format!("Integrity unavailable ({error})"),
        };
        match token.elevated() {
            Ok(true) => {
                let privileges = match backup_privileges() {
                    Ok(value) => value.to_string(),
                    Err(error) => error,
                };
                format!("{integrity}. Elevated process. {privileges}")
            }
            Ok(false) => format!("{integrity}. Standard user (not elevated). Restart elevated opens the Windows consent prompt."),
            Err(error) => format!("{integrity}. Token elevation unavailable ({error})."),
        }
    }
}

#[cfg(windows)]
pub use windows_access::{backup_privileges, elevated};

#[cfg(unix)]
pub fn effective_uid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() }
}

/// Describe current process credentials as reported by the operating system.
pub fn process_access() -> String {
    #[cfg(windows)]
    return windows_access::process_access();
    #[cfg(unix)]
    {
        let uid = effective_uid();
        let mut access = format!("Effective UID {uid}.");
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let capabilities = std::fs::read_to_string("/proc/thread-self/status").ok().and_then(|status| {
                status.lines().find_map(|line| line.strip_prefix("CapEff:")).and_then(|hex| {
                    u64::from_str_radix(hex.trim(), 16).ok()
                })
            });
            match capabilities {
                Some(mask) => access.push_str(&format!(" Effective capabilities 0x{mask:016x}.")),
                None => access.push_str(" Effective capabilities unavailable."),
            }
        }
        if uid != 0 {
            if cfg!(target_os = "android") {
                access.push_str(" Broad file access is a separate device setting.");
            } else {
                access.push_str(" For elevated access, start RLLM as root.");
            }
        }
        return access;
    }
    #[cfg(not(any(windows, unix)))]
    "Process credentials are unavailable on this host.".into()
}






