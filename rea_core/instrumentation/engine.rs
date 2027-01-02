use std::fmt;

#[derive(Clone, Debug)]
pub struct ProcessRecord {
    pub pid: u32,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct ModuleRecord {
    pub name: String,
    pub path: String,
    pub base: u64,
    pub size: u32,
}

#[derive(Debug)]
pub struct Target {
    pub pid: u32,
    pub name: String,
    process: isize,
    thread: isize,
    spawned_suspended: bool,
    detached: bool,
}

impl Target {
    pub fn is_alive(&self) -> bool {
        if self.detached || self.process == 0 {
            return false;
        }
        platform::is_alive(self.process)
    }

    pub fn release(&mut self, resume_paused: bool) -> Result<bool, String> {
        if self.detached {
            return Ok(false);
        }
        let resumed = if resume_paused && self.spawned_suspended && self.thread != 0 {
            match platform::resume(self.thread) {
                Ok(()) => {
                    platform::close(self.thread);
                    self.thread = 0;
                    self.spawned_suspended = false;
                    true
                }
                Err(error) => return Err(error),
            }
        } else {
            false
        };
        if self.thread != 0 {
            platform::close(self.thread);
            self.thread = 0;
        }
        if self.process != 0 {
            platform::close(self.process);
            self.process = 0;
        }
        self.detached = true;
        Ok(resumed)
    }

    pub fn architecture(&self) -> String {
        platform::architecture(self.process)
    }

    pub fn modules(&self) -> Result<Vec<ModuleRecord>, String> {
        let mut collector = crate::health_receipt::Collector::open("module_list");
        let result = platform::modules(self.pid);
        if let Some(collector) = collector.as_mut() {
            match &result {
                Ok(rows) => {
                    collector.set_operations(rows.len() as u64);
                    collector.set_exit_code(0);
                }
                Err(_) => collector.set_exit_code(1),
            }
        }
        result
    }

    pub fn find_export(&self, module: Option<&str>, symbol: &str) -> Result<Option<u64>, String> {
        let modules = self.modules()?;
        for item in &modules {
            if module.is_some_and(|wanted| !item.name.eq_ignore_ascii_case(wanted) && !item.path.eq_ignore_ascii_case(wanted)) {
                continue;
            }
            if let Some(address) = platform::find_export(self.process, &modules, item.base, symbol)? {
                return Ok(Some(address));
            }
        }
        Ok(None)
    }

    pub fn read_memory(&self, address: u64, length: usize) -> Result<Vec<u8>, String> {
        let mut collector = crate::health_receipt::Collector::open("process_memory_read");
        let result = platform::read_memory(self.process, address, length);
        if let Some(collector) = collector.as_mut() {
            match &result {
                Ok(bytes) => {
                    collector.set_bytes(bytes.len() as u64);
                    collector.set_exit_code(0);
                }
                Err(_) => collector.set_exit_code(1),
            }
        }
        result
    }

    pub fn write_memory(&self, address: u64, bytes: &[u8]) -> Result<(), String> {
        let mut collector = crate::health_receipt::Collector::open("process_memory_write");
        let result = platform::write_memory(self.process, address, bytes);
        if let Some(collector) = collector.as_mut() {
            match &result {
                Ok(()) => {
                    collector.set_bytes(bytes.len() as u64);
                    collector.set_exit_code(0);
                }
                Err(_) => collector.set_exit_code(1),
            }
        }
        result
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        let _ = self.release(false);
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (pid {})", self.name, self.pid)
    }
}

pub fn processes() -> Result<Vec<ProcessRecord>, String> {
    let mut collector = crate::health_receipt::Collector::open("process_list");
    let result = platform::processes();
    if let Some(collector) = collector.as_mut() {
        match &result {
            Ok(rows) => {
                collector.set_operations(rows.len() as u64);
                collector.set_exit_code(0);
            }
            Err(_) => collector.set_exit_code(1),
        }
    }
    result
}

pub fn attach(pid: u32) -> Result<Target, String> {
    let mut collector = crate::health_receipt::Collector::open("process_attach");
    let result = platform::attach(pid);
    if let Some(collector) = collector.as_mut() {
        match &result {
            Ok(_) => {
                collector.set_operations(1);
                collector.set_exit_code(0);
            }
            Err(_) => collector.set_exit_code(1),
        }
    }
    result
}

pub fn new_id() -> String {
    platform::new_id()
}

#[cfg(windows)]
mod platform {
    use super::{ModuleRecord, ProcessRecord, Target};
    use std::ffi::c_void;
    use std::path::Path;
    use std::ptr;
    use std::sync::atomic::{AtomicU64, Ordering};

    type Handle = isize;
    type Dword = u32;

    const INVALID_HANDLE_VALUE: Handle = -1;
    const TH32CS_SNAPPROCESS: Dword = 0x00000002;
    const TH32CS_SNAPMODULE: Dword = 0x00000008;
    const TH32CS_SNAPMODULE32: Dword = 0x00000010;
    const PROCESS_TERMINATE: Dword = 0x0001;
    const PROCESS_CREATE_THREAD: Dword = 0x0002;
    const PROCESS_VM_OPERATION: Dword = 0x0008;
    const PROCESS_VM_READ: Dword = 0x0010;
    const PROCESS_VM_WRITE: Dword = 0x0020;
    const PROCESS_DUP_HANDLE: Dword = 0x0040;
    const PROCESS_QUERY_INFORMATION: Dword = 0x0400;
    const PROCESS_SUSPEND_RESUME: Dword = 0x0800;
    const PROCESS_QUERY_LIMITED_INFORMATION: Dword = 0x1000;
    const SYNCHRONIZE: Dword = 0x00100000;
    const CREATE_SUSPENDED: Dword = 0x00000004;
    const DETACHED_PROCESS: Dword = 0x00000008;
    const STARTF_USESTDHANDLES: Dword = 0x00000100;
    const GENERIC_READ: Dword = 0x80000000;
    const GENERIC_WRITE: Dword = 0x40000000;
    const FILE_SHARE_READ: Dword = 0x00000001;
    const FILE_SHARE_WRITE: Dword = 0x00000002;
    const OPEN_EXISTING: Dword = 3;
    const FILE_ATTRIBUTE_NORMAL: Dword = 0x00000080;
    const WAIT_OBJECT_0: Dword = 0;
    const WAIT_TIMEOUT: Dword = 0x00000102;

    #[repr(C)]
    struct ProcessEntry32W {
        size: Dword,
        usage: Dword,
        process_id: Dword,
        default_heap_id: usize,
        module_id: Dword,
        threads: Dword,
        parent_process_id: Dword,
        base_priority: i32,
        flags: Dword,
        executable: [u16; 260],
    }

    #[repr(C)]
    struct StartupInfoW {
        size: Dword,
        reserved: *mut u16,
        desktop: *mut u16,
        title: *mut u16,
        x: Dword,
        y: Dword,
        x_size: Dword,
        y_size: Dword,
        x_count_chars: Dword,
        y_count_chars: Dword,
        fill_attribute: Dword,
        flags: Dword,
        show_window: u16,
        reserved2_size: u16,
        reserved2: *mut u8,
        stdin: Handle,
        stdout: Handle,
        stderr: Handle,
    }

    #[repr(C)]
    struct SecurityAttributes {
        length: Dword,
        descriptor: *mut c_void,
        inherit: i32,
    }

    #[repr(C)]
    struct ProcessInformation {
        process: Handle,
        thread: Handle,
        process_id: Dword,
        thread_id: Dword,
    }

    #[repr(C)]
    struct ModuleEntry32W {
        size: Dword,
        module_id: Dword,
        process_id: Dword,
        global_usage: Dword,
        process_usage: Dword,
        base_address: *mut u8,
        module_size: Dword,
        module_handle: Handle,
        module_name: [u16; 256],
        executable_path: [u16; 260],
    }

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CloseHandle(handle: Handle) -> i32;
        fn GetLastError() -> Dword;
        fn CreateToolhelp32Snapshot(flags: Dword, process_id: Dword) -> Handle;
        fn Process32FirstW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
        fn Module32FirstW(snapshot: Handle, entry: *mut ModuleEntry32W) -> i32;
        fn Module32NextW(snapshot: Handle, entry: *mut ModuleEntry32W) -> i32;
        fn OpenProcess(access: Dword, inherit: i32, process_id: Dword) -> Handle;
        fn WaitForSingleObject(handle: Handle, milliseconds: Dword) -> Dword;
        fn ResumeThread(thread: Handle) -> Dword;
        fn CreateProcessW(
            application: *const u16,
            command_line: *mut u16,
            process_attributes: *mut c_void,
            thread_attributes: *mut c_void,
            inherit_handles: i32,
            creation_flags: Dword,
            environment: *mut c_void,
            current_directory: *const u16,
            startup: *mut StartupInfoW,
            information: *mut ProcessInformation,
        ) -> i32;
        fn CreateFileW(
            name: *const u16,
            access: Dword,
            sharing: Dword,
            attributes: *mut SecurityAttributes,
            disposition: Dword,
            flags: Dword,
            template: Handle,
        ) -> Handle;
        fn IsWow64Process(process: Handle, wow64: *mut i32) -> i32;
        fn GetModuleHandleW(name: *const u16) -> Handle;
        fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
        fn ReadProcessMemory(process: Handle, address: *const c_void, buffer: *mut c_void, size: usize, read: *mut usize) -> i32;
        fn WriteProcessMemory(process: Handle, address: *mut c_void, buffer: *const c_void, size: usize, written: *mut usize) -> i32;
    }

    #[link(name = "ole32")]
    extern "system" {
        fn CoCreateGuid(guid: *mut Guid) -> i32;
    }

    fn last_error(context: &str) -> String {
        let code = unsafe { GetLastError() };
        let message = std::io::Error::from_raw_os_error(code as i32).to_string();
        format!("{context}: {message} (Windows error {code})")
    }

    pub fn close(handle: Handle) {
        if handle != 0 && handle != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(handle); }
        }
    }

    pub fn processes() -> Result<Vec<ProcessRecord>, String> {
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snapshot == INVALID_HANDLE_VALUE {
                return Err(last_error("Cannot enumerate processes"));
            }
            let mut entry: ProcessEntry32W = std::mem::zeroed();
            entry.size = std::mem::size_of::<ProcessEntry32W>() as Dword;
            let mut rows = Vec::new();
            if Process32FirstW(snapshot, &mut entry) == 0 {
                let error = last_error("Cannot read the process snapshot");
                close(snapshot);
                return Err(error);
            }
            loop {
                let end = entry.executable.iter().position(|unit| *unit == 0).unwrap_or(entry.executable.len());
                let name = String::from_utf16_lossy(&entry.executable[..end]);
                rows.push(ProcessRecord { pid: entry.process_id, name });
                entry.size = std::mem::size_of::<ProcessEntry32W>() as Dword;
                if Process32NextW(snapshot, &mut entry) == 0 {
                    break;
                }
            }
            close(snapshot);
            rows.sort_by(|left, right| left.pid.cmp(&right.pid));
            Ok(rows)
        }
    }

    pub fn modules(pid: u32) -> Result<Vec<ModuleRecord>, String> {
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
            if snapshot == INVALID_HANDLE_VALUE {
                return Err(last_error("Cannot enumerate target modules"));
            }
            let mut entry: ModuleEntry32W = std::mem::zeroed();
            entry.size = std::mem::size_of::<ModuleEntry32W>() as Dword;
            if Module32FirstW(snapshot, &mut entry) == 0 {
                let error = last_error("Cannot read target module snapshot");
                close(snapshot);
                return Err(error);
            }
            let mut rows = Vec::new();
            loop {
                let name_end = entry.module_name.iter().position(|unit| *unit == 0).unwrap_or(entry.module_name.len());
                let path_end = entry.executable_path.iter().position(|unit| *unit == 0).unwrap_or(entry.executable_path.len());
                rows.push(ModuleRecord {
                    name: String::from_utf16_lossy(&entry.module_name[..name_end]),
                    path: String::from_utf16_lossy(&entry.executable_path[..path_end]),
                    base: entry.base_address as usize as u64,
                    size: entry.module_size,
                });
                entry.size = std::mem::size_of::<ModuleEntry32W>() as Dword;
                if Module32NextW(snapshot, &mut entry) == 0 {
                    break;
                }
            }
            close(snapshot);
            rows.sort_by_key(|row| row.base);
            Ok(rows)
        }
    }

    pub fn attach(pid: u32) -> Result<Target, String> {
        let rights = PROCESS_TERMINATE
            | PROCESS_CREATE_THREAD
            | PROCESS_VM_OPERATION
            | PROCESS_VM_READ
            | PROCESS_VM_WRITE
            | PROCESS_DUP_HANDLE
            | PROCESS_QUERY_INFORMATION
            | PROCESS_SUSPEND_RESUME
            | PROCESS_QUERY_LIMITED_INFORMATION
            | SYNCHRONIZE;
        let process = unsafe { OpenProcess(rights, 0, pid) };
        if process == 0 {
            return Err(last_error("Cannot open selected process"));
        }
        let name = match processes() {
            Ok(rows) => rows
                .into_iter()
                .find(|record| record.pid == pid)
                .map(|record| record.name)
                .unwrap_or_else(|| format!("pid {pid}")),
            Err(error) => {
                unsafe { CloseHandle(process) };
                return Err(error);
            }
        };
        Ok(Target { pid, name, process, thread: 0, spawned_suspended: false, detached: false })
    }

    pub fn spawn(program: &str, argv: &[String]) -> Result<Target, String> {
        let path = Path::new(program);
        if !path.is_file() {
            return Err(format!("Cannot spawn target {program}: no file exists there"));
        }
        let mut command = quote_windows(program);
        for value in argv {
            command.push(' ');
            command.push_str(&quote_windows(value));
        }
        let mut command_wide: Vec<u16> = command.encode_utf16().chain(std::iter::once(0)).collect();
        let application: Vec<u16> = program.encode_utf16().chain(std::iter::once(0)).collect();
        let null_device: Vec<u16> = "NUL".encode_utf16().chain(std::iter::once(0)).collect();
        let mut security = SecurityAttributes {
            length: std::mem::size_of::<SecurityAttributes>() as Dword,
            descriptor: ptr::null_mut(),
            inherit: 1,
        };
        let stdio = unsafe {
            CreateFileW(
                null_device.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                &mut security,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                0,
            )
        };
        if stdio == INVALID_HANDLE_VALUE {
            return Err(last_error("Cannot isolate target standard streams"));
        }
        let mut startup: StartupInfoW = unsafe { std::mem::zeroed() };
        startup.size = std::mem::size_of::<StartupInfoW>() as Dword;
        startup.flags = STARTF_USESTDHANDLES;
        startup.stdin = stdio;
        startup.stdout = stdio;
        startup.stderr = stdio;
        let mut info: ProcessInformation = unsafe { std::mem::zeroed() };
        let created = unsafe {
            CreateProcessW(
                application.as_ptr(),
                command_wide.as_mut_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                1,
                CREATE_SUSPENDED | DETACHED_PROCESS,
                ptr::null_mut(),
                ptr::null(),
                &mut startup,
                &mut info,
            )
        };
        unsafe { CloseHandle(stdio) };
        if created == 0 {
            return Err(last_error("Cannot spawn selected target"));
        }
        Ok(Target {
            pid: info.process_id,
            name: program.to_owned(),
            process: info.process,
            thread: info.thread,
            spawned_suspended: true,
            detached: false,
        })
    }

    fn quote_windows(value: &str) -> String {
        if !value.is_empty() && !value.chars().any(|ch| ch.is_whitespace() || ch == '"') {
            return value.to_owned();
        }
        let mut result = String::from("\"");
        let mut slashes = 0usize;
        for ch in value.chars() {
            if ch == '\\' {
                slashes += 1;
            } else if ch == '"' {
                result.push_str(&"\\".repeat(slashes * 2 + 1));
                result.push('"');
                slashes = 0;
            } else {
                result.push_str(&"\\".repeat(slashes));
                slashes = 0;
                result.push(ch);
            }
        }
        result.push_str(&"\\".repeat(slashes * 2));
        result.push('"');
        result
    }

    pub fn is_alive(process: Handle) -> bool {
        matches!(unsafe { WaitForSingleObject(process, 0) }, WAIT_TIMEOUT)
    }

    pub fn resume(thread: Handle) -> Result<(), String> {
        let previous = unsafe { ResumeThread(thread) };
        if previous == u32::MAX {
            return Err(last_error("Cannot resume spawned target"));
        }
        Ok(())
    }

    pub fn architecture(process: Handle) -> String {
        type IsWow64Process2Fn = unsafe extern "system" fn(Handle, *mut u16, *mut u16) -> i32;
        const IMAGE_FILE_MACHINE_UNKNOWN: u16 = 0;
        const IMAGE_FILE_MACHINE_I386: u16 = 0x014c;
        const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
        const IMAGE_FILE_MACHINE_ARM64: u16 = 0xaa64;
        const IMAGE_FILE_MACHINE_ARM64EC: u16 = 0xa641;
        const IMAGE_FILE_MACHINE_ARM64X: u16 = 0xa64e;

        let kernel_name: Vec<u16> = "kernel32.dll".encode_utf16().chain(std::iter::once(0)).collect();
        let api_name = b"IsWow64Process2\0";
        let module = unsafe { GetModuleHandleW(kernel_name.as_ptr()) };
        let address = if module == 0 { ptr::null_mut() } else { unsafe { GetProcAddress(module, api_name.as_ptr()) } };
        if !address.is_null() {
            let query: IsWow64Process2Fn = unsafe { std::mem::transmute(address) };
            let mut process_machine = IMAGE_FILE_MACHINE_UNKNOWN;
            let mut native_machine = IMAGE_FILE_MACHINE_UNKNOWN;
            if unsafe { query(process, &mut process_machine, &mut native_machine) } != 0 {
                let machine = if process_machine == IMAGE_FILE_MACHINE_UNKNOWN { native_machine } else { process_machine };
                return match machine {
                    IMAGE_FILE_MACHINE_I386 => "ia32",
                    IMAGE_FILE_MACHINE_AMD64 => "x64",
                    IMAGE_FILE_MACHINE_ARM64 | IMAGE_FILE_MACHINE_ARM64EC | IMAGE_FILE_MACHINE_ARM64X => "arm64",
                    _ => "unknown",
                }.into();
            }
        }
        let mut wow64 = 0;
        if process != 0 && unsafe { IsWow64Process(process, &mut wow64) } != 0 && wow64 != 0 {
            return "ia32".into();
        }
        if cfg!(target_arch = "aarch64") { "arm64".into() }
        else if cfg!(target_arch = "x86") { "ia32".into() }
        else { "x64".into() }
    }

    pub fn read_memory(process: Handle, address: u64, length: usize) -> Result<Vec<u8>, String> {
        if length == 0 {
            return Ok(Vec::new());
        }
        let mut bytes = vec![0u8; length];
        let mut read = 0usize;
        let ok = unsafe { ReadProcessMemory(process, address as usize as *const c_void, bytes.as_mut_ptr().cast(), length, &mut read) };
        if ok == 0 {
            return Err(last_error("Cannot read target memory"));
        }
        bytes.truncate(read);
        Ok(bytes)
    }

    pub fn write_memory(process: Handle, address: u64, bytes: &[u8]) -> Result<(), String> {
        let mut written = 0usize;
        let ok = unsafe { WriteProcessMemory(process, address as usize as *mut c_void, bytes.as_ptr().cast(), bytes.len(), &mut written) };
        if ok == 0 || written != bytes.len() {
            return Err(last_error("Cannot write target memory"));
        }
        Ok(())
    }

    pub fn find_export(process: Handle, modules: &[ModuleRecord], base: u64, wanted: &str) -> Result<Option<u64>, String> {
        find_export_inner(process, modules, base, wanted, 0, &mut Vec::new())
    }

    fn find_export_inner(
        process: Handle,
        modules: &[ModuleRecord],
        base: u64,
        wanted: &str,
        depth: usize,
        visited: &mut Vec<(u64, String)>,
    ) -> Result<Option<u64>, String> {
        if depth >= 16 || visited.iter().any(|(seen_base, seen_name)| *seen_base == base && seen_name == wanted) {
            return Ok(None);
        }
        visited.push((base, wanted.to_owned()));
        let dos = read_memory(process, base, 64)?;
        if dos.len() < 64 || dos.get(0..2) != Some(b"MZ") {
            return Ok(None);
        }
        let pe_offset = u32::from_le_bytes(dos[0x3c..0x40].try_into().unwrap()) as u64;
        if pe_offset > 16 * 1024 * 1024 {
            return Ok(None);
        }
        let header = read_memory(process, base.saturating_add(pe_offset), 24)?;
        if header.len() < 24 || header.get(0..4) != Some(b"PE\0\0") {
            return Ok(None);
        }
        let optional_size = u16::from_le_bytes(header[20..22].try_into().unwrap()) as usize;
        let optional = read_memory(process, base.saturating_add(pe_offset).saturating_add(24), optional_size)?;
        let magic = optional.get(0..2).map(|bytes| u16::from_le_bytes(bytes.try_into().unwrap())).unwrap_or(0);
        let directory = match magic { 0x10b => 96usize, 0x20b => 112usize, _ => return Ok(None) };
        let export_rva = optional.get(directory..directory + 4).map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap())).unwrap_or(0);
        let export_size = optional.get(directory + 4..directory + 8).map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap())).unwrap_or(0);
        if export_rva == 0 || export_size == 0 {
            return Ok(None);
        }
        let export_end = (export_rva as u64).saturating_add(export_size as u64);
        let export = read_memory(process, base.saturating_add(export_rva as u64), 40)?;
        if export.len() < 40 { return Ok(None); }
        let functions = u32::from_le_bytes(export[28..32].try_into().unwrap()) as usize;
        let names = u32::from_le_bytes(export[32..36].try_into().unwrap()) as usize;
        let ordinals = u32::from_le_bytes(export[36..40].try_into().unwrap()) as usize;
        let function_count = u32::from_le_bytes(export[20..24].try_into().unwrap()) as usize;
        let name_count = u32::from_le_bytes(export[24..28].try_into().unwrap()) as usize;
        if function_count > 1_000_000 || name_count > function_count || functions == 0 || names == 0 || ordinals == 0 {
            return Ok(None);
        }
        let ordinal_base = u32::from_le_bytes(export[16..20].try_into().unwrap());
        let ordinal = wanted.strip_prefix('#').and_then(|value| value.parse::<u32>().ok())
            .filter(|value| *value >= ordinal_base)
            .map(|value| (value - ordinal_base) as usize);
        let function_index = if let Some(ordinal) = ordinal {
            if ordinal >= function_count { return Ok(None); }
            Some(ordinal)
        } else {
            let name_rvas = read_memory(process, base.saturating_add(names as u64), name_count.saturating_mul(4))?;
            let ordinal_indexes = read_memory(process, base.saturating_add(ordinals as u64), name_count.saturating_mul(2))?;
            let mut found = None;
            for index in 0..name_count {
                let Some(rva_bytes) = name_rvas.get(index * 4..index * 4 + 4) else { break };
                let name_rva = u32::from_le_bytes(rva_bytes.try_into().unwrap());
                let Some(name_bytes) = read_c_string(process, base.saturating_add(name_rva as u64), 4096)? else { continue };
                if name_bytes == wanted.as_bytes() {
                    let Some(ordinal_bytes) = ordinal_indexes.get(index * 2..index * 2 + 2) else { return Ok(None) };
                    let ordinal = u16::from_le_bytes(ordinal_bytes.try_into().unwrap()) as usize;
                    if ordinal >= function_count { return Ok(None); }
                    found = Some(ordinal);
                    break;
                }
            }
            found
        };
        let Some(function_index) = function_index else { return Ok(None) };
        let function_rva_bytes = read_memory(process, base.saturating_add(functions as u64).saturating_add((function_index * 4) as u64), 4)?;
        if function_rva_bytes.len() != 4 { return Ok(None); }
        let function_rva = u32::from_le_bytes(function_rva_bytes.try_into().unwrap());
        if function_rva == 0 { return Ok(None); }
        if (function_rva as u64) >= export_rva as u64 && (function_rva as u64) < export_end {
            let Some(forwarder) = read_c_string(process, base.saturating_add(function_rva as u64), 4096)? else { return Ok(None) };
            let Ok(forwarder) = std::str::from_utf8(&forwarder) else { return Ok(None) };
            let Some((module_name, symbol_name)) = forwarder.rsplit_once('.') else { return Ok(None) };
            let module_name = if module_name.rsplit_once('.').is_none() { format!("{module_name}.dll") } else { module_name.to_owned() };
            let Some(module) = modules.iter().find(|module| module.name.eq_ignore_ascii_case(&module_name) || module.path.eq_ignore_ascii_case(&module_name)) else { return Ok(None) };
            return find_export_inner(process, modules, module.base, symbol_name, depth + 1, visited);
        }
        Ok(Some(base.saturating_add(function_rva as u64)))
    }

    fn read_c_string(process: Handle, address: u64, maximum: usize) -> Result<Option<Vec<u8>>, String> {
        let mut output = Vec::new();
        while output.len() < maximum {
            let request = (maximum - output.len()).min(128);
            let part = read_memory(process, address.saturating_add(output.len() as u64), request)?;
            if part.is_empty() { return Ok(None); }
            if let Some(end) = part.iter().position(|byte| *byte == 0) {
                output.extend_from_slice(&part[..end]);
                return Ok(Some(output));
            }
            output.extend_from_slice(&part);
        }
        Ok(None)
    }

    pub fn new_id() -> String {
        let mut guid: Guid = unsafe { std::mem::zeroed() };
        if unsafe { CoCreateGuid(&mut guid) } != 0 {
            static SEQUENCE: AtomicU64 = AtomicU64::new(1);
            let clock = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default().as_nanos();
            let first = (clock as u64) ^ SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let second = ((clock >> 64) as u64) ^ (std::process::id() as u64).rotate_left(19);
            return format!("{:08x}-{:04x}-4{:03x}-a{:03x}-{:012x}",
                first as u32,
                (first >> 32) as u16,
                ((first >> 48) as u16) & 0x0fff,
                (second as u16) & 0x0fff,
                second >> 16);
        }
        format!("{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            guid.data1, guid.data2, guid.data3,
            guid.data4[0], guid.data4[1], guid.data4[2], guid.data4[3], guid.data4[4], guid.data4[5], guid.data4[6], guid.data4[7])
    }
}

#[cfg(not(windows))]
mod platform {
    use super::{ModuleRecord, ProcessRecord, Target};
    use std::io::Read;
    use std::os::unix::fs::FileExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// One mapped range of the target's address space.
    struct MapEntry {
        start: u64,
        end: u64,
        offset: u64,
        path: String,
    }

    /// The loaded segments of an ELF object: virtual address, file offset, size.
    struct LoadSegment {
        vaddr: u64,
        offset: u64,
        size: u64,
    }

    /// What an ELF object says about itself.
    struct ElfImage {
        machine: u16,
        loads: Vec<LoadSegment>,
        symbols: Vec<(String, u64)>,
    }

    pub fn close(_handle: isize) {}

    /// Every process the kernel lists, with the name it reports.
    pub fn processes() -> Result<Vec<ProcessRecord>, String> {
        let entries = std::fs::read_dir("/proc")
            .map_err(|error| format!("Cannot enumerate processes: {error}"))?;
        let mut rows = Vec::new();
        for entry in entries.flatten() {
            let listing = entry.file_name();
            let Some(listing) = listing.to_str() else { continue; };
            let Ok(pid) = listing.parse::<u32>() else { continue; };
            if pid == 0 { continue; }
            let label = std::fs::read_to_string(format!("/proc/{pid}/comm"))
                .map(|value| value.trim().to_owned())
                .unwrap_or_default();
            let label = if label.is_empty() { format!("pid {pid}") } else { label };
            rows.push(ProcessRecord { pid, name: label });
        }
        rows.sort_by_key(|row| row.pid);
        Ok(rows)
    }

    /// The files the target has mapped, grouped into one record per file.
    pub fn modules(pid: u32) -> Result<Vec<ModuleRecord>, String> {
        let entries = read_maps(pid)?;
        let mut grouped: std::collections::BTreeMap<String, (u64, u64)> = std::collections::BTreeMap::new();
        for entry in entries {
            if !entry.path.starts_with('/') { continue; }
            let span = grouped.entry(entry.path).or_insert((entry.start, entry.end));
            span.0 = span.0.min(entry.start);
            span.1 = span.1.max(entry.end);
        }
        let mut rows: Vec<ModuleRecord> = grouped.into_iter().map(|(path, (start, end))| ModuleRecord {
            name: path.rsplit('/').next().unwrap_or(path.as_str()).to_owned(),
            path,
            base: start,
            size: (end - start).min(u32::MAX as u64) as u32,
        }).collect();
        rows.sort_by_key(|row| row.base);
        Ok(rows)
    }

    /// The runtime address of an exported symbol in one mapped file.
    ///
    /// The symbol is read from the file's own symbol tables and its file
    /// offset is placed in the target's address space through the target's own
    /// memory map, so a relocated object is addressed where it really is.
    pub fn find_export(process: isize, modules: &[ModuleRecord], base: u64, symbol: &str) -> Result<Option<u64>, String> {
        let Some(module) = modules.iter().find(|module| module.base == base) else { return Ok(None); };
        let Ok(image) = read_elf(&module.path) else { return Ok(None); };
        // A module built for another machine cannot be resolved in this
        // target: its symbol addresses belong to a different address space.
        if let Some(machine) = elf_machine(&format!("/proc/{process}/exe")) {
            if machine != image.machine { return Ok(None); }
        }
        let Some((_, value)) = image.symbols.iter().find(|(name, _)| name == symbol) else { return Ok(None); };
        let Some(segment) = image.loads.iter()
            .find(|segment| *value >= segment.vaddr && *value < segment.vaddr + segment.size)
        else { return Ok(None); };
        let file_offset = *value - segment.vaddr + segment.offset;
        let entries = read_maps(process as u32)?;
        let mut chosen: Option<&MapEntry> = None;
        for entry in entries.iter().filter(|entry| entry.path == module.path) {
            if entry.offset > segment.offset { continue; }
            let better = chosen.map(|current| entry.offset > current.offset).unwrap_or(true);
            if better { chosen = Some(entry); }
        }
        let Some(entry) = chosen else { return Ok(None); };
        Ok(Some(entry.start + (file_offset - entry.offset)))
    }

    pub fn read_memory(process: isize, address: u64, length: usize) -> Result<Vec<u8>, String> {
        let file = std::fs::File::open(format!("/proc/{process}/mem"))
            .map_err(|error| format!("Cannot open the target memory: {error}"))?;
        let mut bytes = vec![0u8; length];
        let read = file.read_at(&mut bytes, address)
            .map_err(|error| format!("Cannot read the target memory: {error}"))?;
        if read != length {
            return Err(format!("The target memory read returned {read} of {length} requested bytes."));
        }
        Ok(bytes)
    }

    pub fn write_memory(process: isize, address: u64, bytes: &[u8]) -> Result<(), String> {
        let file = std::fs::OpenOptions::new().write(true).open(format!("/proc/{process}/mem"))
            .map_err(|error| format!("Cannot open the target memory: {error}"))?;
        let written = file.write_at(bytes, address)
            .map_err(|error| format!("Cannot write the target memory: {error}"))?;
        if written != bytes.len() {
            return Err("The target memory write was shorter than the requested byte count.".into());
        }
        Ok(())
    }

    /// Open an observation handle on a running target.
    ///
    /// The handle reads the target's memory map, its files and its memory. It
    /// does not trace the target: the session's trap layer owns that, so a
    /// process has exactly one tracer.
    pub fn attach(pid: u32) -> Result<Target, String> {
        if pid == 0 { return Err("attach requires a positive process ID".into()); }
        let name = processes()?
            .into_iter()
            .find(|row| row.pid == pid)
            .map(|row| row.name)
            .unwrap_or_else(|| format!("pid {pid}"));
        Ok(Target { pid, name, process: pid as isize, thread: 0, spawned_suspended: false, detached: false })
    }

    pub fn is_alive(process: isize) -> bool {
        process > 0 && std::path::Path::new(&format!("/proc/{process}")).exists()
    }

    /// Resumption of a paused target belongs to the session's trap layer.
    pub fn resume(_thread: isize) -> Result<(), String> {
        Err("Paused target resumption belongs to the session trap layer on this platform.".into())
    }

    /// The machine the target runs on.
    ///
    /// The target's own object names the machine it was built for, so the
    /// engine reads that name from the same ELF header every module is read
    /// from. A target whose object cannot be read falls back to the machine
    /// this build runs on.
    pub fn architecture(process: isize) -> String {
        if let Some(machine) = elf_machine(&format!("/proc/{process}/exe")) {
            return machine_name(machine);
        }
        match std::env::consts::ARCH {
            "x86_64" => "x64".to_owned(),
            "aarch64" => "arm64".to_owned(),
            "x86" => "ia32".to_owned(),
            other => other.to_owned(),
        }
    }

    /// The machine an ELF object is built for.
    ///
    /// The ELF header names the machine in the same place for every class and
    /// every endianness, so one reader serves the target's own object and
    /// every module mapped into it.
    fn elf_machine(path: &str) -> Option<u16> {
        let mut header = [0u8; 20];
        let mut file = std::fs::File::open(path).ok()?;
        file.read_exact(&mut header).ok()?;
        elf_machine_bytes(&header)
    }

    /// The machine an ELF object is built for, read from its header.
    fn elf_machine_bytes(bytes: &[u8]) -> Option<u16> {
        if bytes.len() < 20 || &bytes[0..4] != b"\x7fELF" { return None; }
        match bytes[5] {
            1 => Some(u16::from_le_bytes([bytes[18], bytes[19]])),
            2 => Some(u16::from_be_bytes([bytes[18], bytes[19]])),
            _ => None,
        }
    }

    pub fn new_id() -> String {
        static SEQUENCE: AtomicU64 = AtomicU64::new(1);
        let n = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default().as_nanos();
        format!("{:08x}-{:04x}-4{:03x}-8{:03x}-{:012x}",
            t as u32, (t >> 32) as u16, ((t >> 48) as u16) & 0x0fff,
            (n as u16) & 0x0fff, ((t >> 64) as u64 ^ n) & 0xffffffffffff)
    }

    fn machine_name(machine: u16) -> String {
        match machine {
            3 => "ia32".to_owned(),
            62 => "x64".to_owned(),
            183 => "arm64".to_owned(),
            other => format!("elf-{other}"),
        }
    }

    /// The target's own memory map.
    fn read_maps(pid: u32) -> Result<Vec<MapEntry>, String> {
        let text = std::fs::read_to_string(format!("/proc/{pid}/maps"))
            .map_err(|error| format!("Cannot read the target memory map: {error}"))?;
        let mut entries = Vec::new();
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            let Some(range) = parts.next() else { continue; };
            if parts.next().is_none() { continue; }
            let Some(offset) = parts.next() else { continue; };
            if parts.next().is_none() { continue; }
            if parts.next().is_none() { continue; }
            let path = parts.next().unwrap_or("");
            let Some((start, end)) = range.split_once('-') else { continue; };
            // The kernel writes every address in this file in base sixteen:
            // the range, and the offset of the mapping inside its file.
            let (Ok(start), Ok(end), Ok(offset)) = (
                u64::from_str_radix(start, 16),
                u64::from_str_radix(end, 16),
                u64::from_str_radix(offset, 16),
            ) else { continue; };
            entries.push(MapEntry {
                start,
                end,
                offset,
                path: path.trim_end_matches(" (deleted)").to_owned(),
            });
        }
        Ok(entries)
    }

    /// The symbol tables and loaded segments of an ELF file.
    fn read_elf(path: &str) -> Result<ElfImage, String> {
        let bytes = std::fs::read(path).map_err(|error| format!("Cannot read {path}: {error}"))?;
        if bytes.len() < 64 || bytes[0..4] != [0x7f, b'E', b'L', b'F'] {
            return Err(format!("{path} is not an ELF object."));
        }
        if bytes[4] != 2 { return Err(format!("{path} is not a 64-bit ELF object.")); }
        if bytes[5] != 1 { return Err(format!("{path} is not a little-endian ELF object.")); }
        let machine = u16::from_le_bytes([bytes[18], bytes[19]]);
        let program_offset = u64::from_le_bytes(bytes[32..40].try_into().unwrap()) as usize;
        let section_offset = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
        let program_size = u16::from_le_bytes([bytes[54], bytes[55]]) as usize;
        let program_count = u16::from_le_bytes([bytes[56], bytes[57]]) as usize;
        let section_size = u16::from_le_bytes([bytes[58], bytes[59]]) as usize;
        let section_count = u16::from_le_bytes([bytes[60], bytes[61]]) as usize;
        let mut loads = Vec::new();
        for index in 0..program_count {
            let base = program_offset + index * program_size;
            if base + 56 > bytes.len() { break; }
            if u32::from_le_bytes(bytes[base..base + 4].try_into().unwrap()) != 1 { continue; }
            loads.push(LoadSegment {
                offset: u64::from_le_bytes(bytes[base + 8..base + 16].try_into().unwrap()),
                vaddr: u64::from_le_bytes(bytes[base + 16..base + 24].try_into().unwrap()),
                size: u64::from_le_bytes(bytes[base + 32..base + 40].try_into().unwrap()),
            });
        }
        let mut symbols = Vec::new();
        for index in 0..section_count {
            let base = section_offset + index * section_size;
            if base + 64 > bytes.len() { break; }
            let kind = u32::from_le_bytes(bytes[base + 4..base + 8].try_into().unwrap());
            if kind != 2 && kind != 11 { continue; }
            let table_offset = u64::from_le_bytes(bytes[base + 24..base + 32].try_into().unwrap()) as usize;
            let table_size = u64::from_le_bytes(bytes[base + 32..base + 40].try_into().unwrap()) as usize;
            let link = u32::from_le_bytes(bytes[base + 40..base + 44].try_into().unwrap()) as usize;
            let entry_size = u64::from_le_bytes(bytes[base + 56..base + 64].try_into().unwrap()) as usize;
            if entry_size < 24 || table_offset >= bytes.len() { continue; }
            let string_base = section_offset + link * section_size;
            if string_base + 64 > bytes.len() { continue; }
            let string_offset = u64::from_le_bytes(bytes[string_base + 24..string_base + 32].try_into().unwrap()) as usize;
            let string_size = u64::from_le_bytes(bytes[string_base + 32..string_base + 40].try_into().unwrap()) as usize;
            let table = &bytes[table_offset..bytes.len().min(table_offset + table_size)];
            let strings = &bytes[string_offset.min(bytes.len())..bytes.len().min(string_offset + string_size)];
            for entry in table.chunks_exact(entry_size) {
                let name_offset = u32::from_le_bytes(entry[0..4].try_into().unwrap()) as usize;
                let section = u16::from_le_bytes(entry[6..8].try_into().unwrap());
                let value = u64::from_le_bytes(entry[8..16].try_into().unwrap());
                if section == 0 || value == 0 { continue; }
                let Some(text) = strings.get(name_offset..) else { continue; };
                let Some(end) = text.iter().position(|byte| *byte == 0) else { continue; };
                let name = String::from_utf8_lossy(&text[..end]).into_owned();
                if name.is_empty() { continue; }
                symbols.push((name, value));
            }
        }
        Ok(ElfImage { machine, loads, symbols })
    }
}
