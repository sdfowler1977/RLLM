//! Native Windows process debugging through the operating-system debug API.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::windows::io::FromRawHandle;
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

type Handle = *mut c_void;
type Dword = u32;
const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
const INFINITE: Dword = 0xffff_ffff;
const DEBUG_ONLY_THIS_PROCESS: Dword = 0x0000_0002;
const STARTF_USESTDHANDLES: Dword = 0x0000_0100;
const CREATE_NO_WINDOW: Dword = 0x0800_0000;
const EXTENDED_STARTUPINFO_PRESENT: Dword = 0x0008_0000;
const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x0002_0002;
const GENERIC_READ: Dword = 0x8000_0000;
const GENERIC_WRITE: Dword = 0x4000_0000;
const FILE_SHARE_READ: Dword = 1;
const FILE_SHARE_WRITE: Dword = 2;
const OPEN_EXISTING: Dword = 3;
const HANDLE_FLAG_INHERIT: Dword = 1;
const DBG_CONTINUE: Dword = 0x0001_0002;
const DBG_EXCEPTION_NOT_HANDLED: Dword = 0x8001_0001;
const WAIT_OBJECT_0: Dword = 0;
const EXCEPTION_DEBUG_EVENT: Dword = 1;
const CREATE_THREAD_DEBUG_EVENT: Dword = 2;
const CREATE_PROCESS_DEBUG_EVENT: Dword = 3;
const EXIT_THREAD_DEBUG_EVENT: Dword = 4;
const EXIT_PROCESS_DEBUG_EVENT: Dword = 5;
const LOAD_DLL_DEBUG_EVENT: Dword = 6;
const UNLOAD_DLL_DEBUG_EVENT: Dword = 7;
const OUTPUT_DEBUG_STRING_EVENT: Dword = 8;
const RIP_EVENT: Dword = 9;
const EXCEPTION_BREAKPOINT: Dword = 0x8000_0003;
const EXCEPTION_SINGLE_STEP: Dword = 0x8000_0004;
const STATUS_WX86_SINGLE_STEP: Dword = 0x4000_001e;
const STATUS_WX86_BREAKPOINT: Dword = 0x4000_001f;
const EXCEPTION_ILLEGAL_INSTRUCTION: Dword = 0xc000_001d;
const PROCESS_QUERY_INFORMATION: Dword = 0x0400;
const PROCESS_TERMINATE: Dword = 0x0001;
const PROCESS_VM_OPERATION: Dword = 0x0008;
const PROCESS_VM_READ: Dword = 0x0010;
const PROCESS_VM_WRITE: Dword = 0x0020;
const PROCESS_SUSPEND_RESUME: Dword = 0x0800;
const PROCESS_ALL_ACCESS: Dword = 0x001f_ffff;
const SYNCHRONIZE: Dword = 0x0010_0000;
const THREAD_GET_CONTEXT: Dword = 0x0008;
const THREAD_SET_CONTEXT: Dword = 0x0010;
const THREAD_SUSPEND_RESUME: Dword = 0x0002;
const THREAD_QUERY_INFORMATION: Dword = 0x0040;
const PAGE_EXECUTE_READWRITE: Dword = 0x40;
const PAGE_EXECUTE_READ: Dword = 0x20;
const PAGE_EXECUTE: Dword = 0x10;
const PAGE_EXECUTE_WRITECOPY: Dword = 0x80;
const PAGE_GUARD: Dword = 0x100;
const PAGE_NOACCESS: Dword = 0x01;
const MEM_COMMIT: Dword = 0x1000;
const CONTEXT_AMD64: Dword = 0x0010_0000;
const CONTEXT_CONTROL: Dword = CONTEXT_AMD64 | 0x0000_0001;
const CONTEXT_INTEGER: Dword = CONTEXT_AMD64 | 0x0000_0002;
const CONTEXT_DEBUG_REGISTERS: Dword = CONTEXT_AMD64 | 0x0000_0010;
const WOW64_CONTEXT_CONTROL: Dword = 0x0001_0001;
const WOW64_CONTEXT_INTEGER: Dword = 0x0001_0002;
const WOW64_CONTEXT_DEBUG_REGISTERS: Dword = 0x0001_0010;
const ARM64_CONTEXT: Dword = 0x0040_0000;
const IMAGE_FILE_MACHINE_I386_DWORD: Dword = IMAGE_FILE_MACHINE_I386 as Dword;
const IMAGE_FILE_MACHINE_AMD64_DWORD: Dword = IMAGE_FILE_MACHINE_AMD64 as Dword;
const IMAGE_FILE_MACHINE_ARM64_DWORD: Dword = IMAGE_FILE_MACHINE_ARM64 as Dword;
const PROCESS_MACHINE_TYPE_INFO: Dword = 9;
const ADDR_MODE_FLAT: u32 = 3;
const INLINE_FRAME_CONTEXT_IGNORE: u32 = 0xffff_ffff;
const SYMOPT_UNDNAME: Dword = 0x0000_0002;
const SYMOPT_DEFERRED_LOADS: Dword = 0x0000_0004;
const SYMOPT_AUTO_PUBLICS: Dword = 0x0000_0100;
const TARGET_ATTRIBUTE_PACMASK: Dword = 1;
const TARGET_ATTRIBUTE_PACMASK_LIVETARGET: u64 = u64::MAX;
const IMAGE_FILE_MACHINE_I386: u16 = 0x014c;
const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const IMAGE_FILE_MACHINE_ARM64: u16 = 0xaa64;
const IMAGE_FILE_MACHINE_ARM64EC: u16 = 0xa641;

#[repr(C)]
struct SecurityAttributes {
    length: Dword,
    descriptor: *mut c_void,
    inherit: i32,
}

#[repr(C)]
struct MemoryBasicInformation {
    base_address: *mut c_void,
    allocation_base: *mut c_void,
    allocation_protect: Dword,
    partition_id: u16,
    region_size: usize,
    state: Dword,
    protect: Dword,
    kind: Dword,
}

#[repr(C)]
struct StartupInfoW {
    cb: Dword,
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
    reserved2_length: u16,
    reserved2: *mut u8,
    stdin: Handle,
    stdout: Handle,
    stderr: Handle,
}

#[repr(C)]
struct StartupInfoExW {
    startup: StartupInfoW,
    attribute_list: *mut c_void,
}

#[repr(C)]
struct ProcessInformation {
    process: Handle,
    thread: Handle,
    process_id: Dword,
    thread_id: Dword,
}

#[derive(Clone, Copy)]
#[repr(C)]
struct ExceptionRecord {
    code: Dword,
    flags: Dword,
    record: *mut ExceptionRecord,
    address: *mut c_void,
    parameter_count: Dword,
    information: [usize; 15],
}

#[derive(Clone, Copy)]
#[repr(C)]
struct ExceptionDebugInfo {
    record: ExceptionRecord,
    first_chance: Dword,
}

#[derive(Clone, Copy)]
#[repr(C)]
struct CreateThreadDebugInfo {
    thread: Handle,
    thread_local_base: *mut c_void,
    start_address: *mut c_void,
}

#[derive(Clone, Copy)]
#[repr(C)]
struct CreateProcessDebugInfo {
    file: Handle,
    process: Handle,
    thread: Handle,
    image_base: *mut c_void,
    debug_info_offset: Dword,
    debug_info_size: Dword,
    thread_local_base: *mut c_void,
    start_address: *mut c_void,
    image_name: *mut c_void,
    unicode: u16,
}

#[derive(Clone, Copy)]
#[repr(C)]
struct ExitDebugInfo {
    exit_code: Dword,
}

#[derive(Clone, Copy)]
#[repr(C)]
struct LoadDllDebugInfo {
    file: Handle,
    base: *mut c_void,
    debug_info_offset: Dword,
    debug_info_size: Dword,
    image_name: *mut c_void,
    unicode: u16,
}

#[derive(Clone, Copy)]
#[repr(C)]
struct UnloadDllDebugInfo {
    base: *mut c_void,
}

#[derive(Clone, Copy)]
#[repr(C)]
struct OutputDebugStringInfo {
    data: *mut u8,
    unicode: u16,
    length: u16,
}

#[derive(Clone, Copy)]
#[repr(C)]
struct RipInfo {
    error: Dword,
    kind: Dword,
}

#[derive(Clone, Copy)]
#[repr(C)]
union DebugEventInfo {
    exception: ExceptionDebugInfo,
    create_thread: CreateThreadDebugInfo,
    create_process: CreateProcessDebugInfo,
    exit: ExitDebugInfo,
    load_dll: LoadDllDebugInfo,
    unload_dll: UnloadDllDebugInfo,
    debug_string: OutputDebugStringInfo,
    rip: RipInfo,
    padding: [usize; 24],
}

#[repr(C)]
struct DebugEvent {
    code: Dword,
    process_id: Dword,
    thread_id: Dword,
    info: DebugEventInfo,
}

#[link(name = "kernel32")]
extern "system" {
    fn CloseHandle(handle: Handle) -> i32;
    fn CreatePipe(read: *mut Handle, write: *mut Handle, attributes: *mut SecurityAttributes, size: Dword) -> i32;
    fn SetHandleInformation(handle: Handle, mask: Dword, flags: Dword) -> i32;
    fn CreateFileW(path: *const u16, access: Dword, share: Dword, attributes: *mut SecurityAttributes, disposition: Dword, flags: Dword, template: Handle) -> Handle;
    fn CreateProcessW(application: *const u16, command_line: *mut u16, process_attributes: *mut SecurityAttributes, thread_attributes: *mut SecurityAttributes, inherit_handles: i32, flags: Dword, environment: *mut c_void, current_directory: *const u16, startup: *mut c_void, information: *mut ProcessInformation) -> i32;
    fn InitializeProcThreadAttributeList(list: *mut c_void, count: Dword, flags: Dword, size: *mut usize) -> i32;
    fn UpdateProcThreadAttribute(list: *mut c_void, flags: Dword, attribute: usize, value: *mut c_void, size: usize, previous: *mut c_void, returned_size: *mut usize) -> i32;
    fn DeleteProcThreadAttributeList(list: *mut c_void);
    fn WaitForDebugEvent(event: *mut DebugEvent, milliseconds: Dword) -> i32;
    fn ContinueDebugEvent(process_id: Dword, thread_id: Dword, status: Dword) -> i32;
    fn DebugActiveProcess(process_id: Dword) -> i32;
    fn DebugActiveProcessStop(process_id: Dword) -> i32;
    fn DebugSetProcessKillOnExit(kill_on_exit: i32) -> i32;
    fn DebugBreakProcess(process: Handle) -> i32;
    fn TerminateProcess(process: Handle, exit_code: Dword) -> i32;
    fn WaitForSingleObject(handle: Handle, milliseconds: Dword) -> Dword;
    fn OpenProcess(access: Dword, inherit: i32, process_id: Dword) -> Handle;
    fn GetThreadContext(thread: Handle, context: *mut c_void) -> i32;
    fn SetThreadContext(thread: Handle, context: *const c_void) -> i32;
    fn Wow64GetThreadContext(thread: Handle, context: *mut Context32) -> i32;
    fn Wow64SetThreadContext(thread: Handle, context: *const Context32) -> i32;
    fn IsWow64Process(process: Handle, wow64: *mut i32) -> i32;
    fn IsWow64Process2(process: Handle, process_machine: *mut u16, native_machine: *mut u16) -> i32;
    fn GetProcessInformation(process: Handle, information_class: Dword, information: *mut c_void, size: Dword) -> i32;
    fn ReadProcessMemory(process: Handle, address: *const c_void, buffer: *mut c_void, size: usize, read: *mut usize) -> i32;
    fn WriteProcessMemory(process: Handle, address: *mut c_void, buffer: *const c_void, size: usize, written: *mut usize) -> i32;
    fn VirtualProtectEx(process: Handle, address: *mut c_void, size: usize, protection: Dword, old: *mut Dword) -> i32;
    fn FlushInstructionCache(process: Handle, address: *const c_void, size: usize) -> i32;
    fn CreateFileMappingW(file: Handle, attributes: *mut SecurityAttributes, protection: Dword, maximum_high: Dword, maximum_low: Dword, name: *const u16) -> Handle;
    fn GetLastError() -> Dword;
    fn SetLastError(error: Dword);
    fn GetFileType(file: Handle) -> Dword;
    fn ReadFile(file: Handle, buffer: *mut c_void, size: Dword, read: *mut Dword, overlapped: *mut c_void) -> i32;
    fn QueryFullProcessImageNameW(process: Handle, flags: Dword, path: *mut u16, size: *mut Dword) -> i32;
    fn VirtualQueryEx(process: Handle, address: *const c_void, information: *mut MemoryBasicInformation, length: usize) -> usize;
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DbgAddress64 {
    offset: u64,
    segment: u16,
    mode: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DbgKdHelp64 {
    thread: u64,
    thread_callback_stack: Dword,
    thread_callback_backing_store: Dword,
    next_callback: Dword,
    frame_pointer: Dword,
    kernel_call_user_mode: u64,
    kernel_user_callback_dispatcher: u64,
    system_range_start: u64,
    user_exception_dispatcher: u64,
    stack_base: u64,
    stack_limit: u64,
    build_version: Dword,
    retpoline_table_size: Dword,
    retpoline_table: u64,
    retpoline_offset: Dword,
    retpoline_size: Dword,
    reserved: [u64; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DbgStackFrameEx {
    pc: DbgAddress64,
    return_address: DbgAddress64,
    frame: DbgAddress64,
    stack: DbgAddress64,
    backing_store: DbgAddress64,
    function_table_entry: *mut c_void,
    parameters: [u64; 4],
    far: i32,
    virtual_frame: i32,
    reserved: [u64; 3],
    kd_help: DbgKdHelp64,
    stack_frame_size: Dword,
    inline_frame_context: Dword,
}

type ReadProcessMemoryRoutine64 = unsafe extern "system" fn(Handle, u64, *mut c_void, Dword, *mut Dword) -> i32;
type FunctionTableAccessRoutine64 = unsafe extern "system" fn(Handle, u64) -> *mut c_void;
type GetModuleBaseRoutine64 = unsafe extern "system" fn(Handle, u64) -> u64;
type TranslateAddressRoutine64 = unsafe extern "system" fn(Handle, Handle, *mut DbgAddress64) -> u64;
type GetTargetAttributeValueRoutine64 = unsafe extern "system" fn(Handle, Dword, u64, *mut u64) -> i32;

#[link(name = "dbghelp")]
extern "system" {
    fn SymInitializeW(process: Handle, search_path: *const u16, invade_process: i32) -> i32;
    fn SymCleanup(process: Handle) -> i32;
    fn SymSetOptions(options: Dword) -> Dword;
    fn SymFunctionTableAccess64(process: Handle, address: u64) -> *mut c_void;
    fn SymGetModuleBase64(process: Handle, address: u64) -> u64;
    fn StackWalk2(
        machine_type: Dword,
        process: Handle,
        thread: Handle,
        frame: *mut DbgStackFrameEx,
        context: *mut c_void,
        read_memory: Option<ReadProcessMemoryRoutine64>,
        function_table: Option<FunctionTableAccessRoutine64>,
        get_module_base: Option<GetModuleBaseRoutine64>,
        translate_address: Option<TranslateAddressRoutine64>,
        get_target_attribute_value: Option<GetTargetAttributeValueRoutine64>,
        flags: Dword,
    ) -> i32;
}

static DBGHELP_LOCK: Mutex<()> = Mutex::new(());

unsafe extern "system" fn target_attribute_value(_process: Handle, attribute: Dword, _data: u64, value: *mut u64) -> i32 {
    if attribute != TARGET_ATTRIBUTE_PACMASK || value.is_null() { return 0; }
    unsafe { *value = TARGET_ATTRIBUTE_PACMASK_LIVETARGET; }
    1
}

struct DbgHelpSession(Handle);

impl Drop for DbgHelpSession {
    fn drop(&mut self) { unsafe { SymCleanup(self.0); } }
}

#[repr(C, align(16))]
#[derive(Clone)]
struct Context64 {
    bytes: [u8; 1232],
}

#[repr(C, align(16))]
#[derive(Clone)]
struct Context32 {
    bytes: [u8; 716],
}

#[repr(C, align(16))]
#[derive(Clone)]
struct ContextArm64 {
    bytes: [u8; 912],
}

#[repr(C)]
#[derive(Default)]
struct ProcessMachineInformation {
    process_machine: u16,
    reserved: u16,
    machine_attributes: Dword,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CpuArchitecture { X86, X64, Arm64, Arm64Ec }

#[derive(Clone, Debug)]
pub struct Point {
    pub number: u64,
    pub address: u64,
    pub enabled: bool,
    pub expression: String,
    pub kind: PointKind,
}

#[derive(Clone, Copy, Debug)]
pub enum PointKind {
    Software,
    Watch { size: u8, access: WatchAccess },
}

#[derive(Clone, Copy, Debug)]
pub enum WatchAccess {
    Read,
    Write,
    ReadWrite,
}

#[derive(Clone, Copy, Debug)]
pub enum ResumeKind {
    Continue,
    Step,
    Finish,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeRangeKind {
    Arm64,
    X64,
}

#[derive(Clone, Copy, Debug)]
pub struct CodeRange {
    pub start_rva: u64,
    pub length: u64,
    pub kind: CodeRangeKind,
}

#[derive(Clone, Debug, Default)]
pub struct View {
    pub inferior_state: String,
    pub process_id: Option<u32>,
    pub attached: bool,
    pub thread_ids: Vec<u32>,
    pub current_thread: Option<u32>,
    pub program_counter: Option<u64>,
    pub stop_reason: Option<String>,
    pub exit_code: Option<u32>,
    pub runtime_base: Option<u64>,
}

#[derive(Clone, Debug, Default)]
pub struct Outcome {
    pub stdout: String,
    pub stderr: String,
    pub pid: Option<u32>,
    pub exit_code: Option<u32>,
    pub stopped: bool,
    pub stop_reason: Option<String>,
    pub thread_id: Option<u32>,
    pub pc: Option<u64>,
    pub truncated: bool,
    pub path: Option<String>,
    pub stderr_observed_bytes: u64,
    pub stderr_invalid_utf8: bool,
    pub stderr_truncated: bool,
}

struct Control {
    process: Mutex<Option<usize>>,
    interrupt_requested: AtomicBool,
    termination_requested: AtomicBool,
}

pub struct Debugger {
    sender: Sender<Request>,
    control: Arc<Control>,
    view: Arc<Mutex<View>>,
}

#[derive(Clone)]
pub struct Interrupter {
    control: Arc<Control>,
    view: Arc<Mutex<View>>,
}

impl Interrupter {
    pub fn snapshot(&self) -> View { self.view.lock().unwrap_or_else(|poison| poison.into_inner()).clone() }

    pub fn interrupt(&self) -> Result<(), String> {
        let process = self.control.process.lock().unwrap_or_else(|poison| poison.into_inner());
        let Some(process) = *process else { return Err("There is no live inferior to interrupt.".into()); };
        if self.view.lock().unwrap_or_else(|poison| poison.into_inner()).inferior_state != "running" {
            return Err("The inferior is already stopped.".into());
        }
        self.control.interrupt_requested.store(true, Ordering::Release);
        let succeeded = unsafe { DebugBreakProcess(process as Handle) };
        if succeeded == 0 {
            self.control.interrupt_requested.store(false, Ordering::Release);
            return Err(last_error("interrupting the inferior"));
        }
        Ok(())
    }

    pub fn terminate(&self) -> Result<bool, String> {
        let process = self.control.process.lock().unwrap_or_else(|poison| poison.into_inner());
        let Some(process) = *process else { return Ok(false); };
        if self.control.termination_requested.load(Ordering::Acquire) { return Ok(true); }
        if unsafe { TerminateProcess(process as Handle, 0) } == 0 {
            let code = unsafe { GetLastError() };
            if code == 5 && unsafe { WaitForSingleObject(process as Handle, 0) } == WAIT_OBJECT_0 { return Ok(true); }
            return Err(format!("Error while terminating the inferior: {}", io::Error::from_raw_os_error(code as i32)));
        }
        self.control.termination_requested.store(true, Ordering::Release);
        Ok(true)
    }
}

enum RequestAction {
    Launch { path: String, args: Vec<String>, cwd: Option<PathBuf>, tty: Option<String>, preferred_base: u64, image_size: u64, points: Vec<Point>, code_ranges: Vec<CodeRange>, environment: BTreeMap<String,String> },
    Attach { process_id: u32, path: Option<String>, preferred_base: u64, image_size: u64, points: Vec<Point>, code_ranges: Vec<CodeRange> },
    Resume { kind: ResumeKind, temporary: Option<u64> },
    SetPoints(Vec<Point>),
    SetImage { preferred_base: u64, image_size: u64 },
    SetCodeRanges(Vec<CodeRange>),
    ReadMemory { address: u64, size: usize },
    WriteMemory { address: u64, bytes: Vec<u8> },
    Registers,
    RegisterValue(String),
    Stack { limit: usize },
    FinishAddress,
    SelectThread(u32),
    Detach,
    Terminate,
    Shutdown,
}

struct Request {
    action: RequestAction,
    reply: SyncSender<Result<Reply, String>>,
}

enum Reply {
    Outcome(Outcome),
    Bytes(Vec<u8>),
    Text(String),
    Number(u64),
    Address(Option<u64>),
    Unit,
}

impl Debugger {
    pub fn new() -> Self {
        let (sender, receiver) = mpsc::channel();
        let control = Arc::new(Control { process: Mutex::new(None), interrupt_requested: AtomicBool::new(false), termination_requested: AtomicBool::new(false) });
        let view = Arc::new(Mutex::new(View { inferior_state: "none".into(), ..View::default() }));
        let worker_control = control.clone();
        let worker_view = view.clone();
        thread::Builder::new().name("native-debug-event-owner".into()).spawn(move || worker(receiver, worker_control, worker_view)).expect("debug worker thread creation");
        Self { sender, control, view }
    }

    fn request(&self, action: RequestAction) -> Result<Reply, String> {
        let (reply, receiver) = mpsc::sync_channel(1);
        self.sender.send(Request { action, reply }).map_err(|_| "The native debugger worker is unavailable.".to_owned())?;
        receiver.recv().map_err(|_| "The native debugger worker ended without a response.".to_owned())?
    }

    pub fn launch(&self, path: String, args: Vec<String>, cwd: Option<PathBuf>, tty: Option<String>, preferred_base: u64, image_size: u64, points: Vec<Point>, code_ranges: Vec<CodeRange>) -> Result<Outcome, String> {
        match self.request(RequestAction::Launch { path, args, cwd, tty, preferred_base, image_size, points, code_ranges, environment: BTreeMap::new() })? {
            Reply::Outcome(value) => Ok(value),
            _ => Err("The native debugger returned an invalid launch response.".into()),
        }
    }

    pub fn launch_environment(&self, path:String, args:Vec<String>, cwd:Option<PathBuf>, preferred_base:u64, image_size:u64, points:Vec<Point>, code_ranges:Vec<CodeRange>, environment:BTreeMap<String,String>) -> Result<Outcome,String> {
        match self.request(RequestAction::Launch {path,args,cwd,tty:None,preferred_base,image_size,points,code_ranges,environment})? {
            Reply::Outcome(value)=>Ok(value),_=>Err("Invalid launch response".into())
        }
    }
    pub fn attach(&self, process_id: u32, path: Option<String>, preferred_base: u64, image_size: u64, points: Vec<Point>, code_ranges: Vec<CodeRange>) -> Result<Outcome, String> {
        match self.request(RequestAction::Attach { process_id, path, preferred_base, image_size, points, code_ranges })? {
            Reply::Outcome(value) => Ok(value),
            _ => Err("The native debugger returned an invalid attach response.".into()),
        }
    }

    pub fn resume(&self, kind: ResumeKind, temporary: Option<u64>) -> Result<Outcome, String> {
        match self.request(RequestAction::Resume { kind, temporary })? {
            Reply::Outcome(value) => Ok(value),
            _ => Err("The native debugger returned an invalid execution response.".into()),
        }
    }

    pub fn set_points(&self, points: Vec<Point>) -> Result<(), String> {
        match self.request(RequestAction::SetPoints(points))? { Reply::Unit => Ok(()), _ => Err("The native debugger returned an invalid breakpoint response.".into()) }
    }

    pub fn set_image(&self, preferred_base: u64, image_size: u64) -> Result<(), String> {
        match self.request(RequestAction::SetImage { preferred_base, image_size })? { Reply::Unit => Ok(()), _ => Err("The native debugger returned an invalid image response.".into()) }
    }

    pub fn set_code_ranges(&self, code_ranges: Vec<CodeRange>) -> Result<(), String> {
        match self.request(RequestAction::SetCodeRanges(code_ranges))? { Reply::Unit => Ok(()), _ => Err("The native debugger returned an invalid code-range response.".into()) }
    }

    pub fn read_memory(&self, address: u64, size: usize) -> Result<Vec<u8>, String> {
        match self.request(RequestAction::ReadMemory { address, size })? { Reply::Bytes(bytes) => Ok(bytes), _ => Err("The native debugger returned an invalid memory response.".into()) }
    }

    pub fn write_memory(&self, address: u64, bytes: Vec<u8>) -> Result<(), String> {
        match self.request(RequestAction::WriteMemory { address, bytes })? { Reply::Unit => Ok(()), _ => Err("The native debugger returned an invalid write response.".into()) }
    }

    pub fn registers(&self) -> Result<String, String> {
        match self.request(RequestAction::Registers)? { Reply::Text(text) => Ok(text), _ => Err("The native debugger returned an invalid register response.".into()) }
    }

    pub fn register_value(&self, name: &str) -> Result<u64, String> {
        match self.request(RequestAction::RegisterValue(name.to_ascii_lowercase()))? { Reply::Number(value) => Ok(value), _ => Err("The native debugger returned an invalid register value.".into()) }
    }

    pub fn stack(&self, limit: usize) -> Result<String, String> {
        match self.request(RequestAction::Stack { limit })? { Reply::Text(text) => Ok(text), _ => Err("The native debugger returned an invalid stack response.".into()) }
    }

    pub fn finish_address(&self) -> Result<Option<u64>, String> {
        match self.request(RequestAction::FinishAddress)? { Reply::Address(value) => Ok(value), _ => Err("The native debugger returned an invalid frame response.".into()) }
    }

    pub fn select_thread(&self, thread_id: u32) -> Result<(), String> {
        match self.request(RequestAction::SelectThread(thread_id))? { Reply::Unit => Ok(()), _ => Err("The native debugger returned an invalid thread response.".into()) }
    }

    pub fn detach(&self) -> Result<Outcome, String> {
        match self.request(RequestAction::Detach)? { Reply::Outcome(value) => Ok(value), _ => Err("The native debugger returned an invalid detach response.".into()) }
    }

    pub fn terminate(&self) -> Result<Outcome, String> {
        match self.request(RequestAction::Terminate)? { Reply::Outcome(value) => Ok(value), _ => Err("The native debugger returned an invalid termination response.".into()) }
    }

    pub fn interrupt(&self) -> Result<(), String> {
        self.interrupter().interrupt()
    }

    pub fn interrupter(&self) -> Interrupter { Interrupter { control: self.control.clone(), view: self.view.clone() } }

    pub fn snapshot(&self) -> View {
        self.view.lock().unwrap_or_else(|poison| poison.into_inner()).clone()
    }

    pub fn close(&self) {
        let state = self.snapshot();
        if state.process_id.is_some() && !state.attached && !matches!(state.inferior_state.as_str(), "exited" | "detached" | "none") {
            if let Some(process) = *self.control.process.lock().unwrap_or_else(|poison| poison.into_inner()) {
                unsafe { TerminateProcess(process as Handle, 0); }
            }
        }
        let _ = self.request(RequestAction::Shutdown);
    }
}

pub fn verify_terminal_path(path: &str) -> bool {
    let wide_path = wide(path);
    let handle = unsafe { CreateFileW(wide_path.as_ptr(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, null_mut(), OPEN_EXISTING, 0, null_mut()) };
    if handle == INVALID_HANDLE_VALUE { return false; }
    let kind = unsafe { GetFileType(handle) };
    unsafe { CloseHandle(handle); }
    kind == 2 || kind == 3
}

impl Drop for Debugger {
    fn drop(&mut self) {
        self.close();
    }
}

fn worker(receiver: Receiver<Request>, control: Arc<Control>, view: Arc<Mutex<View>>) {
    let mut inferior: Option<NativeInferior> = None;
    while let Ok(request) = receiver.recv() {
        let action = request.action;
        let shutdown = matches!(action, RequestAction::Shutdown);
        let result = match action {
            RequestAction::Launch { path, args, cwd, tty, preferred_base, image_size, points, code_ranges, environment } => {
                if let Some(mut old) = inferior.take() { old.finish_detached(); }
                match NativeInferior::launch(path, args, cwd, tty, preferred_base, image_size, points, code_ranges, environment, control.clone(), view.clone()) {
                    Ok(mut next) => match next.run_until_stop(ResumeKind::Continue, None) {
                        Ok(outcome) => { inferior = Some(next); Ok(Reply::Outcome(outcome)) }
                        Err(error) => { next.finish_detached(); Err(error) }
                    },
                    Err(error) => Err(error),
                }
            }
            RequestAction::Attach { process_id, path, preferred_base, image_size, points, code_ranges } => {
                if let Some(mut old) = inferior.take() { old.finish_detached(); }
                match NativeInferior::attach(process_id, path, preferred_base, image_size, points, code_ranges, control.clone(), view.clone()) {
                    Ok(mut next) => match next.run_until_stop(ResumeKind::Continue, None) {
                        Ok(outcome) => { inferior = Some(next); Ok(Reply::Outcome(outcome)) }
                        Err(error) => { next.finish_detached(); Err(error) }
                    },
                    Err(error) => Err(error),
                }
            }
            RequestAction::Resume { kind, temporary } => match inferior.as_mut() {
                Some(current) => current.run_until_stop(kind, temporary).map(Reply::Outcome),
                None => Err("The program is not being run.".into()),
            },
            RequestAction::SetPoints(points) => match inferior.as_mut() {
                Some(current) => current.set_points(points).map(|_| Reply::Unit),
                None => Ok(Reply::Unit),
            },
            RequestAction::SetImage { preferred_base, image_size } => match inferior.as_mut() {
                Some(current) => { current.preferred_base = preferred_base; current.image_size = image_size; current.sync_points().and_then(|_| current.apply_watchpoints_all()).map(|_| Reply::Unit) }
                None => Ok(Reply::Unit),
            },
            RequestAction::SetCodeRanges(code_ranges) => match inferior.as_mut() {
                Some(current) => { current.code_ranges = code_ranges; current.sync_points().map(|_| Reply::Unit) }
                None => Ok(Reply::Unit),
            },
            RequestAction::ReadMemory { address, size } => match inferior.as_ref() {
                Some(current) => current.read_memory(address, size).map(Reply::Bytes),
                None => Err("The program is not being run.".into()),
            },
            RequestAction::WriteMemory { address, bytes } => match inferior.as_mut() {
                Some(current) => current.write_memory(address, &bytes).map(|_| Reply::Unit),
                None => Err("The program is not being run.".into()),
            },
            RequestAction::Registers => match inferior.as_ref() {
                Some(current) => current.register_text().map(Reply::Text),
                None => Err("The program has no registers now.".into()),
            },
            RequestAction::RegisterValue(name) => match inferior.as_ref() {
                Some(current) => current.register_value(&name).map(Reply::Number),
                None => Err("The program has no registers now.".into()),
            },
            RequestAction::Stack { limit } => match inferior.as_ref() {
                Some(current) => current.stack_text(limit).map(Reply::Text),
                None => Err("No stack.".into()),
            },
            RequestAction::FinishAddress => match inferior.as_ref() {
                Some(current) => current.finish_address().map(Reply::Address),
                None => Err("No stack.".into()),
            },
            RequestAction::SelectThread(thread_id) => match inferior.as_mut() {
                Some(current) => current.select_thread(thread_id).map(|_| Reply::Unit),
                None => Err("No threads.".into()),
            },
            RequestAction::Detach => match inferior.as_mut() {
                Some(current) => match current.detach() {
                    Ok(outcome) => { inferior = None; Ok(Reply::Outcome(outcome)) }
                    Err(error) => Err(error),
                },
                None => Ok(Reply::Outcome(Outcome::default())),
            },
            RequestAction::Terminate => match inferior.as_mut() {
                Some(current) => current.terminate().map(Reply::Outcome),
                None => Ok(Reply::Outcome(Outcome::default())),
            },
            RequestAction::Shutdown => {
                if let Some(mut current) = inferior.take() {
                    current.finish_detached();
                }
                Ok(Reply::Unit)
            }
        };
        let _ = request.reply.send(result);
        if shutdown { break; }
    }
    if let Some(mut current) = inferior.take() {
        if current.is_live() { let _ = current.terminate(); }
        current.finish_detached();
    }
}

enum CpuContext { X86(Context32), X64(Context64), Arm64(ContextArm64) }

impl CpuContext {
    fn is_32(&self) -> bool { matches!(self, Self::X86(_)) }
    fn is_arm64(&self) -> bool { matches!(self, Self::Arm64(_)) }
    fn pc(&self) -> u64 { match self { Self::X86(c) => read_u32_at(&c.bytes, 184) as u64, Self::X64(c) => read_u64_at(&c.bytes, 248), Self::Arm64(c) => read_u64_at(&c.bytes, 264) } }
    fn sp(&self) -> u64 { match self { Self::X86(c) => read_u32_at(&c.bytes, 196) as u64, Self::X64(c) => read_u64_at(&c.bytes, 152), Self::Arm64(c) => read_u64_at(&c.bytes, 256) } }
    fn bp(&self) -> u64 { match self { Self::X86(c) => read_u32_at(&c.bytes, 180) as u64, Self::X64(c) => read_u64_at(&c.bytes, 160), Self::Arm64(c) => read_u64_at(&c.bytes, 240) } }
    fn dr6(&self) -> u64 { match self { Self::X86(c) => read_u32_at(&c.bytes, 20) as u64, Self::X64(c) => read_u64_at(&c.bytes, 104), Self::Arm64(_) => 0 } }

    fn as_mut_ptr(&mut self) -> *mut c_void {
        match self {
            Self::X86(context) => context as *mut Context32 as *mut c_void,
            Self::X64(context) => context as *mut Context64 as *mut c_void,
            Self::Arm64(context) => context as *mut ContextArm64 as *mut c_void,
        }
    }

    fn put_u32(&mut self, at: usize, value: u32) {
        let bytes = value.to_le_bytes();
        match self { Self::X86(c) => c.bytes[at..at + 4].copy_from_slice(&bytes), Self::X64(c) => c.bytes[at..at + 4].copy_from_slice(&bytes), Self::Arm64(c) => c.bytes[at..at + 4].copy_from_slice(&bytes) }
    }
    fn put_u64(&mut self, at: usize, value: u64) {
        let bytes = value.to_le_bytes();
        match self { Self::X86(c) => c.bytes[at..at + 4].copy_from_slice(&(value as u32).to_le_bytes()), Self::X64(c) => c.bytes[at..at + 8].copy_from_slice(&bytes), Self::Arm64(c) => c.bytes[at..at + 8].copy_from_slice(&bytes) }
    }
    fn u32(&self, at: usize) -> u32 { match self { Self::X86(c) => read_u32_at(&c.bytes, at), Self::X64(c) => read_u32_at(&c.bytes, at), Self::Arm64(c) => read_u32_at(&c.bytes, at) } }
    fn u64(&self, at: usize) -> u64 { match self { Self::X86(c) => read_u32_at(&c.bytes, at) as u64, Self::X64(c) => read_u64_at(&c.bytes, at), Self::Arm64(c) => read_u64_at(&c.bytes, at) } }
    fn set_pc(&mut self, value: u64) { match self { Self::X86(_) => self.put_u32(184, value as u32), Self::X64(_) => self.put_u64(248, value), Self::Arm64(_) => self.put_u64(264, value) } }
    fn set_tf(&mut self, enabled: bool) {
        if self.is_32() { let mut flags = self.u32(192); if enabled { flags |= 0x100; } else { flags &= !0x100; } self.put_u32(192, flags); }
        else if self.is_arm64() { let mut cpsr = self.u32(4); if enabled { cpsr |= 1 << 21; } else { cpsr &= !(1 << 21); } self.put_u32(4, cpsr); }
        else { let mut flags = self.u32(68); if enabled { flags |= 0x100; } else { flags &= !0x100; } self.put_u32(68, flags); }
    }
    fn set_dr6(&mut self, value: u64) { if self.is_32() { self.put_u32(20, value as u32); } else if !self.is_arm64() { self.put_u64(104, value); } }

    fn clear_debug_registers(&mut self) {
        match self {
            Self::X86(_) => for at in [4, 8, 12, 16, 20, 24] { self.put_u32(at, 0); },
            Self::X64(_) => for at in [72, 80, 88, 96, 104, 112] { self.put_u64(at, 0); },
            Self::Arm64(_) => {
                for slot in 0..8 { self.put_u32(792 + slot * 4, 0); self.put_u64(824 + slot * 8, 0); }
                for slot in 0..2 { self.put_u32(888 + slot * 4, 0); self.put_u64(896 + slot * 8, 0); }
            }
        }
    }

    fn set_dr(&mut self, slot: usize, address: u64, rw: u64, len: u64) {
        if self.is_32() {
            let at = [4, 8, 12, 16][slot]; self.put_u32(at, address as u32);
            let mut dr7 = self.u32(24) as u64; dr7 |= 1 << (slot * 2); dr7 |= (rw | (len << 2)) << (16 + slot * 4); self.put_u32(24, dr7 as u32);
        } else if !self.is_arm64() {
            let at = [72, 80, 88, 96][slot]; self.put_u64(at, address);
            let mut dr7 = self.u64(112); dr7 |= 1 << (slot * 2); dr7 |= (rw | (len << 2)) << (16 + slot * 4); self.put_u64(112, dr7);
        } else {
            self.put_u64(824 + slot * 8, address);
            self.put_u32(792 + slot * 4, 1 | (0xf << 5));
        }
    }

    fn set_watch(&mut self, slot: usize, address: u64, size: u8, access: WatchAccess) -> Result<(), String> {
        if self.is_arm64() {
            let aligned = address & !7;
            let mask = ((1u16 << size) - 1) << (address & 7);
            let lsc = match access { WatchAccess::Read => 1, WatchAccess::Write => 2, WatchAccess::ReadWrite => 3 };
            self.put_u64(896 + slot * 8, aligned);
            self.put_u32(888 + slot * 4, 1 | (lsc << 3) | ((mask as u32) << 5));
        } else {
            let rw = match access {
                WatchAccess::Read => return Err("Read-only watchpoints are not supported by this processor's hardware debug registers.".into()),
                WatchAccess::Write => 1,
                WatchAccess::ReadWrite => 3,
            };
            let len = match size { 1 => 0, 2 => 1, 4 => 3, 8 => 2, _ => 0 };
            self.set_dr(slot, address, rw, len);
        }
        Ok(())
    }

    fn register(&self, name: &str) -> Option<u64> {
        if self.is_arm64() {
            let context = match self { Self::Arm64(context) => context, _ => unreachable!() };
            let number = name.strip_prefix('x').or_else(|| name.strip_prefix('w')).and_then(|value| value.parse::<usize>().ok());
            if let Some(index) = number.filter(|index| *index < 31) {
                let value = read_u64_at(&context.bytes, 8 + index * 8);
                return Some(if name.starts_with('w') { value as u32 as u64 } else { value });
            }
            return match name { "fp" => Some(read_u64_at(&context.bytes, 240)), "lr" => Some(read_u64_at(&context.bytes, 248)), "sp" => Some(self.sp()), "pc" => Some(self.pc()), "cpsr" => Some(read_u32_at(&context.bytes, 4) as u64), _ => None };
        }
        let at = if self.is_32() {
            match name { "eax" => 176, "ebx" => 164, "ecx" => 172, "edx" => 168, "esi" => 160, "edi" => 156, "ebp" | "bp" => 180, "esp" | "sp" => 196, "eip" | "ip" | "pc" => 184, "eflags" => 192, _ => return None }
        } else {
            match name { "rax" | "eax" => 120, "rbx" | "ebx" => 144, "rcx" | "ecx" => 128, "rdx" | "edx" => 136, "rsi" | "esi" => 168, "rdi" | "edi" => 176, "rbp" | "ebp" | "bp" => 160, "rsp" | "esp" | "sp" => 152, "rip" | "eip" | "ip" | "pc" => 248, "r8" => 184, "r9" => 192, "r10" => 200, "r11" => 208, "r12" => 216, "r13" => 224, "r14" => 232, "r15" => 240, "eflags" | "rflags" => 68, _ => return None }
        };
        Some(if self.is_32() || matches!(name, "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp" | "eip" | "ip" | "pc" | "eflags") { self.u32(at) as u64 } else { self.u64(at) })
    }

    fn format_registers(&self) -> String {
        let mut text = String::new();
        if self.is_arm64() {
            for index in 0..31 { text.push_str(&format!("x{index:<7} 0x{:016x}\n", self.u64(8 + index * 8))); }
            text.push_str(&format!("sp       0x{:016x}\npc       0x{:016x}\ncpsr     0x{:08x}\n", self.sp(), self.pc(), self.u32(4)));
        } else if self.is_32() {
            for (name, at) in [("eax",176),("ebx",164),("ecx",172),("edx",168),("esi",160),("edi",156),("ebp",180),("esp",196),("eip",184)] { text.push_str(&format!("{name:<8} 0x{:08x}\n", self.u32(at))); }
            text.push_str(&format!("eflags   0x{:08x}\n", self.u32(192)));
        } else {
            for (name, at) in [("rax",120),("rbx",144),("rcx",128),("rdx",136),("rsi",168),("rdi",176),("rbp",160),("rsp",152),("r8",184),("r9",192),("r10",200),("r11",208),("r12",216),("r13",224),("r14",232),("r15",240),("rip",248)] { text.push_str(&format!("{name:<8} 0x{:016x}\n", self.u64(at))); }
            text.push_str(&format!("eflags   0x{:08x}\n", self.u32(68)));
        }
        text
    }
}

fn get_context(thread: Handle, architecture: CpuArchitecture, flags: Dword) -> Result<CpuContext, String> {
    match architecture {
        CpuArchitecture::X86 => {
            let mut context = Context32 { bytes: [0u8; 716] };
            let wow_flags = (flags & 0x10 != 0) as u32 * WOW64_CONTEXT_DEBUG_REGISTERS | (flags & 0x2 != 0) as u32 * WOW64_CONTEXT_INTEGER | (flags & 0x1 != 0) as u32 * WOW64_CONTEXT_CONTROL;
            context.bytes[..4].copy_from_slice(&wow_flags.to_le_bytes());
            let result = if cfg!(target_pointer_width = "32") { unsafe { GetThreadContext(thread, &mut context as *mut Context32 as *mut c_void) } } else { unsafe { Wow64GetThreadContext(thread, &mut context) } };
            if result == 0 { return Err(last_error("reading 32-bit thread context")); }
            Ok(CpuContext::X86(context))
        }
        CpuArchitecture::X64 | CpuArchitecture::Arm64Ec => {
            let mut context = Context64 { bytes: [0u8; 1232] };
            context.bytes[48..52].copy_from_slice(&flags.to_le_bytes());
            if unsafe { GetThreadContext(thread, &mut context as *mut Context64 as *mut c_void) } == 0 { return Err(last_error("reading 64-bit thread context")); }
            if cfg!(target_arch = "aarch64") && read_u64_at(&context.bytes, 248) == 0 && read_u64_at(&context.bytes, 152) == 0 {
                let architecture = if architecture == CpuArchitecture::Arm64Ec { "ARM64EC" } else { "emulated AMD64" };
                return Err(format!("The native ARM64 debugger did not receive an {architecture} thread context; use an x64 build of the debugger for this inferior."));
            }
            Ok(CpuContext::X64(context))
        }
        CpuArchitecture::Arm64 => {
            let mut context = ContextArm64 { bytes: [0u8; 912] };
            let debug = if flags & 0x10 != 0 { 0x8 } else { 0 };
            let arm_flags = ARM64_CONTEXT | (flags & 0x7) | debug;
            context.bytes[..4].copy_from_slice(&arm_flags.to_le_bytes());
            if unsafe { GetThreadContext(thread, &mut context as *mut ContextArm64 as *mut c_void) } == 0 { return Err(last_error("reading ARM64 thread context")); }
            Ok(CpuContext::Arm64(context))
        }
    }
}

fn set_context(thread: Handle, architecture: CpuArchitecture, context: &CpuContext) -> Result<(), String> {
    let ok = match (architecture, context) {
        (CpuArchitecture::X86, CpuContext::X86(value)) if cfg!(target_pointer_width = "32") => unsafe { SetThreadContext(thread, value as *const Context32 as *const c_void) },
        (CpuArchitecture::X86, CpuContext::X86(value)) => unsafe { Wow64SetThreadContext(thread, value) },
        (CpuArchitecture::X64, CpuContext::X64(value)) => unsafe { SetThreadContext(thread, value as *const Context64 as *const c_void) },
        (CpuArchitecture::Arm64Ec, CpuContext::X64(value)) => unsafe { SetThreadContext(thread, value as *const Context64 as *const c_void) },
        (CpuArchitecture::Arm64, CpuContext::Arm64(value)) => unsafe { SetThreadContext(thread, value as *const ContextArm64 as *const c_void) },
        _ => return Err("The thread context architecture does not match the inferior.".into()),
    };
    if ok == 0 { Err(last_error("writing thread context")) } else { Ok(()) }
}

fn read_u16_at(bytes: &[u8], at: usize) -> u16 { u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()) }
fn read_u32_at(bytes: &[u8], at: usize) -> u32 { u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) }
fn read_u64_at(bytes: &[u8], at: usize) -> u64 { u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) }

fn write_u16_at(bytes: &mut [u8], at: usize, value: u16) { bytes[at..at + 2].copy_from_slice(&value.to_le_bytes()); }
fn write_u32_at(bytes: &mut [u8], at: usize, value: u32) { bytes[at..at + 4].copy_from_slice(&value.to_le_bytes()); }
fn write_u64_at(bytes: &mut [u8], at: usize, value: u64) { bytes[at..at + 8].copy_from_slice(&value.to_le_bytes()); }

// ARM64EC exposes an AMD64 CONTEXT whose fields overlap ARM64EC_NT_CONTEXT.
// This layout follows the Windows SDK overlay: the GPRs and V0-V15 have
// explicit aliases, while X16 and X17 are split across the x87 save slots.
fn arm64ec_context_for_unwind(amd64: &Context64) -> ContextArm64 {
    let mut arm64 = ContextArm64 { bytes: [0; 912] };
    write_u32_at(&mut arm64.bytes, 0, ARM64_CONTEXT | 0x7);

    for (arm64_register, amd64_offset) in [
        (0usize, 128usize), (1, 136), (2, 184), (3, 192), (4, 200), (5, 208),
        (6, 304), (7, 320), (8, 120), (9, 336), (10, 352), (11, 368), (12, 384),
        (15, 400), (19, 216), (20, 224), (21, 232), (22, 240), (25, 168),
        (26, 176), (27, 144), (29, 160), (30, 288),
    ] {
        let value = read_u64_at(&amd64.bytes, amd64_offset);
        if arm64_register == 29 {
            write_u64_at(&mut arm64.bytes, 240, value);
        } else if arm64_register == 30 {
            write_u64_at(&mut arm64.bytes, 248, value);
        } else {
            write_u64_at(&mut arm64.bytes, 8 + arm64_register * 8, value);
        }
    }

    // X16 and X17 overlay four 16-bit slices each in the x87 register area.
    let x16 = [0x128usize, 0x138, 0x148, 0x158]
        .into_iter()
        .enumerate()
        .fold(0u64, |value, (index, offset)| value | (u64::from(read_u16_at(&amd64.bytes, offset)) << (index * 16)));
    let x17 = [0x168usize, 0x178, 0x188, 0x198]
        .into_iter()
        .enumerate()
        .fold(0u64, |value, (index, offset)| value | (u64::from(read_u16_at(&amd64.bytes, offset)) << (index * 16)));
    write_u64_at(&mut arm64.bytes, 8 + 16 * 8, x16);
    write_u64_at(&mut arm64.bytes, 8 + 17 * 8, x17);

    // ARM64EC has no representation for X13, X14, X23, X24, X28, or X18.
    // The zeroed values are outside the supported ARM64EC register set.
    arm64.bytes[272..528].copy_from_slice(&amd64.bytes[416..672]);
    write_u64_at(&mut arm64.bytes, 256, read_u64_at(&amd64.bytes, 152));
    write_u64_at(&mut arm64.bytes, 264, read_u64_at(&amd64.bytes, 248));
    arm64
}

fn amd64_context_for_arm64ec(arm64: &ContextArm64, original: &Context64) -> Context64 {
    let mut amd64 = original.clone();
    write_u32_at(&mut amd64.bytes, 48, CONTEXT_CONTROL | CONTEXT_INTEGER);
    for (amd64_offset, arm64_register) in [
        (120usize, 8usize), (128, 0), (136, 1), (144, 27), (152, 31), (160, 29),
        (168, 25), (176, 26), (184, 2), (192, 3), (200, 4), (208, 5), (216, 19),
        (224, 20), (232, 21), (240, 22), (248, 32),
    ] {
        let value = match arm64_register {
            29 => read_u64_at(&arm64.bytes, 240),
            31 => read_u64_at(&arm64.bytes, 256),
            32 => read_u64_at(&arm64.bytes, 264),
            register => read_u64_at(&arm64.bytes, 8 + register * 8),
        };
        write_u64_at(&mut amd64.bytes, amd64_offset, value);
    }
    for (amd64_offset, arm64_register) in [
        (288usize, 30usize), (304, 6), (320, 7), (336, 9), (352, 10), (368, 11),
        (384, 12), (400, 15),
    ] {
        write_u64_at(&mut amd64.bytes, amd64_offset, read_u64_at(&arm64.bytes, 8 + arm64_register * 8));
    }
    let x16 = read_u64_at(&arm64.bytes, 8 + 16 * 8);
    let x17 = read_u64_at(&arm64.bytes, 8 + 17 * 8);
    for (index, offset) in [0x128usize, 0x138, 0x148, 0x158].into_iter().enumerate() {
        write_u16_at(&mut amd64.bytes, offset, (x16 >> (index * 16)) as u16);
    }
    for (index, offset) in [0x168usize, 0x178, 0x188, 0x198].into_iter().enumerate() {
        write_u16_at(&mut amd64.bytes, offset, (x17 >> (index * 16)) as u16);
    }
    amd64.bytes[416..672].copy_from_slice(&arm64.bytes[272..528]);
    amd64
}

fn sync_unwind_frame(frame: &DbgStackFrameEx, amd64: &mut Context64, arm64: &mut ContextArm64) {
    write_u64_at(&mut amd64.bytes, 152, frame.stack.offset);
    write_u64_at(&mut amd64.bytes, 160, frame.frame.offset);
    write_u64_at(&mut amd64.bytes, 248, frame.pc.offset);
    write_u64_at(&mut arm64.bytes, 256, frame.stack.offset);
    write_u64_at(&mut arm64.bytes, 240, frame.frame.offset);
    write_u64_at(&mut arm64.bytes, 264, frame.pc.offset);
}

fn process_architecture(process: Handle, path_hint: Option<&str>) -> CpuArchitecture {
    let image = path_hint.and_then(pe_process_image_info);
    if image.is_some_and(|(_, arm64ec)| arm64ec) { return CpuArchitecture::Arm64Ec; }

    let mut information = ProcessMachineInformation::default();
    let has_machine_information = unsafe {
        GetProcessInformation(
            process,
            PROCESS_MACHINE_TYPE_INFO,
            &mut information as *mut ProcessMachineInformation as *mut c_void,
            std::mem::size_of::<ProcessMachineInformation>() as Dword,
        )
    } != 0;
    if has_machine_information && information.process_machine != 0 {
        if let Some(architecture) = architecture_for_machine(information.process_machine) { return architecture; }
    }

    let mut process_machine = 0u16;
    let mut native_machine = 0u16;
    if unsafe { IsWow64Process2(process, &mut process_machine, &mut native_machine) } != 0 {
        if process_machine != 0 {
            if let Some(architecture) = architecture_for_machine(process_machine) { return architecture; }
        }
        if native_machine == IMAGE_FILE_MACHINE_ARM64 {
            if let Some((machine, _)) = image {
                if let Some(architecture) = architecture_for_machine(machine) { return architecture; }
            }
        }
        if process_machine == 0 {
            if let Some(architecture) = architecture_for_machine(native_machine) { return architecture; }
        }
    }

    if let Some((machine, _)) = image {
        if let Some(architecture) = architecture_for_machine(machine) { return architecture; }
    }
    let mut wow64 = 0;
    if unsafe { IsWow64Process(process, &mut wow64) } != 0 && wow64 != 0 { return CpuArchitecture::X86; }
    if cfg!(target_arch = "aarch64") { CpuArchitecture::Arm64 }
    else if cfg!(target_pointer_width = "32") { CpuArchitecture::X86 }
    else { CpuArchitecture::X64 }
}

fn architecture_for_machine(machine: u16) -> Option<CpuArchitecture> {
    match machine {
        IMAGE_FILE_MACHINE_I386 => Some(CpuArchitecture::X86),
        IMAGE_FILE_MACHINE_AMD64 => Some(CpuArchitecture::X64),
        IMAGE_FILE_MACHINE_ARM64 => Some(CpuArchitecture::Arm64),
        IMAGE_FILE_MACHINE_ARM64EC => Some(CpuArchitecture::Arm64Ec),
        _ => None,
    }
}

fn read_file_at(file: &mut File, offset: u64, bytes: &mut [u8]) -> bool {
    file.seek(SeekFrom::Start(offset)).is_ok() && file.read_exact(bytes).is_ok()
}

fn pe_process_image_info(path: &str) -> Option<(u16, bool)> {
    let mut file = File::open(path).ok()?;
    let mut dos = [0u8; 64];
    if !read_file_at(&mut file, 0, &mut dos) || &dos[..2] != b"MZ" { return None; }
    let pe_offset = u32::from_le_bytes(dos[0x3c..0x40].try_into().ok()?) as u64;
    let mut coff = [0u8; 24];
    if !read_file_at(&mut file, pe_offset, &mut coff) || &coff[..4] != b"PE\0\0" { return None; }
    let machine = u16::from_le_bytes(coff[4..6].try_into().ok()?);
    let section_count = u16::from_le_bytes(coff[6..8].try_into().ok()?) as usize;
    let optional_size = u16::from_le_bytes(coff[20..22].try_into().ok()?) as usize;
    if optional_size < 112 || optional_size > 4096 { return Some((machine, false)); }
    let optional_offset = pe_offset.saturating_add(24);
    let mut optional = vec![0u8; optional_size];
    if !read_file_at(&mut file, optional_offset, &mut optional) { return Some((machine, false)); }
    if u16::from_le_bytes(optional[..2].try_into().ok()?) != 0x20b { return Some((machine, false)); }
    let directory_count = u32::from_le_bytes(optional[108..112].try_into().ok()?) as usize;
    let directory_offset = 112usize;
    if directory_count <= 10 || optional_size < directory_offset + 11 * 8 { return Some((machine, false)); }
    let load_directory = directory_offset + 10 * 8;
    let load_rva = u32::from_le_bytes(optional[load_directory..load_directory + 4].try_into().ok()?);
    let load_size = u32::from_le_bytes(optional[load_directory + 4..load_directory + 8].try_into().ok()?);
    if load_rva == 0 || load_size < 208 { return Some((machine, false)); }

    let section_table = optional_offset.saturating_add(optional_size as u64);
    let mut load_offset = None;
    for index in 0..section_count {
        let mut section = [0u8; 40];
        if !read_file_at(&mut file, section_table.saturating_add((index * 40) as u64), &mut section) { break; }
        let virtual_size = u32::from_le_bytes(section[8..12].try_into().ok()?);
        let virtual_address = u32::from_le_bytes(section[12..16].try_into().ok()?);
        let raw_size = u32::from_le_bytes(section[16..20].try_into().ok()?);
        let raw_offset = u32::from_le_bytes(section[20..24].try_into().ok()?);
        let delta = load_rva.saturating_sub(virtual_address);
        if load_rva >= virtual_address && delta.saturating_add(208) <= raw_size.max(virtual_size) && delta.saturating_add(208) <= raw_size {
            load_offset = Some(u64::from(raw_offset).saturating_add(u64::from(delta)));
            break;
        }
    }
    let arm64ec = load_offset.and_then(|offset| {
        let mut load_config = [0u8; 208];
        if !read_file_at(&mut file, offset, &mut load_config) { return None; }
        let structure_size = u32::from_le_bytes(load_config[..4].try_into().ok()?);
        let chpe_metadata = u64::from_le_bytes(load_config[200..208].try_into().ok()?);
        Some(structure_size >= 208 && chpe_metadata != 0)
    }).unwrap_or(false);
    Some((machine, arm64ec))
}

fn read_pipe(handle: Handle, capture: Arc<Mutex<Capture>>) -> JoinHandle<()> {
    let handle = handle as usize;
    thread::spawn(move || {
        let mut file = unsafe { File::from_raw_handle(handle as Handle) };
        let mut buffer = [0u8; 8192];
        loop {
            match file.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => {
                    let mut current = capture.lock().unwrap_or_else(|poison| poison.into_inner());
                    current.observed = current.observed.saturating_add(count as u64);
                    append_capture(&mut current, &buffer[..count]);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    })
}

fn append_capture(capture: &mut Capture, bytes: &[u8]) {
    let remaining = CAPTURE_LIMIT.saturating_sub(capture.bytes.len());
    let copied = remaining.min(bytes.len());
    capture.bytes.extend_from_slice(&bytes[..copied]);
    capture.truncated |= copied < bytes.len();
}

fn windows_command_line(path: &str, args: &[String]) -> String {
    let mut words = Vec::with_capacity(args.len() + 1);
    words.push(quote_windows_arg(path));
    words.extend(args.iter().map(|arg| quote_windows_arg(arg)));
    words.join(" ")
}

fn quote_windows_arg(value: &str) -> String {
    let mut output = String::from("\"");
    let mut slashes = 0usize;
    for character in value.chars() {
        if character == '\\' { slashes += 1; continue; }
        if character == '"' {
            output.push_str(&"\\".repeat(slashes.saturating_mul(2).saturating_add(1)));
            output.push('"');
        } else {
            output.push_str(&"\\".repeat(slashes));
            output.push(character);
        }
        slashes = 0;
    }
    output.push_str(&"\\".repeat(slashes.saturating_mul(2)));
    output.push('"');
    output
}

fn wide(value: &str) -> Vec<u16> { value.encode_utf16().chain(std::iter::once(0)).collect() }

fn query_process_path(process: Handle) -> Option<String> {
    if process.is_null() { return None; }
    let mut buffer = vec![0u16; 32768];
    let mut size = buffer.len() as u32;
    if unsafe { QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut size) } == 0 { return None; }
    Some(String::from_utf16_lossy(&buffer[..size as usize]))
}

fn last_error(action: &str) -> String {
    let code = unsafe { GetLastError() };
    format!("Error while {action}: {}", io::Error::from_raw_os_error(code as i32))
}

#[derive(Clone)]
struct PendingEvent {
    process_id: u32,
    thread_id: u32,
    continue_status: u32,
}

struct NativeInferior {
    process: Handle,
    process_id: u32,
    threads: BTreeMap<u32, Handle>,
    current_thread: Option<u32>,
    pending_event: Option<PendingEvent>,
    pending_rearm: Option<u64>,
    pending_watch_step: Option<u32>,
    patches: BTreeMap<u64, Vec<u8>>,
    temporary: BTreeMap<u64, Vec<u8>>,
    points: Vec<Point>,
    first_breakpoint_seen: bool,
    attached: bool,
    exited: bool,
    exit_code: Option<u32>,
    preferred_base: u64,
    image_size: u64,
    runtime_base: Option<u64>,
    architecture: CpuArchitecture,
    code_ranges: Vec<CodeRange>,
    path: Option<String>,
    stdout: Arc<Mutex<Capture>>,
    stderr: Arc<Mutex<Capture>>,
    stdout_reader: Option<JoinHandle<()>>,
    stderr_reader: Option<JoinHandle<()>>,
    stdout_delivered: usize,
    stderr_delivered: usize,
    control: Arc<Control>,
    view: Arc<Mutex<View>>,
    last_stop_reason: Option<String>,
}

#[derive(Default)]
struct Capture {
    bytes: Vec<u8>,
    observed: u64,
    truncated: bool,
}

const CAPTURE_LIMIT: usize = 32 * 1024 * 1024;

impl NativeInferior {
    fn launch(path: String, args: Vec<String>, cwd: Option<PathBuf>, tty: Option<String>, preferred_base: u64, image_size: u64, points: Vec<Point>, code_ranges: Vec<CodeRange>, environment: BTreeMap<String,String>, control: Arc<Control>, view: Arc<Mutex<View>>) -> Result<Self, String> {
        let mut stdout_read = null_mut();
        let mut stdout_write = null_mut();
        let mut stderr_read = null_mut();
        let mut stderr_write = null_mut();
        let mut security = SecurityAttributes { length: std::mem::size_of::<SecurityAttributes>() as u32, descriptor: null_mut(), inherit: 1 };
        let terminal = if let Some(path) = tty.as_deref() {
            let path_wide = wide(path);
            let handle = unsafe { CreateFileW(path_wide.as_ptr(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &mut security, OPEN_EXISTING, 0, null_mut()) };
            if handle == INVALID_HANDLE_VALUE { return Err(last_error("opening the inferior terminal")); }
            let kind = unsafe { GetFileType(handle) };
            if kind != 2 && kind != 3 { unsafe { CloseHandle(handle); } return Err("The inferior TTY path must name a character device or pipe.".into()); }
            Some(handle)
        } else { None };
        let (stdin, stdout_child, stderr_child) = if let Some(handle) = terminal {
            (handle, handle, handle)
        } else {
            if unsafe { CreatePipe(&mut stdout_read, &mut stdout_write, &mut security, 0) } == 0 { return Err(last_error("creating the inferior output pipe")); }
            if unsafe { SetHandleInformation(stdout_read, HANDLE_FLAG_INHERIT, 0) } == 0 {
                unsafe { CloseHandle(stdout_read); CloseHandle(stdout_write); }
                return Err(last_error("configuring the inferior output pipe"));
            }
            if unsafe { CreatePipe(&mut stderr_read, &mut stderr_write, &mut security, 0) } == 0 {
                unsafe { CloseHandle(stdout_read); CloseHandle(stdout_write); }
                return Err(last_error("creating the inferior error pipe"));
            }
            if unsafe { SetHandleInformation(stderr_read, HANDLE_FLAG_INHERIT, 0) } == 0 {
                unsafe { CloseHandle(stdout_read); CloseHandle(stdout_write); CloseHandle(stderr_read); CloseHandle(stderr_write); }
                return Err(last_error("configuring the inferior error pipe"));
            }
            let nul = wide("NUL");
            let input = unsafe { CreateFileW(nul.as_ptr(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &mut security, OPEN_EXISTING, 0, null_mut()) };
            if input == INVALID_HANDLE_VALUE {
                unsafe { CloseHandle(stdout_read); CloseHandle(stdout_write); CloseHandle(stderr_read); CloseHandle(stderr_write); }
                return Err(last_error("opening the null input stream"));
            }
            (input, stdout_write, stderr_write)
        };
        let mut inherited: BTreeMap<String,(String,String)> = std::env::vars().map(|(key,value)|(key.to_uppercase(),(key,value))).collect();
        for (key,value) in environment { inherited.insert(key.to_uppercase(),(key,value)); }
        let mut block:Vec<u16>=Vec::new();
        for (_, (key,value)) in inherited { block.extend(format!("{key}={value}").encode_utf16());block.push(0); }
        block.push(0);
        let app = wide(&path);
        let mut command_line = wide(&windows_command_line(&path, &args));
        let mut cwd_wide = cwd.as_ref().map(|value| wide(&value.to_string_lossy()));
        let mut startup: StartupInfoExW = unsafe { std::mem::zeroed() };
        startup.startup.cb = std::mem::size_of::<StartupInfoExW>() as u32;
        startup.startup.flags = STARTF_USESTDHANDLES;
        startup.startup.stdin = stdin;
        startup.startup.stdout = stdout_child;
        startup.startup.stderr = stderr_child;
        let mut attribute_bytes = 0usize;
        unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut attribute_bytes); }
        if attribute_bytes == 0 {
            let error = last_error("sizing the process handle list");
            unsafe { CloseHandle(stdin); if terminal.is_none() { CloseHandle(stdout_read); CloseHandle(stdout_write); CloseHandle(stderr_read); CloseHandle(stderr_write); } }
            return Err(error);
        }
        let mut attribute_storage = vec![0usize; attribute_bytes.div_ceil(std::mem::size_of::<usize>())];
        startup.attribute_list = attribute_storage.as_mut_ptr() as *mut c_void;
        if unsafe { InitializeProcThreadAttributeList(startup.attribute_list, 1, 0, &mut attribute_bytes) } == 0 {
            let error = last_error("initializing the process handle list");
            unsafe { CloseHandle(stdin); if terminal.is_none() { CloseHandle(stdout_read); CloseHandle(stdout_write); CloseHandle(stderr_read); CloseHandle(stderr_write); } }
            return Err(error);
        }
        let mut inherited = vec![stdin, stdout_child, stderr_child];
        inherited.sort_by_key(|handle| *handle as usize);
        inherited.dedup_by_key(|handle| *handle as usize);
        if unsafe { UpdateProcThreadAttribute(startup.attribute_list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited.as_mut_ptr() as *mut c_void, inherited.len() * std::mem::size_of::<Handle>(), null_mut(), null_mut()) } == 0 {
            let error = last_error("restricting inherited process handles");
            unsafe { DeleteProcThreadAttributeList(startup.attribute_list); CloseHandle(stdin); if terminal.is_none() { CloseHandle(stdout_read); CloseHandle(stdout_write); CloseHandle(stderr_read); CloseHandle(stderr_write); } }
            return Err(error);
        }
        let mut info: ProcessInformation = unsafe { std::mem::zeroed() };
        let created = unsafe {
            CreateProcessW(
                app.as_ptr(), command_line.as_mut_ptr(), null_mut(), null_mut(), 1,
                DEBUG_ONLY_THIS_PROCESS | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT | 0x400, block.as_mut_ptr().cast(),
                cwd_wide.as_mut().map_or(null(), |value| value.as_ptr()),
                &mut startup as *mut StartupInfoExW as *mut c_void, &mut info,
            )
        };
        let create_error = if created == 0 { Some(last_error("creating the debugged process")) } else { None };
        unsafe { DeleteProcThreadAttributeList(startup.attribute_list); }
        unsafe {
            CloseHandle(stdin);
            if terminal.is_none() { CloseHandle(stdout_write); CloseHandle(stderr_write); }
        }
        if created == 0 {
            unsafe {
                if terminal.is_none() { CloseHandle(stdout_read); CloseHandle(stderr_read); }
            }
            return Err(create_error.unwrap_or_else(|| "Creating the debugged process failed.".into()));
        }
        {
            let mut process = control.process.lock().unwrap_or_else(|poison| poison.into_inner());
            control.termination_requested.store(false, Ordering::Release);
            *process = Some(info.process as usize);
        }
        let stdout = Arc::new(Mutex::new(Capture::default()));
        let stderr = Arc::new(Mutex::new(Capture::default()));
        let stdout_reader = if terminal.is_none() { Some(read_pipe(stdout_read, stdout.clone())) } else { None };
        let stderr_reader = if terminal.is_none() { Some(read_pipe(stderr_read, stderr.clone())) } else { None };
        let mut threads = BTreeMap::new();
        threads.insert(info.thread_id, info.thread);
        let architecture = process_architecture(info.process, Some(path.as_str()));
        let mut inferior = Self {
            process: info.process, process_id: info.process_id, threads, current_thread: Some(info.thread_id),
            pending_event: None, pending_rearm: None, pending_watch_step: None, patches: BTreeMap::new(), temporary: BTreeMap::new(), points,
            first_breakpoint_seen: false, attached: false, exited: false, exit_code: None, preferred_base, image_size,
            runtime_base: None, architecture, code_ranges, path: Some(path), stdout, stderr, stdout_reader, stderr_reader,
            stdout_delivered: 0, stderr_delivered: 0, control, view, last_stop_reason: None,
        };
        inferior.publish("starting", None, None, None);
        Ok(inferior)
    }

    fn attach(process_id: u32, path: Option<String>, preferred_base: u64, image_size: u64, points: Vec<Point>, code_ranges: Vec<CodeRange>, control: Arc<Control>, view: Arc<Mutex<View>>) -> Result<Self, String> {
        let process = unsafe { OpenProcess(PROCESS_ALL_ACCESS, 0, process_id) };
        if process.is_null() { return Err(last_error("opening the process for debugging")); }
        let resolved_path = path.or_else(|| query_process_path(process));
        let architecture = process_architecture(process, resolved_path.as_deref());
        if unsafe { DebugActiveProcess(process_id) } == 0 {
            unsafe { CloseHandle(process); }
            return Err(last_error("attaching to the process"));
        }
        // Attached targets are caller-owned; the debugger worker must not kill them on exit.
        unsafe { DebugSetProcessKillOnExit(0); }
        {
            let mut slot = control.process.lock().unwrap_or_else(|poison| poison.into_inner());
            control.termination_requested.store(false, Ordering::Release);
            *slot = Some(process as usize);
        }
        let mut inferior = Self {
            process, process_id, threads: BTreeMap::new(), current_thread: None, pending_event: None,
            pending_rearm: None, pending_watch_step: None, patches: BTreeMap::new(), temporary: BTreeMap::new(), points,
            first_breakpoint_seen: false, attached: true, exited: false, exit_code: None, preferred_base, image_size,
            runtime_base: None, architecture, code_ranges, path: resolved_path, stdout: Arc::new(Mutex::new(Capture::default())),
            stderr: Arc::new(Mutex::new(Capture::default())), stdout_reader: None, stderr_reader: None,
            stdout_delivered: 0, stderr_delivered: 0, control, view, last_stop_reason: None,
        };
        inferior.publish("attaching", None, None, None);
        Ok(inferior)
    }

    fn is_live(&self) -> bool { !self.exited && !self.process.is_null() }

    fn publish(&self, state: &str, thread_id: Option<u32>, pc: Option<u64>, reason: Option<String>) {
        let mut view = self.view.lock().unwrap_or_else(|poison| poison.into_inner());
        view.inferior_state = state.into();
        view.process_id = Some(self.process_id);
        view.attached = self.attached && !self.exited;
        view.thread_ids = self.threads.keys().copied().collect();
        view.current_thread = thread_id.or(self.current_thread);
        view.program_counter = pc;
        view.stop_reason = reason;
        view.exit_code = self.exit_code;
        view.runtime_base = self.runtime_base;
    }

    fn select_thread(&mut self, thread_id: u32) -> Result<(), String> {
        let thread = self.threads.get(&thread_id).copied().ok_or_else(|| format!("No thread with ID {thread_id}."))?;
        let context = get_context(thread, self.architecture, CONTEXT_CONTROL | CONTEXT_INTEGER)?;
        self.current_thread = Some(thread_id);
        let reason = self.last_stop_reason.clone();
        self.publish("stopped", Some(thread_id), Some(context.pc()), reason);
        Ok(())
    }

    fn mapped_address(&self, address: u64) -> u64 {
        if let (Some(base), true) = (self.runtime_base, self.preferred_base != 0 && self.image_size != 0) {
            if address >= self.preferred_base && address - self.preferred_base < self.image_size {
                return base.saturating_add(address - self.preferred_base);
            }
        }
        address
    }

    fn code_kind_at(&self, address: u64) -> Option<CodeRangeKind> {
        if self.architecture != CpuArchitecture::Arm64Ec {
            return None;
        }
        let rva = self.runtime_base
            .and_then(|base| address.checked_sub(base))
            .or_else(|| address.checked_sub(self.preferred_base))?;
        self.code_ranges.iter().find_map(|range| {
            let offset = rva.checked_sub(range.start_rva)?;
            (offset < range.length).then_some(range.kind)
        })
    }

    fn is_arm64_code(&self, address: u64) -> bool {
        self.architecture == CpuArchitecture::Arm64
            || self.code_kind_at(address) == Some(CodeRangeKind::Arm64)
    }

    fn software_breakpoint_bytes(&self, address: u64) -> Result<Vec<u8>, String> {
        let arm64 = self.is_arm64_code(address);
        if arm64 && address & 3 != 0 {
            return Err(format!("ARM64 breakpoint address 0x{address:x} is not four-byte aligned."));
        }
        Ok(if arm64 { vec![0x00, 0x00, 0x20, 0xd4] } else { vec![0xcc] })
    }

    fn set_points(&mut self, points: Vec<Point>) -> Result<(), String> {
        let previous = std::mem::replace(&mut self.points, points);
        if self.pending_event.is_some() {
            if let Err(error) = self.sync_points() {
                self.points = previous;
                return match self.sync_points() {
                    Ok(()) => Err(error),
                    Err(rollback) => Err(format!("{error}; restoring the prior breakpoint set also failed: {rollback}")),
                };
            }
        }
        Ok(())
    }

    fn sync_points(&mut self) -> Result<(), String> {
        let active: Vec<u64> = self.patches.keys().copied().collect();
        for address in active {
            self.unpatch(address)?;
        }
        for address in self.temporary.keys().copied().collect::<Vec<_>>() {
            self.unpatch_temporary(address)?;
        }
        let enabled = self.points.iter().filter(|point| point.enabled && matches!(point.kind, PointKind::Software)).map(|point| point.address).collect::<Vec<_>>();
        for point_address in enabled {
            let address = self.mapped_address(point_address);
            if self.pending_rearm == Some(address) { continue; }
            self.patch(address)?;
        }
        self.apply_watchpoints_all()
    }

    fn read_memory(&self, address: u64, size: usize) -> Result<Vec<u8>, String> {
        let mut bytes = vec![0u8; size];
        let mut read = 0usize;
        let ok = unsafe { ReadProcessMemory(self.process, address as *const c_void, bytes.as_mut_ptr() as *mut c_void, size, &mut read) };
        if ok == 0 && read == 0 { return Err(format!("Cannot access memory at address 0x{address:x}: {}", last_error("reading process memory"))); }
        bytes.truncate(read);
        Ok(bytes)
    }

    fn is_executable_address(&self, address: u64) -> bool {
        if address < 0x1_0000 || address >= 0x0000_8000_0000_0000 { return false; }
        let mut information: MemoryBasicInformation = unsafe { std::mem::zeroed() };
        let queried = unsafe {
            VirtualQueryEx(
                self.process,
                address as *const c_void,
                &mut information,
                std::mem::size_of::<MemoryBasicInformation>(),
            )
        };
        if queried < std::mem::size_of::<MemoryBasicInformation>() || information.state != MEM_COMMIT {
            return false;
        }
        let protection = information.protect & 0xff;
        information.protect & (PAGE_GUARD | PAGE_NOACCESS) == 0
            && matches!(protection, PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)
    }

    fn write_memory(&mut self, address: u64, bytes: &[u8]) -> Result<(), String> {
        self.write_bytes_protected(address, bytes)
    }

    fn write_bytes_protected(&mut self, address: u64, bytes: &[u8]) -> Result<(), String> {
        if bytes.is_empty() { return Ok(()); }
        let mut old = 0;
        if unsafe { VirtualProtectEx(self.process, address as *mut c_void, bytes.len(), PAGE_EXECUTE_READWRITE, &mut old) } == 0 {
            return Err(last_error("changing memory protection"));
        }
        let mut written = 0usize;
        let ok = unsafe { WriteProcessMemory(self.process, address as *mut c_void, bytes.as_ptr() as *const c_void, bytes.len(), &mut written) };
        let mut ignored = 0;
        unsafe { VirtualProtectEx(self.process, address as *mut c_void, bytes.len(), old, &mut ignored); }
        unsafe { FlushInstructionCache(self.process, address as *const c_void, bytes.len()); }
        if ok == 0 || written != bytes.len() { return Err(last_error("writing process memory")); }
        Ok(())
    }

    fn patch(&mut self, address: u64) -> Result<(), String> {
        if self.patches.contains_key(&address) || self.temporary.contains_key(&address) { return Ok(()); }
        let replacement = self.software_breakpoint_bytes(address)?;
        let original = self.read_memory(address, replacement.len())?;
        if original.len() != replacement.len() { return Err(format!("Cannot read instruction at 0x{address:x}.")); }
        self.write_bytes_protected(address, &replacement)?;
        self.patches.insert(address, original);
        Ok(())
    }

    fn unpatch(&mut self, address: u64) -> Result<(), String> {
        if let Some(original) = self.patches.remove(&address) {
            self.write_bytes_protected(address, &original)?;
        }
        Ok(())
    }

    fn patch_temporary(&mut self, address: u64) -> Result<(), String> {
        if self.patches.contains_key(&address) || self.temporary.contains_key(&address) { return Ok(()); }
        let replacement = self.software_breakpoint_bytes(address)?;
        let original = self.read_memory(address, replacement.len())?;
        if original.len() != replacement.len() { return Err(format!("Cannot read instruction at 0x{address:x}.")); }
        self.write_bytes_protected(address, &replacement)?;
        self.temporary.insert(address, original);
        Ok(())
    }

    fn unpatch_temporary(&mut self, address: u64) -> Result<(), String> {
        if let Some(original) = self.temporary.remove(&address) {
            self.write_bytes_protected(address, &original)?;
        }
        Ok(())
    }

    fn run_until_stop(&mut self, kind: ResumeKind, temporary: Option<u64>) -> Result<Outcome, String> {
        if self.exited { return Ok(self.outcome(false)); }
        let mut watch_snapshot = self.watch_snapshot();
        let mut expect_step = matches!(kind, ResumeKind::Step) && temporary.is_none();
        let finish_wait = matches!(kind, ResumeKind::Finish);
        let mut rearm_after_step = None;
        if let Some(thread_id) = self.pending_watch_step {
            let thread = self.threads.get(&thread_id).copied().ok_or_else(|| "The watchpoint thread handle is unavailable.".to_owned())?;
            let mut context = get_context(thread, self.architecture, CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_DEBUG_REGISTERS)?;
            context.set_tf(true);
            context.clear_debug_registers();
            set_context(thread, self.architecture, &context)?;
        }
        if let Some(address) = self.pending_event.as_ref().map(|_| self.pending_rearm).flatten() {
            let still_enabled = self.points.iter().any(|point| point.enabled && matches!(point.kind, PointKind::Software) && self.mapped_address(point.address) == address);
            if still_enabled {
                let tid = self.pending_event.as_ref().map(|event| event.thread_id).unwrap_or(0);
                let thread = self.threads.get(&tid).copied().ok_or_else(|| "The stopped thread handle is unavailable.".to_owned())?;
                let mut context = get_context(thread, self.architecture, CONTEXT_CONTROL | CONTEXT_INTEGER)?;
                context.set_tf(true);
                set_context(thread, self.architecture, &context)?;
                rearm_after_step = Some(address);
            }
        } else if expect_step {
            let tid = self.pending_event.as_ref().map(|event| event.thread_id).or(self.current_thread).ok_or_else(|| "No stopped thread is available.".to_owned())?;
            let thread = self.threads.get(&tid).copied().ok_or_else(|| "The stopped thread handle is unavailable.".to_owned())?;
            let mut context = get_context(thread, self.architecture, CONTEXT_CONTROL | CONTEXT_INTEGER)?;
            context.set_tf(true);
            set_context(thread, self.architecture, &context)?;
        }
        if let Some(address) = temporary {
            self.patch_temporary(self.mapped_address(address))?;
        }
        if let Some(event) = self.pending_event.take() {
            if unsafe { ContinueDebugEvent(event.process_id, event.thread_id, event.continue_status) } == 0 {
                self.pending_event = Some(event);
                return Err(last_error("continuing the stopped debug event"));
            }
        }
        self.pending_rearm = None;
        self.publish("running", self.current_thread, None, None);
        loop {
            let mut event: DebugEvent = unsafe { std::mem::zeroed() };
            if unsafe { WaitForDebugEvent(&mut event, INFINITE) } == 0 {
                self.publish("stopped", self.current_thread, None, Some(last_error("waiting for a debug event")));
                return Err(last_error("waiting for a debug event"));
            }
            self.current_thread = Some(event.thread_id);
            match event.code {
                CREATE_PROCESS_DEBUG_EVENT => {
                    let info = unsafe { &event.info.create_process };
                    let image_base = info.image_base as usize as u64;
                    if image_base != 0 { self.runtime_base = Some(image_base); }
                    let event_process = info.process;
                    if !event_process.is_null() && event_process != self.process {
                        unsafe { CloseHandle(event_process); }
                    }
                    let event_thread = info.thread;
                    if !event_thread.is_null() {
                        if let Some(old) = self.threads.insert(event.thread_id, event_thread) {
                            if old != event_thread { unsafe { CloseHandle(old); } }
                        }
                    }
                    if !info.file.is_null() { unsafe { CloseHandle(info.file); } }
                    self.sync_points()?;
                    self.apply_watchpoints_all()?;
                    if self.attached {
                        let thread = self.threads.get(&event.thread_id).copied().ok_or_else(|| "The attached process thread handle is unavailable.".to_owned())?;
                        let context = get_context(thread, self.architecture, CONTEXT_CONTROL | CONTEXT_INTEGER)?;
                        let pc = context.pc();
                        self.pending_event = Some(PendingEvent { process_id: event.process_id, thread_id: event.thread_id, continue_status: DBG_CONTINUE });
                        let reason = "attached to process".to_owned();
                        self.last_stop_reason = Some(reason.clone());
                        self.publish("stopped", Some(event.thread_id), Some(pc), Some(reason));
                        return Ok(self.outcome(true));
                    }
                    self.continue_event(&event, DBG_CONTINUE)?;
                }
                CREATE_THREAD_DEBUG_EVENT => {
                    let info = unsafe { &event.info.create_thread };
                    self.threads.insert(event.thread_id, info.thread);
                    self.apply_watchpoints_for(event.thread_id)?;
                    self.continue_event(&event, DBG_CONTINUE)?;
                }
                EXIT_THREAD_DEBUG_EVENT => {
                    if let Some(thread) = self.threads.remove(&event.thread_id) { unsafe { CloseHandle(thread); } }
                    self.continue_event(&event, DBG_CONTINUE)?;
                }
                EXIT_PROCESS_DEBUG_EVENT => {
                    let code = unsafe { event.info.exit.exit_code };
                    self.exit_code = Some(code);
                    self.exited = true;
                    *self.control.process.lock().unwrap_or_else(|poison| poison.into_inner()) = None;
                    let process = self.process;
                    self.process = null_mut();
                    self.pending_event = None;
                    self.continue_event(&event, DBG_CONTINUE)?;
                    if !process.is_null() { unsafe { CloseHandle(process); } }
                    for (_, thread) in std::mem::take(&mut self.threads) { unsafe { CloseHandle(thread); } }
                    self.join_readers();
                    self.publish("exited", Some(event.thread_id), None, Some(format!("process exited with code {code}")));
                    return Ok(self.outcome(false));
                }
                LOAD_DLL_DEBUG_EVENT => {
                    let info = unsafe { &event.info.load_dll };
                    if !info.file.is_null() { unsafe { CloseHandle(info.file); } }
                    self.continue_event(&event, DBG_CONTINUE)?;
                }
                UNLOAD_DLL_DEBUG_EVENT => self.continue_event(&event, DBG_CONTINUE)?,
                OUTPUT_DEBUG_STRING_EVENT => {
                    let info = unsafe { &event.info.debug_string };
                    let count = usize::from(info.length).saturating_mul(if info.unicode != 0 { 2 } else { 1 });
                    if count > 0 && !info.data.is_null() {
                        if let Ok(bytes) = self.read_memory(info.data as usize as u64, count) {
                            let text = if info.unicode != 0 {
                                let words = bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect::<Vec<_>>();
                                String::from_utf16_lossy(&words)
                            } else { String::from_utf8_lossy(&bytes).into_owned() };
                            let mut capture = self.stdout.lock().unwrap_or_else(|poison| poison.into_inner());
                            capture.observed = capture.observed.saturating_add(text.len() as u64);
                            append_capture(&mut capture, text.as_bytes());
                        }
                    }
                    self.continue_event(&event, DBG_CONTINUE)?;
                }
                EXCEPTION_DEBUG_EVENT => {
                    let exception = unsafe { &event.info.exception };
                    let code = exception.record.code;
                    let address = exception.record.address as usize as u64;
                    let wx86_breakpoint = self.architecture == CpuArchitecture::X86 && code == STATUS_WX86_BREAKPOINT;
                    let wx86_single_step = self.architecture == CpuArchitecture::X86 && code == STATUS_WX86_SINGLE_STEP;
                    if wx86_breakpoint && self.find_breakpoint(address).is_none() && !self.temporary.contains_key(&address) {
                        self.first_breakpoint_seen = true;
                        self.continue_event(&event, DBG_CONTINUE)?;
                        continue;
                    }
                    if self.architecture == CpuArchitecture::Arm64 && (code == EXCEPTION_BREAKPOINT || code == EXCEPTION_SINGLE_STEP) {
                        if let Some(number) = self.watchpoint_exception_hit(&exception.record) {
                            let thread = self.threads.get(&event.thread_id).copied().ok_or_else(|| "The watchpoint thread handle is unavailable.".to_owned())?;
                            let context = get_context(thread, self.architecture, CONTEXT_CONTROL | CONTEXT_INTEGER)?;
                            if code == EXCEPTION_BREAKPOINT { self.pending_watch_step = Some(event.thread_id); }
                            self.pending_event = Some(PendingEvent { process_id: event.process_id, thread_id: event.thread_id, continue_status: DBG_CONTINUE });
                            let reason = format!("watchpoint {number}");
                            self.last_stop_reason = Some(reason.clone());
                            self.publish("stopped", Some(event.thread_id), Some(context.pc()), Some(reason));
                            return Ok(self.outcome(true));
                        }
                    }
                    let arm64_software_breakpoint = self.is_arm64_code(address)
                        && code == EXCEPTION_ILLEGAL_INSTRUCTION
                        && (self.find_breakpoint(address).is_some() || self.temporary.contains_key(&address));
                    if code == EXCEPTION_BREAKPOINT || arm64_software_breakpoint || wx86_breakpoint {
                        if self.control.interrupt_requested.swap(false, Ordering::AcqRel) {
                            let thread = self.threads.get(&event.thread_id).copied().ok_or_else(|| "The interrupted thread handle is unavailable.".to_owned())?;
                            let context = get_context(thread, self.architecture, CONTEXT_CONTROL | CONTEXT_INTEGER)?;
                            let pc = context.pc();
                            self.pending_event = Some(PendingEvent { process_id: event.process_id, thread_id: event.thread_id, continue_status: DBG_CONTINUE });
                            self.last_stop_reason = Some("signal SIGINT".into());
                            self.publish("stopped", Some(event.thread_id), Some(pc), self.last_stop_reason.clone());
                            return Ok(self.outcome(true));
                        }
                        if let Some(hit) = self.find_breakpoint(address) {
                            self.unpatch(hit)?;
                            let thread = self.threads.get(&event.thread_id).copied().ok_or_else(|| "The breakpoint thread handle is unavailable.".to_owned())?;
                            let mut context = get_context(thread, self.architecture, CONTEXT_CONTROL | CONTEXT_INTEGER)?;
                            context.set_pc(hit);
                            set_context(thread, self.architecture, &context)?;
                            self.pending_rearm = Some(hit);
                            self.pending_event = Some(PendingEvent { process_id: event.process_id, thread_id: event.thread_id, continue_status: DBG_CONTINUE });
                            let number = self.points.iter().find(|point| point.enabled && matches!(point.kind, PointKind::Software) && self.mapped_address(point.address) == hit).map(|point| point.number);
                            let reason = number.map_or_else(|| "breakpoint".into(), |value| format!("breakpoint {value}"));
                            self.last_stop_reason = Some(reason.clone());
                            self.publish("stopped", Some(event.thread_id), Some(hit), Some(reason));
                            return Ok(self.outcome(true));
                        }
                        if self.temporary.contains_key(&address) {
                            self.unpatch_temporary(address)?;
                            let thread = self.threads.get(&event.thread_id).copied().ok_or_else(|| "The breakpoint thread handle is unavailable.".to_owned())?;
                            let mut context = get_context(thread, self.architecture, CONTEXT_CONTROL | CONTEXT_INTEGER)?;
                            context.set_pc(address);
                            set_context(thread, self.architecture, &context)?;
                            self.pending_event = Some(PendingEvent { process_id: event.process_id, thread_id: event.thread_id, continue_status: DBG_CONTINUE });
                            let reason = "end-stepping-range".to_owned();
                            self.last_stop_reason = Some(reason.clone());
                            self.publish("stopped", Some(event.thread_id), Some(address), Some(reason));
                            return Ok(self.outcome(true));
                        }
                        if !self.first_breakpoint_seen {
                            self.first_breakpoint_seen = true;
                            self.continue_event(&event, DBG_CONTINUE)?;
                            continue;
                        }
                    }
                    if code == EXCEPTION_SINGLE_STEP || wx86_single_step {
                        let thread = self.threads.get(&event.thread_id).copied().ok_or_else(|| "The stopped thread handle is unavailable.".to_owned())?;
                        let mut context = get_context(thread, self.architecture, CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_DEBUG_REGISTERS)?;
                        let dr6 = context.dr6();
                        let stepping_past_watchpoint = self.pending_watch_step == Some(event.thread_id);
                        let watch = if stepping_past_watchpoint { None } else { self.watch_hit(dr6).or_else(|| self.changed_watchpoint(&mut watch_snapshot)) };
                        if let Some(address) = rearm_after_step.take() {
                            if self.points.iter().any(|point| point.enabled && matches!(point.kind, PointKind::Software) && self.mapped_address(point.address) == address) {
                                self.patch(address)?;
                            }
                            self.pending_rearm = None;
                        }
                        context.set_tf(false);
                        context.set_dr6(0);
                        set_context(thread, self.architecture, &context)?;
                        if stepping_past_watchpoint {
                            self.apply_watchpoints_for(event.thread_id)?;
                            self.pending_watch_step = None;
                        }
                        if expect_step || watch.is_some() {
                            self.pending_event = Some(PendingEvent { process_id: event.process_id, thread_id: event.thread_id, continue_status: DBG_CONTINUE });
                            let pc = context.pc();
                            let reason = watch.map_or_else(|| "single-step".into(), |number| format!("watchpoint {number}"));
                            self.last_stop_reason = Some(reason.clone());
                            self.publish("stopped", Some(event.thread_id), Some(pc), Some(reason));
                            return Ok(self.outcome(true));
                        }
                        self.continue_event(&event, DBG_CONTINUE)?;
                        continue;
                    }
                    if (code == EXCEPTION_BREAKPOINT || wx86_breakpoint) && !self.first_breakpoint_seen {
                        self.first_breakpoint_seen = true;
                        self.continue_event(&event, DBG_CONTINUE)?;
                        continue;
                    }
                    if finish_wait && exception.first_chance != 0 {
                        self.continue_event(&event, DBG_EXCEPTION_NOT_HANDLED)?;
                        continue;
                    }
                    let thread = self.threads.get(&event.thread_id).copied();
                    let pc = thread.and_then(|thread| get_context(thread, self.architecture, CONTEXT_CONTROL).ok()).map(|context| context.pc());
                    let reason = format!("exception 0x{code:08x} at 0x{address:x}");
                    self.pending_event = Some(PendingEvent { process_id: event.process_id, thread_id: event.thread_id, continue_status: DBG_EXCEPTION_NOT_HANDLED });
                    self.last_stop_reason = Some(reason.clone());
                    self.publish("stopped", Some(event.thread_id), pc, Some(reason));
                    return Ok(self.outcome(true));
                }
                RIP_EVENT => {
                    let info = unsafe { event.info.rip };
                    let reason = format!("debug system event {}:{}", info.error, info.kind);
                    self.continue_event(&event, DBG_CONTINUE)?;
                    self.last_stop_reason = Some(reason.clone());
                }
                _ => self.continue_event(&event, DBG_CONTINUE)?,
            }
            let _ = (&mut expect_step, &mut rearm_after_step);
        }
    }

    fn continue_event(&mut self, event: &DebugEvent, status: Dword) -> Result<(), String> {
        if unsafe { ContinueDebugEvent(event.process_id, event.thread_id, status) } == 0 { Err(last_error("continuing a debug event")) } else { Ok(()) }
    }

    fn find_breakpoint(&self, address: u64) -> Option<u64> {
        if self.patches.contains_key(&address) { return Some(address); }
        let prior = address.checked_sub(if self.architecture == CpuArchitecture::Arm64 { 4 } else { 1 })?;
        self.patches.contains_key(&prior).then_some(prior)
    }

    fn watch_hit(&self, dr6: u64) -> Option<u64> {
        let mut slot = 0usize;
        for point in self.points.iter().filter(|point| point.enabled && matches!(point.kind, PointKind::Watch { .. })) {
            if slot < 4 && dr6 & (1 << slot) != 0 { return Some(point.number); }
            slot += 1;
        }
        None
    }

    fn watchpoint_exception_hit(&self, exception: &ExceptionRecord) -> Option<u64> {
        if exception.parameter_count < 2 { return None; }
        let address = exception.information[1] as u64;
        self.points.iter().find_map(|point| match point.kind {
            PointKind::Watch { size, .. } if point.enabled => {
                let start = self.mapped_address(point.address);
                let end = start.saturating_add(u64::from(size));
                (address >= start && address < end).then_some(point.number)
            }
            _ => None,
        })
    }

    fn watch_snapshot(&self) -> Vec<(u64, u64, Vec<u8>)> {
        if self.architecture != CpuArchitecture::Arm64 { return Vec::new(); }
        self.points.iter()
            .filter_map(|point| match point.kind {
                PointKind::Watch { size, access } if point.enabled && !matches!(access, WatchAccess::Read) => {
                    let address = self.mapped_address(point.address);
                    self.read_memory(address, usize::from(size)).ok().map(|bytes| (point.number, address, bytes))
                }
                _ => None,
            })
            .collect()
    }

    fn changed_watchpoint(&self, before: &mut Vec<(u64, u64, Vec<u8>)>) -> Option<u64> {
        for (number, address, bytes) in before.iter_mut() {
            let current = self.read_memory(*address, bytes.len()).ok()?;
            if current != *bytes {
                *bytes = current;
                return Some(*number);
            }
        }
        None
    }

    fn apply_watchpoints_all(&mut self) -> Result<(), String> {
        let ids = self.threads.keys().copied().collect::<Vec<_>>();
        for thread_id in ids { self.apply_watchpoints_for(thread_id)?; }
        Ok(())
    }

    fn apply_watchpoints_for(&mut self, thread_id: u32) -> Result<(), String> {
        let thread = match self.threads.get(&thread_id).copied() { Some(thread) => thread, None => return Ok(()) };
        let watches = self.points.iter().filter(|point| point.enabled && matches!(point.kind, PointKind::Watch { .. })).cloned().collect::<Vec<_>>();
        let limit = if self.architecture == CpuArchitecture::Arm64 { 2 } else { 4 };
        if watches.len() > limit { return Err(format!("The processor supports {limit} hardware watchpoints per thread.")); }
        let mut context = get_context(thread, self.architecture, CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_DEBUG_REGISTERS)?;
        context.clear_debug_registers();
        for (slot, point) in watches.iter().enumerate() {
            let PointKind::Watch { size, access } = point.kind else { continue };
            let address = self.mapped_address(point.address);
            if !matches!(size, 1 | 2 | 4 | 8) { return Err("Hardware watchpoint size must be 1, 2, 4, or 8 bytes.".into()); }
            if address % u64::from(size.max(1)) != 0 { return Err(format!("Watchpoint {} is not aligned to its {}-byte size.", point.number, size)); }
            if self.architecture == CpuArchitecture::X86 && size == 8 { return Err("An 8-byte hardware watchpoint is unavailable for a 32-bit inferior.".into()); }
            if self.architecture != CpuArchitecture::Arm64 && matches!(access, WatchAccess::Read) {
                return Err("Read-only watchpoints are not supported by this processor's hardware debug registers.".into());
            }
            if self.architecture == CpuArchitecture::Arm64 {
                if (address & 7) + u64::from(size) > 8 { return Err("An ARM64 watchpoint must fit within one aligned eight-byte block.".into()); }
            }
            context.set_watch(slot, address, size, access)?;
        }
        set_context(thread, self.architecture, &context)
    }

    fn register_text(&self) -> Result<String, String> {
        let thread_id = self.current_thread.ok_or_else(|| "The program has no current thread.".to_owned())?;
        let thread = self.threads.get(&thread_id).copied().ok_or_else(|| "The current thread handle is unavailable.".to_owned())?;
        let context = get_context(thread, self.architecture, CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_DEBUG_REGISTERS)?;
        Ok(context.format_registers())
    }

    fn register_value(&self, name: &str) -> Result<u64, String> {
        let thread_id = self.current_thread.ok_or_else(|| "The program has no current thread.".to_owned())?;
        let thread = self.threads.get(&thread_id).copied().ok_or_else(|| "The current thread handle is unavailable.".to_owned())?;
        let context = get_context(thread, self.architecture, CONTEXT_CONTROL | CONTEXT_INTEGER)?;
        context.register(name).ok_or_else(|| format!("Unknown register: {name}"))
    }

    fn finish_address(&self) -> Result<Option<u64>, String> {
        let frames = self.stack_frames(2)?;
        let Some(address) = frames.get(1).copied() else { return Ok(None); };
        Ok((address != 0 && !self.read_memory(address, 1)?.is_empty()).then_some(address))
    }

    fn stack_text(&self, limit: usize) -> Result<String, String> {
        let frames = self.stack_frames(limit)?;
        let mut text = String::new();
        for (number, pc) in frames.iter().enumerate() {
            text.push_str(&format!("#{number}  0x{pc:x} in ?? ()\n"));
        }
        Ok(text)
    }

    fn stack_frames(&self, limit: usize) -> Result<Vec<u64>, String> {
        let thread_id = self.current_thread.ok_or_else(|| "No stack.".to_owned())?;
        let thread = self.threads.get(&thread_id).copied().ok_or_else(|| "No stack.".to_owned())?;
        let mut context = get_context(thread, self.architecture, CONTEXT_CONTROL | CONTEXT_INTEGER)?;
        let initial_pc = context.pc();
        if initial_pc == 0 { return Err("No stack.".into()); }

        // DbgHelp keeps process-global state. Serialize it across debugger sessions,
        // then use the platform unwind metadata instead of treating BP as a frame chain.
        let _guard = DBGHELP_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        if unsafe { SymInitializeW(self.process, null(), 1) } == 0 {
            return Err(last_error("initializing Windows stack unwinding"));
        }
        let _symbols = DbgHelpSession(self.process);
        unsafe { SymSetOptions(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS | SYMOPT_AUTO_PUBLICS); }

        let machine = match self.architecture {
            CpuArchitecture::X86 => IMAGE_FILE_MACHINE_I386_DWORD,
            CpuArchitecture::X64 | CpuArchitecture::Arm64Ec => IMAGE_FILE_MACHINE_AMD64_DWORD,
            CpuArchitecture::Arm64 => IMAGE_FILE_MACHINE_ARM64_DWORD,
        };
        let mut frame: DbgStackFrameEx = unsafe { std::mem::zeroed() };
        frame.pc = DbgAddress64 { offset: initial_pc, segment: 0, mode: ADDR_MODE_FLAT };
        frame.frame = DbgAddress64 { offset: context.bp(), segment: 0, mode: ADDR_MODE_FLAT };
        frame.stack = DbgAddress64 { offset: context.sp(), segment: 0, mode: ADDR_MODE_FLAT };
        frame.stack_frame_size = std::mem::size_of::<DbgStackFrameEx>() as Dword;
        frame.inline_frame_context = INLINE_FRAME_CONTEXT_IGNORE;
        let count = limit.max(1).min(256);

        if self.architecture == CpuArchitecture::Arm64Ec {
            let CpuContext::X64(amd64_context) = context else {
                return Err("The ARM64EC thread did not provide an AMD64-compatible context.".into());
            };
            return self.stack_frames_arm64ec(thread, frame, amd64_context, initial_pc, count);
        }

        let mut frames = vec![initial_pc];
        let mut prior_stack = frame.stack.offset;
        let mut primed = false;
        while frames.len() < count {
            unsafe { SetLastError(0); }
            let walked = unsafe {
                StackWalk2(
                    machine,
                    self.process,
                    thread,
                    &mut frame,
                    context.as_mut_ptr(),
                    None,
                    Some(SymFunctionTableAccess64),
                    Some(SymGetModuleBase64),
                    None,
                    (self.architecture == CpuArchitecture::Arm64).then_some(target_attribute_value),
                    0,
                )
            };
            if walked == 0 {
                if frames.len() == 1 {
                    let error = unsafe { GetLastError() };
                    if self.architecture == CpuArchitecture::X64 {
                        let fallback = self.x64_frame_chain(initial_pc, context.sp(), context.bp(), count);
                        if fallback.len() > 1 { return Ok(fallback); }
                    }
                    return Err(format!("Windows could not unwind a caller frame at 0x{initial_pc:x} (machine 0x{machine:x}, stack 0x{prior_stack:x}, DbgHelp error {error})."));
                }
                break;
            }
            let next_pc = frame.pc.offset;
            let next_stack = frame.stack.offset;
            let current_pc = *frames.last().unwrap();
            if next_pc == current_pc && next_stack == prior_stack {
                if !primed {
                    primed = true;
                    continue;
                }
                if frames.len() == 1 {
                    return Err(format!("Windows returned an invalid unwind frame after 0x{initial_pc:x} (PC 0x{next_pc:x}, stack 0x{next_stack:x})."));
                }
                break;
            }
            if next_pc == 0 || next_stack < prior_stack { break; }
            frames.push(next_pc);
            prior_stack = next_stack;
        }
        Ok(frames)
    }

    fn stack_frames_arm64ec(
        &self,
        thread: Handle,
        mut frame: DbgStackFrameEx,
        mut amd64_context: Context64,
        initial_pc: u64,
        count: usize,
    ) -> Result<Vec<u64>, String> {
        let mut arm64_context = arm64ec_context_for_unwind(&amd64_context);
        let mut frames = vec![initial_pc];
        let mut prior_stack = frame.stack.offset;
        let mut preferred_machine = IMAGE_FILE_MACHINE_ARM64_DWORD;
        let mut primed_machine = None;

        while frames.len() < count {
            let machines = if preferred_machine == IMAGE_FILE_MACHINE_ARM64_DWORD {
                [IMAGE_FILE_MACHINE_ARM64_DWORD, IMAGE_FILE_MACHINE_AMD64_DWORD]
            } else {
                [IMAGE_FILE_MACHINE_AMD64_DWORD, IMAGE_FILE_MACHINE_ARM64_DWORD]
            };
            let current_pc = *frames.last().unwrap_or(&initial_pc);
            let mut advanced = false;
            let mut primed = false;
            let mut arm64_error = 0u32;
            let mut amd64_error = 0u32;

            for machine in machines {
                let mut next_frame = frame;
                let mut next_amd64 = amd64_context.clone();
                let mut next_arm64 = arm64_context.clone();
                sync_unwind_frame(&frame, &mut next_amd64, &mut next_arm64);

                unsafe { SetLastError(0); }
                let walked = if machine == IMAGE_FILE_MACHINE_ARM64_DWORD {
                    unsafe {
                        StackWalk2(
                            IMAGE_FILE_MACHINE_ARM64_DWORD,
                            self.process,
                            thread,
                            &mut next_frame,
                            next_arm64.bytes.as_mut_ptr() as *mut c_void,
                            None,
                            Some(SymFunctionTableAccess64),
                            Some(SymGetModuleBase64),
                            None,
                            Some(target_attribute_value),
                            0,
                        )
                    }
                } else {
                    unsafe {
                        StackWalk2(
                            IMAGE_FILE_MACHINE_AMD64_DWORD,
                            self.process,
                            thread,
                            &mut next_frame,
                            next_amd64.bytes.as_mut_ptr() as *mut c_void,
                            None,
                            Some(SymFunctionTableAccess64),
                            Some(SymGetModuleBase64),
                            None,
                            None,
                            0,
                        )
                    }
                };
                let error = unsafe { GetLastError() };
                if machine == IMAGE_FILE_MACHINE_ARM64_DWORD { arm64_error = error; }
                else { amd64_error = error; }
                if walked == 0 { continue; }

                let next_pc = next_frame.pc.offset;
                let next_stack = next_frame.stack.offset;
                if next_pc == 0 || next_stack < prior_stack || !self.is_executable_address(next_pc) { continue; }

                if next_pc == current_pc && next_stack == prior_stack {
                    if primed_machine != Some(machine) {
                        frame = next_frame;
                        if machine == IMAGE_FILE_MACHINE_ARM64_DWORD {
                            arm64_context = next_arm64;
                            amd64_context = amd64_context_for_arm64ec(&arm64_context, &amd64_context);
                        } else {
                            amd64_context = next_amd64;
                            arm64_context = arm64ec_context_for_unwind(&amd64_context);
                        }
                        preferred_machine = machine;
                        primed_machine = Some(machine);
                        primed = true;
                        break;
                    }
                    continue;
                }

                frame = next_frame;
                prior_stack = next_stack;
                if machine == IMAGE_FILE_MACHINE_ARM64_DWORD {
                    arm64_context = next_arm64;
                    amd64_context = amd64_context_for_arm64ec(&arm64_context, &amd64_context);
                } else {
                    amd64_context = next_amd64;
                    arm64_context = arm64ec_context_for_unwind(&amd64_context);
                }
                frames.push(next_pc);
                preferred_machine = machine;
                primed_machine = None;
                advanced = true;
                break;
            }

            if advanced || primed { continue; }
            let chained = self.arm64ec_frame_chain(
                frame.pc.offset,
                frame.stack.offset,
                frame.frame.offset,
                count.saturating_sub(frames.len()).saturating_add(1),
            );
            for caller in chained.into_iter().skip(1) {
                if frames.len() >= count { break; }
                frames.push(caller);
            }
            if frames.len() == 1 {
                return Err(format!(
                    "Windows could not unwind an ARM64EC caller frame at 0x{initial_pc:x} (ARM64 DbgHelp error {}, AMD64 DbgHelp error {}, stack 0x{:x}).",
                    arm64_error, amd64_error, prior_stack,
                ));
            }
            break;
        }
        Ok(frames)
    }

    fn x64_frame_chain(&self, initial_pc: u64, initial_sp: u64, initial_fp: u64, limit: usize) -> Vec<u64> {
        let count = limit.max(1).min(256);
        let mut frames = vec![initial_pc];
        let mut stack = initial_sp;
        let mut frame = initial_fp;
        let mut visited = BTreeMap::new();
        while frames.len() < count {
            if frame == 0 || frame & 7 != 0 || frame < stack || frame.saturating_sub(stack) > 0x0100_0000 { break; }
            if visited.insert(frame, ()).is_some() { break; }
            let Ok(bytes) = self.read_memory(frame, 16) else { break; };
            if bytes.len() != 16 { break; }
            let caller_frame = u64::from_le_bytes(bytes[..8].try_into().unwrap());
            let caller_pc = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
            if !self.is_executable_address(caller_pc) { break; }
            frames.push(caller_pc);
            if caller_frame == 0 || caller_frame <= frame || caller_frame - frame > 0x0100_0000 || caller_frame & 7 != 0 { break; }
            stack = frame.saturating_add(16);
            frame = caller_frame;
        }
        if frames.len() > 1 || frames.len() >= count { return frames; }

        // Loader entry frames can lack usable unwind metadata and a frame pointer.
        // Accept a stack value only when it points into executable memory and follows a call.
        let Ok(stack_bytes) = self.read_memory(initial_sp, 0x2000) else { return frames; };
        let mut seen = BTreeMap::new();
        for word in stack_bytes.chunks_exact(8) {
            let candidate = u64::from_le_bytes(word.try_into().unwrap());
            if candidate == initial_pc || !self.is_executable_address(candidate) || !self.is_x64_call_return(candidate) { continue; }
            if seen.insert(candidate, ()).is_none() {
                frames.push(candidate);
                if frames.len() >= count { break; }
            }
        }
        frames
    }

    fn is_x64_call_return(&self, return_address: u64) -> bool {
        if return_address < 15 { return false; }
        let Ok(code) = self.read_memory(return_address - 15, 15) else { return false; };
        if code.len() != 15 { return false; }
        for start in 0..code.len() {
            let mut at = start;
            while at < code.len() && matches!(code[at], 0x66 | 0x67 | 0xf2 | 0xf3 | 0x2e | 0x36 | 0x3e | 0x26 | 0x64 | 0x65 | 0x40..=0x4f) { at += 1; }
            let Some(opcode) = code.get(at).copied() else { continue; };
            if opcode == 0xe8 && at + 5 == code.len() { return true; }
            if opcode != 0xff { continue; }
            let Some(modrm) = code.get(at + 1).copied() else { continue; };
            if (modrm >> 3) & 7 != 2 { continue; }
            let mode = modrm >> 6;
            let rm = modrm & 7;
            let mut end = at + 2;
            if mode != 3 && rm == 4 {
                let Some(sib) = code.get(end).copied() else { continue; };
                end += 1;
                if mode == 0 && sib & 7 == 5 { end += 4; }
            } else if mode == 0 && rm == 5 {
                end += 4;
            }
            match mode { 1 => end += 1, 2 => end += 4, _ => {} }
            if end == code.len() { return true; }
        }
        false
    }

    fn arm64ec_frame_chain(&self, initial_pc: u64, initial_sp: u64, initial_fp: u64, limit: usize) -> Vec<u64> {
        let mut frames = vec![initial_pc];
        let mut stack = initial_sp;
        let mut frame = initial_fp;
        let mut visited = BTreeMap::new();
        let count = limit.max(1).min(256);
        while frames.len() < count {
            if frame == 0 || frame & 7 != 0 || frame < stack || frame.saturating_sub(stack) > 0x0100_0000 {
                break;
            }
            if visited.insert(frame, ()).is_some() { break; }
            let Ok(bytes) = self.read_memory(frame, 16) else { break; };
            if bytes.len() != 16 { break; }
            let caller_frame = u64::from_le_bytes(bytes[..8].try_into().unwrap());
            let caller_pc = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
            if !self.is_executable_address(caller_pc) { break; }
            frames.push(caller_pc);
            if caller_frame == 0 || caller_frame <= frame || caller_frame - frame > 0x0100_0000 || caller_frame & 7 != 0 {
                break;
            }
            stack = frame.saturating_add(16);
            frame = caller_frame;
        }
        frames
    }

    fn detach(&mut self) -> Result<Outcome, String> {
        if self.exited { return Ok(self.outcome(false)); }
        for address in self.patches.keys().copied().collect::<Vec<_>>() { self.unpatch(address)?; }
        for address in self.temporary.keys().copied().collect::<Vec<_>>() { self.unpatch_temporary(address)?; }
        let thread_ids = self.threads.keys().copied().collect::<Vec<_>>();
        for tid in thread_ids {
            if let Some(thread) = self.threads.get(&tid).copied() {
                if let Ok(mut context) = get_context(thread, self.architecture, CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_DEBUG_REGISTERS) {
                    context.clear_debug_registers();
                    let _ = set_context(thread, self.architecture, &context);
                }
            }
        }
        if let Some(event) = self.pending_event.clone() {
            if unsafe { ContinueDebugEvent(event.process_id, event.thread_id, DBG_CONTINUE) } == 0 { return Err(last_error("releasing the stopped event before detach")); }
            self.pending_event = None;
            self.publish("running", self.current_thread, None, Some("detaching from process".into()));
        }
        if unsafe { DebugActiveProcessStop(self.process_id) } == 0 {
            let error = last_error("detaching from the process");
            self.publish("running", self.current_thread, None, Some(format!("detach failed: {error}")));
            return Err(error);
        }
        *self.control.process.lock().unwrap_or_else(|poison| poison.into_inner()) = None;
        if !self.process.is_null() { unsafe { CloseHandle(self.process); } self.process = null_mut(); }
        for (_, thread) in std::mem::take(&mut self.threads) { unsafe { CloseHandle(thread); } }
        self.attached = false;
        self.exited = true;
        self.publish("detached", None, None, Some("debugger detached".into()));
        Ok(self.outcome(false))
    }

    fn terminate(&mut self) -> Result<Outcome, String> {
        if self.exited { return Ok(self.outcome(false)); }
        if self.process.is_null() { return Err("The process handle is unavailable.".into()); }
        Interrupter { control: self.control.clone(), view: self.view.clone() }.terminate()?;
        if let Some(event) = self.pending_event.take() {
            if unsafe { ContinueDebugEvent(event.process_id, event.thread_id, DBG_CONTINUE) } == 0 {
                self.pending_event = Some(event);
                return Err(last_error("releasing the stopped event during termination"));
            }
        }
        loop {
            let mut event: DebugEvent = unsafe { std::mem::zeroed() };
            if unsafe { WaitForDebugEvent(&mut event, INFINITE) } == 0 { return Err(last_error("waiting for process termination")); }
            if event.code == EXIT_PROCESS_DEBUG_EVENT {
                self.exit_code = Some(unsafe { event.info.exit.exit_code });
                self.exited = true;
                let process = self.process;
                self.process = null_mut();
                *self.control.process.lock().unwrap_or_else(|poison| poison.into_inner()) = None;
                self.continue_event(&event, DBG_CONTINUE)?;
                if !process.is_null() { unsafe { CloseHandle(process); } }
                for (_, thread) in std::mem::take(&mut self.threads) { unsafe { CloseHandle(thread); } }
                self.join_readers();
                self.publish("exited", Some(event.thread_id), None, Some("process terminated by debugger".into()));
                return Ok(self.outcome(false));
            }
            if event.code == CREATE_PROCESS_DEBUG_EVENT {
                let info = unsafe { &event.info.create_process };
                if !info.file.is_null() { unsafe { CloseHandle(info.file); } }
            } else if event.code == CREATE_THREAD_DEBUG_EVENT {
                let info = unsafe { &event.info.create_thread };
                self.threads.insert(event.thread_id, info.thread);
            } else if event.code == EXIT_THREAD_DEBUG_EVENT {
                if let Some(thread) = self.threads.remove(&event.thread_id) { unsafe { CloseHandle(thread); } }
            } else if event.code == LOAD_DLL_DEBUG_EVENT {
                let info = unsafe { &event.info.load_dll };
                if !info.file.is_null() { unsafe { CloseHandle(info.file); } }
            }
            self.continue_event(&event, DBG_CONTINUE)?;
        }
    }

    fn finish_detached(&mut self) {
        if !self.is_live() { return; }
        if self.attached { let _ = self.detach(); } else { let _ = self.terminate(); }
    }

    fn join_readers(&mut self) {
        if let Some(reader) = self.stdout_reader.take() { let _ = reader.join(); }
        if let Some(reader) = self.stderr_reader.take() { let _ = reader.join(); }
    }

    fn take_capture(capture: &Arc<Mutex<Capture>>, delivered: &mut usize) -> (String, bool, u64, bool) {
        let value = capture.lock().unwrap_or_else(|poison| poison.into_inner());
        let start = (*delivered).min(value.bytes.len());
        let text = String::from_utf8_lossy(&value.bytes[start..]).into_owned();
        *delivered = value.bytes.len();
        (text, value.truncated, value.observed, std::str::from_utf8(&value.bytes).is_err())
    }

    fn outcome(&mut self, stopped: bool) -> Outcome {
        let (stdout, stdout_truncated, _, _) = Self::take_capture(&self.stdout, &mut self.stdout_delivered);
        let (stderr, stderr_truncated, stderr_observed_bytes, stderr_invalid_utf8) = Self::take_capture(&self.stderr, &mut self.stderr_delivered);
        let view = self.view.lock().unwrap_or_else(|poison| poison.into_inner()).clone();
        Outcome {
            stdout, stderr, pid: Some(self.process_id), exit_code: self.exit_code, stopped,
            stop_reason: self.last_stop_reason.clone(), thread_id: view.current_thread, pc: view.program_counter,
            truncated: stdout_truncated || stderr_truncated, path: self.path.clone(), stderr_observed_bytes, stderr_invalid_utf8, stderr_truncated,
        }
    }

    fn query_path(&self) -> Option<String> { query_process_path(self.process) }
}




