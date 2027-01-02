//! In-process Linux ptrace debugger session.

use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

const PTRACE_TRACEME: i32 = 0;
const PTRACE_CONT: i32 = 7;
const PTRACE_ATTACH: i32 = 16;
const PTRACE_DETACH: i32 = 17;
const PTRACE_GETREGS: i32 = 12;
const PTRACE_SETREGS: i32 = 13;
const PTRACE_PEEKDATA: i32 = 2;
const PTRACE_POKEDATA: i32 = 5;
const PTRACE_SINGLESTEP: i32 = 9;
const WNOHANG: i32 = 1;
const SIGSTOP: i32 = 19;
const SIGCONT: i32 = 18;

unsafe extern "C" {
    fn ptrace(request: i32, pid: i32, addr: *mut core::ffi::c_void, data: *mut core::ffi::c_void) -> isize;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn kill(pid: i32, signal: i32) -> i32;
    fn __errno_location() -> *mut i32;
}

#[derive(Default)]
pub struct Debugger {
    pid: Option<i32>,
    attached: bool,
    stopped: bool,
    exited: bool,
    breakpoints: std::collections::BTreeMap<u64, u8>,
    stdout: Option<super::debug_runtime::OutputPump>,
    stderr: Option<super::debug_runtime::ErrorPump>,
    stdout_invalid_noted: bool,
}

pub struct CapturedLines {
    pub lines: Vec<String>,
    pub invalid_utf8: bool,
    pub truncated: bool,
}

#[derive(Clone)]
pub struct Snapshot {
    pub pid: Option<u32>,
    pub attached: bool,
    pub state: &'static str,
    pub pc: Option<u64>,
    pub exit_code: Option<i32>,
}

/// The state of a traced target as observed by a non-blocking poll.
///
/// `Running` means the target is executing and no stop is pending.
/// `Exited` means the target is gone. `Stopped` reports the signal that
/// stopped the target and the trap address it is sitting on, when the stop
/// was one of this session's own breakpoints.
pub enum TargetTrap {
    Running,
    Exited,
    Stopped { signal: i32, breakpoint: Option<u64> },
}

#[repr(C)]
#[derive(Default)]
struct UserRegs {
    r15: u64, r14: u64, r13: u64, r12: u64, rbp: u64, rbx: u64,
    r11: u64, r10: u64, r9: u64, r8: u64, rax: u64, rcx: u64,
    rdx: u64, rsi: u64, rdi: u64, orig_rax: u64, rip: u64, cs: u64,
    eflags: u64, rsp: u64, ss: u64, fs_base: u64, gs_base: u64,
    ds: u64, es: u64, fs: u64, gs: u64,
}

/// The x86-64 register file of a stopped target.
///
/// The names are the ones an analyst writes; the values are the raw machine
/// words the kernel reports. Segment selectors are readable but not writable:
/// changing one under a running program would change the address space the
/// program is running in, not a value the program owns.
#[derive(Clone, Copy, Debug, Default)]
pub struct RegisterFile {
    pub rax: u64, pub rbx: u64, pub rcx: u64, pub rdx: u64,
    pub rsi: u64, pub rdi: u64, pub rbp: u64, pub rsp: u64,
    pub r8: u64, pub r9: u64, pub r10: u64, pub r11: u64,
    pub r12: u64, pub r13: u64, pub r14: u64, pub r15: u64,
    pub rip: u64, pub eflags: u64, pub orig_rax: u64,
    pub cs: u64, pub ss: u64, pub ds: u64, pub es: u64, pub fs: u64, pub gs: u64,
    pub fs_base: u64, pub gs_base: u64,
}

/// The registers this build can read.
pub const READABLE_REGISTERS: &[&str] = &[
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    "rip", "eflags", "orig_rax",
    "cs", "ss", "ds", "es", "fs", "gs", "fs_base", "gs_base",
];

/// The registers this build can write.
pub const WRITABLE_REGISTERS: &[&str] = &[
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    "rip", "eflags",
];

impl RegisterFile {
    /// The value of one register, by name.
    pub fn get(&self, name: &str) -> Option<u64> {
        Some(match name {
            "rax" => self.rax, "rbx" => self.rbx, "rcx" => self.rcx, "rdx" => self.rdx,
            "rsi" => self.rsi, "rdi" => self.rdi, "rbp" => self.rbp, "rsp" => self.rsp,
            "r8" => self.r8, "r9" => self.r9, "r10" => self.r10, "r11" => self.r11,
            "r12" => self.r12, "r13" => self.r13, "r14" => self.r14, "r15" => self.r15,
            "rip" => self.rip, "eflags" => self.eflags, "orig_rax" => self.orig_rax,
            "cs" => self.cs, "ss" => self.ss, "ds" => self.ds, "es" => self.es,
            "fs" => self.fs, "gs" => self.gs, "fs_base" => self.fs_base, "gs_base" => self.gs_base,
            _ => return None,
        })
    }

    /// Put a value into one register, by name.
    ///
    /// The registers this build can write are named once, in
    /// `WRITABLE_REGISTERS`, and that list is what this method obeys: a
    /// name the list does not carry is refused and the value is left alone.
    pub fn set(&mut self, name: &str, value: u64) -> bool {
        if !WRITABLE_REGISTERS.contains(&name) {
            return false;
        }
        match name {
            "rax" => self.rax = value, "rbx" => self.rbx = value, "rcx" => self.rcx = value,
            "rdx" => self.rdx = value, "rsi" => self.rsi = value, "rdi" => self.rdi = value,
            "rbp" => self.rbp = value, "rsp" => self.rsp = value,
            "r8" => self.r8 = value, "r9" => self.r9 = value, "r10" => self.r10 = value,
            "r11" => self.r11 = value, "r12" => self.r12 = value, "r13" => self.r13 = value,
            "r14" => self.r14 = value, "r15" => self.r15 = value,
            "rip" => self.rip = value, "eflags" => self.eflags = value,
            _ => return false,
        }
        true
    }

    /// The register file as the kernel reported it.
    fn capture(regs: &UserRegs) -> Self {
        Self {
            rax: regs.rax, rbx: regs.rbx, rcx: regs.rcx, rdx: regs.rdx,
            rsi: regs.rsi, rdi: regs.rdi, rbp: regs.rbp, rsp: regs.rsp,
            r8: regs.r8, r9: regs.r9, r10: regs.r10, r11: regs.r11,
            r12: regs.r12, r13: regs.r13, r14: regs.r14, r15: regs.r15,
            rip: regs.rip, eflags: regs.eflags, orig_rax: regs.orig_rax,
            cs: regs.cs, ss: regs.ss, ds: regs.ds, es: regs.es,
            fs: regs.fs, gs: regs.gs, fs_base: regs.fs_base, gs_base: regs.gs_base,
        }
    }

    /// Put the register file back into the kernel's own layout.
    fn restore(&self, regs: &mut UserRegs) {
        regs.rax = self.rax; regs.rbx = self.rbx; regs.rcx = self.rcx; regs.rdx = self.rdx;
        regs.rsi = self.rsi; regs.rdi = self.rdi; regs.rbp = self.rbp; regs.rsp = self.rsp;
        regs.r8 = self.r8; regs.r9 = self.r9; regs.r10 = self.r10; regs.r11 = self.r11;
        regs.r12 = self.r12; regs.r13 = self.r13; regs.r14 = self.r14; regs.r15 = self.r15;
        regs.rip = self.rip; regs.eflags = self.eflags; regs.orig_rax = self.orig_rax;
        regs.cs = self.cs; regs.ss = self.ss; regs.ds = self.ds; regs.es = self.es;
        regs.fs = self.fs; regs.gs = self.gs; regs.fs_base = self.fs_base; regs.gs_base = self.gs_base;
    }
}

/// The register file as name and value pairs, in the order the names are
/// listed. The list is fixed, so two reads of the same target compare the
/// same way.
pub fn register_pairs(file: &RegisterFile) -> Vec<(String, u64)> {
    READABLE_REGISTERS
        .iter()
        .filter_map(|name| file.get(name).map(|value| ((*name).to_owned(), value)))
        .collect()
}

impl Debugger {
    pub fn process_id(&self) -> Option<u32> { self.pid.map(|pid| pid as u32) }

    pub fn launch(path: Option<&str>, tty: Option<&str>) -> Result<Self, String> {
        let Some(path) = path else { return Ok(Self::default()); };
        Self::launch_command(path, &[], tty, true)
    }

    /// Launch a target with its own arguments, held at its first stop.
    ///
    /// The child asks the kernel to trace it before it runs the program, so the
    /// target stays at its first stop until the caller resumes it. The
    /// arguments are the target's own; the tracer never rewrites them.
    pub fn launch_arguments(program: &str, arguments: &[String]) -> Result<Self, String> {
        Self::launch_command(program, arguments, None, false)
    }

    pub fn drain_stdout(&mut self) -> CapturedLines {
        let Some(pump) = self.stdout.as_ref() else {
            return CapturedLines { lines: Vec::new(), invalid_utf8: false, truncated: false };
        };
        let lines = pump.drain();
        let invalid_utf8 = pump.invalid_utf8() && !self.stdout_invalid_noted;
        if invalid_utf8 {
            self.stdout_invalid_noted = true;
        }
        CapturedLines { lines, invalid_utf8, truncated: pump.truncated() }
    }

    pub fn take_stderr(&mut self) -> Option<(String, u64, bool, bool)> {
        self.stderr.as_ref().map(|pump| pump.take())
    }

    fn launch_command(program: &str, arguments: &[String], tty: Option<&str>, capture_stdio: bool) -> Result<Self, String> {
        let mut command = Command::new(program);
        command.args(arguments);
        // A caller-selected TTY already owns the inferior's descriptors.
        // Piping them would take those bytes off the terminal the caller named.
        let capture = capture_stdio && tty.is_none();
        if let Some(tty) = tty {
            let file = std::fs::OpenOptions::new().read(true).write(true).open(tty)
                .map_err(|error| format!("Could not open inferior TTY: {error}"))?;
            let input = file.try_clone().map_err(|error| error.to_string())?;
            let output = file.try_clone().map_err(|error| error.to_string())?;
            command.stdin(Stdio::from(input)).stdout(Stdio::from(output)).stderr(Stdio::from(file));
        } else if capture {
            command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        } else {
            command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        }
        // SAFETY: pre_exec runs after fork and before exec; ptrace(TRACEME) is async-signal-safe.
        unsafe { command.pre_exec(|| {
            if ptrace(PTRACE_TRACEME, 0, std::ptr::null_mut(), std::ptr::null_mut()) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }); }
        let mut child = command.spawn().map_err(|error| format!("Could not launch inferior: {error}"))?;
        let stdout_pump = if capture { child.stdout.take().map(super::debug_runtime::OutputPump::spawn) } else { None };
        let stderr_pump = if capture { child.stderr.take().map(super::debug_runtime::ErrorPump::spawn) } else { None };
        let pid = child.id() as i32;
        let mut status = 0;
        if unsafe { waitpid(pid, &mut status, 0) } != pid || !wait_stopped(status) {
            let _ = child.kill();
            return Err("Inferior did not reach its initial ptrace stop.".into());
        }
        // Drop Child without killing the traced process; it is now owned by ptrace session.
        std::mem::forget(child);
        Ok(Self {
            pid: Some(pid),
            attached: false,
            stopped: true,
            exited: false,
            breakpoints: Default::default(),
            stdout: stdout_pump,
            stderr: stderr_pump,
            stdout_invalid_noted: false,
        })
    }

    pub fn attach(&mut self, pid: i32) -> Result<(), String> {
        if pid <= 0 { return Err("attach requires a positive process ID".into()); }
        if self.pid.is_some() { return Err("An inferior is already active.".into()); }
        if unsafe { ptrace(PTRACE_ATTACH, pid, std::ptr::null_mut(), std::ptr::null_mut()) } == -1 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let mut status = 0;
        if unsafe { waitpid(pid, &mut status, 0) } != pid || !wait_stopped(status) {
            return Err("Attached process did not stop.".into());
        }
        self.pid = Some(pid);
        self.attached = true;
        self.stopped = true;
        self.exited = false;
        self.breakpoints.clear();
        Ok(())
    }

    pub fn continue_execution(&mut self) -> Result<String, String> {
        let pid = self.pid.ok_or_else(|| "The program is not being run.".to_owned())?;
        if self.exited { return Err("The program has exited.".into()); }
        self.step_over_breakpoint(pid)?;
        if unsafe { ptrace(PTRACE_CONT, pid, std::ptr::null_mut(), std::ptr::null_mut()) } == -1 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        self.stopped = false;
        let mut status = 0;
        let result = unsafe { waitpid(pid, &mut status, WNOHANG) };
        if result == pid {
            if wait_stopped(status) { self.stopped = true; return Ok(format!("Program received signal SIGSTOP, Stopped (signal).\n")); }
            self.exited = true;
            self.pid = None;
            return Ok("[Inferior exited]\n".into());
        }
        Ok("Continuing.\n".into())
    }

    pub fn set_breakpoint(&mut self, address: u64) -> Result<(), String> {
        #[cfg(not(target_arch = "x86_64"))]
        { let _ = address; return Err("Native software breakpoints are currently available only for x86_64 Linux.".into()); }
        #[cfg(target_arch = "x86_64")]
        {
            let pid = self.stopped_pid()?;
            if self.breakpoints.contains_key(&address) { return Ok(()); }
            let word = self.peek_word(pid, address)?;
            let original = word as u8;
            self.poke_word(pid, address, (word & !0xff) | 0xcc)?;
            self.breakpoints.insert(address, original);
            Ok(())
        }
    }

    pub fn remove_breakpoint(&mut self, address: u64) -> Result<(), String> {
        let Some(original) = self.breakpoints.get(&address).copied() else { return Ok(()); };
        // A target that has exited took its memory with it, so the trap byte is
        // already gone. The hook is forgotten and the removal succeeds.
        let Some(pid) = self.pid else {
            self.breakpoints.remove(&address);
            return Ok(());
        };
        if !self.stopped { return Err("The inferior must be stopped to restore a breakpoint byte.".into()); }
        let word = self.peek_word(pid, address)?;
        self.poke_word(pid, address, (word & !0xff) | u64::from(original))?;
        self.breakpoints.remove(&address);
        Ok(())
    }

    /// The state of the target as observed by a non-blocking poll.
    ///
    /// `Running` means the target is executing and no stop is pending.
    /// `Exited` means the target is gone. `Stopped` reports the signal that
    /// stopped the target and the trap address it is sitting on, when the stop
    /// was one of this session's own breakpoints.
    pub fn poll_trap(&mut self) -> Result<TargetTrap, String> {
        if self.exited { return Ok(TargetTrap::Exited); }
        let Some(pid) = self.pid else { return Ok(TargetTrap::Exited); };
        if self.stopped {
            let breakpoint = self.breakpoint_at_stop()?;
            return Ok(TargetTrap::Stopped { signal: 0, breakpoint });
        }
        let mut status = 0;
        let result = unsafe { waitpid(pid, &mut status, WNOHANG) };
        if result == 0 { return Ok(TargetTrap::Running); }
        if result < 0 { return Err(std::io::Error::last_os_error().to_string()); }
        if !wait_stopped(status) {
            self.exited = true;
            self.pid = None;
            return Ok(TargetTrap::Exited);
        }
        self.stopped = true;
        let signal = status & 0x7f;
        let breakpoint = self.breakpoint_at_stop()?;
        Ok(TargetTrap::Stopped { signal, breakpoint })
    }

    /// The trap address the target is currently sitting on.
    ///
    /// A breakpoint trap leaves the instruction pointer one byte past the
    /// trap byte, so the address is one below the instruction pointer.
    pub fn breakpoint_at_stop(&mut self) -> Result<Option<u64>, String> {
        #[cfg(not(target_arch = "x86_64"))]
        { Ok(None) }
        #[cfg(target_arch = "x86_64")]
        {
            if self.breakpoints.is_empty() { return Ok(None); }
            let Some(pid) = self.pid else { return Ok(None); };
            if !self.stopped { return Ok(None); }
            let regs = self.get_regs(pid)?;
            Ok(regs.rip.checked_sub(1).filter(|address| self.breakpoints.contains_key(address)))
        }
    }

    /// Continue the target from its current stop.
    pub fn resume_target(&mut self) -> Result<(), String> {
        let pid = self.pid.ok_or_else(|| "The program is not being run.".to_owned())?;
        if self.exited { return Err("The program has exited.".into()); }
        if !self.stopped { return Ok(()); }
        if unsafe { ptrace(PTRACE_CONT, pid, std::ptr::null_mut(), std::ptr::null_mut()) } == -1 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        self.stopped = false;
        Ok(())
    }

    /// Stop a running target so that its memory may be written safely.
    ///
    /// The target is stopped with `SIGSTOP` and the stop is observed before
    /// the call returns, so a caller may write into the target while it is
    /// held. The stop is not a breakpoint and leaves no trap byte behind.
    pub fn stop_target(&mut self) -> Result<(), String> {
        let pid = self.pid.ok_or_else(|| "The program is not being run.".to_owned())?;
        if self.exited { return Err("The program has exited.".into()); }
        if self.stopped { return Ok(()); }
        if unsafe { kill(pid, SIGSTOP) } == -1 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let mut status = 0;
        if unsafe { waitpid(pid, &mut status, 0) } != pid {
            return Err(std::io::Error::last_os_error().to_string());
        }
        if !wait_stopped(status) {
            self.exited = true;
            self.pid = None;
            return Err("The target exited before it could be stopped.".into());
        }
        self.stopped = true;
        Ok(())
    }

    /// Step over the trap the target is sitting on, restoring the original byte.
    ///
    /// The trap byte is put back after the single step, so the breakpoint
    /// remains armed for the next call.
    pub fn step_over_trap(&mut self) -> Result<bool, String> {
        let pid = self.pid.ok_or_else(|| "The program is not being run.".to_owned())?;
        self.step_over_breakpoint(pid)
    }

    /// Deliver a signal to the target and let it continue.
    pub fn deliver_signal(&mut self, signal: i32) -> Result<(), String> {
        let pid = self.pid.ok_or_else(|| "The program is not being run.".to_owned())?;
        let data = signal as usize as *mut core::ffi::c_void;
        if unsafe { ptrace(PTRACE_CONT, pid, std::ptr::null_mut(), data) } == -1 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        self.stopped = false;
        Ok(())
    }

    /// The integer argument registers of the stopped target.
    ///
    /// The order is the System V AMD64 calling convention: rdi, rsi, rdx, rcx,
    /// r8, r9. The values are raw; their meaning belongs to the target.
    pub fn argument_registers(&mut self, count: usize) -> Result<Vec<u64>, String> {
        #[cfg(not(target_arch = "x86_64"))]
        { let _ = count; Err("Argument capture is currently available only for x86_64 Linux.".into()) }
        #[cfg(target_arch = "x86_64")]
        {
            let pid = self.pid.ok_or_else(|| "The program is not being run.".to_owned())?;
            if !self.stopped { return Err("The inferior must be stopped to read its argument registers.".into()); }
            let regs = self.get_regs(pid)?;
            let ordered = [regs.rdi, regs.rsi, regs.rdx, regs.rcx, regs.r8, regs.r9];
            Ok(ordered.into_iter().take(count.min(ordered.len())).collect())
        }
    }

    /// The frame-pointer backtrace of the stopped target, as addresses.
    ///
    /// The first address is the instruction pointer; the rest are return
    /// addresses recovered from the frame chain.
    pub fn backtrace_addresses(&mut self, limit: usize) -> Result<Vec<u64>, String> {
        #[cfg(not(target_arch = "x86_64"))]
        { let _ = limit; Err("Native frame-pointer backtraces are currently available only for x86_64 Linux.".into()) }
        #[cfg(target_arch = "x86_64")]
        {
            let pid = self.pid.ok_or_else(|| "The program is not being run.".to_owned())?;
            if !self.stopped { return Err("The inferior must be stopped to read its backtrace.".into()); }
            let regs = self.get_regs(pid)?;
            let mut frames = vec![regs.rip];
            let mut frame = regs.rbp;
            for _ in 1..limit.min(128) {
                if frame == 0 || frame % 8 != 0 { break; }
                let next = self.peek_word(pid, frame)? as u64;
                let ret = self.peek_word(pid, frame + 8)? as u64;
                if next <= frame || ret == 0 { break; }
                frames.push(ret);
                frame = next;
            }
            Ok(frames)
        }
    }

    /// Detach from the target, restoring every trap byte first.
    ///
    /// Detaching is not killing: the target keeps running. A target this
    /// session launched is left running and is reaped by the kernel when it
    /// exits.
    ///
    /// A running target is held with `SIGSTOP` so the trap bytes can be put
    /// back safely. That stop is still pending when the trace is dropped, so
    /// the target is continued with `SIGCONT` afterwards and really does keep
    /// running.
    pub fn detach_target(&mut self) -> Result<(), String> {
        let Some(pid) = self.pid else {
            self.breakpoints.clear();
            return Ok(());
        };
        let mut held_by_signal = false;
        if !self.stopped {
            let _ = unsafe { kill(pid, SIGSTOP) };
            let mut status = 0;
            let _ = unsafe { waitpid(pid, &mut status, 0) };
            self.stopped = true;
            held_by_signal = true;
        }
        let addresses = self.breakpoints.keys().copied().collect::<Vec<_>>();
        for address in addresses {
            self.remove_breakpoint(address)?;
        }
        if unsafe { ptrace(PTRACE_DETACH, pid, std::ptr::null_mut(), std::ptr::null_mut()) } == -1 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        if held_by_signal {
            let _ = unsafe { kill(pid, SIGCONT) };
        }
        self.pid = None;
        self.stopped = false;
        Ok(())
    }

    /// Whether the target is stopped at a debugger stop.
    pub fn is_stopped(&self) -> bool { self.stopped }

    /// Whether the target has exited.
    pub fn is_exited(&self) -> bool { self.exited }

    pub fn step(&mut self) -> Result<String, String> {
        let pid = self.stopped_pid()?;
        if self.step_over_breakpoint(pid)? { return Ok("Single-stepped over breakpoint.\n".into()); }
        if unsafe { ptrace(PTRACE_SINGLESTEP, pid, std::ptr::null_mut(), std::ptr::null_mut()) } == -1 { return Err(std::io::Error::last_os_error().to_string()); }
        self.wait_for_stop(pid)?;
        Ok("Single-stepped.\n".into())
    }

    pub fn next(&mut self) -> Result<String, String> {
        // Conservative next: single-step once. It never runs past an unverified call boundary.
        self.step()
    }

    pub fn read_memory(&mut self, address: u64, count: usize) -> Result<Vec<u8>, String> {
        let pid = self.stopped_pid()?;
        let mut bytes = Vec::with_capacity(count);
        for offset in 0..count {
            let at = address.checked_add(offset as u64).ok_or_else(|| "Memory address overflow.".to_owned())?;
            let aligned = at & !(std::mem::size_of::<usize>() as u64 - 1);
            let word = self.peek_word(pid, aligned)?;
            bytes.push((word >> ((at - aligned) * 8)) as u8);
        }
        Ok(bytes)
    }

    /// The register file of the stopped target.
    ///
    /// A running target is held at a stop first: a register file of a
    /// program that is running describes no moment in particular.
    pub fn register_file(&mut self) -> Result<RegisterFile, String> {
        #[cfg(not(target_arch = "x86_64"))]
        { Err("Native register snapshots are currently available only for x86_64 Linux.".into()) }
        #[cfg(target_arch = "x86_64")]
        {
            let pid = self.hold()?;
            let regs = self.get_regs(pid)?;
            Ok(RegisterFile::capture(&regs))
        }
    }

    /// Write one register of the stopped target and report the value it held.
    ///
    /// The value the register held before the write is returned, so the caller
    /// can record what changed. A register this build cannot write is refused
    /// and the target is left alone.
    pub fn write_register(&mut self, name: &str, value: u64) -> Result<u64, String> {
        #[cfg(not(target_arch = "x86_64"))]
        { let _ = (name, value); Err("Native register writes are currently available only for x86_64 Linux.".into()) }
        #[cfg(target_arch = "x86_64")]
        {
            let pid = self.hold()?;
            let mut file = RegisterFile::capture(&self.get_regs(pid)?);
            let Some(previous) = file.get(name) else {
                return Err(format!("{name} is not a register this build can read."));
            };
            if !file.set(name, value) {
                return Err(format!("{name} is not a register this build can write."));
            }
            let mut regs = self.get_regs(pid)?;
            file.restore(&mut regs);
            if unsafe { ptrace(PTRACE_SETREGS, pid, std::ptr::null_mut(), (&mut regs as *mut UserRegs).cast()) } == -1 {
                return Err(std::io::Error::last_os_error().to_string());
            }
            Ok(previous)
        }
    }

    /// The byte the target's own code holds at an address, when this session
    /// armed a trap there.
    ///
    /// A trap byte is the debugger's, not the program's. A reader that wants
    /// the program's byte asks for it here.
    pub fn original_byte_at(&self, address: u64) -> Option<u8> {
        self.breakpoints.get(&address).copied()
    }

    /// Write bytes into the memory of the stopped target.
    ///
    /// The kernel writes a whole word at a time, so the bytes around the
    /// written range are read, the new bytes are spliced into that word and
    /// the word is written back. The bytes outside the requested range keep
    /// the values they held.
    pub fn write_memory(&mut self, address: u64, bytes: &[u8]) -> Result<(), String> {
        #[cfg(not(target_arch = "x86_64"))]
        { let _ = (address, bytes); Err("Native memory writes are currently available only for x86_64 Linux.".into()) }
        #[cfg(target_arch = "x86_64")]
        {
            let pid = self.hold()?;
            if bytes.is_empty() { return Ok(()); }
            let width = std::mem::size_of::<usize>() as u64;
            let mut written = 0usize;
            while written < bytes.len() {
                let at = address.checked_add(written as u64).ok_or_else(|| "Memory address overflow.".to_owned())?;
                let aligned = at & !(width - 1);
                let offset = (at - aligned) as usize;
                let span = (width as usize - offset).min(bytes.len() - written);
                let mut word = self.peek_word(pid, aligned)?;
                let mut current = Vec::with_capacity(width as usize);
                for index in 0..width as usize {
                    current.push((word >> (index * 8)) as u8);
                }
                current[offset..offset + span].copy_from_slice(&bytes[written..written + span]);
                // A trap byte belongs to the debugger, not to the program.
                // A write that lands on one of them would take the trap away
                // from the target, so the trap is armed again afterwards and
                // the program's own byte at that address becomes the byte
                // the analyst wrote: a reader of that address sees the
                // program's byte, and the trap keeps stopping the target.
                let mut armed: Vec<u64> = self.breakpoints.keys()
                    .copied()
                    .filter(|trap| *trap >= aligned && *trap < aligned + width)
                    .collect();
                armed.sort_unstable();
                for trap in armed {
                    let slot = (trap - aligned) as usize;
                    if slot >= offset && slot < offset + span {
                        if let Some(original) = self.breakpoints.get_mut(&trap) {
                            *original = current[slot];
                        }
                    }
                    current[slot] = 0xcc;
                }
                word = 0u64;
                for (index, byte) in current.iter().enumerate() {
                    word |= u64::from(*byte) << (index * 8);
                }
                self.poke_word(pid, aligned, word)?;
                written += span;
            }
            Ok(())
        }
    }

    /// Single-step the stopped target one instruction and wait for the stop.
    ///
    /// A target parked on a software breakpoint is stepped over that
    /// breakpoint first, so the instruction behind the trap byte runs exactly
    /// once and the trap byte is armed again afterwards.
    pub fn single_step(&mut self) -> Result<(), String> {
        let pid = self.hold()?;
        if self.step_over_breakpoint(pid)? { return Ok(()); }
        if unsafe { ptrace(PTRACE_SINGLESTEP, pid, std::ptr::null_mut(), std::ptr::null_mut()) } == -1 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        self.stopped = false;
        self.wait_for_stop(pid)?;
        Ok(())
    }

    /// Hold the target at a stop and report its process identifier.
    ///
    /// A target that is already stopped stays where it is; a running target
    /// is stopped with `SIGSTOP` and the stop is observed before the call
    /// returns, so the caller may read and write the target while it is
    /// held.
    fn hold(&mut self) -> Result<i32, String> {
        self.stop_target()?;
        self.stopped_pid()
    }

    pub fn backtrace(&mut self, limit: usize) -> Result<String, String> {
        #[cfg(not(target_arch = "x86_64"))]
        { let _ = limit; return Err("Native frame-pointer backtraces are currently available only for x86_64 Linux.".into()); }
        #[cfg(target_arch = "x86_64")]
        {
            let pid = self.stopped_pid()?;
            let regs = self.get_regs(pid)?;
            let mut text = format!("#0  0x{:x} in ?? ()\n", regs.rip);
            let mut frame = regs.rbp;
            for index in 1..limit.min(128) {
                if frame == 0 || frame % 8 != 0 { break; }
                let next = self.peek_word(pid, frame)? as u64;
                let ret = self.peek_word(pid, frame + 8)? as u64;
                if next <= frame || ret == 0 { break; }
                text.push_str(&format!("#{index}  0x{ret:x} in ?? ()\n"));
                frame = next;
            }
            Ok(text)
        }
    }

    fn stopped_pid(&self) -> Result<i32, String> {
        let pid = self.pid.ok_or_else(|| "The program is not being run.".to_owned())?;
        if !self.stopped { return Err("The inferior must be stopped for this operation.".into()); }
        Ok(pid)
    }

    fn peek_word(&self, pid: i32, address: u64) -> Result<u64, String> {
        #[cfg(target_arch = "x86_64")]
        {
            // PEEKDATA may validly return -1, so clear errno before distinguishing an error.
            unsafe { *__errno_location() = 0; }
            let value = unsafe { ptrace(PTRACE_PEEKDATA, pid, address as usize as *mut _, std::ptr::null_mut()) };
            if value == -1 && unsafe { *__errno_location() } != 0 { return Err(std::io::Error::last_os_error().to_string()); }
            Ok(value as u64)
        }
        #[cfg(not(target_arch = "x86_64"))]
        { let _ = (pid, address); Err("Native memory access is currently available only for x86_64 Linux.".into()) }
    }

    fn poke_word(&self, pid: i32, address: u64, value: u64) -> Result<(), String> {
        if unsafe { ptrace(PTRACE_POKEDATA, pid, address as usize as *mut _, value as usize as *mut _) } == -1 { return Err(std::io::Error::last_os_error().to_string()); }
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn get_regs(&self, pid: i32) -> Result<UserRegs, String> {
        let mut regs = UserRegs::default();
        if unsafe { ptrace(PTRACE_GETREGS, pid, std::ptr::null_mut(), (&mut regs as *mut UserRegs).cast()) } == -1 { return Err(std::io::Error::last_os_error().to_string()); }
        Ok(regs)
    }

    fn wait_for_stop(&mut self, pid: i32) -> Result<(), String> {
        let mut status = 0;
        if unsafe { waitpid(pid, &mut status, 0) } != pid { return Err(std::io::Error::last_os_error().to_string()); }
        if !wait_stopped(status) { self.exited = true; self.pid = None; return Err("The inferior exited.".into()); }
        self.stopped = true;
        Ok(())
    }

    fn step_over_breakpoint(&mut self, pid: i32) -> Result<bool, String> {
        #[cfg(target_arch = "x86_64")]
        {
            if !self.stopped || self.breakpoints.is_empty() { return Ok(false); }
            let mut regs = self.get_regs(pid)?;
            let Some(address) = regs.rip.checked_sub(1).filter(|address| self.breakpoints.contains_key(address)) else { return Ok(false); };
            let original = self.breakpoints[&address];
            let word = self.peek_word(pid, address)?;
            self.poke_word(pid, address, (word & !0xff) | u64::from(original))?;
            regs.rip = address;
            if unsafe { ptrace(PTRACE_SETREGS, pid, std::ptr::null_mut(), (&mut regs as *mut UserRegs).cast()) } == -1 { return Err(std::io::Error::last_os_error().to_string()); }
            if unsafe { ptrace(PTRACE_SINGLESTEP, pid, std::ptr::null_mut(), std::ptr::null_mut()) } == -1 { return Err(std::io::Error::last_os_error().to_string()); }
            self.stopped = false;
            self.wait_for_stop(pid)?;
            let word = self.peek_word(pid, address)?;
            self.poke_word(pid, address, (word & !0xff) | 0xcc)?;
            return Ok(true);
        }
        #[cfg(not(target_arch = "x86_64"))]
        { let _ = pid; Ok(false) }
    }

    pub fn registers(&mut self) -> Result<String, String> {
        #[cfg(not(target_arch = "x86_64"))]
        { return Err("Native register snapshots are currently available only for x86_64 Linux.".into()); }
        #[cfg(target_arch = "x86_64")]
        {
            let pid = self.pid.ok_or_else(|| "The program has no registers now.".to_owned())?;
            if !self.stopped {
                if unsafe { kill(pid, SIGSTOP) } == -1 { return Err(std::io::Error::last_os_error().to_string()); }
                let mut status = 0;
                if unsafe { waitpid(pid, &mut status, 0) } != pid || !wait_stopped(status) {
                    self.exited = true;
                    self.pid = None;
                    return Err("The program exited before a register snapshot was available.".into());
                }
                self.stopped = true;
            }
            let mut regs = UserRegs::default();
            if unsafe { ptrace(PTRACE_GETREGS, pid, std::ptr::null_mut(), (&mut regs as *mut UserRegs).cast()) } == -1 {
                return Err(std::io::Error::last_os_error().to_string());
            }
            Ok(format!("rax 0x{:016x}\nrbx 0x{:016x}\nrcx 0x{:016x}\nrdx 0x{:016x}\nrsi 0x{:016x}\nrdi 0x{:016x}\nrbp 0x{:016x}\nrsp 0x{:016x}\nr8  0x{:016x}\nr9  0x{:016x}\nr10 0x{:016x}\nr11 0x{:016x}\nr12 0x{:016x}\nr13 0x{:016x}\nr14 0x{:016x}\nr15 0x{:016x}\nrip 0x{:016x}\neflags 0x{:016x}\n", regs.rax, regs.rbx, regs.rcx, regs.rdx, regs.rsi, regs.rdi, regs.rbp, regs.rsp, regs.r8, regs.r9, regs.r10, regs.r11, regs.r12, regs.r13, regs.r14, regs.r15, regs.rip, regs.eflags))
        }
    }

    pub fn snapshot(&mut self) -> Snapshot {
        if let Some(pid) = self.pid {
            if !self.stopped {
                let mut status = 0;
                if unsafe { waitpid(pid, &mut status, WNOHANG) } == pid {
                    if wait_stopped(status) { self.stopped = true; } else { self.exited = true; self.pid = None; }
                }
            }
        }
        Snapshot { pid: self.pid.map(|pid| pid as u32), attached: self.attached, state: if self.exited { "exited" } else if self.pid.is_none() { "none_observed" } else if self.stopped { "stopped" } else { "running" }, pc: self.stopped.then(|| self.registers().ok()).flatten().and_then(|text| text.lines().find(|line| line.starts_with("rip ")).and_then(|line| u64::from_str_radix(line.split_whitespace().nth(1)?.trim_start_matches("0x"), 16).ok())), exit_code: None }
    }

    pub fn close(&mut self) -> Result<&'static str, String> {
        let Some(pid) = self.pid else { return Ok("none_observed"); };
        let request = if self.attached { PTRACE_DETACH } else { 0 };
        if request == PTRACE_DETACH {
            if !self.stopped {
                let _ = unsafe { kill(pid, SIGSTOP) };
                let mut status = 0;
                let _ = unsafe { waitpid(pid, &mut status, 0) };
                self.stopped = true;
            }
            let addresses = self.breakpoints.keys().copied().collect::<Vec<_>>();
            for address in addresses { self.remove_breakpoint(address)?; }
            if unsafe { ptrace(PTRACE_DETACH, pid, std::ptr::null_mut(), std::ptr::null_mut()) } == -1 { return Err(std::io::Error::last_os_error().to_string()); }
            self.pid = None;
            Ok("detached")
        } else {
            if unsafe { kill(pid, 9) } == -1 && std::io::Error::last_os_error().raw_os_error() != Some(3) { return Err(std::io::Error::last_os_error().to_string()); }
            let mut status = 0; let _ = unsafe { waitpid(pid, &mut status, 0) };
            self.pid = None; self.exited = true; Ok("terminated")
        }
    }
}

fn wait_stopped(status: i32) -> bool { status & 0xff == 0x7f }

/// Reap a child this session launched after it was let go of.
///
/// A child that was launched here stays this process's child until it exits.
/// Left alone it would become a zombie, so the wait happens on a thread of
/// its own and the session does not have to hold the target to collect it.
pub fn reap_in_background(pid: u32) {
    std::thread::Builder::new()
        .name("rea-reap".to_owned())
        .spawn(move || {
            let mut status = 0;
            unsafe { waitpid(pid as i32, &mut status, 0) };
        })
        .ok();
}

pub fn parse_pid(value: &str) -> Result<i32, String> {
    let pid = value.trim().parse::<i32>().map_err(|_| "attach requires a numeric process ID".to_owned())?;
    if pid <= 0 { return Err("attach requires a positive process ID".into()); }
    Ok(pid)
}
