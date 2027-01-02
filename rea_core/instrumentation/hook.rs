//! Native hook descriptors and the first-party trap layer.
//!
//! A hook is a **declarative descriptor**: an address, the event it reports and
//! the capture it asks for. The descriptor is what a session tracks and what a
//! caller reads back; the script that authored it is the authoring surface,
//! not the execution surface. Both are product-owned.
//!
//! The trap mechanism is REA's own. A software breakpoint byte is written into
//! the target through the product debugger's process-control primitives, the
//! trap stop is observed through the same primitives, the original byte is put
//! back and the instruction is stepped over before the target continues. No
//! third-party agent, no injected helper module and no external runtime take
//! part in any step.
//!
//! The traced thread is the one the session attached. A target with further
//! threads is not followed into them, and the session says so in its
//! limitations rather than pretending otherwise.

use crate::Json;
use crate::Json::{Arr, Null, Num, Obj, Str};
use std::collections::BTreeMap;

/// The event a hook reports.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum HookEvent {
    Entry,
    Return,
}

impl HookEvent {
    /// The name this event reports.
    pub fn text(self) -> &'static str {
        match self {
            HookEvent::Entry => "entry",
            HookEvent::Return => "return",
        }
    }

    /// The event a caller names, when it names one this build reports.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "entry" => Some(HookEvent::Entry),
            "return" => Some(HookEvent::Return),
            _ => None,
        }
    }
}

/// What a hook asks the trap layer to capture.
#[derive(Clone, Copy)]
pub struct CaptureSpec {
    pub argument_registers: usize,
    pub backtrace_frames: usize,
}

impl Default for CaptureSpec {
    fn default() -> Self {
        Self { argument_registers: 4, backtrace_frames: 4 }
    }
}

/// The declarative description of one hook.
#[derive(Clone)]
pub struct HookDescriptor {
    pub id: String,
    pub address: u64,
    pub module: Option<String>,
    pub symbol: Option<String>,
    pub event: HookEvent,
    pub capture: CaptureSpec,
}

/// The state of one tracked hook.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum HookState {
    Installed,
    Removed,
    Failed,
}

impl HookState {
    pub fn text(self) -> &'static str {
        match self {
            HookState::Installed => "installed",
            HookState::Removed => "removed",
            HookState::Failed => "failed",
        }
    }
}

/// One tracked hook.
#[derive(Clone)]
pub struct HookRecord {
    pub descriptor: HookDescriptor,
    pub state: HookState,
    pub detail: Option<String>,
    pub hits: u64,
}

impl HookRecord {
    pub fn json(&self) -> Json {
        let mut fields = crate::JsonObject::new();
        fields.insert("hook_id".into(), Str(self.descriptor.id.clone()));
        fields.insert("address".into(), Str(format!("0x{:x}", self.descriptor.address)));
        fields.insert("module".into(), self.descriptor.module.clone().map_or(Null, Str));
        fields.insert("symbol".into(), self.descriptor.symbol.clone().map_or(Null, Str));
        fields.insert("event".into(), Str(self.descriptor.event.text().into()));
        fields.insert("state".into(), Str(self.state.text().into()));
        fields.insert("hits".into(), Num(self.hits.to_string()));
        fields.insert("detail".into(), self.detail.clone().map_or(Null, Str));
        // What the hook captures belongs to the description of the hook: how
        // many argument registers it reads and how many backtrace frames it
        // keeps. The caller that arms a hook reads both back here.
        let mut capture = crate::JsonObject::new();
        capture.insert("argument_registers".into(), Num(self.descriptor.capture.argument_registers.to_string()));
        capture.insert("backtrace_frames".into(), Num(self.descriptor.capture.backtrace_frames.to_string()));
        fields.insert("capture".into(), Obj(capture));
        Obj(fields)
    }
}

/// One captured trap, as the trap layer observed it.
#[derive(Clone)]
pub struct CapturedTrap {
    pub hook_id: String,
    pub address: u64,
    pub thread_id: u32,
    pub arguments: Vec<u64>,
    pub backtrace: Vec<u64>,
    /// The event this trap reports.
    pub event: HookEvent,
    /// The value the callee returned, for a return event.
    pub return_value: Option<u64>,
    /// The register file of the target at the trap, in the order the register
    /// names are listed.
    pub registers: Vec<(String, u64)>,
}

/// What one single step of the target observed.
///
/// `address` is the address of the instruction that ran, `next` is the
/// instruction pointer after it, `before` is the register file before the
/// instruction ran and `after` is the register file after it. A caller
/// compares the two register files to see what the instruction changed.
#[derive(Clone)]
pub struct StepObservation {
    pub address: u64,
    pub next: u64,
    pub before: Vec<(String, u64)>,
    pub after: Vec<(String, u64)>,
}

/// An armed trap: where it sits and what it captures.
#[derive(Clone, Copy)]
pub struct Armed {
    pub address: u64,
    pub capture: CaptureSpec,
    /// The event the hook reports when this trap fires.
    pub event: HookEvent,
}

/// A return that is waiting for the callee to come back.
///
/// A return event has no address of its own: the address that identifies it
/// belongs to the function that was entered, and the trap that catches the
/// return sits in the caller. The pending record keeps both.
///
/// Only the trap layer that arms native traps holds these, so the record
/// exists only where that trap layer is compiled.
#[cfg(target_os = "linux")]
struct PendingReturn {
    hook_id: String,
    address: u64,
    thread_id: u32,
    arguments: Vec<u64>,
    backtrace: Vec<u64>,
}

/// The tracked hooks of one session.
#[derive(Default)]
pub struct HookRegistry {
    records: BTreeMap<String, HookRecord>,
}

impl HookRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a hook that the trap layer accepted.
    pub fn installed(&mut self, descriptor: HookDescriptor) {
        self.records.insert(descriptor.id.clone(), HookRecord {
            descriptor,
            state: HookState::Installed,
            detail: None,
            hits: 0,
        });
    }

    /// Record a hook the trap layer refused, with the reason.
    pub fn failed(&mut self, descriptor: HookDescriptor, reason: String) {
        self.records.insert(descriptor.id.clone(), HookRecord {
            descriptor,
            state: HookState::Failed,
            detail: Some(reason),
            hits: 0,
        });
    }

    /// Record a hook that was taken out again.
    pub fn removed(&mut self, id: &str) {
        if let Some(record) = self.records.get_mut(id) {
            record.state = HookState::Removed;
        }
    }

    /// Count one observed hit against a hook.
    pub fn count_hit(&mut self, id: &str) {
        if let Some(record) = self.records.get_mut(id) {
            record.hits = record.hits.saturating_add(1);
        }
    }

    /// The tracked hooks, in a stable order.
    pub fn records(&self) -> Vec<&HookRecord> {
        self.records.values().collect()
    }

    /// The descriptor of one tracked hook.
    ///
    /// The registry owns the truth about a hook: what it points at, which
    /// event it reports and how it came to be. A caller that needs those
    /// facts reads them here rather than keeping a second copy.
    pub fn descriptor(&self, id: &str) -> Option<&HookDescriptor> {
        self.records.get(id).map(|record| &record.descriptor)
    }

    /// The tracked hooks as JSON.
    pub fn json(&self) -> Json {
        Arr(self.records().iter().map(|record| record.json()).collect())
    }

    /// Whether any hook is still armed.
    pub fn has_armed(&self) -> bool {
        self.records.values().any(|record| record.state == HookState::Installed)
    }
}

/// The portable statement of what a platform's trap layer can do.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TrapSupport {
    pub supported: bool,
    pub reason: Option<&'static str>,
}

/// Whether this build can arm native traps on this platform.
pub const fn platform_support() -> TrapSupport {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        TrapSupport { supported: true, reason: None }
    }
    #[cfg(all(target_os = "linux", not(target_arch = "x86_64")))]
    {
        TrapSupport {
            supported: false,
            reason: Some("Native traps are implemented for x86_64 Linux. This architecture reports the observation surface only."),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        TrapSupport {
            supported: false,
            reason: Some("Native traps are implemented for Linux. This platform reports the observation surface only."),
        }
    }
}

/// The value of one register in the debugger's register dump.
///
/// The dump is one register per line: the register's name, then its value in
/// hexadecimal. A register the dump does not carry has no value to report.
#[cfg(target_os = "linux")]
fn register_value(dump: &str, name: &str) -> Option<u64> {
    for line in dump.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() != Some(name) { continue; }
        let raw = parts.next()?;
        return u64::from_str_radix(raw.trim_start_matches("0x"), 16).ok();
    }
    None
}

/// The trap layer of one session.
///
/// The session owns the traced target. Nothing else resumes it, and nothing
/// else writes into it, so the trap bytes and the target's stops stay in one
/// place.
#[cfg(target_os = "linux")]
pub struct TrapSession {
    debugger: crate::debug_session::engine::linux::Debugger,
    armed: BTreeMap<String, Armed>,
    pending: BTreeMap<u64, Vec<PendingReturn>>,
    traps: Vec<CapturedTrap>,
    held: bool,
    exited: bool,
    detached: bool,
    spawned: bool,
}

#[cfg(target_os = "linux")]
impl TrapSession {
    /// Attach to a running target and release its attach stop.
    pub fn attach(pid: u32) -> Result<Self, String> {
        let mut debugger = crate::debug_session::engine::linux::Debugger::default();
        debugger.attach(pid as i32)?;
        let mut session = TrapSession {
            debugger,
            armed: BTreeMap::new(),
            pending: BTreeMap::new(),
            traps: Vec::new(),
            held: false,
            exited: false,
            detached: false,
            spawned: false,
        };
        session.resume()?;
        Ok(session)
    }

    /// Launch a target and hold it at its first stop.
    pub fn spawn(program: &str, arguments: &[String]) -> Result<Self, String> {
        let debugger = crate::debug_session::engine::linux::Debugger::launch_arguments(program, arguments)?;
        Ok(TrapSession {
            debugger,
            armed: BTreeMap::new(),
            pending: BTreeMap::new(),
            traps: Vec::new(),
            held: true,
            exited: false,
            detached: false,
            spawned: true,
        })
    }

    /// The traced target's process identifier.
    pub fn pid(&self) -> u32 {
        self.debugger.process_id().unwrap_or(0)
    }

    /// Whether the target is still held at a stop.
    pub fn is_held(&self) -> bool {
        self.held && !self.exited && !self.detached
    }

    /// Whether the target has exited.
    pub fn has_exited(&self) -> bool {
        self.exited
    }

    /// Whether the session has let go of the target.
    pub fn is_detached(&self) -> bool {
        self.detached
    }

    /// Arm one trap.
    ///
    /// A hook that reports the entry of a function is armed at the function
    /// itself. A hook that reports the return of a function is armed at the
    /// function as well, because the return address is only known once the
    /// function has been entered: the trap layer arms the caller's return
    /// address at that moment and reports the return when it is reached.
    pub fn install(&mut self, id: &str, address: u64, capture: CaptureSpec, event: HookEvent) -> Result<(), String> {
        if self.detached || self.exited {
            return Err("The instrumentation target is no longer available.".into());
        }
        let running = !self.debugger.is_stopped();
        if running {
            self.debugger.stop_target()?;
        }
        let outcome = self.debugger.set_breakpoint(address);
        if outcome.is_ok() {
            self.armed.insert(id.to_owned(), Armed { address, capture, event });
        }
        if running {
            let _ = self.debugger.resume_target();
        }
        outcome
    }

    /// Continue the target and stop it at the next trap this session armed.
    ///
    /// The target is left held at the trap: the trap byte stays in the
    /// target's memory and the instruction pointer sits behind it, so the
    /// caller can read and write the target's registers and memory before it
    /// continues. A target that exits before it reaches a trap is reported as
    /// an exit, not as a trap.
    ///
    /// The wait is bounded: a target that never reaches a trap is reported
    /// with the reason instead of hanging the caller.
    pub fn run_to_breakpoint(&mut self, timeout: std::time::Duration) -> Result<Option<CapturedTrap>, String> {
        let mut collector = crate::health_receipt::Collector::open("breakpoint_wait");
        if self.detached || self.exited {
            if let Some(collector) = collector.as_mut() {
                collector.set_exit_code(1);
            }
            return Err("The instrumentation target is no longer available.".into());
        }
        self.held = false;
        if self.is_stopped() {
            // The target is parked at a trap or at its first stop. Stepping
            // over a parked trap makes the instruction behind the trap byte
            // run exactly once, and the trap byte is armed again afterwards.
            // A step that fails is reported as it happened: a target that
            // cannot step over its trap would otherwise wait for a
            // breakpoint it can never reach, and the caller would learn
            // only that the wait ended.
            self.debugger.step_over_trap()
                .map_err(|reason| format!("The trap byte could not be stepped over: {reason}"))?;
        }
        self.debugger.resume_target()?;
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match self.debugger.poll_trap()? {
                crate::debug_session::engine::linux::TargetTrap::Running => {
                    if std::time::Instant::now() >= deadline {
                        return Err("The target did not reach a breakpoint before the wait ended.".into());
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                crate::debug_session::engine::linux::TargetTrap::Exited => {
                    self.exited = true;
                    if let Some(collector) = collector.as_mut() {
                        collector.set_events(0);
                        collector.set_exit_code(0);
                    }
                    return Ok(None);
                }
                crate::debug_session::engine::linux::TargetTrap::Stopped { signal, breakpoint } => {
                    if let Some(address) = breakpoint {
                        // The target is left held at the trap: the analyst
                        // reads and writes it before it continues.
                        self.held = true;
                        let trap = self.capture(address);
                        if let Some(collector) = collector.as_mut() {
                            collector.set_events(1);
                            collector.set_frames(trap.backtrace.len() as u64);
                            collector.set_exit_code(0);
                        }
                        return Ok(Some(trap));
                    }
                    if signal != 0 {
                        if self.debugger.deliver_signal(signal).is_err() {
                            return Err("The target could not continue after the signal it received.".into());
                        }
                    } else if self.debugger.resume_target().is_err() {
                        return Err("The target could not continue after its stop.".into());
                    }
                }
            }
        }
    }

    /// Single-step the target one instruction and report what it left behind.
    ///
    /// The register file is read before and after the instruction ran, so a
    /// caller can see which registers the instruction changed.
    pub fn step_instruction(&mut self) -> Result<StepObservation, String> {
        let mut collector = crate::health_receipt::Collector::open("instruction_step");
        if self.detached || self.exited {
            if let Some(collector) = collector.as_mut() {
                collector.set_exit_code(1);
            }
            return Err("The instrumentation target is no longer available.".into());
        }
        let before = self.debugger.register_file()?;
        // A trap leaves the instruction pointer one byte past the trap byte,
        // so the instruction that is about to run sits at the trap address.
        let executed = before.rip.checked_sub(1)
            .filter(|address| self.armed.values().any(|armed| armed.address == *address))
            .unwrap_or(before.rip);
        self.debugger.single_step()?;
        let after = self.debugger.register_file()?;
        self.held = true;
        if let Some(collector) = collector.as_mut() {
            collector.set_events(1);
            collector.set_exit_code(0);
        }
        Ok(StepObservation {
            address: executed,
            next: after.rip,
            before: crate::debug_session::engine::linux::register_pairs(&before),
            after: crate::debug_session::engine::linux::register_pairs(&after),
        })
    }

    /// The register file of the target, when it is held at a stop.
    pub fn registers(&mut self) -> Result<Vec<(String, u64)>, String> {
        if self.detached || self.exited {
            return Err("The instrumentation target is no longer available.".into());
        }
        let file = self.debugger.register_file()?;
        self.held = true;
        Ok(crate::debug_session::engine::linux::register_pairs(&file))
    }

    /// Write one register of the target and report the value it held.
    ///
    /// The target has to be held at a stop: a running program has no register
    /// file to write.
    pub fn write_register(&mut self, name: &str, value: u64) -> Result<u64, String> {
        if self.detached || self.exited {
            return Err("The instrumentation target is no longer available.".into());
        }
        let previous = self.debugger.write_register(name, value)?;
        self.held = true;
        Ok(previous)
    }

    /// Read the memory of the target.
    ///
    /// The bytes of a trap this session armed are reported as the bytes the
    /// target's own code holds, not as the trap byte the debugger left
    /// there: the analyst reads the program's memory, not the debugger's.
    pub fn read_memory(&mut self, address: u64, length: usize) -> Result<Vec<u8>, String> {
        let mut collector = crate::health_receipt::Collector::open("target_memory_read");
        if self.detached || self.exited {
            if let Some(collector) = collector.as_mut() {
                collector.set_exit_code(1);
            }
            return Err("The instrumentation target is no longer available.".into());
        }
        let mut bytes = self.debugger.read_memory(address, length)?;
        self.held = true;
        for offset in 0..bytes.len() {
            let Some(at) = address.checked_add(offset as u64) else { break; };
            if let Some(original) = self.debugger.original_byte_at(at) {
                bytes[offset] = original;
            }
        }
        if let Some(collector) = collector.as_mut() {
            collector.set_bytes(bytes.len() as u64);
            collector.set_exit_code(0);
        }
        Ok(bytes)
    }

    /// Write the memory of the target.
    ///
    /// The target has to be held at a stop, so the bytes around the written
    /// range keep the values they held.
    pub fn write_memory(&mut self, address: u64, bytes: &[u8]) -> Result<(), String> {
        let mut collector = crate::health_receipt::Collector::open("target_memory_write");
        if self.detached || self.exited {
            if let Some(collector) = collector.as_mut() {
                collector.set_exit_code(1);
            }
            return Err("The instrumentation target is no longer available.".into());
        }
        self.debugger.write_memory(address, bytes)?;
        self.held = true;
        if let Some(collector) = collector.as_mut() {
            collector.set_bytes(bytes.len() as u64);
            collector.set_exit_code(0);
        }
        Ok(())
    }

    /// Whether the target is held at a stop.
    pub fn is_stopped(&self) -> bool {
        !self.detached && !self.exited && self.debugger.is_stopped()
    }

    /// The addresses this session holds a trap on.
    pub fn armed_addresses(&self) -> Vec<u64> {
        self.armed.values().map(|armed| armed.address).collect()
    }

    /// The id of the trap that sits at one address, when this session armed
    /// one there.
    pub fn trap_id_at(&self, address: u64) -> Option<String> {
        self.armed.iter()
            .find(|(_, armed)| armed.address == address)
            .map(|(id, _)| id.clone())
    }

    /// Capture the target as it stands at one trap.
    fn capture(&mut self, address: u64) -> CapturedTrap {
        let armed = self.armed.values().find(|armed| armed.address == address).copied();
        let capture = armed.map(|armed| armed.capture).unwrap_or_default();
        let arguments = self.debugger.argument_registers(capture.argument_registers).unwrap_or_default();
        let backtrace = self.debugger.backtrace_addresses(capture.backtrace_frames).unwrap_or_default();
        let registers = self.debugger.register_file()
            .map(|file| crate::debug_session::engine::linux::register_pairs(&file))
            .unwrap_or_default();
        CapturedTrap {
            hook_id: self.trap_id_at(address).unwrap_or_default(),
            address,
            thread_id: self.debugger.process_id().unwrap_or(0),
            arguments,
            backtrace,
            registers,
            // A debugger that stopped here reports the instruction the
            // target was about to run; the hook model calls that an entry
            // event, and no callee returned, so there is no return value.
            event: HookEvent::Entry,
            return_value: None,
        }
    }

    /// Take one trap out again.
    pub fn remove(&mut self, id: &str) -> Result<(), String> {
        let Some(armed) = self.armed.get(id).copied() else { return Ok(()); };
        // A target that has exited took its trap bytes with it, so the hook is
        // already gone. The removal succeeds without touching the target.
        if self.exited || self.debugger.is_exited() {
            self.armed.remove(id);
            self.forget_pending(id);
            return Ok(());
        }
        let running = !self.debugger.is_stopped();
        if running {
            if let Err(reason) = self.debugger.stop_target() {
                // The target may have exited between the check and the stop.
                self.armed.remove(id);
                self.forget_pending(id);
                return if self.debugger.is_exited() { Ok(()) } else { Err(reason) };
            }
        }
        self.armed.remove(id);
        self.forget_pending(id);
        // The trap byte belongs to the address, not to one id: another trap
        // of this session may sit at the same address. The byte is put back
        // only when this was the last trap that used it, so a trap that
        // stays armed keeps the byte that stops the target.
        let shared = self.armed.values().any(|other| other.address == armed.address);
        let outcome = if shared { Ok(()) } else { self.debugger.remove_breakpoint(armed.address) };
        if running {
            let _ = self.debugger.resume_target();
        }
        outcome
    }

    /// Release a held target and let it run.
    pub fn resume(&mut self) -> Result<(), String> {
        self.held = false;
        self.debugger.resume_target()
    }

    /// Kill the target this session launched.
    ///
    /// A spawned target is owned by this session, so it is killed here: the
    /// debugger's close terminates the process and reaps it, and the session
    /// records that the target is gone. An attached target belongs to its
    /// launcher and is left running. The answer reports whether a target was
    /// actually killed.
    pub fn kill(&mut self) -> Result<bool, String> {
        if self.detached || self.exited || !self.spawned {
            return Ok(false);
        }
        self.held = false;
        let _ = self.debugger.close()?;
        self.exited = true;
        Ok(true)
    }

    /// Service the target until it is running again, and report what it hit.
    pub fn poll(&mut self) -> Result<Vec<CapturedTrap>, String> {
        let mut collector = crate::health_receipt::Collector::open("trap_poll");
        if self.held || self.exited || self.detached {
            if let Some(collector) = collector.as_mut() {
                collector.set_events(0);
                collector.set_frames(0);
                collector.set_exit_code(0);
            }
            return Ok(Vec::new());
        }
        let mut observed = Vec::new();
        loop {
            match self.debugger.poll_trap()? {
                crate::debug_session::engine::linux::TargetTrap::Running => break,
                crate::debug_session::engine::linux::TargetTrap::Exited => {
                    self.exited = true;
                    break;
                }
                crate::debug_session::engine::linux::TargetTrap::Stopped { signal, breakpoint } => {
                    if let Some(address) = breakpoint {
                        // A one-shot trap in the caller reports the return of
                        // the function that was entered there.
                        let mut waiting = self.pending.remove(&address).unwrap_or_default();
                        let mut returned = None;
                        if let Some(pending) = waiting.pop() {
                            if !waiting.is_empty() {
                                self.pending.insert(address, waiting);
                            }
                            returned = Some(pending);
                        }
                        if let Some(pending) = returned {
                            let return_value = self.return_register();
                            // The register file is read at the trap, so a
                            // debugger that stopped here sees the target's own
                            // registers and not only the hook's arguments.
                            let registers = self.debugger.register_file()
                                .map(|file| crate::debug_session::engine::linux::register_pairs(&file))
                                .unwrap_or_default();
                            observed.push(CapturedTrap {
                                hook_id: pending.hook_id,
                                address: pending.address,
                                thread_id: pending.thread_id,
                                arguments: pending.arguments,
                                backtrace: pending.backtrace,
                                event: HookEvent::Return,
                                return_value,
                                registers,
                            });
                        } else {
                            // Every hook that sits at this address reports the
                            // trap. Two hooks may name the same function, one
                            // for its entry and one for its return, and each
                            // one is its own hook with its own hit count.
                            let at_address = self.armed.iter()
                                .filter(|(_, armed)| armed.address == address)
                                .map(|(id, armed)| (id.clone(), *armed))
                                .collect::<Vec<(String, Armed)>>();
                            if !at_address.is_empty() {
                                let capture = at_address[0].1.capture;
                                let arguments = self.debugger.argument_registers(capture.argument_registers).unwrap_or_default();
                                let backtrace = self.debugger.backtrace_addresses(capture.backtrace_frames).unwrap_or_default();
                                let thread_id = self.debugger.process_id().unwrap_or(0);
                                let return_address = if at_address.iter().any(|(_, armed)| armed.event == HookEvent::Return) {
                                    self.caller_return_address()
                                } else {
                                    None
                                };
                                for (id, armed) in at_address {
                                    if armed.event == HookEvent::Return {
                                        // The function was entered. The address
                                        // it will return to is the caller's, so
                                        // the return is caught there instead.
                                        let Some(return_address) = return_address else { continue };
                                        if self.debugger.set_breakpoint(return_address).is_ok() {
                                            self.pending.entry(return_address).or_default().push(PendingReturn {
                                                hook_id: id,
                                                address: armed.address,
                                                thread_id,
                                                arguments: arguments.clone(),
                                                backtrace: backtrace.clone(),
                                            });
                                        }
                                    } else {
                                        observed.push(CapturedTrap {
                                            hook_id: id,
                                            address: armed.address,
                                            thread_id,
                                            arguments: arguments.clone(),
                                            backtrace: backtrace.clone(),
                                            event: HookEvent::Entry,
                                            return_value: None,
                                            registers: self.debugger.register_file()
                                                .map(|file| crate::debug_session::engine::linux::register_pairs(&file))
                                                .unwrap_or_default(),
                                        });
                                    }
                                }
                            }
                        }
                        let _ = self.debugger.step_over_trap();
                        if !self.pending.contains_key(&address) && !self.armed.values().any(|armed| armed.address == address) {
                            // The one-shot trap has done its work: the byte it
                            // replaced is put back and the trap is forgotten.
                            let _ = self.debugger.remove_breakpoint(address);
                        }
                        if self.debugger.resume_target().is_err() {
                            // The target cannot be continued any further. Stop
                            // here rather than reporting the same stop for ever.
                            break;
                        }
                    } else if signal != 0 {
                        if self.debugger.deliver_signal(signal).is_err() {
                            break;
                        }
                    } else if self.debugger.resume_target().is_err() {
                        break;
                    }
                }
            }
        }
        self.traps.append(&mut observed);
        let taken = std::mem::take(&mut self.traps);
        if let Some(collector) = collector.as_mut() {
            let frames = taken.iter().map(|trap| trap.backtrace.len() as u64).sum();
            collector.set_events(taken.len() as u64);
            collector.set_frames(frames);
            collector.set_exit_code(0);
        }
        Ok(taken)
    }

    /// Forget the returns that are waiting for a hook that was taken out.
    ///
    /// A hook that is taken out leaves no return waiting for it, and the
    /// one-shot trap that would have caught that return is put back.
    fn forget_pending(&mut self, id: &str) {
        let addresses = self.pending.iter()
            .filter(|(_, waiting)| waiting.iter().any(|pending| pending.hook_id == id))
            .map(|(address, _)| *address)
            .collect::<Vec<u64>>();
        for address in addresses {
            let Some(mut waiting) = self.pending.remove(&address) else { continue; };
            waiting.retain(|pending| pending.hook_id != id);
            if waiting.is_empty() {
                // Nothing waits for this address any more, so the one-shot
                // trap that sits there is no longer wanted.
                let _ = self.debugger.remove_breakpoint(address);
            } else {
                self.pending.insert(address, waiting);
            }
        }
    }

    /// The value the callee returned, read from the stopped target.
    ///
    /// The System V AMD64 convention leaves an integer return value in the
    /// `rax` register. A target that is gone has no value to report.
    fn return_register(&mut self) -> Option<u64> {
        let dump = self.debugger.registers().ok()?;
        register_value(&dump, "rax")
    }

    /// The address the callee will return to, read from the stopped target.
    ///
    /// At the entry of a function the word on top of the target's stack is
    /// the address the function will come back to, which is the caller's own
    /// instruction after the call.
    fn caller_return_address(&mut self) -> Option<u64> {
        let dump = self.debugger.registers().ok()?;
        let stack = register_value(&dump, "rsp")?;
        let bytes = self.debugger.read_memory(stack, 8).ok()?;
        if bytes.len() < 8 { return None; }
        let mut word = [0u8; 8];
        word.copy_from_slice(&bytes[..8]);
        Some(u64::from_le_bytes(word))
    }

    /// Let go of the target, restoring every trap byte first.
    pub fn detach(&mut self, resume_paused: bool) -> Result<(), String> {
        if self.held && resume_paused {
            let _ = self.debugger.resume_target();
        }
        self.held = false;
        let pid = self.debugger.process_id();
        let outcome = self.debugger.detach_target();
        self.armed.clear();
        self.pending.clear();
        self.detached = true;
        if self.spawned {
            if let Some(pid) = pid {
                crate::debug_session::engine::linux::reap_in_background(pid);
            }
        }
        outcome
    }
}

/// The trap layer of one session on a platform without native traps.
///
/// The observation surface stays available; arming a trap does not.
#[cfg(not(target_os = "linux"))]
pub struct TrapSession {
    pid: u32,
    detached: bool,
}

#[cfg(not(target_os = "linux"))]
impl TrapSession {
    fn unavailable() -> String {
        platform_support().reason.unwrap_or("Native traps are not available on this platform.").to_owned()
    }

    pub fn attach(pid: u32) -> Result<Self, String> {
        Err(Self::unavailable())
    }

    pub fn spawn(_program: &str, _arguments: &[String]) -> Result<Self, String> {
        Err(Self::unavailable())
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn is_held(&self) -> bool {
        false
    }

    pub fn has_exited(&self) -> bool {
        false
    }

    pub fn is_detached(&self) -> bool {
        self.detached
    }

    pub fn install(&mut self, _id: &str, _address: u64, _capture: CaptureSpec, _event: HookEvent) -> Result<(), String> {
        Err(Self::unavailable())
    }

    /// Continuing to a trap needs the native trap layer's process control,
    /// which this platform does not carry.
    pub fn run_to_breakpoint(&mut self, _timeout: std::time::Duration) -> Result<Option<CapturedTrap>, String> {
        let mut collector = crate::health_receipt::Collector::open("breakpoint_wait");
        if let Some(collector) = collector.as_mut() {
            collector.set_exit_code(1);
        }
        Err(Self::unavailable())
    }

    /// Single-stepping needs the native trap layer's process control, which
    /// this platform does not carry.
    pub fn step_instruction(&mut self) -> Result<StepObservation, String> {
        let mut collector = crate::health_receipt::Collector::open("instruction_step");
        if let Some(collector) = collector.as_mut() {
            collector.set_exit_code(1);
        }
        Err(Self::unavailable())
    }

    pub fn registers(&mut self) -> Result<Vec<(String, u64)>, String> {
        Err(Self::unavailable())
    }

    pub fn write_register(&mut self, _name: &str, _value: u64) -> Result<u64, String> {
        Err(Self::unavailable())
    }

    pub fn read_memory(&mut self, _address: u64, _length: usize) -> Result<Vec<u8>, String> {
        let mut collector = crate::health_receipt::Collector::open("target_memory_read");
        if let Some(collector) = collector.as_mut() {
            collector.set_exit_code(1);
        }
        Err(Self::unavailable())
    }

    pub fn write_memory(&mut self, _address: u64, _bytes: &[u8]) -> Result<(), String> {
        let mut collector = crate::health_receipt::Collector::open("target_memory_write");
        if let Some(collector) = collector.as_mut() {
            collector.set_exit_code(1);
        }
        Err(Self::unavailable())
    }

    pub fn is_stopped(&self) -> bool {
        false
    }

    pub fn armed_addresses(&self) -> Vec<u64> {
        Vec::new()
    }

    pub fn trap_id_at(&self, _address: u64) -> Option<String> {
        None
    }

    pub fn remove(&mut self, _id: &str) -> Result<(), String> {
        Ok(())
    }

    pub fn resume(&mut self) -> Result<(), String> {
        Ok(())
    }

    pub fn poll(&mut self) -> Result<Vec<CapturedTrap>, String> {
        let mut collector = crate::health_receipt::Collector::open("trap_poll");
        if let Some(collector) = collector.as_mut() {
            collector.set_events(0);
            collector.set_frames(0);
            collector.set_exit_code(0);
        }
        Ok(Vec::new())
    }

    pub fn detach(&mut self, _resume_paused: bool) -> Result<(), String> {
        self.detached = true;
        Ok(())
    }

    /// Killing needs the native trap layer's process control, which this
    /// platform does not carry; the observation surface stays available.
    pub fn kill(&mut self) -> Result<bool, String> {
        Err(Self::unavailable())
    }
}
