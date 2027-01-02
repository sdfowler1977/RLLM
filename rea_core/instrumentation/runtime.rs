//! The product-owned instrumentation controller.
//!
//! This controller is REA's own. It binds the instrumentation tools to REA's
//! native engine and REA's native trap layer: process discovery, attach and
//! spawn, the session lifecycle, script load and unload, message capture and
//! hook tracking.
//!
//! It links no third-party program, embeds no third-party runtime and starts
//! no external helper. The target is observed through REA's own `/proc`
//! surface and traced through REA's own `ptrace` primitives, and a script is
//! run by REA's own interpreter.
//!
//! The division of labour matters: the observation handle reads the target's
//! memory map, its files and its memory but never traces it, while the trap
//! layer owns the trace. A process therefore has exactly one tracer.
//!
//! The tool layer drives this controller through one seam:
//!
//! ```text
//! Client::start()                      -> Result<Self, String>
//! Client::request(operation, fields)   -> Result<Response, String>
//! Client::shutdown(resume_paused)      -> Result<Response, String>
//! Client::is_closed()                  -> bool
//! retain_pending(client) ; retry_pending() -> Vec<String>
//! unavailable_reason()                 -> Option<&'static str>
//! ```
//!
//! with the operations `devices`, `processes`, `start`, `load`, `unload`,
//! `resume`, `poll` and `close`.

use crate::Json;
use crate::Json::{Arr, Bool, Null, Obj, Str};
use crate::JsonObject;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use super::engine;
use super::hook;
use super::script;
use super::trace;

/// What one operation reported.
///
/// `result` is the operation's own answer, `events` are the messages the
/// session captured since the last call, and `events_truncated` reports that
/// the capture budget dropped messages.
pub struct Response {
    pub result: Json,
    pub events: Vec<Json>,
    pub events_truncated: bool,
}

/// One armed hook: the trap layer's own bookkeeping.
///
/// What a hook points at — its address, its module, its symbol, the event it
/// reports — lives in the session's hook registry, which is the single owner
/// of those facts. This record holds what the registry cannot: which script
/// asked for the hook, where it sits in that script's list, and the callback
/// the script wants run when the hook fires.
#[derive(Clone)]
struct HookEntry {
    script_id: String,
    index: usize,
    callback: Option<script::Closure>,
}

/// One loaded script and the hooks it armed.
///
/// The script's identity is the key this entry is filed under, so the entry
/// does not keep a second copy of it.
struct ScriptEntry {
    name: String,
    hooks: Vec<String>,
}

/// The device the engine observes.
struct Device {
    id: String,
    name: String,
}

/// One user-set breakpoint: where it sits and how it was named.
#[derive(Clone)]
struct DebugBreakpoint {
    id: String,
    address: u64,
    module: Option<String>,
    symbol: Option<String>,
}

/// The instrumentation controller of one session.
pub struct Client {
    target: Option<Arc<engine::Target>>,
    trap: Option<hook::TrapSession>,
    registry: hook::HookRegistry,
    scripts: BTreeMap<String, ScriptEntry>,
    hooks: BTreeMap<String, HookEntry>,
    breakpoints: BTreeMap<String, DebugBreakpoint>,
    /// The identifier of this session's execution timeline.
    trace_id: Option<String>,
    /// Why the timeline is not recording, when it is not recording.
    trace_error: Option<String>,
    /// The register file as it was last observed.
    last_registers: Vec<(String, u64)>,
    active_pid: Option<u32>,
    active_mode: Option<String>,
    target_resumed: bool,
    device: Device,
    events: Vec<Json>,
    captured_bytes: u64,
    events_truncated: bool,
    session_bytes: u64,
    closed: bool,
}

/// The reason this build cannot run the instrumentation tools.
///
/// This build carries REA's own instrumentation engine, so no static reason is
/// reported; a target that cannot be reached reports its own failure. The
/// probe has no side effects.
pub fn unavailable_reason() -> Option<&'static str> {
    None
}

impl Client {
    pub fn start() -> Result<Self, String> {
        Ok(Self {
            target: None,
            trap: None,
            registry: hook::HookRegistry::new(),
            scripts: BTreeMap::new(),
            hooks: BTreeMap::new(),
            breakpoints: BTreeMap::new(),
            trace_id: None,
            trace_error: None,
            last_registers: Vec::new(),
            active_pid: None,
            active_mode: None,
            target_resumed: false,
            device: Device { id: LOCAL_DEVICE.to_owned(), name: host_name() },
            events: Vec::new(),
            captured_bytes: 0,
            events_truncated: false,
            session_bytes: DEFAULT_SESSION_BYTES,
            closed: false,
        })
    }

    /// The session's hook table: one row per hook the session tracked.
    ///
    /// The registry owns these facts, so a caller that asks which hooks are
    /// armed, how often they fired and which of them failed reads them here
    /// instead of from a second copy of the same truth.
    pub fn hook_json(&self) -> Json {
        self.registry.json()
    }

    /// Whether any hook of this session is still armed.
    pub fn hooks_armed(&self) -> bool {
        self.registry.has_armed()
    }

    /// Whether the target is still held at a stop.
    pub fn target_held(&self) -> bool {
        self.trap.as_ref().map(|trap| trap.is_held()).unwrap_or(false)
    }

    /// Whether the observed target is still running.
    ///
    /// The trap layer watches the trace; the observation handle watches the
    /// process. A target that has gone is reported by whichever of the two
    /// sees it first.
    pub fn target_alive(&self) -> bool {
        self.target.as_ref().map(|target| target.is_alive()).unwrap_or(false)
    }

    /// What this build's trap layer can do on this platform.
    pub fn trap_support(&self) -> hook::TrapSupport {
        hook::platform_support()
    }

    pub fn request(&mut self, operation: &str, fields: Json) -> Result<Response, String> {
        let mut collector = crate::health_receipt::Collector::open(operation);
        let result = self.execute(operation, &fields);
        let (events, events_truncated) = self.take_events();
        if let Some(collector) = collector.as_mut() {
            let bytes = events.iter().map(|event| event.string().len() as u64).sum();
            collector.set_operations(1);
            collector.set_events(events.len() as u64);
            collector.set_bytes(bytes);
            collector.set_exit_code(if result.is_ok() { 0 } else { 1 });
        }
        match result {
            Ok(result) => Ok(Response { result, events, events_truncated }),
            Err(reason) => Err(reason),
        }
    }

    pub fn shutdown(&mut self, resume_paused: bool) -> Result<Response, String> {
        let response = self.request(
            "close",
            super::obj(vec![("resume_paused", Bool(resume_paused))]),
        )?;
        if matches!(response.result.get("closed"), Ok(Bool(true))) {
            self.closed = true;
        }
        Ok(response)
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    fn execute(&mut self, operation: &str, fields: &Json) -> Result<Json, String> {
        match operation {
            "devices" => self.list_devices(fields),
            "processes" => self.list_processes(fields),
            "start" => self.start_session(fields),
            "load" => self.load_script(fields),
            "unload" => self.unload_script(fields),
            "resume" => self.resume_session(),
            "poll" => self.poll_session(),
            "kill" => self.kill_target(),
            "close" => self.close_session(fields),
            "set_breakpoint" => self.set_breakpoint(fields),
            "clear_breakpoint" => self.clear_breakpoint(fields),
            "read_registers" => self.read_registers(fields),
            "write_register" => self.write_register(fields),
            "read_memory" => self.read_memory(fields),
            "write_memory" => self.write_memory(fields),
            "step" => self.step_target(fields),
            "run_to_breakpoint" => self.run_to_breakpoint(fields),
            "timeline" => self.timeline(fields),
            "trace_back" => self.trace_back(fields),
            other => Err(format!("Unknown instrumentation operation {other}.")),
        }
    }

    /// The devices this build can observe.
    ///
    /// The engine observes the computer it runs on. A remote endpoint is the
    /// vendor's remote-agent transport; REA implements no such protocol, so a
    /// remote selection is refused with its reason rather than answered with a
    /// local inventory the caller did not ask for.
    fn list_devices(&mut self, fields: &Json) -> Result<Json, String> {
        refuse_remote(fields)?;
        Ok(super::obj(vec![
            ("devices", Arr(vec![super::obj(vec![
                ("device_id", super::s(&self.device.id)),
                ("name", super::s(&self.device.name)),
                ("type", super::s("local")),
            ])])),
            ("cleanup_error", Null),
        ]))
    }

    /// The processes the selected device is running.
    fn list_processes(&mut self, fields: &Json) -> Result<Json, String> {
        refuse_remote(fields)?;
        let requested = fields.get("device_id").ok().and_then(|value| value.text().ok()).unwrap_or(self.device.id.as_str());
        require_local_device(requested, &self.device)?;
        let rows = engine::processes()?;
        let processes = rows.iter().map(|row| super::obj(vec![
            ("pid", super::num(row.pid as u64)),
            ("name", super::s(&row.name)),
            ("identifier", Null),
        ])).collect();
        Ok(super::obj(vec![
            ("device_id", super::s(&self.device.id)),
            ("processes", Arr(processes)),
            ("cleanup_error", Null),
        ]))
    }

    /// Attach to a running target, or launch one and hold it.
    fn start_session(&mut self, fields: &Json) -> Result<Json, String> {
        if self.target.is_some() {
            return Err("This instrumentation session already owns a target.".into());
        }
        refuse_remote(fields)?;
        let requested = fields.get("device_id").ok().and_then(|value| value.text().ok()).unwrap_or(self.device.id.as_str());
        require_local_device(requested, &self.device)?;
        let mode = fields.get("mode").ok().and_then(|value| value.text().ok())
            .ok_or("The instrumentation session mode is missing.")?.to_owned();
        if let Some(limits) = fields.get("capture_limits").ok() {
            if let Some(bytes) = limits.get("session_bytes").ok().and_then(|value| value.text().ok()).and_then(|raw| raw.parse::<u64>().ok()) {
                if bytes > 0 { self.session_bytes = bytes; }
            }
        }
        let (pid, target_name, trap, target) = match mode.as_str() {
            "attach" => {
                let pid = fields.get("pid").ok().and_then(|value| match value {
                    Json::Num(raw) => raw.parse::<u32>().ok(),
                    Json::Str(raw) => raw.parse::<u32>().ok(),
                    _ => None,
                }).ok_or("The attach process identifier is invalid.")?;
                // The trap layer takes the trace first, so the process has one
                // tracer and it is REA's own.
                let trap = hook::TrapSession::attach(pid)?;
                let target = engine::attach(pid)?;
                let name = target.name.clone();
                (pid, name, trap, target)
            }
            "spawn" => {
                let program = fields.get("program").ok().and_then(|value| value.text().ok())
                    .ok_or("The spawn program is missing.")?.to_owned();
                let arguments = fields.get("argv").ok()
                    .and_then(|value| value.array().ok())
                    .map(|items| items.iter()
                        .filter_map(|item| item.text().ok().map(str::to_owned))
                        .collect::<Vec<String>>())
                    .unwrap_or_default();
                // The trap layer launches and holds the target at its first
                // stop; the observation handle then reads the same process.
                let trap = hook::TrapSession::spawn(&program, &arguments)?;
                let pid = trap.pid();
                let target = engine::attach(pid)?;
                (pid, program, trap, target)
            }
            other => return Err(format!("Unknown instrumentation session mode {other}.")),
        };
        self.active_pid = Some(pid);
        self.active_mode = Some(mode.clone());
        self.target_resumed = mode != "spawn";
        self.trap = Some(trap);
        self.target = Some(Arc::new(target));
        // The execution timeline of this session is opened here, once the
        // target is known. A timeline that cannot be opened does not stop
        // the session: the debugger still works, and the reason is reported
        // by every operation that reads or writes the timeline.
        let trace_id = engine::new_id();
        // The store's lock is released before the session records its first
        // event: the record reaches the same store, and one lock cannot be
        // taken twice by the same thread.
        let opened = trace::store().open(&trace_id, &target_name, pid);
        match opened {
            Ok(()) => {
                self.trace_id = Some(trace_id.clone());
                self.record(trace::KIND_SESSION_STARTED, vec![
                    ("pid", super::num(pid as u64)),
                    ("target", super::s(&target_name)),
                    ("mode", super::s(&mode)),
                ]);
            }
            Err(reason) => {
                self.trace_id = Some(trace_id);
                self.trace_error = Some(reason);
            }
        }
        Ok(super::obj(vec![
            ("device_id", super::s(&self.device.id)),
            ("pid", super::num(pid as u64)),
            ("target_name", super::s(&target_name)),
            ("trace_id", self.trace_id.clone().map_or(Null, |value| super::s(&value))),
        ]))
    }

    /// Run a script against the target and arm the hooks it asks for.
    ///
    /// The script is REA's own script language, run by REA's own interpreter.
    /// `Interceptor.attach` is the hook surface: the script names a module and
    /// a symbol, the engine resolves the address through the target's own
    /// memory map and symbol tables, and the trap layer arms it. The script
    /// never names an address it does not know, and the engine never runs a
    /// third-party agent.
    fn load_script(&mut self, fields: &Json) -> Result<Json, String> {
        let script_id = fields.get("script_id").ok().and_then(|value| value.text().ok())
            .ok_or("The script identifier is missing.")?.to_owned();
        let source = fields.get("source").ok().and_then(|value| value.text().ok())
            .ok_or("The script source is missing.")?;
        let Some(target) = self.target.clone() else {
            return Err("The instrumentation session has no target process.".into());
        };
        let shared: Arc<dyn script::ScriptTarget> = target;
        let outcome = script::evaluate(source, &shared)
            .map_err(|reason| format!("The script could not be evaluated: {reason}"))?;
        for message in outcome.messages {
            self.push_event(&script_id, message);
        }
        let mut armed = Vec::new();
        for (index, request) in outcome.hooks.iter().enumerate() {
            let hook_id = format!("{script_id}/hook-{index}");
            let descriptor = hook::HookDescriptor {
                id: hook_id.clone(),
                address: 0,
                module: request.module.clone(),
                symbol: Some(request.symbol.clone()),
                event: request.event,
                capture: request.capture,
            };
            let address = match shared.find_export(request.module.as_deref(), &request.symbol) {
                Ok(Some(address)) => address,
                Ok(None) => {
                    let reason = "The requested function export was not found in the selected target.".to_owned();
                    self.registry.failed(descriptor, reason.clone());
                    self.push_event(&script_id, resolution_event(index, request, None, Some(reason)));
                    continue;
                }
                Err(reason) => {
                    self.registry.failed(descriptor, reason.clone());
                    self.push_event(&script_id, resolution_event(index, request, None, Some(reason)));
                    continue;
                }
            };
            let descriptor = hook::HookDescriptor { address, ..descriptor };
            let outcome = match self.trap.as_mut() {
                Some(trap) => trap.install(&hook_id, address, request.capture, request.event),
                None => Err("The instrumentation session has no trap layer.".to_owned()),
            };
            match outcome {
                Ok(()) => {
                    self.registry.installed(descriptor);
                    self.push_event(&script_id, resolution_event(index, request, Some(address), None));
                    armed.push(hook_id.clone());
                    self.hooks.insert(hook_id, HookEntry {
                        script_id: script_id.clone(),
                        index,
                        callback: request.callback.clone(),
                    });
                }
                Err(reason) => {
                    self.registry.failed(descriptor, reason.clone());
                    self.push_event(&script_id, resolution_event(index, request, None, Some(reason)));
                }
            }
        }
        let entry = ScriptEntry {
            name: format!("rea-{script_id}"),
            hooks: armed,
        };
        let name = entry.name.clone();
        self.scripts.insert(script_id.clone(), entry);
        Ok(super::obj(vec![
            ("script_id", super::s(&script_id)),
            ("name", super::s(&name)),
        ]))
    }

    /// Take a script away and restore every trap byte it armed.
    fn unload_script(&mut self, fields: &Json) -> Result<Json, String> {
        let script_id = fields.get("script_id").ok().and_then(|value| value.text().ok())
            .ok_or("The script identifier is missing.")?.to_owned();
        let Some(entry) = self.scripts.remove(&script_id) else {
            return Err(format!("No open script {script_id}."));
        };
        let mut failures = Vec::new();
        for hook_id in entry.hooks {
            if let Some(trap) = self.trap.as_mut() {
                if let Err(reason) = trap.remove(&hook_id) {
                    failures.push(reason);
                }
            }
            self.hooks.remove(&hook_id);
            self.registry.removed(&hook_id);
        }
        if !failures.is_empty() {
            return Err(format!("Script cleanup is incomplete: {}.", failures.join("; ")));
        }
        Ok(super::obj(vec![("unloaded", super::bool_json(true))]))
    }

    /// Release a held target and let it run.
    fn resume_session(&mut self) -> Result<Json, String> {
        if self.active_pid.is_none() {
            return Err("The instrumentation session has no target process.".into());
        }
        if let Some(trap) = self.trap.as_mut() {
            trap.resume()?;
        }
        self.target_resumed = true;
        Ok(super::obj(vec![("state", super::s("running"))]))
    }

    /// Kill the target this session launched.
    ///
    /// A spawned target is owned by the session, so it is killed here and does
    /// not outlive the observation. An attached target belongs to its launcher
    /// and is left running. The answer reports whether a target was killed and
    /// whether the target was owned.
    fn kill_target(&mut self) -> Result<Json, String> {
        if self.closed {
            return Err("The instrumentation session is closed.".into());
        }
        let owned = self.active_mode.as_deref() == Some("spawn");
        let killed = match self.trap.as_mut() {
            Some(trap) => trap.kill()?,
            None => false,
        };
        Ok(super::obj(vec![
            ("killed", super::bool_json(killed)),
            ("owned", super::bool_json(owned)),
        ]))
    }

    /// Service the target and report what it hit.
    fn poll_session(&mut self) -> Result<Json, String> {
        let mut detached = self.trap.as_ref().map(|trap| trap.is_detached()).unwrap_or(true);
        let captured = match self.trap.as_mut() {
            Some(trap) => trap.poll()?,
            None => Vec::new(),
        };
        for hit in captured {
            let Some(entry) = self.hooks.get(&hit.hook_id).cloned() else { continue };
            let descriptor = self.registry.descriptor(&hit.hook_id).cloned();
            let module = descriptor.as_ref().and_then(|descriptor| descriptor.module.clone());
            let symbol = descriptor.as_ref().and_then(|descriptor| descriptor.symbol.clone()).unwrap_or_default();
            self.registry.count_hit(&hit.hook_id);
            let arguments = hit.arguments.iter().map(|value| Str(format!("0x{value:x}"))).collect();
            let backtrace = hit.backtrace.iter().map(|value| Str(format!("0x{value:x}"))).collect();
            self.push_event(&entry.script_id, super::obj(vec![
                ("type", Str("send".into())),
                ("payload", super::obj(vec![
                    ("kind", Str("call".into())),
                    ("breakpoint_index", super::num(entry.index as u64)),
                    ("address", Str(format!("0x{:x}", hit.address))),
                    ("module", module.clone().map_or(Null, |value| super::s(&value))),
                    ("symbol", super::s(&symbol)),
                    ("event", Str(hit.event.text().into())),
                    ("thread_id", super::num(hit.thread_id as u64)),
                    ("arguments", Arr(arguments)),
                    ("backtrace", Arr(backtrace)),
                    ("return_value", hit.return_value.map(|value| Str(format!("0x{value:x}"))).unwrap_or(Null)),
                ])),
            ]));
            if let Some(callback) = entry.callback.clone() {
                match script::invoke(&callback, &hit.arguments, &hit.backtrace) {
                    Ok(messages) => {
                        for message in messages {
                            self.push_event(&entry.script_id, message);
                        }
                    }
                    Err(reason) => {
                        self.push_event(&entry.script_id, super::obj(vec![
                            ("type", Str("error".into())),
                            ("payload", super::obj(vec![
                                ("kind", Str("error".into())),
                                ("reason", super::s(&reason)),
                            ])),
                        ]));
                    }
                }
            }
        }
        if let Some(trap) = self.trap.as_ref() {
            if trap.has_exited() {
                detached = true;
            }
        }
        Ok(super::obj(vec![
            ("detached", super::bool_json(detached)),
            ("alive", super::bool_json(self.target_alive())),
        ]))
    }

    /// Restore every trap byte, let go of the target and close the session.
    fn close_session(&mut self, fields: &Json) -> Result<Json, String> {
        let resume_paused = matches!(fields.get("resume_paused"), Ok(Bool(true)));
        let mut failures = Vec::new();
        let hook_ids = self.hooks.keys().cloned().collect::<Vec<_>>();
        for hook_id in hook_ids {
            if let Some(trap) = self.trap.as_mut() {
                if let Err(reason) = trap.remove(&hook_id) {
                    failures.push(reason);
                }
            }
            self.registry.removed(&hook_id);
        }
        self.hooks.clear();
        if let Some(mut trap) = self.trap.take() {
            if let Err(reason) = trap.detach(resume_paused) {
                failures.push(reason);
            }
        }
        self.scripts.clear();
        self.target = None;
        self.active_pid = None;
        self.active_mode = None;
        self.target_resumed = false;
        // The timeline of a closed session leaves the store's memory: the
        // recorded log stays on the disk, and it is read again from there
        // when a caller asks for it. The session keeps the identifier of
        // the timeline it recorded, so the timeline stays addressable.
        if let Some(trace_id) = self.trace_id.clone() {
            trace::store().close(&trace_id);
        }
        if failures.is_empty() {
            self.closed = true;
            Ok(super::obj(vec![
                ("cleanup_errors", Arr(Vec::new())),
                ("closed", super::bool_json(true)),
            ]))
        } else {
            Ok(super::obj(vec![
                ("cleanup_errors", Arr(failures.into_iter().map(|value| super::s(&value)).collect())),
                ("closed", super::bool_json(false)),
            ]))
        }
    }

    /// Record one captured message, keeping the capture budget.
    fn push_event(&mut self, script_id: &str, message: Json) {
        let event = wrap_event(script_id, message);
        let size = event.string().len() as u64;
        if size > self.session_bytes {
            self.events_truncated = true;
            return;
        }
        while self.captured_bytes.saturating_add(size) > self.session_bytes {
            let Some(oldest) = self.events.first().cloned() else { break };
            self.events.remove(0);
            self.captured_bytes = self.captured_bytes.saturating_sub(oldest.string().len() as u64);
            self.events_truncated = true;
        }
        self.captured_bytes = self.captured_bytes.saturating_add(size);
        self.events.push(event);
    }

    /// Take the messages captured since the last call.
    fn take_events(&mut self) -> (Vec<Json>, bool) {
        let events = std::mem::take(&mut self.events);
        self.captured_bytes = 0;
        let truncated = self.events_truncated;
        self.events_truncated = false;
        (events, truncated)
    }

    // -----------------------------------------------------------------------
    // The debugger surface
    //
    // These operations work on the target the session already holds. They
    // never attach a second tracer: the trap layer owns the one trace, and
    // every stop, every register and every byte read here comes from that
    // one tracer.
    // -----------------------------------------------------------------------

    /// Arm one user breakpoint at an address or at a symbol.
    fn set_breakpoint(&mut self, fields: &Json) -> Result<Json, String> {
        let requested = fields.get("breakpoint_id").ok().and_then(|value| value.text().ok()).unwrap_or("").to_owned();
        let symbol = fields.get("symbol").ok().and_then(|value| value.text().ok()).map(str::to_owned);
        let module = fields.get("module").ok().and_then(|value| value.text().ok()).map(str::to_owned);
        let address = match fields.get("address") {
            Ok(value) => Some(parse_address(value)?),
            Err(_) => None,
        };
        let (address, symbol, module) = match (address, symbol) {
            (Some(address), _) => (address, None, module),
            (None, Some(symbol)) => {
                let Some(target) = self.target.clone() else {
                    return Err("The instrumentation session has no target process.".into());
                };
                let found = target.find_export(module.as_deref(), &symbol)
                    .map_err(|reason| format!("The breakpoint symbol could not be resolved: {reason}"))?;
                let Some(address) = found else {
                    return Err(format!("The symbol {symbol} was not found in the selected target."));
                };
                (address, Some(symbol), module)
            }
            (None, None) => return Err("The breakpoint needs an address or a symbol.".into()),
        };
        let id = if requested.is_empty() { format!("bp-{address:x}") } else { requested };
        if self.breakpoints.contains_key(&id) {
            return Err(format!("Breakpoint {id} is already set in this session."));
        }
        // One address carries one trap byte. A second trap at an address that
        // is already armed would share that byte, and taking one of them
        // out would leave the other reported as armed with nothing behind
        // it. The address therefore belongs to the trap that holds it.
        if let Some(trap) = self.trap.as_ref() {
            if trap.armed_addresses().contains(&address) {
                let holder = trap.trap_id_at(address).unwrap_or_default();
                return Err(format!(
                    "The address 0x{address:x} already holds the armed trap {holder}; clear it before arming another one there."
                ));
            }
        }
        let outcome = match self.trap.as_mut() {
            Some(trap) => trap.install(
                &id,
                address,
                hook::CaptureSpec::default(),
                hook::HookEvent::Entry,
            ),
            None => return Err("The instrumentation session has no trap layer.".into()),
        };
        outcome.map_err(|reason| format!("The breakpoint at 0x{address:x} could not be armed: {reason}"))?;
        self.breakpoints.insert(id.clone(), DebugBreakpoint {
            id: id.clone(),
            address,
            module: module.clone(),
            symbol: symbol.clone(),
        });
        self.record(trace::KIND_BREAKPOINT_ARMED, vec![
            ("breakpoint_id", super::s(&id)),
            ("address", super::s(&format!("0x{address:x}"))),
            ("symbol", symbol.clone().map_or(Null, |value| super::s(&value))),
            ("module", module.clone().map_or(Null, |value| super::s(&value))),
        ]);
        Ok(super::obj(vec![
            ("breakpoint_id", super::s(&id)),
            ("address", super::s(&format!("0x{address:x}"))),
            ("symbol", symbol.map_or(Null, |value| super::s(&value))),
            ("module", module.map_or(Null, |value| super::s(&value))),
            ("trace_id", self.trace_id.clone().map_or(Null, |value| super::s(&value))),
        ]))
    }

    /// Take one user breakpoint out again.
    fn clear_breakpoint(&mut self, fields: &Json) -> Result<Json, String> {
        let id = fields.get("breakpoint_id").ok().and_then(|value| value.text().ok())
            .ok_or("The breakpoint identifier is missing.")?.to_owned();
        let Some(entry) = self.breakpoints.get(&id).cloned() else {
            return Err(format!("No breakpoint {id} is set in this session."));
        };
        match self.trap.as_mut() {
            Some(trap) => trap.remove(&id)
                .map_err(|reason| format!("The breakpoint {id} could not be removed: {reason}"))?,
            None => return Err("The instrumentation session has no trap layer.".into()),
        }
        self.breakpoints.remove(&id);
        self.record(trace::KIND_BREAKPOINT_REMOVED, vec![
            ("breakpoint_id", super::s(&id)),
            ("address", super::s(&format!("0x{:x}", entry.address))),
        ]);
        Ok(super::obj(vec![
            ("breakpoint_id", super::s(&id)),
            ("address", super::s(&format!("0x{:x}", entry.address))),
            ("removed", super::bool_json(true)),
        ]))
    }

    /// Read the register file of the target at its current stop.
    ///
    /// A target that has gone has no current register file. The last
    /// register file this session observed is reported instead, marked as
    /// the last observation, so the answer never claims a state the target
    /// does not have.
    fn read_registers(&mut self, _fields: &Json) -> Result<Json, String> {
        let observed = match self.trap.as_mut() {
            Some(trap) => trap.registers(),
            None => Err("The instrumentation session has no trap layer.".into()),
        };
        match observed {
            Ok(registers) => {
                self.last_registers = registers.clone();
                Ok(super::obj(vec![
                    ("state", super::s("stopped")),
                    ("registers", register_json(&registers)),
                ]))
            }
            Err(reason) => {
                if self.last_registers.is_empty() { return Err(reason); }
                let last = self.last_registers.clone();
                let gone = self.trap.as_ref()
                    .map(|trap| trap.has_exited() || trap.is_detached())
                    .unwrap_or(true);
                Ok(super::obj(vec![
                    ("state", super::s(if gone { "exited" } else { "unavailable" })),
                    ("registers", register_json(&last)),
                    ("registers_source", super::s("last_observation")),
                    ("reason", super::s(&reason)),
                ]))
            }
        }
    }

    /// Write one register of the stopped target.
    fn write_register(&mut self, fields: &Json) -> Result<Json, String> {
        let name = fields.get("register").ok().and_then(|value| value.text().ok())
            .ok_or("The register name is missing.")?.to_owned();
        let value = parse_value(fields.get("value").ok().ok_or("The register value is missing.")?)?;
        let (previous, registers) = match self.trap.as_mut() {
            Some(trap) => {
                let previous = trap.write_register(&name, value)?;
                let registers = trap.registers()?;
                (previous, registers)
            }
            None => return Err("The instrumentation session has no trap layer.".into()),
        };
        let address = register_value(&registers, "rip").unwrap_or(0);
        self.last_registers = registers;
        self.record(trace::KIND_REGISTER_WRITE, vec![
            ("register", super::s(&name)),
            ("previous", super::s(&format!("0x{previous:x}"))),
            ("value", super::s(&format!("0x{value:x}"))),
            ("source", super::s("analyst")),
            ("address", super::s(&format!("0x{address:x}"))),
        ]);
        Ok(super::obj(vec![
            ("register", super::s(&name)),
            ("previous", super::s(&format!("0x{previous:x}"))),
            ("value", super::s(&format!("0x{value:x}"))),
            ("address", super::s(&format!("0x{address:x}"))),
            ("trace_id", self.trace_id.clone().map_or(Null, |value| super::s(&value))),
        ]))
    }

    /// Read one count the caller named, as a JSON number or as a decimal string.
    ///
    /// A count is a number of bytes or of milliseconds, never an address, so
    /// it is read in base ten. A value that is neither is refused: a call
    /// that answered a different count than the caller asked for would be a
    /// lie about the target.
    fn parse_count(value: &Json) -> Result<u64, String> {
        match value {
            Json::Num(raw) => raw.parse::<u64>()
                .map_err(|_| format!("The count {raw} is not an unsigned integer.")),
            Json::Str(raw) => raw.trim().parse::<u64>()
                .map_err(|_| format!("The count {raw} is not an unsigned integer.")),
            _ => Err("The count is not an unsigned integer.".into()),
        }
    }

    /// Read the memory of the target at its current stop.
    fn read_memory(&mut self, fields: &Json) -> Result<Json, String> {
        let address = parse_value(fields.get("address").ok().ok_or("The memory address is missing.")?)?;
        let length = match fields.get("length") {
            Ok(value) => Self::parse_count(value)? as usize,
            Err(_) => DEFAULT_MEMORY_BYTES,
        }.clamp(1, MAX_MEMORY_BYTES);
        let bytes = match self.trap.as_mut() {
            Some(trap) => trap.read_memory(address, length)?,
            None => return Err("The instrumentation session has no trap layer.".into()),
        };
        Ok(super::obj(vec![
            ("address", super::s(&format!("0x{address:x}"))),
            ("length", super::num(bytes.len() as u64)),
            ("bytes", super::s(&hex_bytes(&bytes))),
        ]))
    }

    /// Write bytes into the memory of the stopped target.
    fn write_memory(&mut self, fields: &Json) -> Result<Json, String> {
        let address = parse_value(fields.get("address").ok().ok_or("The memory address is missing.")?)?;
        let bytes = decode_hex(fields.get("bytes").ok().and_then(|value| value.text().ok())
            .ok_or("The memory bytes are missing.")?)?;
        if bytes.is_empty() {
            return Err("The memory write needs at least one byte.".into());
        }
        if bytes.len() > MAX_MEMORY_BYTES {
            return Err(format!("The memory write exceeds the {MAX_MEMORY_BYTES} byte limit of one call."));
        }
        let (previous, written) = match self.trap.as_mut() {
            Some(trap) => {
                let previous = trap.read_memory(address, bytes.len())?;
                trap.write_memory(address, &bytes)?;
                (previous, bytes.len())
            }
            None => return Err("The instrumentation session has no trap layer.".into()),
        };
        self.record(trace::KIND_MEMORY_WRITE, vec![
            ("address", super::s(&format!("0x{address:x}"))),
            ("length", super::num(written as u64)),
            ("previous", super::s(&hex_bytes(&previous))),
            ("value", super::s(&hex_bytes(&bytes))),
            ("source", super::s("analyst")),
        ]);
        Ok(super::obj(vec![
            ("address", super::s(&format!("0x{address:x}"))),
            ("length", super::num(written as u64)),
            ("previous", super::s(&hex_bytes(&previous))),
            ("value", super::s(&hex_bytes(&bytes))),
            ("trace_id", self.trace_id.clone().map_or(Null, |value| super::s(&value))),
        ]))
    }

    /// Single-step the target one instruction and report what it changed.
    fn step_target(&mut self, _fields: &Json) -> Result<Json, String> {
        let observation = match self.trap.as_mut() {
            Some(trap) => trap.step_instruction()?,
            None => return Err("The instrumentation session has no trap layer.".into()),
        };
        let changed = changed_registers(&observation.before, &observation.after);
        self.last_registers = observation.after.clone();
        self.record(trace::KIND_STEP, vec![
            ("address", super::s(&format!("0x{:x}", observation.address))),
            ("next", super::s(&format!("0x{:x}", observation.next))),
            ("changed", Arr(changed.iter().map(|(name, previous, value)| super::obj(vec![
                ("register", super::s(name)),
                ("previous", super::s(&format!("0x{previous:x}"))),
                ("value", super::s(&format!("0x{value:x}"))),
            ])).collect())),
        ]);
        Ok(super::obj(vec![
            ("state", super::s("stopped")),
            ("address", super::s(&format!("0x{:x}", observation.address))),
            ("next", super::s(&format!("0x{:x}", observation.next))),
            ("changed", Arr(changed.iter().map(|(name, previous, value)| super::obj(vec![
                ("register", super::s(name)),
                ("previous", super::s(&format!("0x{previous:x}"))),
                ("value", super::s(&format!("0x{value:x}"))),
            ])).collect())),
            ("registers", register_json(&observation.after)),
            ("trace_id", self.trace_id.clone().map_or(Null, |value| super::s(&value))),
        ]))
    }

    /// Continue the target until it reaches a breakpoint this session armed.
    fn run_to_breakpoint(&mut self, fields: &Json) -> Result<Json, String> {
        let timeout_ms = match fields.get("timeout_ms") {
            Ok(value) => Self::parse_count(value)?,
            Err(_) => DEFAULT_RUN_TIMEOUT_MS,
        }.clamp(1, MAX_RUN_TIMEOUT_MS);
        let outcome = match self.trap.as_mut() {
            Some(trap) => trap.run_to_breakpoint(Duration::from_millis(timeout_ms))?,
            None => return Err("The instrumentation session has no trap layer.".into()),
        };
        match outcome {
            Some(hit) => {
                let registers = hit.registers.clone();
                self.last_registers = registers.clone();
                self.record(trace::KIND_BREAKPOINT_HIT, vec![
                    ("address", super::s(&format!("0x{:x}", hit.address))),
                    ("breakpoint_id", super::s(&hit.hook_id)),
                    ("registers", register_json(&registers)),
                ]);
                Ok(super::obj(vec![
                    ("hit", super::bool_json(true)),
                    ("state", super::s("stopped")),
                    ("breakpoint_id", super::s(&hit.hook_id)),
                    ("address", super::s(&format!("0x{:x}", hit.address))),
                    ("registers", register_json(&registers)),
                    ("trace_id", self.trace_id.clone().map_or(Null, |value| super::s(&value))),
                ]))
            }
            None => {
                self.record("target_exit", vec![
                    ("pid", super::num(self.active_pid.unwrap_or(0) as u64)),
                ]);
                Ok(super::obj(vec![
                    ("hit", super::bool_json(false)),
                    ("state", super::s("exited")),
                    ("trace_id", self.trace_id.clone().map_or(Null, |value| super::s(&value))),
                ]))
            }
        }
    }

    /// Read the recorded execution timeline from a cursor.
    ///
    /// The cursor and the page size are read as numbers or as decimal
    /// strings. A value that is neither is refused: a page that carried
    /// another number than the caller asked for would misreport the
    /// timeline.
    fn timeline(&mut self, fields: &Json) -> Result<Json, String> {
        let since = match fields.get("since") {
            Ok(value) if !matches!(value, Json::Null) => Self::parse_count(value)?,
            _ => 0,
        };
        let limit = match fields.get("limit") {
            Ok(value) if !matches!(value, Json::Null) => Self::parse_count(value)?,
            _ => trace::DEFAULT_PAGE as u64,
        }.clamp(1, trace::MAX_PAGE as u64) as usize;
        let Some(trace_id) = self.trace_id.clone() else {
            return Err("This instrumentation session has no execution timeline.".into());
        };
        let page = trace::store().read(&trace_id, since, limit)?;
        Ok(trace::page_json(&page))
    }

    /// Go back to the last write of one register and, when asked, write the
    /// value it held back into the target.
    fn trace_back(&mut self, fields: &Json) -> Result<Json, String> {
        let register = fields.get("register").ok().and_then(|value| value.text().ok())
            .ok_or("The register name is missing.")?.to_owned();
        let apply = matches!(fields.get("apply"), Ok(Bool(true)));
        let Some(session_trace) = self.trace_id.clone() else {
            return Err("This instrumentation session has no execution timeline.".into());
        };
        let named = fields.get("trace_id").ok().and_then(|value| value.text().ok()).map(str::to_owned);
        // A trace identifier names one trace under the data root. A name
        // that carries a path is refused before the timeline is read, so the
        // store never reaches outside the root it owns.
        if let Some(named) = named.as_deref() {
            trace::validate_trace_id(named)?;
        }
        let trace_id = named.clone().unwrap_or_else(|| session_trace.clone());
        if apply && trace_id != session_trace {
            return Err(
                "A write-back needs the timeline of the session that owns the target; the named trace belongs to another target."
                    .into(),
            );
        }
        // The cursor is the sequence number of the last event the caller
        // wants to consider. When the caller names none, the whole timeline
        // is considered: the last event the trace holds. A cursor that is
        // named but cannot be read as a sequence number is refused: the
        // store would otherwise answer about an event the caller never
        // asked for, and a write-back would restore the wrong value.
        let cursor = match fields.get("cursor") {
            Ok(value) if !matches!(value, Json::Null) => match value {
                Json::Num(raw) => raw.parse::<u64>()
                    .map_err(|_| format!("The cursor {raw} is not an unsigned integer."))?,
                Str(raw) => raw.trim().parse::<u64>()
                    .map_err(|_| format!("The cursor {raw} is not an unsigned integer."))?,
                _ => return Err("The cursor is not an unsigned integer.".into()),
            },
            _ => trace::store().last_seq(&trace_id).unwrap_or(0),
        };
        let found = trace::store().last_register_write(&trace_id, &register, cursor)?;
        let Some(event) = found else {
            return Ok(super::obj(vec![
                ("found", super::bool_json(false)),
                ("register", super::s(&register)),
                ("cursor", super::num(cursor)),
                ("reason", super::s(&format!(
                    "No write to {register} was recorded at or before the cursor."
                ))),
                ("trace_id", super::s(&trace_id)),
            ]));
        };
        let (source, previous, instruction) = write_details(&event, &register);
        let mut fields_out = vec![
            ("found", super::bool_json(true)),
            ("register", super::s(&register)),
            ("cursor", super::num(cursor)),
            ("event_seq", super::num(event.seq)),
            ("event_kind", super::s(&event.kind)),
            ("source", super::s(&source)),
            ("previous", super::s(&format!("0x{previous:x}"))),
            ("instruction_address", instruction.map_or(Null, |address| super::s(&format!("0x{address:x}")))),
            ("applied", super::bool_json(false)),
            ("trace_id", super::s(&trace_id)),
        ];
        if apply {
            let (restored, rewound) = match self.trap.as_mut() {
                Some(trap) => {
                    if trap.has_exited() {
                        return Err(format!(
                            "The target has exited, so the recorded write of {register} cannot be written back."
                        ));
                    }
                    let restored = trap.write_register(&register, previous)
                        .map_err(|reason| format!("The write-back of {register} failed: {reason}"))?;
                    let rewound = match (source.as_str(), instruction) {
                        ("target_instruction", Some(address)) => match trap.write_register("rip", address) {
                            Ok(_) => Some(address),
                            Err(reason) => return Err(format!("The instruction pointer could not be moved back: {reason}")),
                        },
                        _ => None,
                    };
                    (restored, rewound)
                }
                None => return Err("The instrumentation session has no trap layer.".into()),
            };
            let registers = self.trap.as_mut().map(|trap| trap.registers()).transpose()?;
            if let Some(registers) = registers {
                self.last_registers = registers;
            }
            self.record(trace::KIND_WRITE_BACK, vec![
                ("register", super::s(&register)),
                ("previous", super::s(&format!("0x{restored:x}"))),
                ("value", super::s(&format!("0x{previous:x}"))),
                ("source", super::s("trace_back")),
                ("event_seq", super::num(event.seq)),
                ("instruction_address", rewound.map_or(Null, |address| super::s(&format!("0x{address:x}")))),
            ]);
            fields_out.retain(|(key, _)| *key != "applied");
            fields_out.push(("applied", super::bool_json(true)));
            fields_out.push(("restored_from", super::s(&format!("0x{restored:x}"))));
            fields_out.push(("instruction_pointer", rewound.map_or(Null, |address| super::s(&format!("0x{address:x}")))));
        }
        Ok(super::obj(fields_out))
    }

    /// Append one event to the session's execution timeline.
    ///
    /// A timeline that cannot be written is remembered and reported by the
    /// operations that read it: the store never pretends to have recorded
    /// an event it did not record.
    fn record(&mut self, kind: &str, fields: Vec<(&str, Json)>) {
        let Some(trace_id) = self.trace_id.clone() else {
            self.trace_error.get_or_insert_with(|| "This session has no execution timeline.".to_owned());
            return;
        };
        let owned = fields.into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect::<Vec<(String, Json)>>();
        if let Err(reason) = trace::store().append(&trace_id, kind, owned) {
            self.trace_error.get_or_insert_with(|| reason.clone());
        }
    }

    /// The identifier of this session's execution timeline.
    pub fn trace_id(&self) -> Option<String> {
        self.trace_id.clone()
    }

    /// Why the timeline of this session is not recording, when it is not.
    pub fn trace_error(&self) -> Option<String> {
        self.trace_error.clone()
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        if self.closed {
            return;
        }
        let _ = self.close_session(&super::obj(vec![("resume_paused", Bool(false))]));
    }
}

/// The device the engine observes.
const LOCAL_DEVICE: &str = "local";

/// The capture budget a session starts with.
const DEFAULT_SESSION_BYTES: u64 = 16 * 1024 * 1024;

/// The number of bytes one memory read may carry when the caller names none.
const DEFAULT_MEMORY_BYTES: usize = 64;

/// The number of bytes one memory read or write may carry.
const MAX_MEMORY_BYTES: usize = 4096;

/// The wait a run to a breakpoint takes when the caller names none.
const DEFAULT_RUN_TIMEOUT_MS: u64 = 5_000;

/// The longest wait a run to a breakpoint may take.
const MAX_RUN_TIMEOUT_MS: u64 = 60_000;

/// The register file as the reader receives it.
fn register_json(registers: &[(String, u64)]) -> Json {
    Arr(registers.iter().map(|(name, value)| super::obj(vec![
        ("name", super::s(name)),
        ("value", super::s(&format!("0x{value:x}"))),
        ("decimal", super::num(*value)),
    ])).collect())
}

/// The value of one register of a register file.
fn register_value(registers: &[(String, u64)], name: &str) -> Option<u64> {
    registers.iter().find(|(known, _)| known == name).map(|(_, value)| *value)
}

/// The registers one instruction changed, with the value they held before.
///
/// A register that the instruction did not touch is not reported: the list
/// names the writes the instruction made, not the whole register file.
fn changed_registers(before: &[(String, u64)], after: &[(String, u64)]) -> Vec<(String, u64, u64)> {
    let mut changed = Vec::new();
    for (name, value) in after {
        let Some((_, previous)) = before.iter().find(|(known, _)| known == name) else { continue; };
        if previous != value {
            changed.push((name.clone(), *previous, *value));
        }
    }
    changed
}

/// The details of the write one recorded event carries.
///
/// The source names who made the write: an instruction the target executed,
/// the analyst, or an earlier write-back. The previous value is the value
/// the register held before that write, and the instruction address is the
/// address of the instruction when the write came from the target.
fn write_details(event: &trace::TraceEvent, register: &str) -> (String, u64, Option<u64>) {
    let instruction = event.field("address").and_then(|value| value.text().ok())
        .and_then(parse_hex_value);
    if event.kind == trace::KIND_STEP {
        if let Some(Json::Arr(items)) = event.field("changed") {
            for item in items {
                let name = item.get("register").ok().and_then(|value| value.text().ok()).unwrap_or_default();
                if !name.eq_ignore_ascii_case(register) { continue; }
                let previous = item.get("previous").ok().and_then(|value| value.text().ok())
                    .and_then(parse_hex_value).unwrap_or(0);
                return ("target_instruction".to_owned(), previous, instruction);
            }
        }
    }
    let previous = event.field("previous").and_then(|value| value.text().ok())
        .and_then(parse_hex_value).unwrap_or(0);
    let source = if event.kind == trace::KIND_WRITE_BACK { "write_back" } else { "analyst" };
    (source.to_owned(), previous, instruction)
}

/// Read one address or value, in decimal or in hexadecimal.
fn parse_value(value: &Json) -> Result<u64, String> {
    match value {
        Json::Num(raw) => raw.parse::<u64>()
            .map_err(|_| format!("The value {raw} is not an unsigned integer.")),
        Json::Str(raw) => parse_hex_value(raw)
            .ok_or_else(|| format!("The value {raw} is not an unsigned integer.")),
        _ => Err("The value is not an unsigned integer.".into()),
    }
}

/// Read one address, in decimal or in hexadecimal.
fn parse_address(value: &Json) -> Result<u64, String> {
    parse_value(value).map_err(|reason| reason.replace("The value", "The address"))
}

/// Read one hexadecimal number.
fn parse_hex_value(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u64>().ok()
    }
}

/// The bytes as the reader receives them: a hexadecimal string.
fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// The bytes of one hexadecimal string.
fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    let trimmed = text.trim();
    if trimmed.len() % 2 != 0 {
        return Err("The memory bytes are not a whole number of hex pairs.".into());
    }
    let raw = trimmed.as_bytes();
    let mut bytes = Vec::with_capacity(raw.len() / 2);
    let mut index = 0;
    while index < raw.len() {
        let pair = std::str::from_utf8(&raw[index..index + 2])
            .map_err(|_| "The memory bytes are not hexadecimal.".to_owned())?;
        let value = u8::from_str_radix(pair, 16)
            .map_err(|_| format!("The memory bytes are not hexadecimal: {pair} is not a hex pair."))?;
        bytes.push(value);
        index += 2;
    }
    Ok(bytes)
}

/// The clients whose cleanup is still pending.
fn pending_clients() -> &'static Mutex<Vec<Client>> {
    static CLIENTS: OnceLock<Mutex<Vec<Client>>> = OnceLock::new();
    CLIENTS.get_or_init(|| Mutex::new(Vec::new()))
}

/// Keep a client whose cleanup did not finish, so a later call can retry it.
pub fn retain_pending(client: Client) {
    if !client.is_closed() {
        pending_clients().lock().unwrap_or_else(|poison| poison.into_inner()).push(client);
    }
}

/// Retry the pending cleanups and report the ones that still fail.
pub fn retry_pending() -> Vec<String> {
    let mut clients = pending_clients().lock().unwrap_or_else(|poison| poison.into_inner());
    let mut failures = Vec::new();
    let mut index = 0;
    while index < clients.len() {
        match clients[index].shutdown(false) {
            Ok(response) => {
                if clients[index].is_closed() {
                    clients.remove(index);
                    continue;
                }
                let errors = response.result.get("cleanup_errors").ok()
                    .and_then(|value| value.array().ok())
                    .map(|items| items.iter()
                        .filter_map(|item| item.text().ok())
                        .collect::<Vec<&str>>()
                        .join("; "))
                    .unwrap_or_default();
                failures.push(if errors.is_empty() {
                    "A prior instrumentation cleanup remains pending.".into()
                } else {
                    errors
                });
                index += 1;
            }
            Err(error) => {
                failures.push(error);
                index += 1;
            }
        }
    }
    failures
}

/// Refuse a remote selection with the reason.
///
/// The remote endpoint is the vendor's remote-agent transport. REA implements
/// no such protocol, so the request is refused instead of being answered with
/// the local device the caller did not select.
fn refuse_remote(fields: &Json) -> Result<(), String> {
    let Ok(remote) = fields.get("remote") else { return Ok(()); };
    let Some(address) = remote.get("address").ok().and_then(|value| value.text().ok()) else { return Ok(()); };
    Err(format!(
        "This build's instrumentation engine observes the local computer only and cannot reach the remote instrumentation endpoint at {address}."
    ))
}

/// Refuse a device this build does not serve.
fn require_local_device(requested: &str, device: &Device) -> Result<(), String> {
    if requested.eq_ignore_ascii_case(&device.id) {
        return Ok(());
    }
    Err(format!(
        "This build's instrumentation engine serves the local device only; device {requested} is not available."
    ))
}

/// The name of the computer the engine runs on.
fn host_name() -> String {
    if let Ok(name) = std::env::var("HOSTNAME") {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    #[cfg(target_os = "linux")]
    if let Ok(name) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    "this computer".to_owned()
}

/// Give a captured message the script that produced it.
fn wrap_event(script_id: &str, message: Json) -> Json {
    let mut fields = JsonObject::new();
    fields.insert("script_id".into(), Str(script_id.to_owned()));
    if let Obj(inner) = message {
        for (key, value) in inner {
            fields.insert(key, value);
        }
    }
    Obj(fields)
}

/// The message that reports how one requested hook was placed.
fn resolution_event(
    index: usize,
    request: &script::HookRequest,
    address: Option<u64>,
    reason: Option<String>,
) -> Json {
    let mut payload = vec![
        ("breakpoint_index", super::num(index as u64)),
        ("request", super::obj(vec![
            ("kind", Str("function".into())),
            ("name", super::s(&request.symbol)),
            ("module", request.module.clone().map_or(Null, |value| super::s(&value))),
        ])),
    ];
    match address {
        Some(address) => {
            payload.push(("address", Str(format!("0x{address:x}"))));
            payload.push(("module", request.module.clone().map_or(Null, |value| super::s(&value))));
        }
        None => {
            payload.push(("address", Null));
            payload.push(("module", Null));
        }
    }
    if let Some(reason) = reason {
        payload.push(("reason", Str(reason)));
    }
    let kind = if address.is_some() { "resolved" } else { "unresolved" };
    super::obj(vec![
        ("type", Str("send".into())),
        ("payload", super::obj(vec![("kind", Str(kind.into()))].into_iter()
            .chain(payload)
            .collect())),
    ])
}
