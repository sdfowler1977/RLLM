use super::engine::{ModuleRecord, Target};
use super::hook::{CaptureSpec, HookEvent};
use crate::Json;
use crate::Json::*;
use std::collections::BTreeMap;
use std::sync::Arc;

/// The observation surface a script runs against.
///
/// The target is held behind a shared handle, so a script that outlives the
/// call that loaded it can still be called back when a trap fires.
pub trait ScriptTarget: Send + Sync {
    fn pid(&self) -> u32;
    fn name(&self) -> &str;
    fn architecture(&self) -> String;
    fn modules(&self) -> Result<Vec<ModuleRecord>, String>;
    fn find_export(&self, module: Option<&str>, symbol: &str) -> Result<Option<u64>, String>;
    fn read_memory(&self, address: u64, length: usize) -> Result<Vec<u8>, String>;
    fn write_memory(&self, address: u64, bytes: &[u8]) -> Result<(), String>;
}

impl ScriptTarget for Target {
    fn pid(&self) -> u32 { self.pid }
    fn name(&self) -> &str { &self.name }
    fn architecture(&self) -> String { Target::architecture(self) }
    fn modules(&self) -> Result<Vec<ModuleRecord>, String> { Target::modules(self) }
    fn find_export(&self, module: Option<&str>, symbol: &str) -> Result<Option<u64>, String> {
        Target::find_export(self, module, symbol)
    }
    fn read_memory(&self, address: u64, length: usize) -> Result<Vec<u8>, String> {
        Target::read_memory(self, address, length)
    }
    fn write_memory(&self, address: u64, bytes: &[u8]) -> Result<(), String> {
        Target::write_memory(self, address, bytes)
    }
}

/// A hook a script asked the session to arm.
pub struct HookRequest {
    pub module: Option<String>,
    pub symbol: String,
    pub event: HookEvent,
    pub capture: CaptureSpec,
    pub callback: Option<Closure>,
}

/// What one script run produced.
pub struct Outcome {
    pub messages: Vec<Json>,
    pub hooks: Vec<HookRequest>,
}

/// A function value: its parameters, its body and the scope it closed over.
#[derive(Clone)]
pub struct Closure {
    params: Vec<String>,
    body: Arc<Vec<Token>>,
    captured: Arc<BTreeMap<String, Value>>,
    target: Arc<dyn ScriptTarget>,
}

#[derive(Clone)]
enum Value {
    Json(Json),
    Namespace(Namespace),
    Function(Function),
    Pointer(u64),
    Closure(Closure),
}

#[derive(Clone, Copy)]
enum Namespace {
    Process,
    Module,
    Memory,
    Json,
    Console,
    Interceptor,
}

#[derive(Clone)]
enum Function {
    Send,
    Console(&'static str),
    JsonStringify,
    EnumerateModules,
    FindModule(bool),
    FindBaseAddress,
    FindExport,
    InterceptorAttach,
    ReadMemory(ReadKind),
    WriteMemory(WriteKind),
    Pointer,
    PointerString(Box<Value>),
    PointerNull(u64),
    PointerOffset { base: u64, subtract: bool },
}

#[derive(Clone, Copy)]
enum ReadKind {
    U8,
    U16,
    U32,
    U64,
    S8,
    S16,
    S32,
    S64,
    Pointer,
    ByteArray,
    Utf8,
    Utf16,
}

#[derive(Clone, Copy)]
enum WriteKind {
    U8,
    U16,
    U32,
    U64,
    Pointer,
    ByteArray,
}

#[derive(Clone, Debug)]
enum Token {
    Ident(String),
    Number(String),
    Text(String),
    Punct(char),
    Op(String),
    End,
}

/// Run a script against a target and report what it produced.
pub fn evaluate(source: &str, target: &Arc<dyn ScriptTarget>) -> Result<Outcome, String> {
    let mut collector = crate::health_receipt::Collector::open("instrumentation_script");
    let tokens = tokenize(source)?;
    let mut parser = Parser {
        tokens,
        at: 0,
        target: Arc::clone(target),
        variables: BTreeMap::new(),
        messages: Vec::new(),
        hooks: Vec::new(),
        executing: true,
    };
    parser.program()?;
    if let Some(collector) = collector.as_mut() {
        collector.set_operations(parser.messages.len() as u64);
        collector.set_events(parser.hooks.len() as u64);
        collector.set_exit_code(0);
    }
    Ok(Outcome { messages: parser.messages, hooks: parser.hooks })
}

/// Call a function value the way a trap callback is called.
///
/// The first parameter receives the captured argument values and the second
/// receives the captured frame addresses. The callback runs in the scope it
/// closed over, and what it sends is what the session reports.
pub fn invoke(closure: &Closure, arguments: &[u64], frames: &[u64]) -> Result<Vec<Json>, String> {
    let mut collector = crate::health_receipt::Collector::open("instrumentation_callback");
    if let Some(collector) = collector.as_mut() {
        collector.set_frames(frames.len() as u64);
    }
    let mut parser = Parser {
        tokens: closure.body.as_ref().clone(),
        at: 0,
        target: Arc::clone(&closure.target),
        variables: closure.captured.as_ref().clone(),
        messages: Vec::new(),
        hooks: Vec::new(),
        executing: true,
    };
    if let Some(name) = closure.params.first() {
        parser.variables.insert(name.clone(), Value::Json(Arr(arguments.iter().map(|value| Num(value.to_string())).collect())));
    }
    if let Some(name) = closure.params.get(1) {
        parser.variables.insert(name.clone(), Value::Json(Arr(frames.iter().map(|value| Num(value.to_string())).collect())));
    }
    parser.program()?;
    if let Some(collector) = collector.as_mut() {
        collector.set_operations(parser.messages.len() as u64);
        collector.set_exit_code(0);
    }
    Ok(parser.messages)
}

struct Parser {
    tokens: Vec<Token>,
    at: usize,
    target: Arc<dyn ScriptTarget>,
    variables: BTreeMap<String, Value>,
    messages: Vec<Json>,
    hooks: Vec<HookRequest>,
    executing: bool,
}

impl Parser {
    fn program(&mut self) -> Result<(), String> {
        while !matches!(self.peek(), Token::End) {
            self.statement()?;
        }
        Ok(())
    }

    fn statement(&mut self) -> Result<(), String> {
        if self.take_punct(';') { return Ok(()); }
        if self.take_punct('{') {
            while !self.take_punct('}') {
                if matches!(self.peek(), Token::End) { return Err("Script ended inside a block.".into()); }
                self.statement()?;
            }
            return Ok(());
        }
        if self.take_ident("if") {
            self.expect_punct('(')?;
            let condition = self.expression(0)?;
            self.expect_punct(')')?;
            let condition = truthy(&condition);
            let prior = self.executing;
            self.executing = prior && condition;
            self.statement()?;
            self.executing = prior && !condition;
            if self.take_ident("else") { self.statement()?; }
            self.executing = prior;
            return Ok(());
        }
        if self.take_ident("const") || self.take_ident("let") || self.take_ident("var") {
            let name = self.expect_ident()?;
            self.expect_op("=")?;
            let value = self.expression(0)?;
            if self.executing { self.variables.insert(name, value); }
            self.optional_semicolon();
            return Ok(());
        }
        if self.take_ident("return") {
            if !self.take_punct(';') && !matches!(self.peek(), Token::End | Token::Punct('}')) {
                let _ = self.expression(0)?;
                self.optional_semicolon();
            }
            return Ok(());
        }
        if self.take_ident("function") {
            let name = self.expect_ident()?;
            let closure = self.function_expression()?;
            if self.executing { self.variables.insert(name, Value::Closure(closure)); }
            self.optional_semicolon();
            return Ok(());
        }
        let _ = self.expression(0)?;
        self.optional_semicolon();
        Ok(())
    }

    fn expression(&mut self, min_precedence: u8) -> Result<Value, String> {
        let mut left = self.unary()?;
        loop {
            let op = match self.peek() {
                Token::Op(op) => op.clone(),
                Token::Punct('?') => "?".into(),
                _ => break,
            };
            if op == "?" {
                if min_precedence > 1 { break; }
                self.at += 1;
                let selected = truthy(&left);
                let prior = self.executing;
                self.executing = prior && selected;
                let yes = self.expression(0)?;
                self.expect_punct(':')?;
                self.executing = prior && !selected;
                let no = self.expression(1)?;
                self.executing = prior;
                left = if selected { yes } else { no };
                continue;
            }
            let Some((precedence, right_assoc)) = precedence(&op) else { break };
            if precedence < min_precedence { break; }
            self.at += 1;
            if op == "&&" && !truthy(&left) {
                let prior = self.executing;
                self.executing = false;
                let _ = self.expression(precedence + 1)?;
                self.executing = prior;
                continue;
            }
            if op == "||" && truthy(&left) {
                let prior = self.executing;
                self.executing = false;
                let _ = self.expression(precedence + 1)?;
                self.executing = prior;
                continue;
            }
            let right = self.expression(if right_assoc { precedence } else { precedence + 1 })?;
            left = apply_binary(&op, left, right)?;
        }
        Ok(left)
    }

    fn unary(&mut self) -> Result<Value, String> {
        if self.take_op("!") { return Ok(Value::Json(Bool(!truthy(&self.unary()?)))); }
        if self.take_op("-") {
            return Ok(Value::Json(number_json(-number_value(&self.unary()?)?)));
        }
        if self.take_op("+") {
            return Ok(Value::Json(number_json(number_value(&self.unary()?)?)));
        }
        let value = self.primary()?;
        self.postfix(value)
    }

    fn primary(&mut self) -> Result<Value, String> {
        let token = self.next();
        match token {
            Token::Text(text) => Ok(Value::Json(Str(text))),
            Token::Number(number) => Ok(Value::Json(Num(number))),
            Token::Ident(name) => match name.as_str() {
                "true" => Ok(Value::Json(Bool(true))),
                "false" => Ok(Value::Json(Bool(false))),
                "null" | "undefined" => Ok(Value::Json(Null)),
                "Process" => Ok(Value::Namespace(Namespace::Process)),
                "Module" => Ok(Value::Namespace(Namespace::Module)),
                "Memory" => Ok(Value::Namespace(Namespace::Memory)),
                "JSON" => Ok(Value::Namespace(Namespace::Json)),
                "console" => Ok(Value::Namespace(Namespace::Console)),
                "Interceptor" => Ok(Value::Namespace(Namespace::Interceptor)),
                "function" => Ok(Value::Closure(self.function_expression()?)),
                "send" => Ok(Value::Function(Function::Send)),
                "ptr" => Ok(Value::Function(Function::Pointer)),
                _ => self.variables.get(&name).cloned().ok_or_else(|| format!("ReferenceError: {name} is not defined.")),
            },
            Token::Punct('(') => {
                let value = self.expression(0)?;
                self.expect_punct(')')?;
                Ok(value)
            }
            Token::Punct('[') => {
                let mut items = Vec::new();
                if !self.take_punct(']') {
                    loop {
                        items.push(to_json(self.expression(0)?)?);
                        if self.take_punct(']') { break; }
                        self.expect_punct(',')?;
                    }
                }
                Ok(Value::Json(Arr(items)))
            }
            Token::Punct('{') => {
                let mut fields = BTreeMap::new();
                if !self.take_punct('}') {
                    loop {
                        let key = match self.next() {
                            Token::Ident(value) | Token::Text(value) => value,
                            _ => return Err("Object fields require a text or identifier key.".into()),
                        };
                        self.expect_punct(':')?;
                        let value = to_json(self.expression(0)?)?;
                        fields.insert(key, value);
                        if self.take_punct('}') { break; }
                        self.expect_punct(',')?;
                    }
                }
                Ok(Value::Json(Obj(fields.into())))
            }
            other => Err(format!("Unexpected script token {other:?}.")),
        }
    }

    fn postfix(&mut self, mut value: Value) -> Result<Value, String> {
        loop {
            if self.take_punct('.') {
                let property = self.expect_ident()?;
                value = self.property(value, &property)?;
            } else if self.take_punct('[') {
                let index = self.expression(0)?;
                self.expect_punct(']')?;
                value = self.index(value, &index)?;
            } else if self.take_punct('(') {
                let mut args = Vec::new();
                if !self.take_punct(')') {
                    loop {
                        args.push(self.expression(0)?);
                        if self.take_punct(')') { break; }
                        self.expect_punct(',')?;
                    }
                }
                value = self.invoke(value, args)?;
            } else {
                break;
            }
        }
        Ok(value)
    }

    fn property(&self, value: Value, property: &str) -> Result<Value, String> {
        match value {
            Value::Namespace(Namespace::Process) => match property {
                "id" => Ok(Value::Json(Num(self.target.pid().to_string()))),
                "arch" => Ok(Value::Json(Str(self.target.architecture()))),
                "platform" => Ok(Value::Json(Str(std::env::consts::OS.into()))),
                "pointerSize" => Ok(Value::Json(Num(if self.target.architecture() == "ia32" { "4" } else { "8" }.into()))),
                "pageSize" => Ok(Value::Json(Num("4096".into()))),
                "mainModule" => {
                    let main = self.target.modules()?.into_iter().find(|item| same_path(&item.path, &self.target.name()) || item.name.eq_ignore_ascii_case(&self.target.name()));
                    main.map(|module| module_json(&module)).map(Value::Json).ok_or_else(|| "The target's main module was not observed.".into())
                }
                "enumerateModules" | "enumerateModulesSync" => Ok(Value::Function(Function::EnumerateModules)),
                "findModuleByName" => Ok(Value::Function(Function::FindModule(false))),
                "getModuleByName" => Ok(Value::Function(Function::FindModule(true))),
                "getCurrentThreadId" => Err("Process.getCurrentThreadId requires execution inside the target process.".into()),
                _ => Err(format!("Process.{property} is not implemented by the native script runtime.")),
            },
            Value::Namespace(Namespace::Module) => match property {
                "enumerateModules" | "enumerateModulesSync" => Ok(Value::Function(Function::EnumerateModules)),
                "findBaseAddress" => Ok(Value::Function(Function::FindBaseAddress)),
                "findExportByName" => Ok(Value::Function(Function::FindExport)),
                _ => Err(format!("Module.{property} is not implemented by the native script runtime.")),
            },
            Value::Namespace(Namespace::Memory) => {
                let read = match property {
                    "readU8" => Some(ReadKind::U8), "readU16" => Some(ReadKind::U16), "readU32" => Some(ReadKind::U32),
                    "readU64" => Some(ReadKind::U64), "readS8" => Some(ReadKind::S8), "readS16" => Some(ReadKind::S16),
                    "readS32" => Some(ReadKind::S32), "readS64" => Some(ReadKind::S64), "readPointer" => Some(ReadKind::Pointer),
                    "readByteArray" => Some(ReadKind::ByteArray), "readUtf8String" => Some(ReadKind::Utf8),
                    "readUtf16String" => Some(ReadKind::Utf16), _ => None,
                };
                if let Some(kind) = read { return Ok(Value::Function(Function::ReadMemory(kind))); }
                let write = match property {
                    "writeU8" => Some(WriteKind::U8), "writeU16" => Some(WriteKind::U16), "writeU32" => Some(WriteKind::U32),
                    "writeU64" => Some(WriteKind::U64), "writePointer" => Some(WriteKind::Pointer),
                    "writeByteArray" => Some(WriteKind::ByteArray), _ => None,
                };
                write.map(|kind| Value::Function(Function::WriteMemory(kind)))
                    .ok_or_else(|| format!("Memory.{property} is not implemented by the native script runtime."))
            }
            Value::Namespace(Namespace::Interceptor) => match property {
                "attach" => Ok(Value::Function(Function::InterceptorAttach)),
                _ => Err(format!("Interceptor.{property} is not implemented by the native script runtime.")),
            },
            Value::Namespace(Namespace::Json) if property == "stringify" => Ok(Value::Function(Function::JsonStringify)),
            Value::Namespace(Namespace::Console) => match property {
                "log" => Ok(Value::Function(Function::Console("info"))),
                "warn" => Ok(Value::Function(Function::Console("warning"))),
                "error" => Ok(Value::Function(Function::Console("error"))),
                "debug" => Ok(Value::Function(Function::Console("debug"))),
                _ => Err(format!("console.{property} is not implemented by the native script runtime.")),
            },
            Value::Json(Obj(fields)) => Ok(Value::Json(fields.get(property).cloned().unwrap_or(Null))),
            Value::Json(Arr(items)) if property == "length" => Ok(Value::Json(Num(items.len().to_string()))),
            Value::Json(Str(text)) if property == "length" => Ok(Value::Json(Num(text.chars().count().to_string()))),
            value @ Value::Json(_) if property == "toString" => Ok(Value::Function(Function::PointerString(Box::new(value)))),
            value @ Value::Pointer(_) if property == "toString" => Ok(Value::Function(Function::PointerString(Box::new(value)))),
            Value::Pointer(address) if property == "isNull" => Ok(Value::Function(Function::PointerNull(address))),
            Value::Pointer(address) if property == "add" => Ok(Value::Function(Function::PointerOffset { base: address, subtract: false })),
            Value::Pointer(address) if property == "sub" => Ok(Value::Function(Function::PointerOffset { base: address, subtract: true })),
            Value::Json(Null) => Err(format!("Cannot read property {property} of null.")),
            _ => Err(format!("Property {property} is not available on this script value.")),
        }
    }

    fn index(&self, value: Value, index: &Value) -> Result<Value, String> {
        let index = match index { Value::Json(Num(raw)) => raw.parse::<usize>().ok(), _ => None };
        match value {
            Value::Json(Arr(items)) => Ok(Value::Json(index.and_then(|index| items.get(index).cloned()).unwrap_or(Null))),
            _ => Err("Indexed access requires an array value.".into()),
        }
    }

    fn invoke(&mut self, value: Value, args: Vec<Value>) -> Result<Value, String> {
        match value {
            Value::Function(Function::Send) => {
                let payload = args.first().cloned().map(to_json).transpose()?.unwrap_or(Null);
                if self.executing {
                    self.messages.push(obj(vec![("type", Str("send".into())), ("payload", payload)]));
                }
                Ok(Value::Json(Null))
            }
            Value::Function(Function::Console(level)) => {
                if self.executing {
                    let payload = args.iter().map(|value| value_string(value.clone())).collect::<Vec<_>>().join(" ");
                    self.messages.push(obj(vec![
                        ("type", Str("log".into())), ("level", Str(level.into())), ("payload", Str(payload)),
                    ]));
                }
                Ok(Value::Json(Null))
            }
            Value::Function(Function::JsonStringify) => {
                let json = args.first().cloned().map(to_json).transpose()?.unwrap_or(Null);
                Ok(Value::Json(Str(json.string())))
            }
            Value::Function(Function::EnumerateModules) => {
                let rows = if self.executing { self.target.modules()? } else { Vec::new() };
                Ok(Value::Json(Arr(rows.iter().map(module_json).collect())))
            }
            Value::Function(Function::FindModule(required)) => {
                let name = args.first().map(|value| value_string(value.clone())).unwrap_or_default();
                let module = if self.executing { self.target.modules()?.into_iter().find(|module| module.name.eq_ignore_ascii_case(&name) || module.path.eq_ignore_ascii_case(&name)) } else { None };
                if required && module.is_none() {
                    return Err(format!("Module {name} was not found."));
                }
                Ok(module.map(|module| module_json(&module)).map(Value::Json).unwrap_or(Value::Json(Null)))
            }
            Value::Function(Function::FindBaseAddress) => {
                let name = args.first().map(|value| value_string(value.clone())).unwrap_or_default();
                let module = if self.executing { self.target.modules()?.into_iter().find(|module| module.name.eq_ignore_ascii_case(&name) || module.path.eq_ignore_ascii_case(&name)) } else { None };
                Ok(Value::Json(module.map(|module| Str(pointer_text(module.base))).unwrap_or(Null)))
            }
            Value::Function(Function::InterceptorAttach) => {
                let module = args.first().map(|value| value_string(value.clone()))
                    .filter(|text| !text.is_empty() && text != "null");
                let symbol = args.get(1).map(|value| value_string(value.clone())).unwrap_or_default();
                if symbol.is_empty() || symbol == "null" {
                    return Err("Interceptor.attach requires the name of the function to watch.".into());
                }
                let callback = match args.get(2) {
                    Some(Value::Closure(closure)) => Some(closure.clone()),
                    Some(Value::Json(Null)) | None => None,
                    Some(_) => return Err("Interceptor.attach requires a function as its third argument.".into()),
                };
                let (capture, event) = match args.get(3) {
                    Some(Value::Json(Obj(fields))) => {
                        let count = |key: &str| match fields.get(key) {
                            Some(Json::Num(raw)) => raw.parse::<usize>().ok(),
                            _ => None,
                        };
                        // A hook names the event it reports. A hook that names
                        // none reports the entry of the function.
                        let event = match fields.get("event") {
                            Some(Json::Str(name)) => HookEvent::parse(name).ok_or_else(|| format!(
                                "Interceptor.attach cannot report the event {name}; this build reports entry and return."
                            ))?,
                            Some(Json::Null) | None => HookEvent::Entry,
                            Some(_) => return Err("Interceptor.attach requires the event as a name.".into()),
                        };
                        (
                            CaptureSpec {
                                argument_registers: count("argument_registers").unwrap_or(4),
                                backtrace_frames: count("backtrace_frames").unwrap_or(4),
                            },
                            event,
                        )
                    }
                    _ => (CaptureSpec::default(), HookEvent::Entry),
                };
                if self.executing {
                    self.hooks.push(HookRequest { module, symbol, event, capture, callback });
                }
                Ok(Value::Json(Str(format!("hook-{}", self.hooks.len()))))
            }
            Value::Function(Function::FindExport) => {
                let module = args.first().and_then(|value| match to_json(value.clone()).ok()? { Str(text) => Some(text), Null => None, _ => None });
                let symbol = args.get(1).map(|value| value_string(value.clone())).unwrap_or_default();
                let address = if self.executing { self.target.find_export(module.as_deref(), &symbol)? } else { None };
                Ok(Value::Json(address.map(|address| Str(pointer_text(address))).unwrap_or(Null)))
            }
            Value::Function(Function::ReadMemory(kind)) => self.read_memory(kind, &args),
            Value::Function(Function::WriteMemory(kind)) => self.write_memory(kind, &args),
            Value::Function(Function::Pointer) => {
                let value = args.first().cloned().map(value_string).unwrap_or_default();
                Ok(Value::Pointer(parse_pointer(&value)?))
            }
            Value::Function(Function::PointerString(value)) => {
                Ok(Value::Json(Str(value_string(*value))))
            }
            Value::Function(Function::PointerNull(address)) => {
                Ok(Value::Json(Bool(address == 0)))
            }
            Value::Function(Function::PointerOffset { base, subtract }) => {
                let offset = args.first().map(number_value).transpose()?.unwrap_or(0.0) as i64;
                let address = if subtract { base.wrapping_sub(offset as u64) } else { base.wrapping_add(offset as u64) };
                Ok(Value::Pointer(address))
            }
            _ => Err("The called value is not a function.".into()),
        }
    }

    fn read_memory(&self, kind: ReadKind, args: &[Value]) -> Result<Value, String> {
        let address = args.first().map(|value| value_string(value.clone())).unwrap_or_default();
        let address = parse_pointer(&address)?;
        if !self.executing { return Ok(Value::Json(Null)); }
        let byte_count = match kind {
            ReadKind::U8 | ReadKind::S8 => 1,
            ReadKind::U16 | ReadKind::S16 => 2,
            ReadKind::U32 | ReadKind::S32 => 4,
            ReadKind::U64 | ReadKind::S64 => 8,
            ReadKind::Pointer => if self.target.architecture() == "ia32" { 4 } else { 8 },
            ReadKind::ByteArray => args.get(1).map(number_value).transpose()?.unwrap_or(0.0).max(0.0) as usize,
            ReadKind::Utf8 => args.get(1).map(number_value).transpose()?.unwrap_or(4096.0).max(0.0) as usize,
            ReadKind::Utf16 => args.get(1).map(number_value).transpose()?.unwrap_or(2048.0).max(0.0) as usize * 2,
        };
        let bytes = self.target.read_memory(address, byte_count)?;
        match kind {
            ReadKind::ByteArray => Ok(Value::Json(Arr(bytes.into_iter().map(|byte| Num(byte.to_string())).collect()))),
            ReadKind::Utf8 => {
                let end = bytes.iter().position(|byte| *byte == 0).unwrap_or(bytes.len());
                Ok(Value::Json(Str(String::from_utf8_lossy(&bytes[..end]).into_owned())))
            }
            ReadKind::Utf16 => {
                let units: Vec<u16> = bytes.chunks_exact(2).map(|unit| u16::from_le_bytes([unit[0], unit[1]])).collect();
                let end = units.iter().position(|unit| *unit == 0).unwrap_or(units.len());
                Ok(Value::Json(Str(String::from_utf16_lossy(&units[..end]))))
            }
            _ => {
                if bytes.len() < byte_count { return Err("Target memory read returned fewer bytes than requested.".into()); }
                let mut value = 0u64;
                for (shift, byte) in bytes.iter().take(8).enumerate() { value |= (*byte as u64) << (shift * 8); }
                let signed = match kind { ReadKind::S8 => Some(value as i8 as i64), ReadKind::S16 => Some(value as i16 as i64), ReadKind::S32 => Some(value as i32 as i64), ReadKind::S64 => Some(value as i64), _ => None };
                Ok(Value::Json(Num(signed.map_or_else(|| value.to_string(), |number| number.to_string()))))
            }
        }
    }

    fn write_memory(&self, kind: WriteKind, args: &[Value]) -> Result<Value, String> {
        if !self.executing { return Ok(Value::Json(Null)); }
        let address = args.first().map(|value| value_string(value.clone())).unwrap_or_default();
        let address = parse_pointer(&address)?;
        let bytes = match kind {
            WriteKind::ByteArray => match args.get(1).cloned().map(to_json).transpose()?.unwrap_or(Null) {
                Arr(items) => items.iter().map(|item| number_value(&Value::Json(item.clone())).map(|n| n as u8)).collect::<Result<Vec<_>, _>>()?,
                _ => return Err("Memory.writeByteArray requires an array of byte values.".into()),
            },
            _ => {
                let value = args.get(1).map(number_value).transpose()?.unwrap_or(0.0) as u64;
                let length = match kind { WriteKind::U8 => 1, WriteKind::U16 => 2, WriteKind::U32 => 4, WriteKind::U64 => 8, WriteKind::Pointer => if self.target.architecture() == "ia32" { 4 } else { 8 }, WriteKind::ByteArray => 0 };
                value.to_le_bytes()[..length].to_vec()
            }
        };
        self.target.write_memory(address, &bytes)?;
        Ok(Value::Json(Null))
    }

    /// Parse a function value: its parameters and the body it runs.
    fn function_expression(&mut self) -> Result<Closure, String> {
        self.expect_punct('(')?;
        let mut params = Vec::new();
        if !self.take_punct(')') {
            loop {
                params.push(self.expect_ident()?);
                if self.take_punct(')') { break; }
                self.expect_punct(',')?;
            }
        }
        let brace = self.at;
        self.expect_punct('{')?;
        let mut depth = 1usize;
        while depth > 0 {
            match self.peek() {
                Token::End => return Err("Script ended inside a function body.".into()),
                Token::Punct('{') => { depth += 1; self.at += 1; }
                Token::Punct('}') => { depth -= 1; self.at += 1; }
                _ => { self.at += 1; }
            }
        }
        let body = self.tokens[brace..self.at].to_vec();
        Ok(Closure {
            params,
            body: Arc::new(body),
            captured: Arc::new(self.variables.clone()),
            target: Arc::clone(&self.target),
        })
    }

    fn take_ident(&mut self, expected: &str) -> bool {
        if matches!(self.peek(), Token::Ident(value) if value == expected) { self.at += 1; true } else { false }
    }
    fn take_op(&mut self, expected: &str) -> bool {
        if matches!(self.peek(), Token::Op(value) if value == expected) { self.at += 1; true } else { false }
    }
    fn take_punct(&mut self, expected: char) -> bool {
        if matches!(self.peek(), Token::Punct(value) if *value == expected) { self.at += 1; true } else { false }
    }
    fn expect_op(&mut self, expected: &str) -> Result<(), String> {
        if self.take_op(expected) { Ok(()) } else { Err(format!("Expected {expected} in script.")) }
    }
    fn expect_punct(&mut self, expected: char) -> Result<(), String> {
        if self.take_punct(expected) { Ok(()) } else { Err(format!("Expected {expected} in script.")) }
    }
    fn expect_ident(&mut self) -> Result<String, String> {
        match self.next() { Token::Ident(value) => Ok(value), _ => Err("Expected an identifier in script.".into()) }
    }
    fn optional_semicolon(&mut self) { self.take_punct(';'); }
    fn peek(&self) -> &Token { self.tokens.get(self.at).unwrap_or(&Token::End) }
    fn next(&mut self) -> Token { let value = self.tokens.get(self.at).cloned().unwrap_or(Token::End); self.at += 1; value }
}

fn tokenize(source: &str) -> Result<Vec<Token>, String> {
    let bytes = source.as_bytes();
    let mut at = 0usize;
    let mut output = Vec::new();
    while at < bytes.len() {
        let byte = bytes[at];
        if byte.is_ascii_whitespace() { at += 1; continue; }
        if byte == b'/' && bytes.get(at + 1) == Some(&b'/') {
            at += 2;
            while at < bytes.len() && bytes[at] != b'\n' { at += 1; }
            continue;
        }
        if byte == b'/' && bytes.get(at + 1) == Some(&b'*') {
            at += 2;
            let Some(end) = source[at..].find("*/") else { return Err("Script ended inside a block comment.".into()) };
            at += end + 2;
            continue;
        }
        if byte == b'\'' || byte == b'"' || byte == b'`' {
            let quote = byte;
            at += 1;
            let mut text = String::new();
            while at < bytes.len() && bytes[at] != quote {
                if bytes[at] == b'\\' {
                    at += 1;
                    let escaped = *bytes.get(at).ok_or("Script ends with an escape.")?;
                    text.push(match escaped { b'n' => '\n', b'r' => '\r', b't' => '\t', b'0' => '\0', other => other as char });
                    at += 1;
                } else {
                    let rest = std::str::from_utf8(&bytes[at..]).map_err(|_| "Script text is not UTF-8.")?;
                    let ch = rest.chars().next().ok_or("Script contains an incomplete character.")?;
                    text.push(ch);
                    at += ch.len_utf8();
                }
            }
            if at >= bytes.len() { return Err("Script contains an unterminated string.".into()); }
            at += 1;
            output.push(Token::Text(text));
            continue;
        }
        if byte.is_ascii_alphabetic() || byte == b'_' || byte == b'$' {
            let start = at;
            at += 1;
            while at < bytes.len() && (bytes[at].is_ascii_alphanumeric() || matches!(bytes[at], b'_' | b'$')) { at += 1; }
            output.push(Token::Ident(source[start..at].to_owned()));
            continue;
        }
        if byte.is_ascii_digit() || (byte == b'.' && bytes.get(at + 1).is_some_and(u8::is_ascii_digit)) {
            let start = at;
            at += 1;
            while at < bytes.len() && (bytes[at].is_ascii_alphanumeric() || matches!(bytes[at], b'.' | b'_')) { at += 1; }
            output.push(Token::Number(source[start..at].replace('_', "")));
            continue;
        }
        let rest = &source[at..];
        let operator = ["===", "!==", ">>", "<<", "**", "==", "!=", ">=", "<=", "&&", "||", "=>", "+=", "-=", "*=", "/="]
            .into_iter().find(|candidate| rest.starts_with(candidate));
        if let Some(operator) = operator {
            output.push(Token::Op(operator.into()));
            at += operator.len();
            continue;
        }
        if matches!(byte, b'+' | b'-' | b'*' | b'/' | b'%' | b'!' | b'=' | b'>' | b'<' | b'&' | b'|') {
            output.push(Token::Op((byte as char).to_string()));
            at += 1;
            continue;
        }
        if b"(){}[];,.?:".contains(&byte) {
            output.push(Token::Punct(byte as char));
            at += 1;
            continue;
        }
        return Err(format!("Unexpected character {:?} in script.", byte as char));
    }
    output.push(Token::End);
    Ok(output)
}

fn precedence(operator: &str) -> Option<(u8, bool)> {
    match operator {
        "||" => Some((1, false)), "&&" => Some((2, false)), "==" | "===" | "!=" | "!==" => Some((3, false)),
        ">" | "<" | ">=" | "<=" => Some((4, false)), "+" | "-" => Some((5, false)), "*" | "/" | "%" => Some((6, false)),
        _ => None,
    }
}

fn apply_binary(operator: &str, left: Value, right: Value) -> Result<Value, String> {
    let left_json = to_json(left.clone())?;
    let right_json = to_json(right.clone())?;
    let result = match operator {
        "||" => if truthy(&left) { left_json } else { right_json },
        "&&" => if truthy(&left) { right_json } else { left_json },
        "==" | "===" => Bool(left_json == right_json),
        "!=" | "!==" => Bool(left_json != right_json),
        "+" if matches!(left_json, Str(_)) || matches!(right_json, Str(_)) => Str(value_string(left) + &value_string(right)),
        "+" => number_json(number_value(&Value::Json(left_json))? + number_value(&Value::Json(right_json))?),
        "-" => number_json(number_value(&Value::Json(left_json))? - number_value(&Value::Json(right_json))?),
        "*" => number_json(number_value(&Value::Json(left_json))? * number_value(&Value::Json(right_json))?),
        "/" => number_json(number_value(&Value::Json(left_json))? / number_value(&Value::Json(right_json))?),
        "%" => number_json(number_value(&Value::Json(left_json))? % number_value(&Value::Json(right_json))?),
        ">" => Bool(number_value(&Value::Json(left_json))? > number_value(&Value::Json(right_json))?),
        "<" => Bool(number_value(&Value::Json(left_json))? < number_value(&Value::Json(right_json))?),
        ">=" => Bool(number_value(&Value::Json(left_json))? >= number_value(&Value::Json(right_json))?),
        "<=" => Bool(number_value(&Value::Json(left_json))? <= number_value(&Value::Json(right_json))?),
        _ => return Err(format!("Operator {operator} is not implemented by the native script runtime.")),
    };
    Ok(Value::Json(result))
}

fn to_json(value: Value) -> Result<Json, String> {
    match value {
        Value::Json(value) => Ok(value),
        Value::Pointer(pointer) => Ok(Str(pointer_text(pointer))),
        Value::Namespace(_) | Value::Function(_) | Value::Closure(_) => Err("This script value cannot be represented as JSON.".into()),
    }
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Json(Null) => false,
        Value::Json(Bool(value)) => *value,
        Value::Json(Num(value)) => value.parse::<f64>().is_ok_and(|number| number != 0.0 && !number.is_nan()),
        Value::Json(Str(value)) => !value.is_empty(),
        Value::Json(Arr(_) | Obj(_)) | Value::Namespace(_) | Value::Function(_) | Value::Pointer(_) | Value::Closure(_) => true,
    }
}

fn number_value(value: &Value) -> Result<f64, String> {
    match value {
        Value::Json(Num(raw)) => raw.parse::<f64>().map_err(|_| "Expected a number.".into()),
        Value::Json(Bool(true)) => Ok(1.0),
        Value::Json(Bool(false) | Null) => Ok(0.0),
        Value::Json(Str(raw)) => raw.parse::<f64>().map_err(|_| "Expected a number.".into()),
        Value::Pointer(pointer) => Ok(*pointer as f64),
        _ => Err("Expected a number.".into()),
    }
}

fn number_json(value: f64) -> Json {
    if value.is_finite() && value.fract() == 0.0 { Num(format!("{value:.0}")) } else { Num(value.to_string()) }
}

fn value_string(value: Value) -> String {
    match value {
        Value::Json(Str(value)) => value,
        Value::Json(Null) => "null".into(),
        Value::Json(Bool(value)) => value.to_string(),
        Value::Json(Num(value)) => value,
        Value::Json(Arr(items)) => items.iter().map(|item| if *item == Null { String::new() } else { value_string(Value::Json(item.clone())) }).collect::<Vec<_>>().join(","),
        Value::Json(Obj(_)) => "[object Object]".into(),
        Value::Namespace(_) => "[object Namespace]".into(),
        Value::Function(_) => "function".into(),
        Value::Closure(_) => "function".into(),
        Value::Pointer(pointer) => pointer_text(pointer),
    }
}

fn parse_pointer(value: &str) -> Result<u64, String> {
    let trimmed = value.trim();
    if let Some(hex) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| format!("Invalid native pointer {value}."))
    } else if trimmed.is_empty() || trimmed == "null" {
        Ok(0)
    } else {
        trimmed.parse::<u64>().map_err(|_| format!("Invalid native pointer {value}."))
    }
}

fn pointer_text(address: u64) -> String { format!("0x{address:x}") }

fn module_json(module: &ModuleRecord) -> Json {
    Obj([
        ("name".into(), Str(module.name.clone())),
        ("base".into(), Str(pointer_text(module.base))),
        ("size".into(), Num(module.size.to_string())),
        ("path".into(), Str(module.path.clone())),
    ].into_iter().collect())
}

fn same_path(left: &str, right: &str) -> bool {
    std::path::Path::new(left).file_name().zip(std::path::Path::new(right).file_name())
        .is_some_and(|(left, right)| left.eq_ignore_ascii_case(right))
}

fn obj(fields: Vec<(&str, Json)>) -> Json {
    Obj(fields.into_iter().map(|(key, value)| (key.to_owned(), value)).collect())
}

