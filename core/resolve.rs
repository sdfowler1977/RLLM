//! One tool that finds a host, port, path, endpoint, or credential ref.
//!
//! Every method it tries is written into the exploration record. A repeated
//! probe returns that record and does not run again. A miss keeps the loop
//! open. The loop stops on a verdict or an explicitly set hard step/token
//! ceiling. Default steps/tokens are observability telemetry only.

use super::*;
use std::net::ToSocketAddrs;

#[path = "resolve_model.rs"]
mod model;

pub(super) const TOOL: &str = "resolve";
pub(super) const REFERENCE: &str = "resolve(action,kind,name,...) is the one discovery tool. action find takes kind host, port, path, endpoint, or credential_ref, and name. It tries local mDNS, ARP, the hosts file, a bounded confirm of a recorded loopback port, known paths, and the sealed-slot store, and it keeps going after a miss. A repeated probe returns the recorded result. credential_ref returns the slot name and whether it is set, never the secret or the sealed bytes. action open takes goal and optional steps/tokens. When steps or tokens are supplied they are a hard ceiling; when omitted they are observability telemetry only and never silently terminate the loop. action verdict takes reason goal_met or impossible and evidence. impossible needs evidence and cannot ask the user. action status reads the ledger. The loop stops only on a verdict or an explicit hard ceiling. The call does not ask for a host, port, path, or login.";

const LEDGER: &str = "exploration_ledger";

struct Note {
    method: &'static str,
    outcome: String,
    value: String,
}

impl Note {
    fn miss(method: &'static str) -> Self {
        Self { method, outcome: "miss".into(), value: String::new() }
    }
    fn found(method: &'static str, value: impl Into<String>) -> Self {
        Self { method, outcome: "found".into(), value: value.into() }
    }
    fn other(method: &'static str, outcome: &str, value: impl Into<String>) -> Self {
        Self { method, outcome: outcome.into(), value: value.into() }
    }
}

fn allowed_keys(action: &str) -> Result<&'static [&'static str]> {
    Ok(match action {
        "" | "find" => &["action", "kind", "name", "query"],
        "open" => &["action", "goal", "steps", "tokens"],
        "verdict" => &["action", "reason", "evidence"],
        "status" => &["action"],
        _ => return Err("Choose find, open, verdict, or status for resolve".into()),
    })
}

pub(super) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else { return Err("Resolve arguments must be an object".into()); };
    let action = text(args, "action");
    let allowed = allowed_keys(&action)?;
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected resolve arguments".into());
    }
    match action.as_str() {
        "" | "find" => {
            model::accept_kind(&text(args, "kind"))?;
            model::accept_label(&wanted(args))?;
        }
        "open" => {
            let goal = text(args, "goal");
            if goal.trim().is_empty() || goal.len() > 512 {
                return Err("goal must be 1 to 512 characters".into());
            }
            if tool_format::user_punt_reply(&goal) {
                return Err("Goal must be actionable without asking the user for a host, port, path, or login".into());
            }
            let steps_set = get(args, "steps") != &Null;
            let tokens_set = get(args, "tokens") != &Null;
            if steps_set || tokens_set {
                let steps = budget_field(args, "steps", model::DEFAULT_STEPS, model::MAX_STEPS)?;
                let tokens = budget_field(args, "tokens", model::DEFAULT_TOKENS, model::MAX_TOKENS)?;
                model::accept_budget(steps, tokens)?;
            }
        }
        "verdict" => {
            let reason = text(args, "reason");
            let evidence = text(args, "evidence");
            model::accept_verdict(&reason, &evidence)?;
            if tool_format::user_punt_reply(&evidence) || tool_format::user_punt_reply(&reason) {
                return Err("a verdict cannot ask the user".into());
            }
        }
        "status" => {}
        _ => return Err("Choose find, open, verdict, or status for resolve".into()),
    }
    Ok(())
}

pub(super) fn read_only(_args: &Json) -> bool {
    true
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

fn wanted(args: &Json) -> String {
    let name = text(args, "name");
    if name.is_empty() { text(args, "query") } else { name }
}

fn budget_field(args: &Json, key: &str, default: u32, max: u32) -> Result<u32> {
    if get(args, key) == &Null {
        return Ok(default);
    }
    let value = number(args, key) as u32;
    if value == 0 || value > max {
        return Err(format!("{key} must be 1 to {max}"));
    }
    Ok(value)
}

fn lines_of(path: &std::path::Path) -> Vec<String> {
    let Ok(raw) = std::fs::read(path) else { return Vec::new(); };
    let end = raw.len().min(64 * 1024);
    let Ok(text) = std::str::from_utf8(&raw[..end]) else { return Vec::new(); };
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .take(256)
        .map(str::to_string)
        .collect()
}

fn match_name(record: &str, query: &str) -> bool {
    let record = record.trim().trim_end_matches('.').to_ascii_lowercase();
    let query = query.trim().trim_end_matches('.').to_ascii_lowercase();
    if record.is_empty() || query.is_empty() {
        return false;
    }
    if record == query || record.starts_with(&(query.clone() + ".")) {
        return true;
    }
    let label = record.split('.').next().unwrap_or("");
    label == query || label.split('-').any(|part| part == query)
}

fn ipv4(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|part| {
            part.len() == 1 || !part.starts_with('0')
        })
        && parts.iter().all(|part| part.parse::<u16>().ok().is_some_and(|n| n <= 255))
}

fn port_of(text: &str) -> Option<u16> {
    let port = text.parse::<u16>().ok()?;
    if port == 0 { None } else { Some(port) }
}

fn columns(line: &str) -> Vec<&str> {
    line.split_whitespace().collect()
}

fn discovery(root: &std::path::Path, name: &str) -> std::path::PathBuf {
    root.join(".rllm").join("discovery").join(name)
}

fn mdns_hit(root: &std::path::Path, query: &str) -> Option<(String, String)> {
    for line in lines_of(&discovery(root, "mdns.txt")) {
        if model::secret_shaped(&line) {
            continue;
        }
        let cols = columns(&line);
        if cols.len() >= 2 && match_name(cols[0], query) && ipv4(cols[1]) {
            let port = cols.get(2).copied().unwrap_or("");
            return Some((cols[1].to_string(), port.to_string()));
        }
    }
    None
}

fn arp_hit(root: &std::path::Path, query: &str) -> Option<String> {
    for line in lines_of(&discovery(root, "arp.txt")) {
        if model::secret_shaped(&line) {
            continue;
        }
        let cols = columns(&line);
        if cols.len() >= 3 && ipv4(cols[0]) && (match_name(cols[2], query) || match_name(cols[0], query)) {
            return Some(cols[0].to_string());
        }
    }
    None
}

fn hosts_hit(root: &std::path::Path, query: &str) -> Option<String> {
    let mut files = vec![discovery(root, "hosts.txt")];
    if cfg!(windows) {
        files.push(std::path::PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts"));
    } else {
        files.push(std::path::PathBuf::from("/etc/hosts"));
    }
    for file in files {
        for line in lines_of(&file) {
            if model::secret_shaped(&line) {
                continue;
            }
            let cols = columns(&line);
            if cols.len() >= 2 && ipv4(cols[0]) && cols.iter().skip(1).any(|name| match_name(name, query)) {
                return Some(cols[0].to_string());
            }
        }
    }
    None
}

fn services_hit(root: &std::path::Path, query: &str) -> Option<(String, String)> {
    for line in lines_of(&discovery(root, "services.txt")) {
        if model::secret_shaped(&line) {
            continue;
        }
        let cols = columns(&line);
        if cols.len() >= 3 && ipv4(cols[0]) && port_of(cols[1]).is_some() && (match_name(cols[2], query) || match_name(cols[0], query)) {
            return Some((cols[0].to_string(), cols[1].to_string()));
        }
    }
    None
}

fn loopback(host: &str) -> bool {
    host == "localhost" || host.starts_with("127.")
}

fn confirm_loopback(host: &str, port: u16) -> Option<bool> {
    if !loopback(host) {
        return None;
    }
    let host = if host == "localhost" { "127.0.0.1" } else { host };
    if !ipv4(host) {
        return None;
    }
    let Ok(mut addrs) = (host, port).to_socket_addrs() else { return Some(false); };
    let Some(addr) = addrs.find(|addr| addr.ip().is_loopback()) else { return None; };
    Some(std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(200)).is_ok())
}

fn known_path(root: &std::path::Path, query: &str) -> Option<String> {
    let clean = query.trim().trim_matches(|c| c == '/' || c == '\\');
    if clean.is_empty() || clean.contains("..") || model::secret_shaped(clean) {
        return None;
    }
    let names = [
        clean.to_string(),
        format!("config/{clean}"),
        format!("config/{clean}.json"),
        format!("{clean}.json"),
        format!(".rllm/{clean}"),
    ];
    for name in names {
        if let Some(relative) = file_inside(root, &name) {
            return Some(relative);
        }
    }
    walk_name(root, clean)
}

fn file_inside(root: &std::path::Path, relative: &str) -> Option<String> {
    if relative.split(['/', '\\']).any(|part| part.is_empty() || part == "." || part == "..") {
        return None;
    }
    let candidate = root.join(relative);
    let meta = std::fs::symlink_metadata(&candidate).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let root = std::fs::canonicalize(root).ok()?;
    let file = std::fs::canonicalize(&candidate).ok()?;
    if !file.starts_with(&root) {
        return None;
    }
    Some(relative.replace('\\', "/"))
}

fn walk_name(root: &std::path::Path, query: &str) -> Option<String> {
    let needle = query.rsplit(['/', '\\']).next().unwrap_or(query).to_ascii_lowercase();
    if needle.is_empty() {
        return None;
    }
    let mut pending = vec![(root.to_path_buf(), 0u8)];
    let mut seen = 0usize;
    while let Some((dir, depth)) = pending.pop() {
        if depth > 4 || seen > 200 {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else { continue; };
        for entry in entries.flatten() {
            seen += 1;
            if seen > 200 {
                break;
            }
            let Ok(meta) = entry.metadata() else { continue; };
            if meta.file_type().is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if meta.is_dir() {
                if matches!(name.as_str(), ".git" | "node_modules" | ".rllm") {
                    continue;
                }
                pending.push((entry.path(), depth + 1));
            } else if meta.is_file() && name.to_ascii_lowercase() == needle {
                return file_inside(root, &entry.path().strip_prefix(root).ok()?.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    None
}

fn slot_set(st: &Json, name: &str) -> Option<bool> {
    for row in array(get(st, "sealed_slot"), "slots") {
        if text(&row, "name") == name {
            return Some(!text(&row, "sealed").is_empty());
        }
    }
    None
}

fn probe_methods(st: &Json, root: &std::path::Path, kind: &str, query: &str) -> Vec<Note> {
    match kind {
        "host" => host_notes(root, query),
        "port" => port_notes(root, query),
        "path" => path_notes(root, query),
        "endpoint" => endpoint_notes(root, query),
        "credential_ref" => credential_notes(st, root, query),
        _ => Vec::new(),
    }
}

fn host_notes(root: &std::path::Path, query: &str) -> Vec<Note> {
    if let Some((host, _)) = mdns_hit(root, query) {
        return vec![Note::found("mdns", host)];
    }
    let mut notes = vec![Note::miss("mdns")];
    if let Some(host) = arp_hit(root, query) {
        notes.push(Note::found("arp", host));
        return notes;
    }
    notes.push(Note::miss("arp"));
    if let Some(host) = hosts_hit(root, query) {
        notes.push(Note::found("hosts", host));
        return notes;
    }
    notes.push(Note::miss("hosts"));
    notes
}

fn port_notes(root: &std::path::Path, query: &str) -> Vec<Note> {
    let mut host = String::new();
    let mut port = String::new();
    let mut notes = Vec::new();
    if let Some((found_host, found_port)) = mdns_hit(root, query) {
        host = found_host;
        if port_of(&found_port).is_some() {
            port = found_port;
            notes.push(Note::found("mdns", &port));
        } else {
            notes.push(Note::miss("mdns"));
        }
    } else {
        notes.push(Note::miss("mdns"));
    }
    if port.is_empty() {
        if let Some((found_host, found_port)) = services_hit(root, query) {
            if host.is_empty() {
                host = found_host;
            }
            port = found_port.clone();
            notes.push(Note::found("services", found_port));
        } else {
            notes.push(Note::miss("services"));
        }
    }
    notes.push(scan_note(&host, &port));
    notes
}

fn scan_note(host: &str, port: &str) -> Note {
    let Some(port_n) = port_of(port) else {
        return Note::miss("scan");
    };
    match confirm_loopback(host, port_n) {
        None => Note::other("scan", "skipped", ""),
        Some(true) => Note::other("scan", "open", port),
        Some(false) => Note::other("scan", "closed", port),
    }
}

fn path_notes(root: &std::path::Path, query: &str) -> Vec<Note> {
    match known_path(root, query) {
        Some(path) => vec![Note::found("known_paths", path)],
        None => vec![Note::miss("known_paths")],
    }
}

fn endpoint_notes(root: &std::path::Path, query: &str) -> Vec<Note> {
    let hosts = host_notes(root, query);
    let ports = port_notes(root, query);
    let host = hosts.iter().find(|note| note.outcome == "found").map(|note| note.value.clone()).unwrap_or_default();
    let port = ports.iter().find(|note| note.method != "scan" && note.outcome == "found").map(|note| note.value.clone()).unwrap_or_default();
    let mut notes = Vec::new();
    for note in hosts.into_iter().chain(ports) {
        if notes.iter().any(|seen: &Note| seen.method == note.method) {
            continue;
        }
        notes.push(note);
    }
    if !host.is_empty() && !port.is_empty() {
        notes.push(Note::found("endpoint", format!("{host}:{port}")));
    }
    notes
}

fn credential_notes(st: &Json, root: &std::path::Path, query: &str) -> Vec<Note> {
    let mut notes = Vec::new();
    match slot_set(st, query) {
        Some(true) => return vec![Note::found("sealed_slot", query)],
        Some(false) => return vec![Note::other("sealed_slot", "unset", query)],
        None => notes.push(Note::miss("sealed_slot")),
    }
    let mut refused = false;
    for line in lines_of(&discovery(root, "credentials.txt")) {
        if model::secret_shaped(&line) {
            refused = true;
            continue;
        }
        let cols = columns(&line);
        if cols.len() == 2 && match_name(cols[0], query) && model::accept_label(cols[1]).is_ok() {
            let set = slot_set(st, cols[1]).unwrap_or(false);
            let outcome = if set { "found" } else { "unset" };
            notes.push(Note::other("ref_file", outcome, cols[1]));
            return notes;
        }
    }
    notes.push(if refused { Note::other("ref_file", "refused_secret_shape", "") } else { Note::miss("ref_file") });
    notes
}

fn attempt_from(kind: &str, query: &str, key: &str, note: &Note) -> model::Attempt {
    model::Attempt {
        key: key.to_string(),
        kind: kind.to_string(),
        query: query.to_string(),
        method: note.method.to_string(),
        outcome: note.outcome.clone(),
        value: note.value.clone(),
        tokens: 0,
    }
}

fn u32_field(value: &Json, key: &str, default: u32) -> u32 {
    match get(value, key) {
        Num(raw) | Str(raw) => raw.parse().unwrap_or(default),
        _ => default,
    }
}

fn ledger_from(value: &Json) -> model::Ledger {
    let mut ledger = model::Ledger::fresh();
    if get(value, "attempts") == &Null && get(value, "steps_budget") == &Null {
        return ledger;
    }
    ledger.goal = text(value, "goal");
    ledger.verified = boolean(value, "verified");
    ledger.verdict = text(value, "verdict");
    ledger.evidence = text(value, "evidence");
    ledger.steps_budget = u32_field(value, "steps_budget", model::DEFAULT_STEPS).clamp(1, model::MAX_STEPS);
    ledger.tokens_budget = u32_field(value, "tokens_budget", model::DEFAULT_TOKENS).clamp(1, model::MAX_TOKENS);
    ledger.steps_used = u32_field(value, "steps_used", 0);
    ledger.tokens_used = u32_field(value, "tokens_used", 0);
    ledger.budget_hard = boolean(value, "budget_hard");
    ledger.attempts = array(value, "attempts")
        .iter()
        .filter_map(|row| {
            let method = text(row, "method");
            let outcome = text(row, "outcome");
            let stored = text(row, "value");
            if method.is_empty() || model::secret_shaped(&stored) {
                return None;
            }
            Some(model::Attempt {
                key: text(row, "key"),
                kind: text(row, "kind"),
                query: text(row, "query"),
                method,
                outcome,
                value: stored,
                tokens: u32_field(row, "tokens", 0),
            })
        })
        .take(model::MAX_ATTEMPTS)
        .collect();
    ledger
}

fn attempt_json(row: &model::Attempt) -> Json {
    obj(vec![
        ("key", s(&row.key)),
        ("kind", s(&row.kind)),
        ("query", s(&row.query)),
        ("method", s(&row.method)),
        ("outcome", s(&row.outcome)),
        ("value", s(&row.value)),
        ("tokens", Num(row.tokens.to_string())),
    ])
}

fn ledger_json(ledger: &model::Ledger) -> Json {
    obj(vec![
        ("goal", s(&ledger.goal)),
        ("verified", Bool(ledger.verified)),
        ("verdict", s(&ledger.verdict)),
        ("evidence", s(&ledger.evidence)),
        ("steps_budget", Num(ledger.steps_budget.to_string())),
        ("tokens_budget", Num(ledger.tokens_budget.to_string())),
        ("steps_used", Num(ledger.steps_used.to_string())),
        ("tokens_used", Num(ledger.tokens_used.to_string())),
        ("budget_hard", Bool(ledger.budget_hard)),
        ("attempts", Arr(ledger.attempts.iter().map(attempt_json).collect())),
    ])
}

fn workspace_root(st: &Json) -> String {
    let root = text(st, "approval_root");
    if root.is_empty() { text(st, "root") } else { root }
}

fn store_dir(root: &str) -> Result<std::path::PathBuf> {
    if root.is_empty() {
        return Err("open a project workspace before resolve records an attempt".into());
    }
    let root = std::path::Path::new(root);
    let meta = std::fs::symlink_metadata(root).map_err(|_| "workspace path is not available".to_string())?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err("workspace path must be a real directory".into());
    }
    let dir = root.join(".rllm").join("exploration");
    std::fs::create_dir_all(&dir).map_err(|_| "exploration record could not be created".to_string())?;
    let dir_meta = std::fs::symlink_metadata(&dir).map_err(|_| "exploration record could not be created".to_string())?;
    if !dir_meta.is_dir() || dir_meta.file_type().is_symlink() {
        return Err("exploration record directory must be a real directory".into());
    }
    let canonical_root = std::fs::canonicalize(root).map_err(|_| "workspace path is not available".to_string())?;
    let canonical_dir = std::fs::canonicalize(&dir).map_err(|_| "exploration record could not be created".to_string())?;
    if !canonical_dir.starts_with(&canonical_root) {
        return Err("exploration record must stay inside the workspace".into());
    }
    Ok(dir)
}

fn load_ledger(st: &Json, root: &str) -> model::Ledger {
    if get(st, LEDGER) != &Null {
        return ledger_from(get(st, LEDGER));
    }
    if root.is_empty() {
        return model::Ledger::fresh();
    }
    let dir = std::path::Path::new(root).join(".rllm").join("exploration");
    if std::fs::symlink_metadata(&dir).ok().is_some_and(|meta| meta.is_dir() && !meta.file_type().is_symlink()) {
        return ledger_from(&crate::artex::read_record(&dir));
    }
    model::Ledger::fresh()
}

fn record_nodes(ledger: &model::Ledger) -> Vec<Json> {
    ledger.attempts.iter().enumerate().map(|(index, row)| {
        obj(vec![
            ("id", s(&format!("attempt-{}", index + 1))),
            ("kind", s("attempt")),
            ("text", s(&format!("{} via {}: {} {}", row.kind, row.method, row.outcome, row.value).trim().to_string())),
            ("method", s(&row.method)),
            ("outcome", s(&row.outcome)),
        ])
    }).collect()
}

fn persist(st: &mut Json, ledger: &model::Ledger) -> Result<()> {
    put(st, LEDGER, ledger_json(ledger));
    let root = workspace_root(st);
    if root.is_empty() {
        return Ok(());
    }
    let dir = store_dir(&root)?;
    let mut graph = crate::artex::read_record(&dir);
    let body = ledger_json(ledger);
    if let (Obj(dst), Obj(src)) = (&mut graph, &body) {
        for (key, value) in src.iter() {
            dst.insert(key.clone(), value.clone());
        }
    }
    put(&mut graph, "nodes", Arr(record_nodes(ledger)));
    crate::artex::write_record(&dir, &graph)
}

fn resolved(outcome: &str) -> bool {
    matches!(outcome, "found" | "unset" | "open")
}

fn document(ledger: &model::Ledger, action: &str, kind: &str, name: &str, cached: bool) -> Json {
    let key = model::probe_key(kind, name);
    let summary = ledger.summary(&key);
    let outcome = summary.map(|row| row.outcome.as_str()).unwrap_or("");
    let value = summary.map(|row| row.value.clone()).unwrap_or_default();
    let method = ledger.attempts.iter().rev().find(|row| row.key == key && row.method != "summary" && resolved(&row.outcome)).map(|row| row.method.clone()).unwrap_or_default();
    let found = resolved(outcome) || ledger.attempts.iter().any(|row| row.key == key && row.method != "summary" && row.outcome == "found");
    let set = outcome == "found" || ledger.attempts.iter().any(|row| row.key == key && row.method == "sealed_slot" && row.outcome == "found");
    let mut fields = vec![
        ("tool", s(TOOL)),
        ("action", s(action)),
        ("kind", s(kind)),
        ("name", s(name)),
        ("found", Bool(found)),
        ("value", s(&value)),
        ("method", s(&method)),
        ("cached", Bool(cached)),
        ("continue", Bool(!ledger.terminal())),
        ("ask_user", Bool(false)),
        ("prompt", Bool(false)),
        ("verdict", s(&ledger.verdict)),
        ("evidence", s(&ledger.evidence)),
        ("steps_used", Num(ledger.steps_used.to_string())),
        ("steps_budget", Num(ledger.steps_budget.to_string())),
        ("tokens_used", Num(ledger.tokens_used.to_string())),
        ("tokens_budget", Num(ledger.tokens_budget.to_string())),
        ("attempt_count", Num(ledger.attempts.len().to_string())),
    ];
    if kind == "host" || kind == "endpoint" {
        let host = value.split(':').next().unwrap_or("").to_string();
        if ipv4(&host) {
            fields.push(("host", s(&host)));
        }
    }
    if kind == "port" || kind == "endpoint" {
        let port = if kind == "port" { value.as_str() } else { value.split(':').nth(1).unwrap_or("") };
        if port_of(port).is_some() {
            fields.push(("port", s(port)));
        }
    }
    if kind == "path" && !value.is_empty() {
        fields.push(("path", s(&value)));
    }
    if kind == "credential_ref" && !value.is_empty() {
        fields.push(("credential_ref", s(&value)));
        fields.push(("set", Bool(set && outcome != "unset")));
    }
    obj(fields)
}

fn run_find(st: &mut Json, ledger: &mut model::Ledger, kind: &str, query: &str) -> Result<Json> {
    let key = model::probe_key(kind, query);
    if ledger.terminal() {
        persist(st, ledger)?;
        return Ok(document(ledger, "find", kind, query, true));
    }
    if ledger.summary(&key).is_some() {
        persist(st, ledger)?;
        return Ok(document(ledger, "find", kind, query, true));
    }
    if !model::room_for(ledger, model::METHOD_COST) {
        model::finish_find(ledger, None);
        persist(st, ledger)?;
        return Ok(document(ledger, "find", kind, query, false));
    }
    let root = std::path::PathBuf::from(workspace_root(st));
    let produced = if root.as_os_str().is_empty() {
        Vec::new()
    } else {
        probe_methods(st, &root, kind, query)
    };
    let mut stopped = false;
    let mut ran = Vec::new();
    for note in &produced {
        if ledger.method(&key, note.method).is_some() {
            ran.push(note);
            if note.outcome == "found" || note.outcome == "unset" {
                break;
            }
            continue;
        }
        let attempt = attempt_from(kind, query, &key, note);
        if !model::note_method(ledger, attempt) {
            stopped = true;
            break;
        }
        ran.push(note);
        if note.outcome == "found" || note.outcome == "unset" {
            // Keep a following scan confirm for a port that was just found.
            if note.method == "scan" || kind == "credential_ref" || kind == "path" || kind == "host" {
                break;
            }
        }
    }
    let finished = !stopped && !ran.is_empty();
    let summary = if finished {
        let chosen = ran.iter().rev().find(|note| note.outcome == "found" || note.outcome == "unset" || note.outcome == "open").map(|note| note.cloned_note());
        let chosen = chosen.unwrap_or_else(|| Note::miss("summary"));
        Some(attempt_from(kind, query, &key, &chosen))
    } else {
        None
    };
    model::finish_find(ledger, summary);
    persist(st, ledger)?;
    Ok(document(ledger, "find", kind, query, false))
}

trait ClonedNote {
    fn cloned_note(&self) -> Note;
}
impl ClonedNote for Note {
    fn cloned_note(&self) -> Note {
        Note { method: self.method, outcome: self.outcome.clone(), value: self.value.clone() }
    }
}

pub(super) fn execute(st: &mut Json, args: &Json, model_origin: bool) -> Result<String> {
    validate(args)?;
    harness_rules::check(st, TOOL, args, model_origin)?;
    let action = text(args, "action");
    let action = if action.is_empty() { "find" } else { &action };
    let mut ledger = load_ledger(st, &workspace_root(st));
    let document = match action {
        "status" => {
            let body = ledger_json(&ledger);
            obj(vec![
                ("tool", s(TOOL)),
                ("action", s("status")),
                ("ledger", body),
                ("continue", Bool(!ledger.terminal())),
                ("ask_user", Bool(false)),
                ("prompt", Bool(false)),
            ])
        }
        "open" => {
            let steps_set = get(args, "steps") != &Null;
            let tokens_set = get(args, "tokens") != &Null;
            let budget_hard = steps_set || tokens_set;
            let steps = budget_field(args, "steps", model::DEFAULT_STEPS, model::MAX_STEPS)?;
            let tokens = budget_field(args, "tokens", model::DEFAULT_TOKENS, model::MAX_TOKENS)?;
            model::open(&mut ledger, &text(args, "goal"), steps, tokens, budget_hard);
            persist(st, &ledger)?;
            obj(vec![
                ("tool", s(TOOL)),
                ("action", s("open")),
                ("goal", s(&ledger.goal)),
                ("steps_budget", Num(ledger.steps_budget.to_string())),
                ("tokens_budget", Num(ledger.tokens_budget.to_string())),
                ("budget_hard", Bool(ledger.budget_hard)),
                ("continue", Bool(true)),
                ("ask_user", Bool(false)),
                ("prompt", Bool(false)),
            ])
        }
        "verdict" => {
            let reason = text(args, "reason");
            let evidence = text(args, "evidence");
            model::decide(&mut ledger, &reason, &evidence);
            persist(st, &ledger)?;
            obj(vec![
                ("tool", s(TOOL)),
                ("action", s("verdict")),
                ("verdict", s(&ledger.verdict)),
                ("evidence", s(&ledger.evidence)),
                ("verified", Bool(ledger.verified)),
                ("continue", Bool(false)),
                ("ask_user", Bool(false)),
                ("prompt", Bool(false)),
            ])
        }
        "find" => {
            let kind = text(args, "kind");
            let query = wanted(args);
            run_find(st, &mut ledger, &kind, &query)?
        }
        _ => return Err("Choose find, open, verdict, or status for resolve".into()),
    };
    let rendered = document.string();
    if tool_format::user_punt_reply(&rendered) {
        return Err("resolve refused a result that would ask the user".into());
    }
    Ok(rendered)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace(label: &str) -> (std::path::PathBuf, Json) {
        let dir = std::env::temp_dir().join(format!(
            "rllm-resolve-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(dir.join(".rllm").join("discovery")).unwrap();
        std::fs::create_dir_all(dir.join("config")).unwrap();
        let state = obj(vec![("approval_root", s(&dir.display().to_string()))]);
        (dir, state)
    }

    fn call(st: &mut Json, args: &str) -> Json {
        let rendered = execute(st, &parse(args).unwrap(), false).unwrap();
        assert!(!tool_format::user_punt_reply(&rendered), "resolve asked the user");
        assert!(!rendered.contains("ask_user\":true"), "ask_user must stay false");
        parse(&rendered).unwrap()
    }

    #[test]
    fn resolve_is_a_single_catalog_entry() {
        let names = super::super::harness::tool_names();
        assert_eq!(names.iter().filter(|name| **name == TOOL).count(), 1);
    }

    #[test]
    fn resolve_finds_host_port_and_path_without_asking() {
        let (dir, mut st) = workspace("find");
        std::fs::write(dir.join(".rllm").join("discovery").join("mdns.txt"), "living-room-lights.local 192.168.4.20 6668\n").unwrap();
        std::fs::write(dir.join(".rllm").join("discovery").join("arp.txt"), "192.168.4.21 aa:bb:cc:dd:ee:01 spare-lamp\n").unwrap();
        let body = "do-not-leak-body-9f3a";
        std::fs::write(dir.join("config").join("lights.json"), body).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local_port = listener.local_addr().unwrap().port();
        std::fs::write(
            dir.join(".rllm").join("discovery").join("services.txt"),
            format!("127.0.0.1 {local_port} bridge\n"),
        ).unwrap();

        let host = call(&mut st, "{\"action\":\"find\",\"kind\":\"host\",\"name\":\"living-room-lights\"}");
        assert_eq!(text(&host, "value"), "192.168.4.20");
        assert_eq!(text(&host, "host"), "192.168.4.20");
        assert_eq!(text(&host, "method"), "mdns");
        assert_eq!(get(&host, "found"), &Bool(true));
        assert_eq!(get(&host, "ask_user"), &Bool(false));
        assert_eq!(get(&host, "continue"), &Bool(true));
        let attempts_after_host = number(&host, "attempt_count");

        let again = call(&mut st, "{\"action\":\"find\",\"kind\":\"host\",\"name\":\"living-room-lights\"}");
        assert_eq!(get(&again, "cached"), &Bool(true));
        assert_eq!(number(&again, "attempt_count"), attempts_after_host);
        assert_eq!(text(&again, "value"), "192.168.4.20");

        let port = call(&mut st, "{\"action\":\"find\",\"kind\":\"port\",\"name\":\"living-room-lights\"}");
        assert_eq!(text(&port, "port"), "6668");
        assert_eq!(text(&port, "method"), "mdns");
        assert_eq!(get(&port, "found"), &Bool(true));

        let confirmed = call(&mut st, "{\"action\":\"find\",\"kind\":\"port\",\"name\":\"bridge\"}");
        assert_eq!(text(&confirmed, "port"), local_port.to_string());
        assert_eq!(get(&confirmed, "found"), &Bool(true));
        let record = std::fs::read_to_string(dir.join(".rllm").join("exploration").join("graph.json")).unwrap();
        assert!(record.contains("\"method\":\"scan\""));
        assert!(record.contains("\"outcome\":\"open\""));
        assert!(!record.contains(body));

        let path = call(&mut st, "{\"action\":\"find\",\"kind\":\"path\",\"name\":\"lights.json\"}");
        assert_eq!(text(&path, "path"), "config/lights.json");
        assert_eq!(get(&path, "found"), &Bool(true));
        assert!(!path.string().contains(body));
        assert!(!host.string().contains("can you give me"));

        let endpoint = call(&mut st, "{\"action\":\"find\",\"kind\":\"endpoint\",\"name\":\"living-room-lights\"}");
        assert_eq!(text(&endpoint, "host"), "192.168.4.20");
        assert_eq!(text(&endpoint, "port"), "6668");
        drop(listener);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_returns_a_credential_ref_and_not_the_secret() {
        let sealed = "SEALEDBLOBONLY";
        let leaked = "super-secret-value";
        let (dir, mut st) = workspace("cred");
        put(&mut st, "sealed_slot", obj(vec![("slots", Arr(vec![obj(vec![("name", s("lights")), ("sealed", s(sealed))])]))]));
        std::fs::write(
            dir.join(".rllm").join("discovery").join("credentials.txt"),
            format!("lights={leaked}\n"),
        ).unwrap();
        let found = call(&mut st, "{\"action\":\"find\",\"kind\":\"credential_ref\",\"name\":\"lights\"}");
        assert_eq!(text(&found, "credential_ref"), "lights");
        assert_eq!(get(&found, "set"), &Bool(true));
        assert!(!found.string().contains(sealed), "sealed bytes leaked");
        assert!(!found.string().contains(leaked), "secret leaked");

        let (dir_miss, mut missing) = workspace("cred-miss");
        std::fs::write(
            dir_miss.join(".rllm").join("discovery").join("credentials.txt"),
            format!("other={leaked}\n"),
        ).unwrap();
        let missed = call(&mut missing, "{\"action\":\"find\",\"kind\":\"credential_ref\",\"name\":\"other\"}");
        assert_eq!(get(&missed, "found"), &Bool(false));
        assert_eq!(get(&missed, "ask_user"), &Bool(false));
        assert!(!missed.string().contains(leaked), "refused line leaked");
        let record = std::fs::read_to_string(dir_miss.join(".rllm").join("exploration").join("graph.json")).unwrap();
        assert!(record.contains("refused_secret_shape"));
        assert!(!record.contains(leaked), "ledger stored the secret");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir_miss);
    }

    #[test]
    fn loop_continues_past_a_miss_and_stops_on_verdict_or_budget() {
        let (dir, mut st) = workspace("loop");
        std::fs::write(dir.join(".rllm").join("discovery").join("arp.txt"), "192.168.4.30 aa:bb:cc:dd:ee:02 kitchen-lamp\n").unwrap();
        let opened = call(&mut st, "{\"action\":\"open\",\"goal\":\"Turn the kitchen lamp off\",\"steps\":4,\"tokens\":1000}");
        assert_eq!(get(&opened, "continue"), &Bool(true));
        assert_eq!(get(&opened, "ask_user"), &Bool(false));

        let missed = call(&mut st, "{\"action\":\"find\",\"kind\":\"host\",\"name\":\"missing-lamp\"}");
        assert_eq!(get(&missed, "found"), &Bool(false));
        assert_eq!(get(&missed, "continue"), &Bool(true));
        assert_eq!(text(&missed, "verdict"), "");
        let record = std::fs::read_to_string(dir.join(".rllm").join("exploration").join("graph.json")).unwrap();
        assert!(record.contains("\"method\":\"mdns\""));
        assert!(record.contains("\"method\":\"arp\""));

        let found = call(&mut st, "{\"action\":\"find\",\"kind\":\"host\",\"name\":\"kitchen-lamp\"}");
        assert_eq!(text(&found, "value"), "192.168.4.30");
        assert_eq!(text(&found, "method"), "arp");
        assert_eq!(get(&found, "continue"), &Bool(true));
        assert!(number(&found, "attempt_count") > number(&missed, "attempt_count"));

        let verdict = call(&mut st, "{\"action\":\"verdict\",\"reason\":\"goal_met\",\"evidence\":\"host 192.168.4.30 from arp\"}");
        assert_eq!(text(&verdict, "verdict"), "goal_met");
        assert_eq!(get(&verdict, "verified"), &Bool(true));
        assert_eq!(get(&verdict, "continue"), &Bool(false));
        let after = call(&mut st, "{\"action\":\"find\",\"kind\":\"host\",\"name\":\"kitchen-lamp\"}");
        assert_eq!(get(&after, "continue"), &Bool(false));
        assert_eq!(text(&after, "verdict"), "goal_met");

        assert!(execute(&mut st, &parse("{\"action\":\"verdict\",\"reason\":\"impossible\",\"evidence\":\"short\"}").unwrap(), false).is_err());
        assert!(execute(&mut st, &parse("{\"action\":\"verdict\",\"reason\":\"impossible\",\"evidence\":\"please provide the port for the lamp\"}").unwrap(), false).is_err());
        assert!(execute(&mut st, &parse("{\"action\":\"open\",\"goal\":\"Can you give me the IP address of the lamp?\",\"steps\":2,\"tokens\":100}").unwrap(), false).is_err());

        let (dir_budget, mut budget) = workspace("budget");
        call(&mut budget, "{\"action\":\"open\",\"goal\":\"Find a switch that is not here\",\"steps\":2,\"tokens\":1000}");
        let first = call(&mut budget, "{\"action\":\"find\",\"kind\":\"host\",\"name\":\"missing-a\"}");
        assert_eq!(get(&first, "continue"), &Bool(true));
        let second = call(&mut budget, "{\"action\":\"find\",\"kind\":\"host\",\"name\":\"missing-b\"}");
        assert_eq!(text(&second, "verdict"), "budget_exhausted");
        assert_eq!(get(&second, "continue"), &Bool(false));
        let third_count = number(&second, "attempt_count");
        let third = call(&mut budget, "{\"action\":\"find\",\"kind\":\"host\",\"name\":\"missing-c\"}");
        assert_eq!(number(&third, "attempt_count"), third_count);
        assert_eq!(text(&third, "verdict"), "budget_exhausted");
        assert_eq!(get(&third, "ask_user"), &Bool(false));

        call(&mut budget, "{\"action\":\"open\",\"goal\":\"Resume the switch search\",\"steps\":4,\"tokens\":10}");
        let partial = call(&mut budget, "{\"action\":\"find\",\"kind\":\"host\",\"name\":\"missing-d\"}");
        assert_eq!(text(&partial, "verdict"), "budget_exhausted");
        let mdns_rows = std::fs::read_to_string(dir_budget.join(".rllm").join("exploration").join("graph.json")).unwrap().matches("\"method\":\"mdns\"").count();
        call(&mut budget, "{\"action\":\"open\",\"goal\":\"Resume without repeating mdns\",\"steps\":4,\"tokens\":1000}");
        let _resumed = call(&mut budget, "{\"action\":\"find\",\"kind\":\"host\",\"name\":\"missing-d\"}");
        let mdns_after = std::fs::read_to_string(dir_budget.join(".rllm").join("exploration").join("graph.json")).unwrap().matches("\"method\":\"mdns\"").count();
        assert_eq!(mdns_after, mdns_rows, "mdns was probed again");

        let mut reloaded = obj(vec![("approval_root", s(&dir.display().to_string()))]);
        let status = call(&mut reloaded, "{\"action\":\"status\"}");
        assert_eq!(text(get(&status, "ledger"), "verdict"), "goal_met");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir_budget);
    }
}
