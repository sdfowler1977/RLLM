//! RLLM remote control protocol, version 2.
//!
//! A linked device controls every RLLM capability through typed commands.
//! The host publishes a typed catalog (every command with typed parameters,
//! live choice options, required scope) and a typed, redacted snapshot of each
//! area. The controller builds its own native screens from those two
//! documents. An invoked command is validated here and then run as a sequence
//! of ordinary core actions through the host's own dispatcher, so the host
//! keeps the same checks a local click gets.
//!
//! Coverage is enforced by `coverage_tests`: every action the core dispatches
//! must be reachable through a command, shown by a controller screen, or be a
//! callback the host's own effect executor produces.

use super::*;

#[path = "remote/agents.rs"] mod agents;
#[path = "remote/approvals.rs"] mod approvals;
#[path = "remote/chats.rs"] mod chats;
#[path = "remote/connections.rs"] mod connections;
#[path = "remote/devices.rs"] mod devices;
#[path = "remote/harness.rs"] mod harness_area;
#[path = "remote/investigation.rs"] mod investigation_area;
#[path = "remote/media.rs"] mod media_area;
#[path = "remote/services.rs"] mod services_area;
#[path = "remote/system.rs"] mod system;
#[path = "remote/turns.rs"] mod turns;
#[path = "remote/workspace.rs"] mod workspace_area;

/// Every controllable area, in controller menu order.
pub(crate) fn areas() -> [&'static Area; 12] {
    [
        &chats::AREA,
        &turns::AREA,
        &approvals::AREA,
        &connections::AREA,
        &agents::AREA,
        &harness_area::AREA,
        &services_area::AREA,
        &workspace_area::AREA,
        &devices::AREA,
        &investigation_area::AREA,
        &media_area::AREA,
        &system::AREA,
    ]
}

pub(crate) const VERSION: u32 = 2;

/// Parameter kinds. The controller renders each kind natively.
#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Text,
    Multiline,
    /// Write-only. The host never returns the value. Blank keeps the saved one.
    Secret,
    Number(i64, i64),
    Check,
    /// Options are computed from host state when the catalog is built.
    Choice(fn(&Json) -> Vec<(String, String)>),
    /// A path on the host, validated by the core action that receives it.
    Path,
    /// An upload id from a completed controller-to-host transfer.
    File,
}

pub(crate) struct Param {
    pub key: &'static str,
    pub label: &'static str,
    pub kind: Kind,
    pub required: bool,
}

/// What a paired device may do. Ordered: each scope includes the ones below.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(crate) enum Scope {
    Read = 0,
    Approve = 1,
    Operate = 2,
    Configure = 3,
    Admin = 4,
}

impl Scope {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Scope::Read => "read",
            Scope::Approve => "approve",
            Scope::Operate => "operate",
            Scope::Configure => "configure",
            Scope::Admin => "admin",
        }
    }
    pub(crate) fn parse(value: &str) -> Scope {
        match value {
            "read" => Scope::Read,
            "approve" => Scope::Approve,
            "operate" => Scope::Operate,
            "configure" => Scope::Configure,
            // Devices paired before scopes existed keep full control.
            _ => Scope::Admin,
        }
    }
    pub(crate) const ALL: [Scope; 5] = [Scope::Read, Scope::Approve, Scope::Operate, Scope::Configure, Scope::Admin];
}

/// One core action with its inputs, run through the host dispatcher.
#[derive(Clone, Debug)]
pub(crate) struct Step {
    pub action: String,
    pub inputs: Json,
}

pub(crate) fn step(action: &str, inputs: Json) -> Step {
    Step { action: action.to_string(), inputs }
}

pub(crate) fn bare(action: &str) -> Step {
    step(action, obj(vec![]))
}

pub(crate) struct Command {
    pub id: &'static str,
    pub title: &'static str,
    pub scope: Scope,
    pub params: &'static [Param],
    /// Turns validated parameters into core actions, using host state.
    pub plan: fn(&Json, &Json) -> Result<Vec<Step>>,
    /// Core actions this command reaches. `name:*` covers an action family.
    pub covers: &'static [&'static str],
}

pub(crate) struct Screen<'a> {
    /// This area's snapshot.
    pub data: &'a Json,
    /// This area's catalog: `{commands:[...]}` with live choice options.
    pub catalog: &'a Json,
    /// Controller navigation inside the area: `{page, record}`.
    pub view: &'a Json,
}

pub(crate) struct Area {
    pub id: &'static str,
    pub title: &'static str,
    pub commands: &'static [Command],
    /// Core actions that only open a host view. The controller shows that
    /// content natively from this area's snapshot instead.
    pub views: &'static [&'static str],
    /// Callbacks the host's own effect executor produces while it runs this
    /// area's commands, with the reason they never come from a person.
    pub internal: &'static [(&'static str, &'static str)],
    /// Typed, redacted projection of host state for this area.
    pub project: fn(&Json) -> Json,
    /// The controller's native screen for this area.
    pub screen: fn(&Screen) -> Json,
}

// ---------------------------------------------------------------- catalog

fn kind_json(kind: Kind, st: &Json) -> Json {
    match kind {
        Kind::Text => obj(vec![("type", s("text"))]),
        Kind::Multiline => obj(vec![("type", s("multiline"))]),
        Kind::Secret => obj(vec![("type", s("secret"))]),
        Kind::Number(min, max) => obj(vec![
            ("type", s("number")),
            ("min", Num(min.to_string())),
            ("max", Num(max.to_string())),
        ]),
        Kind::Check => obj(vec![("type", s("check"))]),
        Kind::Choice(options) => obj(vec![
            ("type", s("choice")),
            (
                "options",
                Arr(options(st)
                    .into_iter()
                    .map(|(value, label)| obj(vec![("value", s(&value)), ("label", s(&label))]))
                    .collect()),
            ),
        ]),
        Kind::Path => obj(vec![("type", s("path"))]),
        Kind::File => obj(vec![("type", s("file"))]),
    }
}

fn command_json(c: &Command, st: &Json) -> Json {
    obj(vec![
        ("id", s(c.id)),
        ("title", s(c.title)),
        ("scope", s(c.scope.name())),
        (
            "params",
            Arr(c
                .params
                .iter()
                .map(|p| {
                    obj(vec![
                        ("key", s(p.key)),
                        ("label", s(p.label)),
                        ("required", Bool(p.required)),
                        ("kind", kind_json(p.kind, st)),
                    ])
                })
                .collect()),
        ),
    ])
}

/// The full typed command catalog with live options from host state.
pub(crate) fn catalog(st: &Json) -> Json {
    obj(vec![
        ("version", Num(VERSION.to_string())),
        (
            "areas",
            Arr(areas()
                .iter()
                .map(|a| {
                    obj(vec![
                        ("id", s(a.id)),
                        ("title", s(a.title)),
                        ("commands", Arr(a.commands.iter().map(|c| command_json(c, st)).collect())),
                    ])
                })
                .collect()),
        ),
    ])
}

pub(crate) fn find(id: &str) -> Option<(&'static Area, &'static Command)> {
    areas()
        .into_iter()
        .find_map(|a| a.commands.iter().find(|c| c.id == id).map(|c| (a, c)))
}

// --------------------------------------------------------------- snapshot

/// FNV-1a 64 digest used to detect unchanged areas.
pub(crate) fn digest(value: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in value.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// Every area's projection with its digest.
pub(crate) fn snapshot(st: &Json) -> Json {
    let mut out = Vec::new();
    for a in areas() {
        let data = (a.project)(st);
        let d = digest(&data.string());
        out.push((a.id, obj(vec![("digest", s(&d)), ("data", data)])));
    }
    obj(out)
}

/// Only the areas whose digest differs from `known` (`{area: digest}`).
pub(crate) fn delta(full: &Json, known: &Json) -> Json {
    let mut out = Vec::new();
    if let Obj(fields) = full {
        for (id, area) in fields.0.iter() {
            if text(known, id) != text(area, "digest") {
                out.push((id.as_str(), area.clone()));
            }
        }
    }
    obj(out)
}

// --------------------------------------------------------------- validate

fn number_text(value: &Json) -> Option<String> {
    match value {
        Num(n) => Some(n.clone()),
        Str(t) => Some(t.trim().to_string()),
        _ => None,
    }
}

/// Checks and normalises parameters against the command's typed schema.
pub(crate) fn validate(c: &Command, params: &Json, st: &Json) -> Result<Json> {
    if let Obj(fields) = params {
        for (key, _) in fields.0.iter() {
            if !c.params.iter().any(|p| p.key == key) {
                return Err(format!("{}: unknown parameter {key}", c.title));
            }
        }
    } else if *params != Null {
        return Err(format!("{}: parameters must be an object", c.title));
    }
    let mut out = Vec::new();
    for p in c.params {
        let value = get(params, p.key);
        let empty_optional = !p.required && matches!(value, Str(t) if t.trim().is_empty()) && !matches!(p.kind, Kind::Text | Kind::Multiline);
        if *value == Null || empty_optional {
            if p.required {
                return Err(format!("{}: {} is required", c.title, p.label));
            }
            continue;
        }
        let normalised = match p.kind {
            Kind::Text | Kind::Multiline | Kind::Secret | Kind::Path | Kind::File => {
                let Str(t) = value else {
                    return Err(format!("{}: {} must be text", c.title, p.label));
                };
                if t.len() > 1 << 20 {
                    return Err(format!("{}: {} exceeds 1 MiB", c.title, p.label));
                }
                if !matches!(p.kind, Kind::Multiline | Kind::Secret)
                    && t.chars().any(|ch| ch.is_control() && ch != '\t')
                {
                    return Err(format!("{}: {} contains control characters", c.title, p.label));
                }
                if p.required && t.trim().is_empty() && !matches!(p.kind, Kind::Secret) {
                    return Err(format!("{}: {} is required", c.title, p.label));
                }
                s(t)
            }
            Kind::Number(min, max) => {
                let n = number_text(value)
                    .and_then(|t| t.parse::<i64>().ok())
                    .ok_or_else(|| format!("{}: {} must be a whole number", c.title, p.label))?;
                if n < min || n > max {
                    return Err(format!("{}: {} must be {min}–{max}", c.title, p.label));
                }
                Num(n.to_string())
            }
            Kind::Check => match value {
                Bool(b) => Bool(*b),
                Str(t) if t == "true" || t == "false" => Bool(t == "true"),
                _ => return Err(format!("{}: {} must be on or off", c.title, p.label)),
            },
            Kind::Choice(options) => {
                let chosen = match value {
                    Str(t) => t.clone(),
                    Num(n) => n.clone(),
                    _ => return Err(format!("{}: {} must be one of its options", c.title, p.label)),
                };
                if !options(st).iter().any(|(v, _)| *v == chosen) {
                    return Err(format!("{}: {} is not an available option", c.title, p.label));
                }
                s(&chosen)
            }
        };
        out.push((p.key, normalised));
    }
    Ok(obj(out))
}

// ----------------------------------------------------------------- invoke

/// Runs a command on the host. `run` is the host's own dispatcher step
/// (the same path a local click takes). Returns the steps that ran.
pub(crate) fn invoke(
    st: &mut Json,
    granted: Scope,
    id: &str,
    params: &Json,
    run: &mut dyn FnMut(&mut Json, &str, Json) -> Result<Json>,
) -> Result<Json> {
    let (area, c) = find(id).ok_or_else(|| format!("Unknown remote command {id}"))?;
    if c.scope > granted {
        return Err(format!(
            "{} needs {} access; this device has {} access",
            c.title,
            c.scope.name(),
            granted.name()
        ));
    }
    let checked = validate(c, params, st)?;
    let steps = (c.plan)(st, &checked)?;
    if steps.is_empty() {
        return Err(format!("{}: nothing to do", c.title));
    }
    let mut ran = Vec::new();
    let mut commit_permit = Null;
    for Step { action, inputs } in steps {
        if task_link::remote_host_only(&action) && granted < Scope::Admin {
            return Err(format!("{} is limited to administrator devices", c.title));
        }
        let out = run(st, &action, inputs)?;
        if action == "self_commit_review" {
            let permit = get(get(&out, "effect"), "commit_permit").clone();
            if permit != Null {
                commit_permit = permit;
            }
        }
        ran.push(s(&action));
        if boolean(st, "notice_error") {
            break;
        }
    }
    let mut result = obj(vec![
        ("command", s(c.id)),
        ("area", s(area.id)),
        ("steps", Arr(ran)),
        ("notice", s(&text(st, "notice"))),
        ("error", Bool(boolean(st, "notice_error"))),
    ]);
    if commit_permit != Null {
        put(&mut result, "commit_permit", commit_permit);
    }
    Ok(result)
}

// ------------------------------------------------------ projection helpers

/// Secret-bearing keys anywhere in RLLM state. Projections report only
/// whether each is set.
pub(crate) const SECRET_KEYS: &[&str] = &[
    "key", "password", "token", "phone_pairing_code", "link_code", "headers", "secret",
    "client_secret", "refresh_token", "access_token", "api_key", "bearer",
];

pub(crate) fn is_secret_key(key: &str) -> bool {
    SECRET_KEYS.contains(&key) || key.ends_with("_key") || key.ends_with("_token") || key.ends_with("_secret") || key.ends_with("_password")
}

/// A copy of `value` with every secret replaced by `<key>_set: bool`,
/// recursively. Use for records whose shape is open-ended.
pub(crate) fn redact(value: &Json) -> Json {
    match value {
        Obj(fields) => {
            let mut out = Vec::new();
            for (k, v) in fields.0.iter() {
                if is_secret_key(k) {
                    let set = !matches!(v, Null) && !matches!(v, Str(t) if t.is_empty());
                    out.push((format!("{k}_set"), Bool(set)));
                } else {
                    out.push((k.clone(), redact(v)));
                }
            }
            let mut o = obj(vec![]);
            for (k, v) in out {
                put(&mut o, &k, v);
            }
            o
        }
        Arr(items) => Arr(items.iter().map(redact).collect()),
        other => other.clone(),
    }
}

/// Only the listed keys of `value`, redacted.
pub(crate) fn pick(value: &Json, keys: &[&str]) -> Json {
    let mut o = obj(vec![]);
    for k in keys {
        let v = get(value, k);
        if is_secret_key(k) {
            put(&mut o, &format!("{k}_set"), Bool(!matches!(v, Null) && !matches!(v, Str(t) if t.is_empty())));
        } else if *v != Null {
            put(&mut o, k, redact(v));
        }
    }
    o
}

/// `(value, label)` options for record indexes of `state[key]`.
pub(crate) fn indexes(st: &Json, key: &str, label_key: &str) -> Vec<(String, String)> {
    array(st, key)
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let label = text(r, label_key);
            (i.to_string(), if label.is_empty() { format!("#{}", i + 1) } else { label })
        })
        .collect()
}

pub(crate) fn param_text(params: &Json, key: &str) -> String {
    text(params, key)
}

/// Inputs object from validated parameters, renaming `(param, input)` pairs.
/// Blank secrets are left out so the core keeps the saved value.
pub(crate) fn inputs_from(params: &Json, map: &[(&str, &str)]) -> Json {
    let mut o = obj(vec![]);
    for (param, input) in map {
        let v = get(params, param);
        match v {
            Null => {}
            Bool(b) => put(&mut o, input, s(if *b { "true" } else { "false" })),
            other => put(&mut o, input, other.clone()),
        }
    }
    o
}

// ------------------------------------------------------ screen helpers

pub(crate) fn rc_button(label: &str, event: &str) -> Json {
    button(label, event)
}

/// A native form for `command` from the catalog, prefilled with `values`.
/// Submitting sends `rc_invoke:<command>` with the field values as inputs.
pub(crate) fn form(catalog: &Json, command: &str, values: &Json, title: Option<&str>) -> Json {
    let found = array(catalog, "commands")
        .into_iter()
        .find(|c| text(c, "id") == command);
    let Some(c) = found else {
        return modal("Not available", vec![field_ui("note", "Command", command, "readonly")], vec![]);
    };
    let mut fields = Vec::new();
    for p in array(&c, "params") {
        let key = text(&p, "key");
        let kind = get(&p, "kind");
        let label = text(&p, "label");
        let value = match get(values, &key) {
            Bool(b) => if *b { "true".to_string() } else { "false".to_string() },
            Num(n) => n.clone(),
            Str(t) => t.clone(),
            _ => String::new(),
        };
        let field = match text(kind, "type").as_str() {
            "secret" => {
                let set = boolean(values, &format!("{key}_set"));
                field_ui(&key, &if set { format!("{label} · saved; enter a new value to replace") } else { label.clone() }, "", "secret")
            }
            "multiline" => field_ui(&key, &label, &value, "multiline"),
            "check" => field_ui(&key, &label, if value == "true" { "true" } else { "false" }, "check"),
            "number" => field_ui(&key, &format!("{label} ({}–{})", text(kind, "min"), text(kind, "max")), &value, "text"),
            "choice" => {
                let mut f = field_ui(&key, &label, &value, "choice");
                put(&mut f, "options", get(kind, "options").clone());
                f
            }
            "path" => field_ui(&key, &format!("{label} (path on the host)"), &value, "text"),
            "file" => field_ui(&key, &format!("{label} (choose a file on this device)"), &value, "readonly"),
            _ => field_ui(&key, &label, &value, "text"),
        };
        fields.push(field);
    }
    let mut buttons = Vec::new();
    for p in array(&c, "params") {
        if text(get(&p, "kind"), "type") == "file" {
            buttons.push(button(&format!("Choose {}", text(&p, "label").to_lowercase()), &format!("rc_pick:{}:{}", command, text(&p, "key"))));
        }
    }
    buttons.push(button(&text(&c, "title"), &format!("rc_invoke:{command}")));
    buttons.push(button("Back", "rc_back"));
    modal(title.unwrap_or(&text(&c, "title")), fields, buttons)
}

/// A pill menu of rows.
pub(crate) fn pills(title: &str, rows: Vec<Json>) -> Json {
    menu(title, rows)
}

/// A read-only detail card followed by actions.
pub(crate) fn card(title: &str, details: &[(&str, String)], actions: Vec<Json>) -> Json {
    let fields = details
        .iter()
        .map(|(label, value)| field_ui(&label.to_lowercase().replace(' ', "_"), label, value, "readonly"))
        .collect();
    let mut actions = actions;
    actions.push(button("Back", "rc_back"));
    modal(title, fields, actions)
}

/// Commands of the current area catalog as pills, each opening its form.
pub(crate) fn command_pills(catalog: &Json, ids: &[&str]) -> Vec<Json> {
    ids.iter()
        .filter_map(|id| {
            array(catalog, "commands")
                .into_iter()
                .find(|c| text(c, "id") == *id)
                .map(|c| button(&text(&c, "title"), &format!("rc_form:{id}")))
        })
        .collect()
}

/// Encodes a parameter value for a controller event string.
pub(crate) fn encode(value: &str) -> String {
    let mut out = String::new();
    for ch in value.chars() {
        match ch {
            '%' | '&' | '=' | '?' | ':' | '\n' | '\r' => {
                let mut buf = [0u8; 4];
                for b in ch.encode_utf8(&mut buf).bytes() {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Reverses `encode`.
pub(crate) fn decode(value: &str) -> String {
    let b = value.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 3 <= b.len() && value.is_char_boundary(i + 3) {
            if let Ok(n) = u8::from_str_radix(&value[i + 1..i + 3], 16) {
                out.push(n);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `k=v&k=v` from pairs.
pub(crate) fn query(params: &[(&str, &str)]) -> String {
    params
        .iter()
        .map(|(k, v)| format!("{}={}", encode(k), encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Parses `k=v&k=v` into an object of strings.
pub(crate) fn parse_query(q: &str) -> Json {
    let mut o = obj(vec![]);
    for pair in q.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        put(&mut o, &decode(k), s(&decode(v)));
    }
    o
}

/// Splits a controller event `name:<command>?<query>` into command and params.
pub(crate) fn split_call(rest: &str) -> (String, Json) {
    match rest.split_once('?') {
        Some((c, q)) => (c.to_string(), parse_query(q)),
        None => (rest.to_string(), obj(vec![])),
    }
}

/// A one-tap button that invokes `command` with fixed parameters.
/// Check parameters take `"true"` / `"false"`.
pub(crate) fn call(label: &str, command: &str, params: &[(&str, &str)]) -> Json {
    if params.is_empty() {
        button(label, &format!("rc_call:{command}"))
    } else {
        button(label, &format!("rc_call:{command}?{}", query(params)))
    }
}

/// A button that opens `command`'s form prefilled with `params`.
pub(crate) fn form_button(label: &str, command: &str, params: &[(&str, &str)]) -> Json {
    if params.is_empty() {
        button(label, &format!("rc_form:{command}"))
    } else {
        button(label, &format!("rc_form:{command}?{}", query(params)))
    }
}

/// A button that navigates the controller to `page` / `record` of `area`.
pub(crate) fn view(label: &str, area: &str, page: &str, record: &str) -> Json {
    button(label, &format!("rc_view:{area}:{}:{}", encode(page), encode(record)))
}

pub(crate) fn page(view: &Json) -> String {
    text(view, "page")
}

pub(crate) fn record(view: &Json) -> String {
    text(view, "record")
}

/// Test runner: invokes `id` with Admin scope through the real core
/// dispatcher (`application::event`). Effects are returned, not executed.
#[cfg(test)]
pub(crate) fn invoke_locally(st: &mut Json, id: &str, params: &Json) -> Result<(Json, Vec<Json>)> {
    let mut effects = Vec::new();
    let out = invoke(st, Scope::Admin, id, params, &mut |state, action, inputs| {
        let out = super::event(&obj(vec![
            ("state", state.clone()),
            ("action", s(action)),
            ("inputs", inputs),
            ("root", s("")),
        ]))?;
        *state = get(&out, "state").clone();
        effects.push(get(&out, "effect").clone());
        Ok(out)
    })?;
    Ok((out, effects))
}

#[cfg(test)]
#[path = "remote/coverage_tests.rs"]
mod coverage_tests;
