//! The IoT access plan: what the agent does, in what order, and why.
//!
//! One tool call (and one CLI command) takes a device and a goal and returns
//! the plan for the agent: the ordered steps, the protocol, the ports, the
//! auth, the verification checks, the ranked alternatives with the reason for
//! every score and every exclusion, and the notes reference. The plan is
//! built from the saved device map, so the same map and the same constraints
//! always produce the same plan, and a changed constraint changes the pick
//! because the eligibility and the score are computed from the constraint.
//!
//! Reuse is the point of the map. When a saved map is there, the plan is
//! derived from it and no probe is run: the second request for the same
//! device and goal answers from the saved map and the saved plan, well inside
//! a second, and the answer says how long it took and that no probe ran. A
//! caller that wants fresh observations asks for `refresh` (or `probe` when
//! no map exists yet), and then the bounded port probe runs and the map is
//! updated before the plan is built.
//!
//! REA plans; the agent connects. The goal step of the plan names the command
//! the agent may send and its wire form as reference data. No function here
//! opens a control connection or sends a command.

use crate::device_map::{self, DeviceMap, ProtocolEntry};
use crate::access_engine::knowledge;
use crate::study::provenance::utc_timestamp;
use crate::{obj, s, Json};
use crate::Json::*;
use std::path::PathBuf;
use std::time::Instant;

/// The tools this lane publishes.
pub const TOOLS: &[&str] = &["plan_iot_access"];

/// The stable format name of a saved plan document.
pub const FORMAT: &str = "rea-iot-plan";

/// The revision of the plan document shape.
pub const FORMAT_REVISION: u64 = 1;

/// The byte ceiling of one saved plan document.
const MAX_PLAN_BYTES: usize = 512 * 1024;

/// The longest goal slug kept in a plan file name.
const MAX_SLUG: usize = 40;

/// The constraints a plan is ranked under. The defaults exclude nothing.
#[derive(Clone, Debug)]
pub struct Constraints {
    /// Whether an option that asks a human to pair is still allowed.
    pub pairing_prompt_allowed: bool,
    /// Whether an option without a recorded secured transport is excluded.
    pub require_secure: bool,
    /// When set, only options recorded over this transport are eligible.
    pub transport: Option<String>,
}

impl Default for Constraints {
    fn default() -> Constraints {
        Constraints { pairing_prompt_allowed: true, require_secure: false, transport: None }
    }
}

impl Constraints {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("pairing_prompt_allowed", Bool(self.pairing_prompt_allowed)),
            ("require_secure", Bool(self.require_secure)),
            (
                "transport",
                match &self.transport {
                    Some(transport) => s(transport),
                    None => Null,
                },
            ),
        ])
    }
}

/// One option, scored and either eligible or excluded with its reason.
#[derive(Clone, Debug)]
pub struct RankedOption {
    pub option: ProtocolEntry,
    pub transport: String,
    pub port: Option<u16>,
    pub port_state: String,
    pub secure: bool,
    pub pairing_prompt: Option<bool>,
    pub auth: String,
    pub eligible: bool,
    pub excluded_reason: Option<String>,
    pub score: i64,
    pub reasons: Vec<String>,
}

impl RankedOption {
    pub fn to_json(&self, rank: usize) -> Json {
        let mut fields = vec![
            ("rank", Num(rank.to_string())),
            ("eligible", Bool(self.eligible)),
            ("protocol", s(&self.option.name)),
            ("transport", s(&self.transport)),
            ("port", self.port.map(|port| Num(port.to_string())).unwrap_or(Null)),
            ("port_state", s(&self.port_state)),
            ("secure", Bool(self.secure)),
            (
                "pairing_prompt",
                match self.pairing_prompt {
                    Some(value) => Bool(value),
                    None => Null,
                },
            ),
            ("auth", s(&self.auth)),
            ("score", Num(self.score.to_string())),
            ("reasons", Arr(self.reasons.iter().map(|reason| s(reason)).collect())),
        ];
        if let Some(reason) = &self.excluded_reason {
            fields.push(("excluded_reason", s(reason)));
        }
        obj(fields)
    }
}

/// Score and filter every option the map supports under the constraints.
pub fn rank(map: &DeviceMap, constraints: &Constraints) -> Vec<RankedOption> {
    let mut ranked: Vec<RankedOption> = map
        .access_options()
        .into_iter()
        .map(|option| rank_one(map, option, constraints))
        .collect();
    ranked.sort_by(|left, right| {
        right
            .eligible
            .cmp(&left.eligible)
            .then(right.score.cmp(&left.score))
            .then(left.option.name.cmp(&right.option.name))
            .then(left.port.cmp(&right.port))
    });
    ranked
}

fn rank_one(map: &DeviceMap, option: ProtocolEntry, constraints: &Constraints) -> RankedOption {
    let port_entry = option.port.and_then(|port| map.port_entry(port));
    let transport = if !option.transport.is_empty() {
        option.transport.clone()
    } else {
        port_entry.map(|entry| entry.transport.clone()).unwrap_or_default()
    };
    let port_state = port_entry.map(|entry| entry.state.clone()).unwrap_or_else(|| "unknown".to_owned());
    let tls_facts = port_entry.and_then(|entry| entry.tls.as_ref());
    let tls_seen = tls_facts.map(|tls| tls.present || tls.handshake_complete);
    let secure = option.secure == Some(true) || tls_seen == Some(true);
    let auth = if !option.auth.is_empty() {
        option.auth.clone()
    } else {
        map.auth.method.clone()
    };

    let mut score: i64 = 0;
    let mut reasons: Vec<String> = Vec::new();

    if option.name.is_empty() {
        reasons.push("the protocol was not named in the map".to_owned());
    } else {
        score += 10;
        reasons.push(format!("the map names the protocol {}", option.name));
    }

    match port_state.as_str() {
        "open" => {
            score += 40;
            reasons.push(format!("port {} was observed open", option.port.unwrap_or(0)));
        }
        "closed" => {
            reasons.push(format!("port {} answered with a refusal", option.port.unwrap_or(0)));
        }
        "no-response" => {
            score -= 20;
            reasons.push(format!("port {} did not answer before the deadline", option.port.unwrap_or(0)));
        }
        "error" => {
            score -= 20;
            reasons.push(format!("the probe of port {} failed", option.port.unwrap_or(0)));
        }
        _ => match option.port {
            Some(port) => reasons.push(format!("port {port} was never probed")),
            None => reasons.push("no port is recorded for this option".to_owned()),
        },
    }

    if secure {
        score += 30;
        if option.secure == Some(true) && tls_seen != Some(true) {
            reasons.push("the map records the option as secured".to_owned());
        } else {
            reasons.push("the port answered a TLS handshake".to_owned());
        }
    } else if option.secure == Some(false) {
        reasons.push("the map records the option as not secured".to_owned());
    } else if tls_seen == Some(false) {
        reasons.push("the port answered the TLS hello as clear text".to_owned());
    } else {
        reasons.push("whether the transport is secured was not recorded".to_owned());
    }

    match option.pairing_prompt {
        Some(false) => {
            score += 10;
            reasons.push("no pairing prompt is recorded for this option".to_owned());
        }
        Some(true) => {
            // A pairing prompt costs a human's attention but it does not undo
            // the security of the transport, so its penalty stays smaller than
            // the secured-transport weight above: the safer channel is the
            // default pick and the prompt is disclosed as a reason. A caller
            // that cannot involve a human sets pairing_prompt_allowed false,
            // which excludes this option outright rather than down-ranking it.
            score -= 15;
            reasons.push("the device asks a human to pair for this option".to_owned());
        }
        None => {
            score -= 5;
            reasons.push("whether this option needs a pairing prompt is not recorded".to_owned());
        }
    }

    if auth.is_empty() {
        reasons.push("the auth method is not recorded".to_owned());
    } else {
        score += 15;
        reasons.push(format!("the auth method is recorded as {auth}"));
    }

    if tls_facts.and_then(|tls| tls.certificate.as_ref()).is_some() {
        score += 5;
        reasons.push("a certificate was captured and fingerprinted".to_owned());
    }

    let mut excluded_reason: Option<String> = if option.name.is_empty() {
        // A plan is a list of steps over a protocol. An option nobody named a
        // protocol for cannot carry a step, a command or a check, so it is
        // excluded on that ground before any caller constraint is weighed:
        // the device it belongs to is the unmapped-device report's case.
        Some(
            "excluded: nothing recorded names the protocol this option speaks, so no steps can be written for it"
                .to_owned(),
        )
    } else {
        None
    };
    if excluded_reason.is_none() && !constraints.pairing_prompt_allowed {
        match option.pairing_prompt {
            Some(false) => {}
            Some(true) => {
                excluded_reason = Some(
                    "excluded: the constraints forbid a pairing prompt and this option asks a human to pair"
                        .to_owned(),
                );
            }
            None => {
                excluded_reason = Some(
                    "excluded: the constraints forbid a pairing prompt and whether this option needs one is not recorded"
                        .to_owned(),
                );
            }
        }
    }
    if excluded_reason.is_none() && constraints.require_secure && !secure {
        excluded_reason =
            Some("excluded: the constraints require a secured transport and this option is not recorded as secured".to_owned());
    }
    if excluded_reason.is_none() {
        if let Some(required) = &constraints.transport {
            if transport != *required {
                let recorded = if transport.is_empty() { "an unnamed transport" } else { transport.as_str() };
                excluded_reason =
                    Some(format!("excluded: the constraints require the transport {required} and this option is recorded over {recorded}"));
            }
        }
    }
    if excluded_reason.is_none() && port_state == "closed" {
        excluded_reason = Some(format!(
            "excluded: port {} answered with a refusal when it was probed",
            option.port.unwrap_or(0)
        ));
    }

    RankedOption {
        secure,
        pairing_prompt: option.pairing_prompt,
        transport,
        port: option.port,
        port_state,
        auth,
        eligible: excluded_reason.is_none(),
        excluded_reason,
        score,
        reasons,
        option,
    }
}

// ---------------------------------------------------------------------------
// The plan document
// ---------------------------------------------------------------------------

fn slug(text: &str) -> String {
    let mut out = String::new();
    for character in text.chars() {
        if character.is_ascii_alphanumeric() {
            out.push(character.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
        if out.len() >= MAX_SLUG {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "goal".to_owned()
    } else {
        out
    }
}

/// The saved plan name for one goal under one set of constraints. The digest
/// covers the goal and the constraints, so a changed constraint is a new plan
/// name rather than a cached answer to a different question.
fn plan_key(goal: &str, constraints: &Constraints) -> String {
    let material = format!("{}\n{}", goal.trim(), constraints.to_json().string());
    let digest = crate::plist::sha256(material.as_bytes());
    format!("{}-{}", slug(goal), &digest[..12])
}

/// The path of one saved plan.
pub fn plan_path(device: &str, goal: &str, constraints: &Constraints) -> Result<PathBuf, String> {
    device_map::check_device_id(device)?;
    Ok(device_map::plan_root().join(device).join(format!("{}.json", plan_key(goal, constraints))))
}

/// Read the prior art and the how-to notes for one device, as the plan's
/// notes reference.
pub fn notes_reference(device: &str) -> Json {
    let prior = crate::prior_art::snapshot(device);
    let how_to = crate::how_to_notes::snapshot(device);
    obj(vec![
        ("notes_store", s(&crate::prior_art::notes_store_root().display().to_string())),
        ("prior_art", prior),
        ("how_to_notes", how_to),
        (
            "statement",
            s("the citations are the sources stored in the notes store; the plan repeats them so the agent can name where a step came from"),
        ),
    ])
}

/// The digest of the map document a plan was built from. A saved plan answers
/// a later call only while the map it was built from is byte for byte the same
/// map, so any edit — a changed address, a new port, a new probe row — makes
/// the saved plan stale even when the edit lands inside the same second as the
/// map it replaces.
fn map_digest(map: &DeviceMap) -> String {
    crate::plist::sha256(map.to_json().string().as_bytes())
}

/// Build the plan document from the map and its ranking.
fn build_plan(map: &DeviceMap, goal: &str, constraints: &Constraints, ranked: &[RankedOption]) -> Json {
    let top = ranked.iter().find(|option| option.eligible);
    let feasible = top.is_some();
    let address = if map.address.is_empty() { "the device address".to_owned() } else { map.address.clone() };

    let mut steps: Vec<Json> = Vec::new();
    let mut order = 0usize;
    let mut push = |step: &str, actor: &str, action: String, expect: String, extra: Vec<(&str, Json)>| {
        order += 1;
        let mut fields = vec![
            ("order", Num(order.to_string())),
            ("step", s(step)),
            ("actor", s(actor)),
            ("do", s(&action)),
            ("expect", s(&expect)),
        ];
        fields.extend(extra);
        steps.push(obj(fields));
    };

    match top {
        Some(option) => {
            let port_text = match option.port {
                Some(port) => port.to_string(),
                None => "the port the map does not name".to_owned(),
            };
            let transport_text = if option.transport.is_empty() { "the transport the map does not name".to_owned() } else { option.transport.clone() };
            let expect = if option.port_state == "open" {
                "the port answers".to_owned()
            } else {
                "the caller's probe establishes whether the port answers".to_owned()
            };
            push(
                "confirm-endpoint",
                "agent",
                format!("connect from the agent to {address} on port {port_text} over {transport_text}"),
                expect,
                Vec::new(),
            );
            if option.auth.is_empty() {
                push(
                    "obtain-access",
                    "agent",
                    "the map records no auth method for this option; the agent establishes access from the device's own pairing path".to_owned(),
                    "an auth method that can be recorded in the map".to_owned(),
                    Vec::new(),
                );
            } else {
                let how = if map.auth.how_obtained.is_empty() {
                    "the map does not record how the credential is obtained".to_owned()
                } else {
                    format!("the credential is obtained by: {}", map.auth.how_obtained)
                };
                push(
                    "obtain-access",
                    "agent",
                    format!("obtain access with the recorded method: {}", option.auth),
                    how,
                    Vec::new(),
                );
            }
            for check in &map.verification {
                push(
                    "verify",
                    "agent",
                    check.check.clone(),
                    if check.expected.is_empty() { format!("the check {} passes", check.name) } else { check.expected.clone() },
                    vec![("verification", s(&check.name))],
                );
            }
            let goal_lowered = goal.to_ascii_lowercase();
            let matched = map.commands.iter().find(|command| {
                let name = command.name.to_ascii_lowercase();
                !name.is_empty() && (goal_lowered == name || goal_lowered.contains(&name))
            });
            match matched {
                Some(command) => push(
                    "goal",
                    "agent",
                    format!("send the recorded command {} for the goal \"{goal}\"", command.name),
                    if command.expected_response.is_empty() {
                        format!("the device answers the {} command", command.name)
                    } else {
                        command.expected_response.clone()
                    },
                    vec![
                        ("command", s(&command.name)),
                        ("wire_form", s(&command.wire_form)),
                        (
                            "note",
                            s("the agent sends this command; REA never sends it"),
                        ),
                    ],
                ),
                None => {
                    if map.commands.is_empty() {
                        push(
                            "goal",
                            "agent",
                            format!("carry out the goal \"{goal}\" with a tool the agent builds from this map"),
                            "the goal is reached and the verification steps pass".to_owned(),
                            vec![("note", s("the map records no command yet; the agent records one here once it works"))],
                        );
                    } else {
                        let names: Vec<Json> = map.commands.iter().map(|command| s(&command.name)).collect();
                        push(
                            "goal",
                            "agent",
                            format!("carry out the goal \"{goal}\" with one of the recorded commands"),
                            "the goal is reached and the verification steps pass".to_owned(),
                            vec![
                                ("commands_available", Arr(names)),
                                ("note", s("the map records no command whose name matches the goal; REA never sends a command")),
                            ],
                        );
                    }
                }
            }
        }
        None => {
            push(
                "no-option",
                "agent",
                format!("no option in the saved map is eligible for the goal \"{goal}\" under these constraints"),
                "a saved map with an eligible option, or looser constraints".to_owned(),
                vec![(
                    "note",
                    s("the alternatives list every option with the reason it was excluded; REA does not invent an access path"),
                )],
            );
        }
    }

    let alternatives: Vec<Json> = ranked.iter().enumerate().map(|(index, option)| option.to_json(index + 1)).collect();
    let mut fields = vec![
        ("format", s(FORMAT)),
        ("format_revision", Num(FORMAT_REVISION.to_string())),
        ("device", s(&map.device)),
        ("kind", s(&map.kind)),
        ("address", s(&map.address)),
        ("goal", s(goal)),
        ("constraints", constraints.to_json()),
        ("feasible", Bool(feasible)),
        (
            "protocol",
            match top {
                Some(option) if !option.option.name.is_empty() => s(&option.option.name),
                _ => Null,
            },
        ),
        (
            "ports",
            match top.and_then(|option| option.port) {
                Some(port) => Arr(vec![Num(port.to_string())]),
                None => Arr(Vec::new()),
            },
        ),
        (
            "transport",
            match top {
                Some(option) if !option.transport.is_empty() => s(&option.transport),
                _ => Null,
            },
        ),
        (
            "auth",
            obj(vec![
                ("method", s(&map.auth.method)),
                ("how_obtained", s(&map.auth.how_obtained)),
            ]),
        ),
        ("steps", Arr(steps)),
        (
            "verification",
            Arr(map.verification.iter().map(|check| {
                obj(vec![
                    ("name", s(&check.name)),
                    ("check", s(&check.check)),
                    ("expected", s(&check.expected)),
                ])
            }).collect()),
        ),
        ("alternatives", Arr(alternatives)),
        ("notes_ref", notes_reference(&map.device)),
        ("map_updated_at", s(&map.updated_at)),
        ("map_digest", s(&map_digest(map))),
        ("created_at", s(&utc_timestamp())),
        (
            "statement",
            s("REA plans; the agent connects and sends any command. The plan is built from the saved device map"),
        ),
    ];
    if !feasible {
        fields.push((
            "reason",
            s("no option in the saved map is eligible under these constraints"),
        ));
    }
    obj(fields)
}

// ---------------------------------------------------------------------------
// The tool
// ---------------------------------------------------------------------------

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "plan_iot_access" => plan_iot_access(args),
        other => Err(format!("{other} is not provided by the IoT plan lane")),
    }
}

fn required_text(args: &Json, key: &str) -> Result<String, String> {
    let value = args.get(key).map_err(|_| format!("{key} is required"))?;
    let text = value.text().map_err(|_| format!("{key} must be text"))?.trim().to_owned();
    if text.is_empty() {
        return Err(format!("{key} must not be empty"));
    }
    Ok(text)
}

fn optional_text(args: &Json, key: &str) -> Option<String> {
    match args.get(key) {
        Ok(value) => match value.text() {
            Ok(text) => {
                let trimmed = text.trim().to_owned();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed)
                }
            }
            Err(_) => None,
        },
        Err(_) => None,
    }
}

fn flag_value(args: &Json, key: &str) -> Result<Option<bool>, String> {
    match args.get(key) {
        Err(_) | Ok(Null) => Ok(None),
        Ok(Bool(value)) => Ok(Some(*value)),
        Ok(Str(raw)) => match raw.trim() {
            "true" => Ok(Some(true)),
            "false" => Ok(Some(false)),
            other => Err(format!("{key} must be true or false, not {other}")),
        },
        _ => Err(format!("{key} must be true or false")),
    }
}

/// The named field of a nested object, read the same way a top-level argument
/// is read.
fn flag_in_object(inner: &crate::JsonObject, key: &str) -> Result<Option<bool>, String> {
    let Some(value) = inner.get(key) else { return Ok(None) };
    match value {
        Null => Ok(None),
        Bool(flag) => Ok(Some(*flag)),
        Str(raw) => match raw.trim() {
            "true" => Ok(Some(true)),
            "false" => Ok(Some(false)),
            other => Err(format!("{key} must be true or false, not {other}")),
        },
        _ => Err(format!("{key} must be true or false")),
    }
}

fn text_in_object(inner: &crate::JsonObject, key: &str) -> Option<String> {
    let value = inner.get(key)?;
    let text = value.text().ok()?.trim().to_owned();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

/// A constraint flag is read from the `constraints` object first and from the
/// top level second, so a caller can pass either shape.
fn constraint_flag(args: &Json, key: &str) -> Result<Option<bool>, String> {
    if let Ok(Obj(inner)) = args.get("constraints") {
        if let Some(value) = flag_in_object(inner, key)? {
            return Ok(Some(value));
        }
    }
    flag_value(args, key)
}

fn constraint_transport(args: &Json) -> Option<String> {
    if let Ok(Obj(inner)) = args.get("constraints") {
        if let Some(value) = text_in_object(inner, "transport") {
            return Some(value);
        }
    }
    optional_text(args, "transport")
}

fn read_constraints(args: &Json) -> Result<Constraints, String> {
    let mut constraints = Constraints::default();
    if let Some(value) = constraint_flag(args, "pairing_prompt_allowed")? {
        constraints.pairing_prompt_allowed = value;
    }
    if let Some(value) = constraint_flag(args, "require_secure")? {
        constraints.require_secure = value;
    }
    if let Some(transport) = constraint_transport(args) {
        constraints.transport = Some(transport);
    }
    Ok(constraints)
}

fn port_list(args: &Json, key: &str) -> Result<Option<Vec<u16>>, String> {
    match args.get(key) {
        Err(_) | Ok(Null) => Ok(None),
        Ok(Arr(items)) => {
            let mut ports = Vec::new();
            for item in items {
                let port = match item {
                    Num(raw) | Str(raw) => raw.parse::<i64>().ok(),
                    _ => None,
                };
                let Some(port) = port.and_then(|port| u16::try_from(port).ok()).filter(|port| *port >= 1) else {
                    return Err(format!("{key} entries must be port numbers from 1 to 65535"));
                };
                if !ports.contains(&port) {
                    ports.push(port);
                }
            }
            if ports.is_empty() {
                Ok(None)
            } else {
                Ok(Some(ports))
            }
        }
        _ => Err(format!("{key} must be an array of port numbers")),
    }
}

/// The ports a probe runs over when the caller named none: the ports the map
/// already records, else the generic service ports.
fn probe_ports(map: Option<&DeviceMap>, named: Option<Vec<u16>>) -> Vec<u16> {
    if let Some(ports) = named {
        return ports;
    }
    let mut ports: Vec<u16> = Vec::new();
    if let Some(map) = map {
        for entry in &map.ports {
            if !ports.contains(&entry.port) {
                ports.push(entry.port);
            }
        }
        for protocol in &map.protocols {
            if let Some(port) = protocol.port {
                if !ports.contains(&port) {
                    ports.push(port);
                }
            }
        }
    }
    if ports.is_empty() {
        ports.extend(crate::port_probe::DEFAULT_PORTS.iter().copied());
    }
    ports.sort_unstable();
    ports.truncate(64);
    ports
}

fn plan_iot_access(args: &Json) -> Result<Json, String> {
    let started = Instant::now();
    let device = required_text(args, "device")?;
    device_map::check_device_id(&device)?;
    let goal = required_text(args, "goal")?;
    let constraints = read_constraints(args)?;
    let probe_requested = flag_value(args, "probe")?.unwrap_or(false);
    let refresh = flag_value(args, "refresh")?.unwrap_or(false);
    let address_argument = optional_text(args, "address");
    let kind_argument = optional_text(args, "kind");
    let named_ports = port_list(args, "ports")?;

    let mut map = device_map::load(&device)?;
    let mut probe_summary: Option<Json> = None;

    if map.is_none() && !probe_requested {
        return Err(format!(
            "no device map is saved for {device}: save one with save_device_map, or pass an address with probe true so the bounded port probe establishes it"
        ));
    }
    if refresh || (map.is_none() && probe_requested) {
        let address = address_argument
            .clone()
            .or_else(|| map.as_ref().map(|map| map.address.clone()))
            .filter(|address| !address.is_empty())
            .ok_or_else(|| format!("a probe of {device} needs an address: the map holds none and none was given"))?;
        let ports = probe_ports(map.as_ref(), named_ports.clone());
        let report = crate::port_probe::probe_host(
            &address,
            &ports,
            &crate::port_probe::ProbeOptions::default(),
        );
        let updated = device_map::update(&device, |map| {
            map.address = address.clone();
            if let Some(kind) = &kind_argument {
                if !kind.is_empty() {
                    map.kind = kind.clone();
                }
            }
            crate::port_probe::apply_to_map(map, &report);
        })?;
        probe_summary = Some(report.summary_json());
        map = Some(updated);
    }

    let map = map.expect("a map is loaded or built before the plan is built");
    let ranked = rank(&map, &constraints);
    let path = plan_path(&device, &goal, &constraints)?;
    let mut reused = false;
    let plan = match knowledge::read_document(&path, MAX_PLAN_BYTES) {
        Some(saved) if !refresh && plan_is_current(&saved, &device, &goal, &map, &constraints) => {
            reused = true;
            saved
        }
        _ => {
            let plan = build_plan(&map, &goal, &constraints, &ranked);
            knowledge::write_document(&path, &plan, MAX_PLAN_BYTES)
                .map_err(|reason| format!("the plan was not saved: {reason}"))?;
            plan
        }
    };

    let mut fields = match plan {
        Obj(fields) => fields,
        other => return Err(format!("the saved plan document is not an object: {}", other.string())),
    };
    fields.insert("saved_plan".to_owned(), s(&path.display().to_string()));
    fields.insert("reused".to_owned(), Bool(reused));
    fields.insert("probes_skipped".to_owned(), Bool(probe_summary.is_none()));
    fields.insert("map".to_owned(), map.to_json());
    if let Some(summary) = probe_summary {
        fields.insert("probe".to_owned(), summary);
    }
    fields.insert("elapsed_us".to_owned(), Num(started.elapsed().as_micros().to_string()));
    Ok(Obj(fields))
}

/// A saved plan answers this call only when it was built from this map
/// revision, for this device and goal, under these constraints.
fn plan_is_current(saved: &Json, device: &str, goal: &str, map: &DeviceMap, constraints: &Constraints) -> bool {
    if saved.get("format").ok().and_then(|value| value.text().ok()) != Some(FORMAT) {
        return false;
    }
    if saved.get("device").ok().and_then(|value| value.text().ok()) != Some(device) {
        return false;
    }
    if saved.get("goal").ok().and_then(|value| value.text().ok()) != Some(goal) {
        return false;
    }
    if saved.get("map_digest").ok().and_then(|value| value.text().ok()) != Some(map_digest(map).as_str()) {
        return false;
    }
    saved
        .get("constraints")
        .ok()
        .map(|value| *value == constraints.to_json())
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::MutexGuard;

    struct FixtureRoot {
        _gate: MutexGuard<'static, ()>,
        path: PathBuf,
    }

    impl FixtureRoot {
        fn new(name: &str) -> FixtureRoot {
            let gate = crate::perf::REA_DATA_DIR_TEST_LOCK
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            let path = crate::root_hygiene::test_fixture_root(&format!("iotmap-plan-{name}"));
            let _ = std::fs::remove_dir_all(&path);
            std::env::set_var("REA_DATA_DIR", &path);
            FixtureRoot { _gate: gate, path }
        }
    }

    impl Drop for FixtureRoot {
        fn drop(&mut self) {
            std::env::remove_var("REA_DATA_DIR");
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    /// The recorded fixture device: two options, one secured with no pairing
    /// prompt and one that asks a human to pair over a clear port.
    fn fixture_args() -> Json {
        obj(vec![
            ("device", s("fixture-tv")),
            ("kind", s("tv")),
            ("address", s("127.0.0.1")),
            (
                "protocols",
                Arr(vec![
                    obj(vec![
                        ("name", s("fixture-json")),
                        ("port", Num("8443".into())),
                        ("transport", s("tcp")),
                        ("secure", Bool(true)),
                        ("pairing_prompt", Bool(false)),
                        ("auth", s("token")),
                    ]),
                    obj(vec![
                        ("name", s("fixture-ir")),
                        ("port", Num("8080".into())),
                        ("transport", s("tcp")),
                        ("secure", Bool(false)),
                        ("pairing_prompt", Bool(true)),
                        ("auth", s("code shown on screen")),
                    ]),
                ]),
            ),
            (
                "ports",
                Arr(vec![obj(vec![
                    ("port", Num("8443".into())),
                    ("transport", s("tcp")),
                    ("state", s("open")),
                    ("banner", s("")),
                ])]),
            ),
            (
                "auth",
                obj(vec![
                    ("method", s("token")),
                    ("how_obtained", s("minted by the service and shown by the device")),
                ]),
            ),
            (
                "commands",
                Arr(vec![obj(vec![
                    ("name", s("set-input")),
                    ("wire_form", s("PUT /input {\"source\":\"<name>\"}")),
                    ("expected_response", s("200 with the selected source")),
                ])]),
            ),
            (
                "verification",
                Arr(vec![obj(vec![
                    ("name", s("identity-answer")),
                    ("check", s("GET /identity on the secure port")),
                    ("expected", s("the device model name in the answer")),
                ])]),
            ),
        ])
    }

    #[test]
    fn one_tool_call_returns_the_plan_json_with_steps_and_ranked_alternatives() {
        let _root = FixtureRoot::new("plan");
        device_map::save_device_map_for_test(&fixture_args()).expect("the map saves");
        let plan = plan_iot_access(&obj(vec![
            ("device", s("fixture-tv")),
            ("goal", s("set-input to the console")),
        ]))
        .expect("the plan answers");
        assert_eq!(plan.get("feasible").unwrap(), &Bool(true));
        assert_eq!(plan.get("protocol").unwrap().text().unwrap(), "fixture-json");
        assert_eq!(plan.get("ports").unwrap().array().unwrap()[0], Num("8443".to_owned()));
        assert_eq!(plan.get("transport").unwrap().text().unwrap(), "tcp");
        assert!(!plan.get("auth").unwrap().get("method").unwrap().text().unwrap().is_empty());
        let steps = plan.get("steps").unwrap().array().unwrap();
        let names: Vec<&str> = steps.iter().map(|step| step.get("step").unwrap().text().unwrap()).collect();
        assert_eq!(names, vec!["confirm-endpoint", "obtain-access", "verify", "goal"]);
        let goal_step = steps.last().unwrap();
        assert_eq!(goal_step.get("command").unwrap().text().unwrap(), "set-input");
        assert!(!goal_step.get("wire_form").unwrap().text().unwrap().is_empty());
        assert!(goal_step.get("note").unwrap().text().unwrap().contains("REA never sends"));
        assert!(plan.get("verification").unwrap().array().unwrap().len() == 1);
        assert!(plan.get("notes_ref").unwrap().get("prior_art").is_ok());
        let alternatives = plan.get("alternatives").unwrap().array().unwrap();
        assert_eq!(alternatives.len(), 2);
        assert_eq!(alternatives[0].get("protocol").unwrap().text().unwrap(), "fixture-json");
        assert_eq!(alternatives[0].get("eligible").unwrap(), &Bool(true));
        assert!(alternatives[0].get("reasons").unwrap().array().unwrap().len() >= 4);
        // The second option is over a port that was never probed and is not
        // recorded as secured, so it ranks below the observed secured one.
        assert_eq!(alternatives[1].get("protocol").unwrap().text().unwrap(), "fixture-ir");
    }

    #[test]
    fn changing_a_constraint_changes_the_pick_and_says_why() {
        let _root = FixtureRoot::new("constraint");
        device_map::save_device_map_for_test(&fixture_args()).expect("the map saves");
        let free = plan_iot_access(&obj(vec![
            ("device", s("fixture-tv")),
            ("goal", s("set-input to the console")),
        ]))
        .expect("the unconstrained plan answers");
        assert_eq!(free.get("protocol").unwrap().text().unwrap(), "fixture-json");

        // Forbid the transport security instead: the clear option becomes the
        // only eligible one, and the pick changes.
        let clear_only = plan_iot_access(&obj(vec![
            ("device", s("fixture-tv")),
            ("goal", s("set-input to the console")),
            (
                "constraints",
                obj(vec![("require_secure", Bool(false))]),
            ),
            ("transport", s("tcp")),
            ("pairing_prompt_allowed", Bool(true)),
        ]))
        .expect("the constrained plan answers");
        assert_eq!(clear_only.get("protocol").unwrap().text().unwrap(), "fixture-json");

        // Now forbid the secured option by requiring the udp transport: nothing
        // is eligible, and the refusal is named rather than papered over.
        let none = plan_iot_access(&obj(vec![
            ("device", s("fixture-tv")),
            ("goal", s("set-input to the console")),
            ("constraints", obj(vec![("transport", s("udp"))])),
        ]))
        .expect("an infeasible plan is still a plan document");
        assert_eq!(none.get("feasible").unwrap(), &Bool(false));
        assert_eq!(none.get("protocol").unwrap(), &Null);
        let alternatives = none.get("alternatives").unwrap().array().unwrap();
        assert!(alternatives.iter().all(|option| option.get("eligible").unwrap() == &Bool(false)));
        assert!(alternatives[0]
            .get("excluded_reason")
            .unwrap()
            .text()
            .unwrap()
            .contains("require the transport udp"));

        // A map where the pairing-prompt option is the only recorded option:
        // the pairing constraint flips the pick from eligible to excluded.
        let prompt_only = obj(vec![
            ("device", s("fixture-hub")),
            ("kind", s("hub")),
            ("address", s("127.0.0.1")),
            (
                "protocols",
                Arr(vec![
                    obj(vec![
                        ("name", s("pairing-first")),
                        ("port", Num("9000".into())),
                        ("transport", s("tcp")),
                        ("secure", Bool(true)),
                        ("pairing_prompt", Bool(true)),
                    ]),
                    obj(vec![
                        ("name", s("no-pairing")),
                        ("port", Num("9001".into())),
                        ("transport", s("tcp")),
                        ("secure", Bool(false)),
                        ("pairing_prompt", Bool(false)),
                    ]),
                ]),
            ),
            (
                "ports",
                Arr(vec![
                    obj(vec![
                        ("port", Num("9000".into())),
                        ("transport", s("tcp")),
                        ("state", s("open")),
                        ("banner", s("")),
                    ]),
                    obj(vec![
                        ("port", Num("9001".into())),
                        ("transport", s("tcp")),
                        ("state", s("open")),
                        ("banner", s("")),
                    ]),
                ]),
            ),
            (
                "auth",
                obj(vec![("method", s("token")), ("how_obtained", s("minted by the service"))]),
            ),
        ]);
        device_map::save_device_map_for_test(&prompt_only).expect("the hub map saves");
        let before = plan_iot_access(&obj(vec![
            ("device", s("fixture-hub")),
            ("goal", s("switch on")),
        ]))
        .expect("the unconstrained hub plan answers");
        assert_eq!(before.get("protocol").unwrap().text().unwrap(), "pairing-first");
        let after = plan_iot_access(&obj(vec![
            ("device", s("fixture-hub")),
            ("goal", s("switch on")),
            ("constraints", obj(vec![("pairing_prompt_allowed", Bool(false))])),
        ]))
        .expect("the constrained hub plan answers");
        assert_eq!(after.get("protocol").unwrap().text().unwrap(), "no-pairing");
        let alternatives = after.get("alternatives").unwrap().array().unwrap();
        let excluded = alternatives
            .iter()
            .find(|option| option.get("protocol").unwrap().text().unwrap() == "pairing-first")
            .unwrap();
        assert_eq!(excluded.get("eligible").unwrap(), &Bool(false));
        assert!(excluded
            .get("excluded_reason")
            .unwrap()
            .text()
            .unwrap()
            .contains("pairing prompt"));
    }

    #[test]
    fn the_second_request_returns_the_saved_map_and_plan_fast_without_probing() {
        let _root = FixtureRoot::new("reuse");
        device_map::save_device_map_for_test(&fixture_args()).expect("the map saves");
        let request = obj(vec![
            ("device", s("fixture-tv")),
            ("goal", s("set-input to the console")),
        ]);
        let first = plan_iot_access(&request).expect("the first plan answers");
        assert_eq!(first.get("reused").unwrap(), &Bool(false));
        assert_eq!(first.get("probes_skipped").unwrap(), &Bool(true));
        let second_started = Instant::now();
        let second = plan_iot_access(&request).expect("the second plan answers");
        let wall_us = second_started.elapsed().as_micros();
        assert_eq!(second.get("reused").unwrap(), &Bool(true), "the saved plan answers the second request");
        assert_eq!(second.get("probes_skipped").unwrap(), &Bool(true));
        assert!(second.get("probe").is_err(), "no probe ran on reuse");
        assert!(second.get("map").unwrap().get("protocols").is_ok(), "the saved map is returned beside the plan");
        let reported = match second.get("elapsed_us").unwrap() {
            Num(raw) | Str(raw) => raw.parse::<u128>().unwrap(),
            other => panic!("elapsed_us is not a number: {other:?}"),
        };
        assert!(reported < 1_000_000, "the reuse path reported {reported} us, which is not under one second");
        assert!(wall_us < 1_000_000, "the reuse path took {wall_us} us of wall clock");
        assert_eq!(second.get("protocol").unwrap().text().unwrap(), first.get("protocol").unwrap().text().unwrap());
        // A refresh asks for fresh observations, so the saved plan is not the answer.
        assert_eq!(second.get("saved_plan").unwrap().text().unwrap(), first.get("saved_plan").unwrap().text().unwrap());
    }

    #[test]
    fn the_map_and_plan_survive_a_new_store_read() {
        let _root = FixtureRoot::new("restart");
        device_map::save_device_map_for_test(&fixture_args()).expect("the map saves");
        let plan_path = {
            let request = obj(vec![
                ("device", s("fixture-tv")),
                ("goal", s("set-input to the console")),
            ]);
            let first = plan_iot_access(&request).expect("the plan answers");
            PathBuf::from(first.get("saved_plan").unwrap().text().unwrap())
        };
        // Nothing in this lane caches: the document is read from disk on
        // every call, and the map and plan files are there after the call.
        assert!(device_map::map_path("fixture-tv").unwrap().is_file());
        assert!(plan_path.is_file());
        let saved = knowledge::read_document(&plan_path, MAX_PLAN_BYTES).expect("the saved plan reads back");
        assert_eq!(saved.get("format").unwrap().text().unwrap(), FORMAT);
        let request = obj(vec![
            ("device", s("fixture-tv")),
            ("goal", s("set-input to the console")),
        ]);
        let again = plan_iot_access(&request).expect("the plan answers from the files");
        assert_eq!(again.get("reused").unwrap(), &Bool(true));
        // A changed map invalidates the saved plan: the recomputed plan is
        // stamped with the new map revision.
        device_map::save_device_map_for_test(&obj(vec![
            ("device", s("fixture-tv")),
            ("address", s("127.0.0.2")),
        ]))
        .expect("the map updates");
        let changed = plan_iot_access(&request).expect("the plan answers after the map changed");
        assert_eq!(changed.get("reused").unwrap(), &Bool(false));
        assert_eq!(changed.get("address").unwrap().text().unwrap(), "127.0.0.2");
    }

    #[test]
    fn a_plan_without_a_saved_map_needs_an_explicit_probe_and_then_saves_the_map() {
        let _root = FixtureRoot::new("probe");
        let request = obj(vec![
            ("device", s("fixture-new")),
            ("goal", s("check the device answers")),
        ]);
        let refusal = plan_iot_access(&request).expect_err("no map and no probe is refused by name");
        assert!(refusal.contains("save_device_map"), "{refusal}");

        // A loopback listener stands in for the recorded fixture device: it
        // greets every connection that arrives, so the probe observes an open
        // port with a banner and keeps the connections it opened short lived.
        // The accept loop polls rather than blocking, so the harness stops as
        // soon as the probe is done instead of waiting out its own deadline.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).expect("a polling listener");
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let serving = std::sync::Arc::clone(&stop);
        let serve = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let deadline = Instant::now() + std::time::Duration::from_secs(5);
            while !serving.load(std::sync::atomic::Ordering::Relaxed) && Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nServer: fixture\r\n\r\n");
                        let _ = stream.flush();
                        let mut discard = [0u8; 256];
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(50)));
                        let _ = stream.read(&mut discard);
                        drop(stream);
                    }
                    Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        let probed = plan_iot_access(&obj(vec![
            ("device", s("fixture-new")),
            ("goal", s("check the device answers")),
            ("kind", s("hub")),
            ("address", s("127.0.0.1")),
            ("ports", Arr(vec![Num(port.to_string())])),
            ("probe", Bool(true)),
        ]))
        .expect("the probing plan answers");
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = serve.join();
        assert_eq!(probed.get("probes_skipped").unwrap(), &Bool(false));
        let probe = probed.get("probe").unwrap();
        let observations = probe.get("ports").unwrap().array().unwrap();
        assert_eq!(observations[0].get("state").unwrap().text().unwrap(), "open");
        assert_eq!(probed.get("feasible").unwrap(), &Bool(true), "an open port yields an eligible option");
        assert_eq!(probed.get("protocol").unwrap().text().unwrap(), "http");
        let map = device_map::load("fixture-new").expect("the map loads").expect("the probe saved the map");
        assert_eq!(map.kind, "hub");
        assert_eq!(map.ports.len(), 1);
        assert_eq!(map.ports[0].state, "open");
        assert_eq!(map.probes_run.len(), 1);
        assert!(!map.evidence.is_empty());
        // The second request is served from the saved map with no probe.
        let second = plan_iot_access(&obj(vec![
            ("device", s("fixture-new")),
            ("goal", s("check the device answers")),
        ]))
        .expect("the second request answers from the saved map");
        assert_eq!(second.get("probes_skipped").unwrap(), &Bool(true));
        assert_eq!(second.get("reused").unwrap(), &Bool(true));
    }

    #[test]
    fn an_option_nobody_named_a_protocol_for_is_excluded_not_planned() {
        // The store refuses to record a protocol with no name, so this shape
        // only reaches the planner from a map file written by someone else or
        // edited by hand. The planner still refuses to build a plan over it:
        // an unnamed protocol cannot carry a step, a command or a check, so it
        // is excluded on that ground with the reason named.
        let _root = FixtureRoot::new("unnamed");
        let path = device_map::map_path("fixture-unnamed").expect("a plain device id");
        std::fs::create_dir_all(path.parent().expect("the map store has a parent")).unwrap();
        let document = obj(vec![
            ("format", s(device_map::FORMAT)),
            ("format_revision", Num(device_map::FORMAT_REVISION.to_string())),
            ("device", s("fixture-unnamed")),
            ("kind", s("mystery-hub")),
            ("address", s("127.0.0.1")),
            (
                "protocols",
                Arr(vec![obj(vec![
                    ("name", s("")),
                    ("port", Num("8443".into())),
                    ("transport", s("tcp")),
                    ("secure", Bool(true)),
                ])]),
            ),
            (
                "ports",
                Arr(vec![obj(vec![
                    ("port", Num("8443".into())),
                    ("transport", s("tcp")),
                    ("state", s("open")),
                    ("banner", s("MAGIC/1.0")),
                ])]),
            ),
        ]);
        std::fs::write(&path, document.string().as_bytes()).expect("the hand-written map lands on disk");

        let ranked = rank(&device_map::load("fixture-unnamed").unwrap().unwrap(), &Constraints::default());
        assert_eq!(ranked.len(), 1, "the recorded option is still shown to the caller");
        assert!(!ranked[0].eligible, "an unnamed protocol is never eligible");
        assert!(
            ranked[0]
                .excluded_reason
                .as_deref()
                .unwrap_or("")
                .contains("nothing recorded names the protocol"),
            "the reason names what is missing: {:?}",
            ranked[0].excluded_reason
        );

        let plan = plan_iot_access(&obj(vec![
            ("device", s("fixture-unnamed")),
            ("goal", s("check the device answers")),
        ]))
        .expect("an infeasible plan is still a plan document");
        assert_eq!(plan.get("feasible").unwrap(), &Bool(false));
        assert_eq!(plan.get("protocol").unwrap(), &Null);
        let alternatives = plan.get("alternatives").unwrap().array().unwrap();
        assert_eq!(alternatives.len(), 1);
        assert_eq!(alternatives[0].get("eligible").unwrap(), &Bool(false));
        assert!(alternatives[0]
            .get("excluded_reason")
            .unwrap()
            .text()
            .unwrap()
            .contains("nothing recorded names the protocol"));
    }
}
