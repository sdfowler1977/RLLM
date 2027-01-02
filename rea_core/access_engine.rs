//! Adaptive discovery of how a target can be reached.
//!
//! The engine enumerates the reachable surface of a target, keeps trying other
//! ports, paths, transports and protocols when one attempt fails, reads the
//! protocol out of what comes back, and returns a plan an outside caller can
//! build a connector from. It never keeps a connection to a target open, never
//! stores a connector, and never relays target data: every socket used here is
//! closed before the result is returned.
//!
//! The surface is described in two parts. The asset part lists what exists:
//! interfaces, hosts, ports, services. The exploration part records what was
//! tried, what came back, what was learned, and what the engine decided to
//! try next. A plan step always names the observation that supports it.

#![allow(dead_code)]

use crate::{obj, s, Json, Result};
use crate::Json::*;
use std::collections::BTreeSet;
use std::net::ToSocketAddrs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

#[path = "access_engine/campaign.rs"]
mod campaign;
#[path = "access_engine/interfaces.rs"]
mod interfaces;
#[path = "access_engine/knowledge.rs"]
pub(crate) mod knowledge;
#[path = "access_engine/learned.rs"]
pub(crate) mod learned;
#[path = "access_engine/ledger.rs"]
mod ledger;
#[path = "access_engine/probe.rs"]
pub(crate) mod probe;
#[path = "access_engine/plan.rs"]
pub(crate) mod plan;
#[path = "access_engine/secrets.rs"]
pub(crate) mod secrets;
#[path = "access_engine/explore.rs"]
pub(crate) mod explore;
#[path = "access_engine/gate.rs"]
mod gate;

use ledger::{Budget, Entry, Ledger};
use plan::{PathFinding, Service};

pub const TOOLS: &[&str] = &[
    "enumerate_target_surface",
    "plan_target_access",
    "list_learned_access",
    "exploration_set_goal",
    "exploration_next",
    "exploration_record",
    "exploration_status",
];

/// Registered service ports. This is protocol knowledge, not a product list:
/// no entry names a device, a vendor, or a product family.
const KNOWN_PORTS: &[(u16, &str)] = &[
    (7, "echo"), (21, "ftp"), (22, "ssh"), (23, "telnet"), (25, "smtp"), (53, "domain"),
    (67, "dhcp"), (68, "dhcpv6-client"), (69, "tftp"), (79, "finger"), (80, "http"),
    (110, "pop3"), (111, "sunrpc"), (113, "ident"), (119, "nntp"), (123, "ntp"), (135, "msrpc"),
    (137, "netbios-ns"), (138, "netbios-dgm"), (139, "netbios-ssn"), (143, "imap"), (161, "snmp"),
    (162, "snmptrap"), (179, "bgp"), (389, "ldap"), (443, "https"), (445, "microsoft-ds"),
    (465, "smtps"), (502, "modbus"), (512, "exec"), (513, "login"), (514, "syslog"),
    (515, "printer"), (548, "afp"), (554, "rtsp"), (587, "submission"), (631, "ipp"),
    (636, "ldaps"), (873, "rsync"), (993, "imaps"), (995, "pop3s"), (1080, "socks"),
    (1099, "rmi"), (1194, "openvpn"), (1433, "mssql"), (1521, "oracle"), (1723, "pptp"),
    (1900, "ssdp"), (2049, "nfs"), (2222, "ssh"), (2375, "docker"), (2376, "docker-tls"),
    (3128, "http-proxy"), (3268, "wpad"), (3306, "mysql"), (3389, "rdp"), (3690, "svn"),
    (4443, "https"), (4840, "opcua"), (5000, "http"), (5060, "sip"), (5353, "mdns"),
    (5432, "postgres"), (5672, "amqp"), (5900, "vnc"), (5985, "winrm"), (6379, "redis"),
    (8000, "http"), (8080, "http-proxy"), (8443, "https"), (8888, "http"), (9000, "http"),
    (9090, "http"), (9100, "printer"), (9200, "http"), (10000, "http"), (27017, "http"),
];

/// Paths a service may expose. These are common resource names across device
/// interfaces; every answer the service gives can add more.
const KNOWN_PATHS: &[&str] = &[
    "/", "/index.html", "/api", "/api/v1", "/v1", "/ws", "/info", "/status", "/version",
    "/health", "/healthz", "/device", "/doc", "/docs", "/help", "/home", "/control",
    "/manage", "/management", "/login", "/robots.txt", "/sitemap.xml", "/system",
    "/service", "/services", "/upnp/desc.xml", "/description.xml", "/rootDesc.xml",
    "/device.xml", "/info/version",
];

/// Ports used to decide whether a host answers at all. A refusal proves the
/// host is there, so a few of them are enough before the host is set aside.
const LIVENESS_PORTS: &[u16] = &[80, 443, 22, 53, 8080, 7, 445, 23];

/// The most host candidates one survey expands. The expansion holds one
/// string per candidate, so a link that advertises a wide prefix would cost
/// memory in proportion to the prefix. The candidates past this count are
/// left out, and the count left out is reported with the result.
const MAX_EXPANDED_HOSTS: usize = 8_192;

pub fn call(tool: &str, args: &Json) -> Result<Json> {
    let result = match tool {
        "enumerate_target_surface" => enumerate_surface(args),
        "plan_target_access" => plan_access(args),
        "list_learned_access" => learned::list(args),
        "exploration_set_goal" => explore::exploration_set_goal(args),
        "exploration_next" => explore::exploration_next(args),
        "exploration_record" => explore::exploration_record(args),
        "exploration_status" => explore::exploration_status(args),
        _ => Err(format!("Unknown tool {tool}")),
    };
    // Every value the engine publishes passes through the secret store's
    // redactor, so a stored credential cannot leave the engine by any route.
    result.map(secrets::redact)
}

fn value<'a>(args: &'a Json, key: &str) -> Option<&'a Json> {
    match args {
        Obj(map) => map.get(key),
        _ => None,
    }
}

fn text<'a>(args: &'a Json, key: &str) -> &'a str {
    value(args, key).and_then(|item| item.text().ok()).unwrap_or("")
}

fn number_arg(args: &Json, key: &str, default: u64) -> u64 {
    match value(args, key) {
        Some(Json::Num(raw)) | Some(Json::Str(raw)) => raw.parse::<u64>().ok().unwrap_or(default),
        _ => default,
    }
}

fn boolean_arg(args: &Json, key: &str, default: bool) -> bool {
    match value(args, key) {
        Some(Json::Bool(flag)) => *flag,
        Some(Json::Str(raw)) => matches!(raw.as_str(), "true" | "1" | "yes"),
        _ => default,
    }
}

fn port_list(args: &Json, key: &str) -> Vec<u16> {
    let Some(Json::Arr(items)) = value(args, key) else { return Vec::new() };
    let mut out: Vec<u16> = items
        .iter()
        .filter_map(|item| match item {
            Json::Num(raw) | Json::Str(raw) => raw.parse::<u16>().ok(),
            _ => None,
        })
        .filter(|port| *port > 0)
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

fn path_list(args: &Json, key: &str) -> Vec<String> {
    let Some(Json::Arr(items)) = value(args, key) else { return Vec::new() };
    let mut out: Vec<String> = items
        .iter()
        .filter_map(|item| item.text().ok().map(|value| value.to_owned()))
        .map(|value| if value.starts_with('/') { value } else { format!("/{value}") })
        .collect();
    out.sort();
    out.dedup();
    out
}

fn host_list(args: &Json, key: &str) -> Vec<String> {
    let Some(Json::Arr(items)) = value(args, key) else { return Vec::new() };
    let mut out: Vec<String> = items
        .iter()
        .filter_map(|item| item.text().ok().map(|value| value.to_owned()))
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .collect();
    out.sort();
    out.dedup();
    out
}

fn worker_count(requested: u64) -> usize {
    let available = std::thread::available_parallelism().map(|value| value.get()).unwrap_or(4);
    if requested > 0 {
        return requested.clamp(1, 64) as usize;
    }
    available.clamp(4, 64)
}

fn run_parallel<T: Send + Sync, R: Send>(items: Vec<T>, workers: usize, run: impl Fn(&T) -> R + Send + Sync) -> Vec<R> {
    if items.is_empty() {
        return Vec::new();
    }
    let workers = workers.max(1).min(items.len());
    let next = AtomicUsize::new(0);
    let collected: Mutex<Vec<(usize, R)>> = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                if index >= items.len() {
                    break;
                }
                let value = run(&items[index]);
                collected.lock().unwrap_or_else(|poison| poison.into_inner()).push((index, value));
            });
        }
    });
    let mut pairs = collected.into_inner().unwrap_or_else(|poison| poison.into_inner());
    pairs.sort_by_key(|(index, _)| *index);
    pairs.into_iter().map(|(_, value)| value).collect()
}

struct Engine {
    budget: Arc<Budget>,
    ledger: Mutex<Ledger>,
    workers: usize,
    sweep_timeout_ms: u64,
    probe_timeout_ms: u64,
    reserve_ms: u64,
}

impl Engine {
    fn new(wait_ms: u64, sweep_timeout_ms: u64, probe_timeout_ms: u64, workers: usize) -> Self {
        Engine {
            budget: Arc::new(Budget::new(wait_ms)),
            ledger: Mutex::new(Ledger::new()),
            workers: workers.max(1),
            sweep_timeout_ms,
            probe_timeout_ms,
            reserve_ms: (wait_ms / 10).clamp(2000, 15_000),
        }
    }

    /// The bulk sweep stops before the budget is gone, so the answers that
    /// were found still get read.
    fn out_of_reserve(&self) -> bool {
        self.budget.remaining_ms() <= self.reserve_ms
    }

    fn record(&self, entry: Entry) {
        self.ledger.lock().unwrap_or_else(|poison| poison.into_inner()).record(entry);
    }

    fn ledger_json(&self) -> Json {
        self.ledger.lock().unwrap_or_else(|poison| poison.into_inner()).to_json()
    }

    fn ledger_len(&self) -> usize {
        self.ledger.lock().unwrap_or_else(|poison| poison.into_inner()).count()
    }

    fn expired(&self) -> bool {
        self.budget.expired()
    }
}

/// One probe result that matters enough to keep.
struct PortResult {
    port: u16,
    outcome: &'static str,
    detail: String,
    open: bool,
    /// Open and refused both mean the host answered. Open results are not
    /// kept in the failure list, so on that list this is exactly a refusal.
    host_reachable: bool,
}

/// The ports that answered and the trail of the ones that did not.
struct SweepResult {
    open: Vec<PortResult>,
    failures: Vec<PortResult>,
}

/// Sweep a list of ports and keep the ones that answered, plus a short trail of
/// the ones that did not.
fn sweep(engine: &Engine, host: &str, ports: &[u16], record_each: bool) -> SweepResult {
    let results = run_parallel(ports.to_vec(), engine.workers, |port| {
        if engine.expired() || engine.out_of_reserve() {
            return (*port, probe::Connect::Failed("the wait budget ended before this port was probed".to_owned()), false);
        }
        engine.budget.charge();
        (*port, probe::connect(host, *port, engine.sweep_timeout_ms), true)
    });
    let mut open = Vec::new();
    let mut failures = Vec::new();
    let mut skipped = 0usize;
    for (port, outcome, attempted) in results {
        if !attempted {
            skipped += 1;
            continue;
        }
        let record = PortResult {
            port,
            outcome: outcome.label(),
            detail: outcome.detail(),
            open: matches!(outcome, probe::Connect::Open),
            host_reachable: outcome.host_reachable(),
        };
        if record.open {
            open.push(record);
        } else {
            failures.push(record);
        }
    }
    open.sort_by_key(|item| item.port);
    failures.sort_by_key(|item| item.port);
    if record_each {
        for item in open.iter().chain(failures.iter()) {
            engine.record(
                Entry::new("ports", host, "tcp", &format!("connect to port {}", item.port))
                    .with_port(item.port)
                    .outcome(item.outcome, item.detail.clone())
                    .next("continue with the next port"),
            );
        }
    } else {
        for item in open.iter() {
            engine.record(
                Entry::new("ports", host, "tcp", &format!("connect to port {}", item.port))
                    .with_port(item.port)
                    .outcome(item.outcome, item.detail.clone())
                    .learned(vec![format!("port {} accepted a connection", item.port)])
                    .next("characterize the service on this port"),
            );
        }
        for item in failures.iter().take(24) {
            engine.record(
                Entry::new("ports", host, "tcp", &format!("connect to port {}", item.port))
                    .with_port(item.port)
                    .outcome(item.outcome, item.detail.clone())
                    .next("continue with the next port"),
            );
        }
    }
    let detail = format!(
        "{} of {} ports probed, {} answered, {} refused, {} did not answer, {} left untried; the range is walked in a spread order so an incomplete sweep still covers the whole range",
        ports.len().saturating_sub(skipped),
        ports.len(),
        open.len(),
        failures.iter().filter(|item| item.host_reachable).count(),
        failures.iter().filter(|item| !item.host_reachable).count(),
        skipped
    );
    engine.record(
        Entry::new("ports", host, "tcp", "sweep the port range")
            .outcome(if skipped > 0 { "budget-ended" } else { "swept" }, detail)
            .next(if open.is_empty() { "try another transport or another host" } else { "characterize the services that answered" }),
    );
    SweepResult { open, failures }
}

/// Read a service: banner, protocol, and the paths it exposes.
fn characterize(engine: &Engine, host: &str, port: u16, extra_paths: &[String]) -> Service {
    let mut service = Service {
        host: host.to_owned(),
        port,
        transport: "tcp".to_owned(),
        protocol: "unknown".to_owned(),
        secure: false,
        banner: None,
        server_banner: None,
        tls_version: None,
        tls_cipher: None,
        paths: Vec::new(),
        identity: Vec::new(),
        requirements: Vec::new(),
        notes: Vec::new(),
        handshake_steps: Vec::new(),
        evidence: None,
        evaluation: None,
    };
    let known = KNOWN_PORTS.iter().find(|(value, _)| *value == port).map(|(_, name)| (*name).to_owned());

    if let Some(banner) = probe::banner(host, port, engine.probe_timeout_ms) {
        let text = String::from_utf8_lossy(&banner);
        let trimmed = text.trim_end_matches(['\r', '\n']).to_owned();
        let mut learned = Vec::new();
        if trimmed.starts_with("SSH-") {
            service.protocol = "ssh".to_owned();
            learned.push(format!("the service greets with {trimmed}"));
        } else if trimmed.starts_with("RTSP/") {
            service.protocol = "rtsp".to_owned();
            learned.push("the service answers with an rtsp status line".to_owned());
        } else if trimmed.starts_with("HTTP/") {
            service.protocol = "http".to_owned();
            learned.push("the service answers with an http status line".to_owned());
        } else if !trimmed.is_empty() {
            learned.push(format!("the service sends {trimmed} before it waits for a request"));
        }
        service.banner = Some(trimmed.clone());
        engine.record(
            Entry::new("transport", host, "tcp", &format!("read the banner on port {port}"))
                .with_port(port)
                .outcome("banner", trimmed.clone())
                .learned(learned)
                .next("try the protocols this banner rules out"),
        );
    }

    let mut http_reply: Option<probe::HttpReply> = None;
    if service.protocol != "http" && service.protocol != "ssh" && !engine.expired() {
        match probe::http_exchange(host, port, "/", false, engine.probe_timeout_ms) {
            Ok(reply) => {
                let mut learned = Vec::new();
                learned.push(format!("the service answered {} {}", reply.status, reply.reason));
                if let Some(server) = reply.server_banner() {
                    service.server_banner = Some(server.to_owned());
                    learned.push(format!("the server header states {server}"));
                }
                if let Some(location) = reply.location() {
                    learned.push(format!("the service redirects to {location}"));
                }
                service.protocol = "http".to_owned();
                service.secure = false;
                let summary = format!("{} {}", reply.status, reply.reason);
                http_reply = Some(reply);
                engine.record(
                    Entry::new("transport", host, "http", &format!("request \"/\" on port {port}"))
                        .with_port(port)
                        .with_path("/")
                        .outcome("response", summary)
                        .learned(learned)
                        .next("enumerate the paths this service exposes"),
                );
            }
            Err(reason) => {
                engine.record(
                    Entry::new("transport", host, "http", &format!("request \"/\" on port {port}"))
                        .with_port(port)
                        .with_path("/")
                        .outcome("no-http-answer", reason)
                        .next("try another transport on this port"),
                );
            }
        }
    }

    if !engine.expired() && service.protocol != "https" && service.protocol != "http" {
        let tls = probe::tls_probe(host, port, engine.probe_timeout_ms);
        if tls.present {
            service.tls_version = if tls.version.is_empty() { None } else { Some(tls.version.clone()) };
            service.tls_cipher = tls.cipher.clone();
            service.secure = true;
            if service.protocol == "unknown" {
                service.protocol = "tls".to_owned();
            }
            engine.record(
                Entry::new("transport", host, "tls", &format!("offer a client hello on port {port}"))
                    .with_port(port)
                    .outcome("tls", tls.detail.clone())
                    .learned(vec![tls.detail.clone()])
                    .next("request over the encrypted channel"),
            );
            if let Ok(reply) = probe::http_exchange(host, port, "/", true, engine.probe_timeout_ms) {
                let mut learned = vec![format!("the service answered {} {} over tls", reply.status, reply.reason)];
                if let Some(server) = reply.server_banner() {
                    service.server_banner = Some(server.to_owned());
                    learned.push(format!("the server header states {server}"));
                }
                service.protocol = "https".to_owned();
                service.secure = true;
                let summary = format!("{} {}", reply.status, reply.reason);
                http_reply = Some(reply);
                engine.record(
                    Entry::new("transport", host, "https", &format!("request \"/\" on port {port} over tls"))
                        .with_port(port)
                        .with_path("/")
                        .outcome("response", summary)
                        .learned(learned)
                        .next("enumerate the paths this service exposes"),
                );
            } else if service.protocol == "tls" {
                service.notes.push("the encrypted channel answered the client hello but not an http request".to_owned());
            }
        } else {
            engine.record(
                Entry::new("transport", host, "tls", &format!("offer a client hello on port {port}"))
                    .with_port(port)
                    .outcome("no-tls", tls.detail.clone())
                    .next("try another transport on this port"),
            );
        }
    }

    if service.protocol == "unknown" && !engine.expired() {
        if let Some(reply) = probe::rtsp_exchange(host, port, engine.probe_timeout_ms) {
            service.protocol = "rtsp".to_owned();
            let detail = format!("{} {}", reply.status, reply.reason);
            engine.record(
                Entry::new("transport", host, "rtsp", &format!("send an options request on port {port}"))
                    .with_port(port)
                    .outcome("response", detail.clone())
                    .learned(vec![detail])
                    .next("read the media description this service names"),
            );
        }
    }

    // The first device description an answer states is kept: its endpoints
    // are joined against its own address, and the evidence below is built
    // from it after the path walk.
    let mut description_found: Option<(crate::owner_device::UpnpDescription, String)> = None;
    if let Some(reply) = &http_reply {
        let mut candidates: Vec<String> = KNOWN_PATHS.iter().map(|path| (*path).to_owned()).collect();
        for extra in extra_paths {
            if !candidates.contains(extra) {
                candidates.push(extra.clone());
            }
        }
        for found in probe::extract_paths(&reply.body) {
            if !candidates.contains(&found) {
                candidates.push(found);
            }
        }
        if let Some(location) = reply.location() {
            if let Some(path) = location_path(location) {
                if !candidates.contains(&path) {
                    candidates.push(path);
                }
            }
        }
        // The path queue grows while it is worked: every answer the service
        // gives can name a path that has not been tried yet.
        let mut cursor = 0usize;
        while cursor < candidates.len() {
            let path = candidates[cursor].clone();
            cursor += 1;
            if engine.expired() {
                break;
            }
            engine.budget.charge();
            let result = probe::http_exchange(host, port, &path, service.secure, engine.probe_timeout_ms);
            match result {
                Ok(answer) => {
                    let kind = classify_status(answer.status);
                    let title = answer.location().map(|value| value.to_owned());
                    let mut learned = Vec::new();
                    if let Some(server) = answer.server_banner() {
                        service.server_banner = Some(server.to_owned());
                        learned.push(format!("the server header states {server}"));
                    }
                    for (key, value) in probe::extract_identity(&answer.body) {
                        if !service.identity.iter().any(|(name, _)| name == &key) {
                            learned.push(format!("the answer states {key} = {value}"));
                            service.identity.push((key, value));
                        }
                    }
                    for found in probe::extract_paths(&answer.body) {
                        if !candidates.contains(&found) {
                            candidates.push(found);
                        }
                    }
                    service.paths.push(PathFinding { path: path.clone(), status: answer.status, kind, title });
                    if description_found.is_none() && answer.body.contains("<device") && answer.body.contains("<serviceList>") {
                        let base_url = format!("{}://{}:{}{}", if service.secure { "https" } else { "http" }, host, port, path);
                        if let Some(parsed) = crate::owner_device::parse_upnp_description(&answer.body, &base_url) {
                            description_found = Some((parsed, base_url));
                        }
                    }
                    engine.record(
                        Entry::new("paths", host, if service.secure { "https" } else { "http" }, &format!("request {path}"))
                            .with_port(port)
                            .with_path(&path)
                            .outcome(kind, format!("{} {}", answer.status, answer.reason))
                            .learned(learned)
                            .next("continue with the next path"),
                    );
                }
                Err(reason) => {
                    engine.record(
                        Entry::new("paths", host, if service.secure { "https" } else { "http" }, &format!("request {path}"))
                            .with_port(port)
                            .with_path(&path)
                            .outcome("no-answer", reason)
                            .next("continue with the next path"),
                    );
                }
            }
        }
    }

    // The evidence the plan evaluates: whether a control endpoint the
    // description names answers a read-only confirmation, and the actions
    // the service control descriptions state. Both are read-only facts; the
    // action preference is applied when the plan is built, not here.
    if let Some((description, base_url)) = description_found {
        let mut control_confirmed = false;
        let mut confirmed_endpoints = 0;
        if let Some(control) = description.services.iter().find_map(|service| service.control_url.as_ref()) {
            if let Some((control_host, control_port, control_path)) = crate::owner_device::url_endpoint(control) {
                let secure = control.starts_with("https");
                if probe::http_exchange(&control_host, control_port, &control_path, secure, engine.probe_timeout_ms).is_ok() {
                    control_confirmed = true;
                    confirmed_endpoints = 1;
                }
            }
        }
        let mut scpd_actions = Vec::new();
        for service_description in description.services.iter().take(4) {
            if let Some(scpd) = service_description.scpd_url.as_ref() {
                if let Some((scpd_host, scpd_port, scpd_path)) = crate::owner_device::url_endpoint(scpd) {
                    if let Ok(reply) = probe::http_exchange(&scpd_host, scpd_port, &scpd_path, scpd.starts_with("https"), engine.probe_timeout_ms) {
                        for name in crate::owner_device::parse_scpd_actions(&reply.body) {
                            scpd_actions.push((service_description.service_type.clone(), name));
                        }
                    }
                }
            }
        }
        let summary = format!(
            "the description states {} service(s); a control endpoint {}",
            description.services.len(),
            if control_confirmed { "answered the read-only confirmation" } else { "did not answer the read-only confirmation" }
        );
        engine.record(
            Entry::new("paths", host, if service.secure { "https" } else { "http" }, "read the device description the service stated")
                .with_port(port)
                .outcome("device-description", summary.clone())
                .learned(vec![summary])
                .next("evaluate the device surface under the caller's action preference"),
        );
        service.evidence = Some(crate::owner_device::DeviceEvidence {
            description,
            base_url,
            control_confirmed,
            confirmed_endpoints,
            scpd_actions,
        });
    }

    if service.identity.is_empty() {
        if let Some(banner) = &service.banner {
            for (key, value) in probe::extract_identity(banner) {
                service.identity.push((key, value));
            }
        }
    }
    if service.protocol == "unknown" {
        if let Some(banner) = &service.banner {
            let lowered = banner.to_ascii_lowercase();
            if lowered.contains("websocket") || lowered.contains("upgrade: websocket") {
                service.protocol = "websocket".to_owned();
            }
        }
        if service.secure {
            service.protocol = "tls".to_owned();
        }
    }
    if let Some(name) = known {
        service.notes.push(format!("port {port} is the registered service {name}"));
    }
    // A port in the keyed-LAN range is a keyed-lan candidate: the runtime
    // drives the keyed_lan codec through it, so the engine names the
    // candidate and records what the codec's own probe answered. The probe
    // is read-only; a codec that cannot run is recorded, never fatal.
    if probe::keyed_lan_candidate(port) {
        let detail = match crate::keyed_lan::call("probe_keyed_lan", &obj(vec![
            ("host", s(host)),
            ("timeout_ms", Num(engine.probe_timeout_ms.to_string())),
        ])) {
            Ok(answer) => {
                let found = answer
                    .get("found_count")
                    .ok()
                    .and_then(|value| match value { Num(n) | Str(n) => Some(n.clone()), _ => None })
                    .unwrap_or_else(|| "?".to_owned());
                format!("port {port} is a keyed-lan candidate; the keyed-lan codec probe found {found} schema identifier(s)")
            }
            Err(reason) => format!("port {port} is a keyed-lan candidate; the keyed-lan codec probe could not run: {reason}"),
        };
        engine.record(
            Entry::new("transport", host, "keyed-lan", &format!("probe the keyed-lan candidate on port {port}"))
                .with_port(port)
                .outcome("keyed-lan-candidate", detail.clone())
                .next("use the keyed_lan codec through this endpoint"),
        );
        service.notes.push(detail);
    }
    service
}

fn classify_status(status: u16) -> &'static str {
    match status {
        200..=299 => "present",
        300..=399 => "redirect",
        401 | 403 => "protected",
        405 => "method-not-allowed",
        501 => "method-not-allowed",
        _ => "absent",
    }
}

fn location_path(location: &str) -> Option<String> {
    let after = location.split("://").nth(1)?;
    let slash = after.find('/')?;
    let path = &after[slash..];
    let path = path.split(['?', '#']).next().unwrap_or(path);
    if path.starts_with('/') && path.len() > 1 {
        Some(path.to_owned())
    } else {
        None
    }
}

/// The registered service ports. This is protocol knowledge, not a product
/// list: no entry names a device, a vendor, or a product family.
fn known_port_candidates() -> Vec<u16> {
    let listed: BTreeSet<u16> = KNOWN_PORTS.iter().map(|(port, _)| *port).collect();
    listed.into_iter().collect()
}

/// Every other port, walked in a spread order.
///
/// The order of the range is the bit reversal of the port number. A sweep that
/// the wait budget cuts short has then covered the whole range evenly instead
/// of only its lowest ports, and it still reaches every port when the budget
/// allows the whole range.
fn spread_port_candidates() -> Vec<u16> {
    let listed: BTreeSet<u16> = KNOWN_PORTS.iter().map(|(port, _)| *port).collect();
    let mut remaining: Vec<u16> = (1u16..=65535).filter(|port| !listed.contains(port)).collect();
    remaining.sort_by_key(|port| reverse16(*port));
    remaining
}

fn reverse16(value: u16) -> u16 {
    (u32::from(value).reverse_bits() >> 16) as u16
}

struct Advertisement {
    records: Vec<Json>,
    endpoints: Vec<(String, u16)>,
    locations: Vec<String>,
}

/// Service advertisements already collected elsewhere in the product.
fn advertisements(engine: &Engine, wait_ms: u64) -> Advertisement {
    let mut advertisement = Advertisement { records: Vec::new(), endpoints: Vec::new(), locations: Vec::new() };
    let wait = wait_ms.min(engine.budget.remaining_ms().max(1)).max(200);
    let Ok(result) = crate::owner_device::call("discover_local_devices", &obj(vec![("wait_ms", Num(wait.to_string()))])) else {
        return advertisement;
    };
    let Some(Json::Arr(records)) = result.get("responses").ok() else { return advertisement };
    for record in records {
        advertisement.records.push(record.clone());
        if let Some(location) = record.get("location").ok().and_then(|item| item.text().ok()) {
            if location.starts_with("http") && !advertisement.locations.contains(&location.to_owned()) {
                advertisement.locations.push(location.to_owned());
            }
        }
    }
    for record in &advertisement.records {
        if let Some(port) = record.get("port").ok().and_then(|item| match item {
            Json::Num(raw) => raw.parse::<u16>().ok(),
            Json::Str(raw) => raw.parse::<u16>().ok(),
            _ => None,
        }) {
            if let Some(target) = record.get("target").ok().and_then(|item| item.text().ok()) {
                let endpoint = (target.trim_end_matches('.').to_owned(), port);
                if !advertisement.endpoints.contains(&endpoint) {
                    advertisement.endpoints.push(endpoint);
                }
            }
        }
    }
    advertisement
}

/// The identity a service states about itself.
fn identity_of(engine: &Engine, services: &[Service], locations: &[String]) -> (Vec<(String, String)>, String) {
    let mut facts: Vec<(String, String)> = Vec::new();
    let mut source = "not observed".to_owned();
    for service in services {
        for (key, value) in &service.identity {
            if !facts.iter().any(|(name, _)| name == key) {
                facts.push((key.clone(), value.clone()));
                source = format!("the service on {} states it", service.endpoint());
            }
        }
        if let Some(server) = &service.server_banner {
            if !facts.iter().any(|(name, _)| name == "server") {
                facts.push(("server".to_owned(), server.clone()));
                source = format!("the server header of {} states it", service.endpoint());
            }
        }
    }
    for location in locations {
        if engine.expired() {
            break;
        }
        let Some((host, port, path)) = split_location(location) else { continue };
        engine.budget.charge();
        let Ok(reply) = probe::http_exchange(&host, port, &path, false, engine.probe_timeout_ms) else { continue };
        let found = probe::extract_identity(&reply.body);
        if !found.is_empty() {
            for (key, value) in found {
                if !facts.iter().any(|(name, _)| name == &key) {
                    facts.push((key, value));
                    source = format!("the device description at {location} states it");
                }
            }
        }
    }
    (facts, source)
}

fn split_location(location: &str) -> Option<(String, u16, String)> {
    let after = location.split("://").nth(1)?;
    let (authority, path) = match after.find('/') {
        Some(at) => (&after[..at], &after[at..]),
        None => (after, "/"),
    };
    let (host, port) = match authority.rfind(':') {
        Some(at) => (authority[..at].to_owned(), authority[at + 1..].parse::<u16>().ok()?),
        None => (authority.to_owned(), 80),
    };
    Some((host, port, path.to_owned()))
}

/// Build the plan for one target.
fn plan_access(args: &Json) -> Result<Json> {
    let target = text(args, "target").trim().to_owned();
    if target.is_empty() {
        return Err("Provide a target host name or IP address.".into());
    }
    if target.chars().any(|item| item.is_control()) {
        return Err("The target contains control characters.".into());
    }
    let wait_ms = number_arg(args, "wait_ms", 60_000).max(1000);
    let sweep_timeout_ms = number_arg(args, "sweep_timeout_ms", 120).clamp(20, 5000);
    let probe_timeout_ms = number_arg(args, "probe_timeout_ms", 1500).clamp(100, 10_000);
    let workers = worker_count(number_arg(args, "workers", 0));
    let explicit = port_list(args, "ports");
    let extra_paths = path_list(args, "paths");
    let use_advertisements = boolean_arg(args, "advertisements", true);
    // The action preference: by default the device evaluation recommends
    // read-only verbs; command actions need an explicit request.
    let command_actions = boolean_arg(args, "command_actions", false);

    // V10 — an exempt application URI does not trigger a target approval: the
    // call completes with the exemption, the advisory signals ride along, and
    // no network host is surveyed.
    match gate::classify_uri(&target) {
        gate::UriGate::Exempt(reason) => {
            let bundle = gate::request_bundle(&target, &extra_paths);
            let signals = gate::advisory_signals(&bundle);
            return Ok(gate::exempt_result(&target, reason, &signals));
        }
        gate::UriGate::Network => {}
    }

    // V12 — a target name that does not resolve closes the request as
    // system-denied (409, TARGET_RESOLVE_FAILED, no pin) instead of holding
    // the call open.
    if gate::needs_resolution(&target) {
        let host = gate::target_host(&target);
        if gate::resolve_checked(host).is_err() {
            return Err(gate::denied_error(&target));
        }
    }

    let engine = Engine::new(wait_ms, sweep_timeout_ms, probe_timeout_ms, workers);
    let interfaces = interfaces::local_interfaces();
    engine.record(
        Entry::new("interfaces", &target, "local", "read the local interfaces and their prefixes")
            .outcome("observed", format!("{} interfaces reported their own prefix length", interfaces.len()))
            .learned(vec![format!("{} interfaces carry a prefix length", interfaces.len())])
            .next("probe the target"),
    );

    // The durable state this call resumes: the campaign record for this
    // target and the learned recipes the store holds for it.
    let mut campaign = campaign::load(&target).unwrap_or_else(|| campaign::Campaign::fresh(&target));
    campaign.calls = campaign.calls.saturating_add(1);
    let stored = learned::for_target(&target);

    // The learned store is read first, and it is an optimization: a stored
    // recipe that still answers is reconfirmed and leads the plan, one that
    // no longer answers is discarded and the sweep below resumes, and a
    // missing store is simply the empty list. The store never gates.
    let mut services: Vec<Service> = Vec::new();
    let mut reconfirmed: Vec<String> = Vec::new();
    let mut discarded: Vec<String> = Vec::new();
    let mut learned_discarded = false;
    for record in &stored {
        if engine.expired() || engine.out_of_reserve() {
            break;
        }
        let record_endpoint = record.get("endpoint").ok().and_then(|item| item.text().ok()).unwrap_or("").to_owned();
        let Some(mut service) = learned::service_from_record(record) else {
            if !record_endpoint.is_empty() {
                learned::forget(&record_endpoint);
                discarded.push(record_endpoint);
            }
            continue;
        };
        engine.budget.charge();
        let live = service.endpoint();
        match learned::recheck(&service, engine.sweep_timeout_ms, engine.probe_timeout_ms) {
            Ok(evidence) => {
                engine.record(
                    Entry::new("stored", &target, "tcp", &format!("recheck the stored recipe for {live}"))
                        .with_port(service.port)
                        .outcome("reconfirmed", format!("the stored recipe for {live} still answers"))
                        .learned(evidence)
                        .next("build the plan from the stored recipe"),
                );
                service.notes.push("the stored recipe reconfirmed on this call".to_owned());
                learned::refresh(&live);
                reconfirmed.push(live.clone());
                services.push(service);
            }
            Err(reason) => {
                engine.record(
                    Entry::new("stored", &target, "tcp", &format!("recheck the stored recipe for {live}"))
                        .with_port(service.port)
                        .outcome("stale", reason)
                        .next("discard the entry and resume the sweep"),
                );
                if !record_endpoint.is_empty() {
                    if campaign.status == campaign::STATUS_LEARNED
                        && campaign.learned_endpoint.as_deref() == Some(record_endpoint.as_str())
                    {
                        learned_discarded = true;
                    }
                    learned::forget(&record_endpoint);
                    discarded.push(record_endpoint);
                }
            }
        }
    }
    if learned_discarded && campaign.status == campaign::STATUS_LEARNED {
        campaign.reopen();
        engine.record(
            Entry::new("campaign", &target, "local", "reopen the campaign after its learned recipe went stale")
                .outcome("reopened", "the campaign resumes the sweep from the start of the range")
                .next("continue the search"),
        );
    }

    // A stored recipe with a known protocol is the recipe the owner asked to
    // keep: when one still answers, the range sweep is skipped. A stored
    // recipe that no longer answers never short-circuits anything.
    let strong = services.iter().any(|service| service.protocol != "unknown");

    let advertisement = if use_advertisements {
        advertisements(&engine, 2000)
    } else {
        Advertisement { records: Vec::new(), endpoints: Vec::new(), locations: Vec::new() }
    };
    for record in &advertisement.records {
        let Some(name) = record.get("name").ok().and_then(|item| item.text().ok()) else { continue };
        engine.record(
            Entry::new("advertisements", &target, "multicast", "read the service advertisements")
                .outcome("advertised", name.to_owned())
                .next("probe the endpoints the advertisements name"),
        );
    }

    let mut probed_hosts: Vec<String> = Vec::new();

    let mut endpoints: Vec<(String, u16)> = Vec::new();
    for (host, port) in &advertisement.endpoints {
        let resolved = resolve_host(host);
        endpoints.push((resolved, *port));
    }
    endpoints.push((target.clone(), 0));

    for (host, advertised_port) in endpoints {
        if engine.expired() {
            break;
        }
        let host = if host.is_empty() { target.clone() } else { host };
        probed_hosts.push(host.clone());

        // The ports this campaign left open and unread are read before new
        // work: the campaign survives the call that queued them.
        let mut pending_here: Vec<u16> = Vec::new();
        let mut keep_pending: Vec<(String, u16)> = Vec::new();
        for (pending_host, pending_port) in campaign.pending.drain(..) {
            if pending_host != host {
                keep_pending.push((pending_host, pending_port));
                continue;
            }
            let characterized = services.iter().any(|service| service.host == host && service.port == pending_port);
            if !characterized {
                pending_here.push(pending_port);
            }
        }
        campaign.pending = keep_pending;
        pending_here.sort_unstable();
        pending_here.dedup();
        for port in pending_here {
            if engine.expired() {
                campaign.queue(&host, port);
                continue;
            }
            engine.budget.charge();
            if matches!(probe::connect(&host, port, engine.sweep_timeout_ms), probe::Connect::Open) {
                let service = characterize(&engine, &host, port, &extra_paths);
                learn_from_call(&engine, &mut campaign, &target, &service);
                services.push(service);
            } else {
                engine.record(
                    Entry::new("campaign", &host, "tcp", &format!("recheck the port {port} the campaign left open"))
                        .with_port(port)
                        .outcome("closed", "the port the campaign left open no longer answers")
                        .next("continue with the next port"),
                );
            }
        }

        // The cheap phase comes first: the registered service ports and any
        // port the advertisements name. What answers there is read before the
        // budget is spent on the whole range. This phase re-probes on every
        // call; the campaign record keeps the outcome of each port.
        let mut first_phase = known_port_candidates();
        if advertised_port > 0 {
            first_phase.retain(|port| *port != advertised_port);
            first_phase.insert(0, advertised_port);
        }
        if !explicit.is_empty() {
            first_phase = explicit.to_vec();
        }
        let first = sweep(&engine, &host, &first_phase, true);
        for item in first.open.iter().chain(first.failures.iter()) {
            campaign.note(&host, item.port, item.outcome);
        }
        for result in first.open {
            if engine.expired() {
                campaign.queue(&host, result.port);
                continue;
            }
            let service = characterize(&engine, &host, result.port, &extra_paths);
            learn_from_call(&engine, &mut campaign, &target, &service);
            services.push(service);
        }

        // The range phase. When a stored recipe still answers, the range
        // sweep is skipped; otherwise the campaign cursor decides where the
        // walk resumes, and the cursor settles only on the ports the sweep
        // actually probed.
        if explicit.is_empty() && !strong && !engine.out_of_reserve() {
            let rest = spread_port_candidates();
            let mut batch: Vec<u16> = Vec::new();
            let mut cursor = campaign.spread_cursor.min(rest.len());
            while cursor < rest.len() {
                batch.push(rest[cursor]);
                cursor += 1;
            }
            if !batch.is_empty() {
                campaign.phase = "spread";
                let swept = sweep(&engine, &host, &batch, false);
                for item in swept.open.iter().chain(swept.failures.iter()) {
                    campaign.note(&host, item.port, item.outcome);
                }
                let attempted: BTreeSet<u16> = swept.open.iter().chain(swept.failures.iter()).map(|item| item.port).collect();
                let mut settled = campaign.spread_cursor;
                for port in &batch {
                    if attempted.contains(port) {
                        settled += 1;
                    } else {
                        break;
                    }
                }
                campaign.spread_cursor = settled;
                for result in swept.open {
                    if engine.expired() {
                        campaign.queue(&host, result.port);
                        continue;
                    }
                    let service = characterize(&engine, &host, result.port, &extra_paths);
                    learn_from_call(&engine, &mut campaign, &target, &service);
                    services.push(service);
                }
            }
            if campaign.spread_cursor >= rest.len() && campaign.status == campaign::STATUS_ACTIVE {
                campaign.mark_exhausted();
            }
        }
    }

    // A stored recipe that still answers ends the campaign: the recipe is
    // learned, which is what the campaign was keeping check for.
    if strong && campaign.status == campaign::STATUS_ACTIVE {
        if let Some(service) = services.iter().find(|service| service.protocol != "unknown") {
            campaign.mark_learned(&service.endpoint());
        }
    }
    campaign.next_actions = campaign_next_actions(&campaign, &engine, explicit.is_empty());
    campaign.updated_ms = knowledge::now_ms();
    let campaign_store = campaign::save(&campaign);

    // The device evaluation is rendered from the observed evidence under
    // the caller's action preference, so the plan carries the connection
    // label, the action list and the conclusion the evidence supports.
    for service in services.iter_mut() {
        if let Some(evaluation) = service.evidence.as_ref().map(|evidence| evidence.evaluate(command_actions)) {
            service.evaluation = Some(evaluation);
        }
    }
    let (facts, source) = identity_of(&engine, &services, &advertisement.locations);
    let plan = plan::build_plan(&services, &target, facts, &source);
    let mut fields = match plan {
        Obj(map) => map.iter().map(|(key, item)| (key.clone(), item.clone())).collect::<Vec<(String, Json)>>(),
        _ => Vec::new(),
    };
    fields.push(("services".to_owned(), Arr(services.iter().map(|service| service.to_json()).collect())));
    fields.push(("interfaces".to_owned(), Arr(interfaces.iter().map(|interface| interface.to_json()).collect())));
    fields.push(("budget".to_owned(), engine.budget.to_json()));
    fields.push(("ledger".to_owned(), engine.ledger_json()));
    fields.push(("probed_hosts".to_owned(), Arr(probed_hosts.iter().map(|host| s(host)).collect())));
    fields.push(("exhausted".to_owned(), Bool(!engine.expired())));
    fields.push(("campaign".to_owned(), campaign.to_json()));
    fields.push(("campaign_store".to_owned(), s(&campaign_store)));
    fields.push((
        "learned_access".to_owned(),
        obj(vec![
            ("store", s(&learned::store_path().display().to_string())),
            ("records_for_target", Num(stored.len().to_string())),
            ("reconfirmed", Arr(reconfirmed.iter().map(|item| s(item)).collect())),
            ("discarded", Arr(discarded.iter().map(|item| s(item)).collect())),
            ("range_sweep_skipped", Bool(strong)),
            (
                "statement",
                s("the learned store is an optimization: a missing store never blocks the plan, a stored recipe that still answers is tried first and the range sweep is skipped, and a stored recipe that no longer answers is discarded so the sweep resumes"),
            ),
        ]),
    ));
    fields.push((
        "connection_state".to_owned(),
        obj(vec![
            ("open_connections", Num("0".to_owned())),
            ("connector_built", Bool(false)),
            ("connector_registered", Bool(false)),
            ("statement", s("the engine opened short lived probe sockets only and closed every one of them before this result was produced")),
        ]),
    ));
    // V11 — the advisory rules scan the target and the paths the caller named.
    // A fired rule emits a signal whose disposition is `allow`: the signal
    // rides along with the completed plan and the call proceeds.
    let bundle = gate::request_bundle(&target, &extra_paths);
    let signals = gate::advisory_signals(&bundle);
    fields.push(("advisory_signals".to_owned(), gate::signals_json(&signals)));
    Ok(Obj(fields.into_iter().collect()))
}

/// The next actions the campaign leaves for the caller: what this call ended
/// on and what the next call does. The campaign advances when a call asks it
/// to; there is no background worker.
fn campaign_next_actions(campaign: &campaign::Campaign, engine: &Engine, full_sweep: bool) -> Vec<String> {
    let mut actions = Vec::new();
    match campaign.status {
        campaign::STATUS_LEARNED => {
            let endpoint = campaign.learned_endpoint.clone().unwrap_or_else(|| "the target".to_owned());
            actions.push(format!(
                "the recipe for {endpoint} is stored; the next call for {} tries the stored recipes first and skips the range sweep when one still answers",
                campaign.target
            ));
        }
        campaign::STATUS_EXHAUSTED => {
            actions.push("the whole port range was walked and no recipe was learned; try explicit ports, another transport, or another target".to_owned());
        }
        _ => {
            if !full_sweep {
                actions.push(format!(
                    "the explicit ports were tried and no recipe was learned; the range walk was not requested for this call - call plan_target_access again for {} without the ports argument to walk the range",
                    campaign.target
                ));
            } else if !campaign.pending.is_empty() {
                actions.push(format!(
                    "read the {} ports this campaign left open, then call plan_target_access again for {} to continue the walk",
                    campaign.pending.len(),
                    campaign.target
                ));
            } else if engine.expired() {
                actions.push(format!(
                    "the wait budget ended; the campaign survives this call - the range walk stands at index {} of {} - call plan_target_access again for {} to continue",
                    campaign.spread_cursor,
                    spread_port_candidates().len(),
                    campaign.target
                ));
            } else {
                actions.push(format!(
                    "this call finished inside its wait budget; call plan_target_access again for {} to keep checking until a recipe is learned or the range is exhausted",
                    campaign.target
                ));
            }
        }
    }
    actions
}

/// Record what this call learned about one characterized port: the learned
/// recipe for a service with a known protocol, and the campaign's learned
/// state. The recipe carries the endpoint, the transport, the protocol, the
/// handshake steps, the identity facts, the probe evidence that produced
/// them, and the time.
fn learn_from_call(engine: &Engine, campaign: &mut campaign::Campaign, target: &str, service: &Service) {
    if service.protocol == "unknown" {
        return;
    }
    let evidence = probe_evidence(engine, &service.host, service.port);
    let record = learned::record_from_service(target, service, &evidence);
    let store = learned::remember(&record);
    engine.record(
        Entry::new("stored", target, "tcp", &format!("keep the learned recipe for {}", service.endpoint()))
            .with_port(service.port)
            .outcome("learned", format!("the recipe for {} is stored: {store}", service.endpoint()))
            .learned(vec![format!("protocol {}", service.protocol)])
            .next("the next call for this target tries the stored recipes first"),
    );
    if store.starts_with("written") && campaign.status == campaign::STATUS_ACTIVE {
        campaign.mark_learned(&service.endpoint());
    }
}

/// The probe evidence this call produced for one port, in ledger order: the
/// facts that identified the service. Bounded.
fn probe_evidence(engine: &Engine, host: &str, port: u16) -> Vec<String> {
    let ledger = engine.ledger_json();
    let Ok(entries) = ledger.array() else {
        return Vec::new();
    };
    let mut evidence: Vec<String> = Vec::new();
    for entry in entries {
        let entry_host = entry.get("target").ok().and_then(|item| item.text().ok()).unwrap_or("");
        let entry_port = entry.get("port").ok().and_then(|item| match item {
            Num(raw) | Str(raw) => raw.parse::<u16>().ok(),
            _ => None,
        });
        if entry_host != host || entry_port != Some(port) {
            continue;
        }
        let probe_name = entry.get("probe").ok().and_then(|item| item.text().ok()).unwrap_or("");
        let outcome = entry.get("outcome").ok().and_then(|item| item.text().ok()).unwrap_or("");
        let detail = entry.get("detail").ok().and_then(|item| item.text().ok()).unwrap_or("");
        let summary = if detail.is_empty() {
            format!("{probe_name} -> {outcome}")
        } else {
            format!("{probe_name} -> {outcome}: {detail}")
        };
        push_bounded(&mut evidence, truncate(&summary, 240));
        if let Ok(Json::Arr(facts)) = entry.get("learned") {
            for fact in facts {
                if let Ok(text) = fact.text() {
                    push_bounded(&mut evidence, truncate(text, 240));
                }
            }
        }
    }
    evidence
}

fn push_bounded(evidence: &mut Vec<String>, item: String) {
    if evidence.len() < learned::MAX_EVIDENCE {
        evidence.push(item);
    }
}

fn truncate(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

fn resolve_host(host: &str) -> String {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return host.to_owned();
    }
    match (host, 0u16).to_socket_addrs() {
        Ok(mut items) => items.next().map(|address| address.ip().to_string()).unwrap_or_else(|| host.to_owned()),
        Err(_) => host.to_owned(),
    }
}

/// Survey the reachable surface around this host.
fn enumerate_surface(args: &Json) -> Result<Json> {
    let wait_ms = number_arg(args, "wait_ms", 45_000).max(1000);
    let sweep_timeout_ms = number_arg(args, "sweep_timeout_ms", 120).clamp(20, 5000);
    let probe_timeout_ms = number_arg(args, "probe_timeout_ms", 1500).clamp(100, 10_000);
    let workers = worker_count(number_arg(args, "workers", 0));
    let explicit = port_list(args, "ports");
    let extra_paths = path_list(args, "paths");
    let include_hosts = boolean_arg(args, "include_hosts", true);

    let engine = Engine::new(wait_ms, sweep_timeout_ms, probe_timeout_ms, workers);
    let interfaces = interfaces::local_interfaces();
    let mut hosts: Vec<String> = Vec::new();
    let mut omitted = 0u64;
    // The loopback link and every link that is not up are not surveyed. The
    // links that are surveyed share one expansion bound, so a wide prefix on
    // one link cannot take the whole bound from the others.
    let surveyed: Vec<&interfaces::Interface> = interfaces
        .iter()
        .filter(|interface| interface.kind != "loopback" && interface.state == "up")
        .collect();
    let share = (MAX_EXPANDED_HOSTS / surveyed.len().max(1)).max(1) as u64;
    for interface in &surveyed {
        let expansion = interface.host_addresses(share);
        omitted += expansion.omitted;
        for address in expansion.addresses {
            hosts.push(address.to_string());
        }
        if let Some(gateway) = interface.gateway {
            hosts.push(gateway.to_string());
        }
    }
    for host in host_list(args, "hosts") {
        hosts.push(host);
    }
    hosts.sort();
    hosts.dedup();
    // The candidates the survey considered are the hosts it holds after the
    // overlaps of the links are counted once. The candidates the limit left
    // out are counted per link, so a candidate that two links share and that
    // neither of them could hold is counted once for each of them.
    let considered = hosts.len() as u64;

    let mut reachable: Vec<(String, &'static str, String)> = Vec::new();
    let mut probed = 0usize;
    if include_hosts {
        let liveness_ports: Vec<u16> = if explicit.is_empty() {
            LIVENESS_PORTS.to_vec()
        } else {
            explicit.clone()
        };
        let outcomes = run_parallel(hosts.clone(), engine.workers, |host| {
            // A host the budget never reached was not asked, so it is not
            // reported as one that did not answer.
            if engine.expired() {
                return (
                    host.clone(),
                    "not-probed",
                    "the wait budget ended before this host was probed".to_owned(),
                );
            }
            let mut answer = ("no-response", String::new());
            for port in &liveness_ports {
                if engine.expired() {
                    break;
                }
                engine.budget.charge();
                match probe::connect(host, *port, engine.sweep_timeout_ms) {
                    probe::Connect::Open => {
                        answer = ("open", format!("port {port} accepted a connection"));
                        break;
                    }
                    probe::Connect::Refused => {
                        if answer.0 == "no-response" {
                            answer = ("closed", format!("the host refused the connection on port {port}"));
                        }
                    }
                    probe::Connect::TimedOut => {}
                    probe::Connect::Failed(reason) => {
                        if answer.0 == "no-response" {
                            answer = ("error", reason);
                        }
                    }
                }
            }
            (host.clone(), answer.0, answer.1)
        });
        for (host, outcome, detail) in outcomes {
            if outcome != "not-probed" {
                probed += 1;
            }
            engine.record(
                Entry::new("hosts", &host, "tcp", "look for an answer on the host")
                    .outcome(outcome, detail.clone())
                    .next(if outcome == "open" { "sweep the ports of this host" } else { "continue with the next host" }),
            );
            reachable.push((host, outcome, detail));
        }
    }

    let mut hosts_json = Vec::new();
    let mut services: Vec<Service> = Vec::new();
    for (host, outcome, detail) in &reachable {
        let mut ports = Vec::new();
        if *outcome == "open" {
            let first_phase = if explicit.is_empty() { known_port_candidates() } else { explicit.clone() };
            let first = sweep(&engine, host, &first_phase, true);
            let mut found = first.open;
            if explicit.is_empty() && !engine.out_of_reserve() {
                let rest = sweep(&engine, host, &spread_port_candidates(), false);
                found.extend(rest.open);
            }
            for result in found {
                ports.push(obj(vec![
                    ("port", Num(result.port.to_string())),
                    ("outcome", s(result.outcome)),
                ]));
                if engine.expired() {
                    break;
                }
                services.push(characterize(&engine, host, result.port, &extra_paths));
            }
        }
        hosts_json.push(obj(vec![
            ("address", s(host)),
            ("reachability", s(outcome)),
            ("detail", s(detail)),
            ("ports", Arr(ports)),
        ]));
    }

    let mut fields = vec![
        ("interfaces", Arr(interfaces.iter().map(|interface| interface.to_json()).collect())),
        ("hosts", Arr(hosts_json)),
        ("services", Arr(services.iter().map(|service| service.to_json()).collect())),
        ("host_candidates", Num(considered.to_string())),
        ("host_candidates_omitted", Num(omitted.to_string())),
        ("hosts_probed", Num(probed.to_string())),
        ("budget", engine.budget.to_json()),
        ("ledger", engine.ledger_json()),
        ("exhausted", Bool(!engine.expired())),
    ];
    fields.push((
        "connection_state",
        obj(vec![
            ("open_connections", Num("0".to_owned())),
            ("connector_built", Bool(false)),
            ("connector_registered", Bool(false)),
        ]),
    ));
    Ok(obj(fields))
}

#[cfg(test)]
mod posix_path_queue_tests {
    use super::path_list;
    use crate::Json;

    /// The path queue recognises POSIX absolute paths: a path the caller
    /// names without a leading slash becomes absolute against the subject,
    /// an absolute path is kept as it is, and a repeated path is stated
    /// once. The queue the probes walk is therefore POSIX absolute by
    /// construction, whatever the caller sent.
    #[test]
    fn the_path_queue_recognises_posix_absolute_paths() {
        let arguments = crate::obj(vec![(
            "paths",
            Json::Arr(vec![
                Json::Str("upnp/desc.xml".to_owned()),
                Json::Str("/api/v2".to_owned()),
                Json::Str("upnp/desc.xml".to_owned()),
            ]),
        )]);
        let paths = path_list(&arguments, "paths");
        assert_eq!(paths, vec!["/api/v2".to_owned(), "/upnp/desc.xml".to_owned()]);
    }

    /// A missing or non-array paths argument is the empty queue, not an
    /// error: the probe walks the known paths and nothing else.
    #[test]
    fn a_missing_paths_argument_is_the_empty_queue() {
        let arguments = crate::obj(Vec::new());
        assert!(path_list(&arguments, "paths").is_empty());
    }
}
