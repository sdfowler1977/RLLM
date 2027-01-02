//! A bounded port probe for one device address.
//!
//! The existing access surface has a port sweep inside the target
//! enumeration and it records TLS version and cipher. Two things a device map
//! needs are not there: one call that takes a caller-named host and port list
//! and returns the state and the banner of every port, and the certificate
//! facts of a TLS service, including the SHA-256 digest of the DER it
//! presents — the value a caller confirms out of band.
//!
//! Nothing here discovers, sweeps a range, or sends a control command. The
//! caller names the host and the ports; the probe opens one short lived
//! socket per check, reads what the service says first, and closes it. The
//! socket primitives are the ones the access engine already owns: the connect
//! state, the banner read, the TLS client hello answer, and the capture-only
//! handshake in the product's TLS client that records a certificate and
//! decides nothing.
//!
//! Every probe is bounded: a port count ceiling, a connect timeout, a banner
//! timeout and a handshake deadline, all named in the report so a caller can
//! see the bound that applied.

use crate::access_engine::probe;
use crate::device_map::{CertificateFacts, DeviceMap, PortEntry, ProbeRunEntry, TlsFacts};
use crate::study::provenance::utc_timestamp;
use crate::{obj, s, Json};
use crate::Json::*;
use std::time::{Duration, Instant};

/// The tools this lane publishes.
pub const TOOLS: &[&str] = &["probe_device_ports"];

/// The ports probed when the caller names none: the generic service ports a
/// device map starts from. A caller that knows its device names its own.
pub const DEFAULT_PORTS: &[u16] = &[80, 443, 1883, 8080, 8443, 8883];

/// The most ports one call probes.
pub const MAX_PROBE_PORTS: usize = 16;

/// The longest connect timeout a caller may ask for.
pub const MAX_TIMEOUT_MS: u64 = 5_000;

/// The longest banner text kept per port.
const MAX_BANNER_CHARS: usize = 512;

/// The bounds one probe runs under.
#[derive(Clone, Debug)]
pub struct ProbeOptions {
    /// How long a connection attempt waits before it is no-response.
    pub timeout_ms: u64,
    /// How long a banner read waits before it gives up.
    pub banner_timeout_ms: u64,
    /// How long the capture-only TLS handshake may take.
    pub handshake_timeout_ms: u64,
    /// Whether to capture the certificate a TLS service presents.
    pub capture_certificate: bool,
    /// The port count ceiling.
    pub max_ports: usize,
}

impl Default for ProbeOptions {
    fn default() -> ProbeOptions {
        ProbeOptions {
            timeout_ms: 400,
            banner_timeout_ms: 250,
            handshake_timeout_ms: 2_000,
            capture_certificate: true,
            max_ports: MAX_PROBE_PORTS,
        }
    }
}

impl ProbeOptions {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("timeout_ms", Num(self.timeout_ms.to_string())),
            ("banner_timeout_ms", Num(self.banner_timeout_ms.to_string())),
            ("handshake_timeout_ms", Num(self.handshake_timeout_ms.to_string())),
            ("capture_certificate", Bool(self.capture_certificate)),
            ("max_ports", Num(self.max_ports.to_string())),
        ])
    }
}

/// What one port showed.
#[derive(Clone, Debug)]
pub struct PortObservation {
    pub port: u16,
    pub transport: String,
    /// open | closed | no-response | error
    pub state: String,
    /// Why the port is not open, or what the probe saw when it is.
    pub detail: String,
    pub banner: String,
    pub tls: Option<TlsFacts>,
    /// The protocol name the banner and the TLS facts literally show. Empty
    /// when they show none: a guess is not recorded as an observation.
    pub protocol_hint: String,
}

impl PortObservation {
    pub fn to_json(&self) -> Json {
        let mut fields = vec![
            ("port", Num(self.port.to_string())),
            ("transport", s(&self.transport)),
            ("state", s(&self.state)),
            ("detail", s(&self.detail)),
            ("banner", s(&self.banner)),
            ("protocol_hint", s(&self.protocol_hint)),
        ];
        if let Some(tls) = &self.tls {
            fields.push((
                "tls",
                obj(vec![
                    ("present", Bool(tls.present)),
                    ("version", s(&tls.version)),
                    ("cipher", s(&tls.cipher)),
                    ("hello_detail", s(&tls.hello_detail)),
                    ("handshake_complete", Bool(tls.handshake_complete)),
                    ("handshake_detail", s(&tls.handshake_detail)),
                    (
                        "certificate",
                        match &tls.certificate {
                            Some(certificate) => obj(vec![
                                ("sha256", s(&certificate.sha256)),
                                ("subject", s(&certificate.subject)),
                                ("issuer", s(&certificate.issuer)),
                                ("common_name", s(&certificate.common_name)),
                                (
                                    "dns_names",
                                    Arr(certificate.dns_names.iter().map(|name| s(name)).collect()),
                                ),
                                (
                                    "ip_addresses",
                                    Arr(certificate.ip_addresses.iter().map(|name| s(name)).collect()),
                                ),
                                ("not_before", Num(certificate.not_before.to_string())),
                                ("not_after", Num(certificate.not_after.to_string())),
                                ("is_ca", Bool(certificate.is_ca)),
                                ("public_key", certificate.public_key.clone()),
                                ("der_bytes", Num(certificate.der_bytes.to_string())),
                            ]),
                            None => Null,
                        },
                    ),
                ]),
            ));
        }
        obj(fields)
    }
}

/// What one probe of one host showed.
#[derive(Clone, Debug)]
pub struct ProbeReport {
    pub host: String,
    pub at: String,
    pub options: ProbeOptions,
    pub observations: Vec<PortObservation>,
    /// The ports the caller asked for that the ceiling dropped.
    pub ports_not_probed: Vec<u16>,
}

impl ProbeReport {
    /// The port entries a device map records from this probe.
    pub fn port_entries(&self) -> Vec<PortEntry> {
        self.observations
            .iter()
            .map(|observation| PortEntry {
                port: observation.port,
                transport: observation.transport.clone(),
                state: observation.state.clone(),
                banner: observation.banner.clone(),
                tls: observation.tls.clone(),
            })
            .collect()
    }

    /// The probe run a device map records.
    pub fn probe_run_entry(&self) -> ProbeRunEntry {
        ProbeRunEntry {
            probe: "probe_device_ports".to_owned(),
            target: self.host.clone(),
            at: self.at.clone(),
            result: self.count_line(),
            findings: self
                .observations
                .iter()
                .filter(|observation| observation.state == "open")
                .map(|observation| {
                    let mut line = format!("port {} answered", observation.port);
                    if !observation.banner.is_empty() {
                        line.push_str(&format!(" with {}", observation.banner));
                    }
                    if let Some(tls) = &observation.tls {
                        if tls.present {
                            line.push_str(&format!(" and offered tls ({})", tls.hello_detail));
                        }
                        if let Some(certificate) = &tls.certificate {
                            line.push_str(&format!(" presenting a certificate with sha256 {}", certificate.sha256));
                        }
                    }
                    line
                })
                .collect(),
        }
    }

    /// The one line an evidence list carries.
    pub fn finding_line(&self) -> String {
        format!("probe of {}: {}", self.host, self.count_line())
    }

    /// How many ports are in each state, in words.
    pub fn count_line(&self) -> String {
        let mut open = 0usize;
        let mut closed = 0usize;
        let mut silent = 0usize;
        let mut errored = 0usize;
        for observation in &self.observations {
            match observation.state.as_str() {
                "open" => open += 1,
                "closed" => closed += 1,
                "no-response" => silent += 1,
                _ => errored += 1,
            }
        }
        let mut parts = vec![format!("{open} open"), format!("{closed} closed")];
        if silent > 0 {
            parts.push(format!("{silent} no-response"));
        }
        if errored > 0 {
            parts.push(format!("{errored} failed"));
        }
        if !self.ports_not_probed.is_empty() {
            parts.push(format!("{} over the port ceiling", self.ports_not_probed.len()));
        }
        parts.join(", ")
    }

    pub fn summary_json(&self) -> Json {
        let open = self.observations.iter().filter(|item| item.state == "open").count();
        obj(vec![
            ("host", s(&self.host)),
            ("at", s(&self.at)),
            ("bounds", self.options.to_json()),
            ("ports_probed", Num(self.observations.len().to_string())),
            ("open_count", Num(open.to_string())),
            ("result", s(&self.count_line())),
            (
                "ports",
                Arr(self.observations.iter().map(PortObservation::to_json).collect()),
            ),
            (
                "ports_not_probed",
                Arr(self.ports_not_probed.iter().map(|port| Num(port.to_string())).collect()),
            ),
        ])
    }
}

/// Probe one host on the named ports.
pub fn probe_host(host: &str, ports: &[u16], options: &ProbeOptions) -> ProbeReport {
    let at = utc_timestamp();
    let ceiling = options.max_ports.max(1);
    let mut observations: Vec<PortObservation> = Vec::new();
    let mut ports_not_probed: Vec<u16> = Vec::new();
    let mut seen: Vec<u16> = Vec::new();
    for port in ports {
        if seen.contains(port) {
            continue;
        }
        seen.push(*port);
        if observations.len() >= ceiling {
            ports_not_probed.push(*port);
            continue;
        }
        observations.push(probe_port(host, *port, options));
    }
    ProbeReport { host: host.to_owned(), at, options: options.clone(), observations, ports_not_probed }
}

fn probe_port(host: &str, port: u16, options: &ProbeOptions) -> PortObservation {
    let connect = probe::connect(host, port, options.timeout_ms);
    let state = connect.label().to_owned();
    let mut evidence: Vec<String> = Vec::new();
    if state != "open" {
        evidence.push(connect.detail());
    }
    let mut banner = String::new();
    let mut tls: Option<TlsFacts> = None;
    let mut protocol_hint = String::new();
    if state == "open" {
        evidence.push(format!("the connection to {host}:{port} was accepted"));
        if let Some(bytes) = probe::banner(host, port, options.banner_timeout_ms) {
            banner = banner_text(&bytes);
            if !banner.is_empty() {
                evidence.push(format!("the service sends {} before it waits for a request", banner));
            }
        }
        let hello = probe::tls_probe(host, port, options.timeout_ms);
        let mut facts = TlsFacts {
            present: hello.present,
            version: hello.version.clone(),
            cipher: hello.cipher.clone().unwrap_or_default(),
            hello_detail: hello.detail.clone(),
            handshake_complete: false,
            handshake_detail: String::new(),
            certificate: None,
        };
        evidence.push(hello.detail.clone());
        if hello.present && options.capture_certificate {
            match capture_certificate(host, port, options.handshake_timeout_ms) {
                Ok(certificate) => {
                    facts.handshake_complete = true;
                    facts.handshake_detail = format!(
                        "the tls handshake completed and the peer sent a certificate with sha256 {}",
                        certificate.sha256
                    );
                    evidence.push(facts.handshake_detail.clone());
                    facts.certificate = Some(certificate);
                }
                Err(reason) => {
                    facts.handshake_complete = false;
                    facts.handshake_detail = reason.clone();
                    evidence.push(reason);
                }
            }
        } else if !hello.present {
            facts.handshake_detail =
                "the service did not answer the client hello as a tls service, so no handshake was run".to_owned();
        } else {
            facts.handshake_detail = "the certificate capture was not asked for".to_owned();
        }
        protocol_hint = protocol_hint_of(&banner, facts.present);
        tls = Some(facts);
    }
    PortObservation {
        port,
        transport: "tcp".to_owned(),
        state,
        detail: evidence.join("; "),
        banner,
        tls,
        protocol_hint,
    }
}

/// The protocol the banner and the TLS answer literally show. An empty
/// answer means they show none.
///
/// The application protocol comes from the map store's own reading of the
/// banner, so the hint this probe records and the access option the planner
/// ranks are the same judgement. A tls answer that names no application
/// protocol is disclosed here as the literal observation "tls" — the caller
/// sees that a secure channel answered — while the planner still declines to
/// build an option out of a transport guess alone.
fn protocol_hint_of(banner: &str, tls: bool) -> String {
    let named = crate::device_map::protocol_from_banner(banner, tls);
    if !named.is_empty() {
        return named;
    }
    if tls {
        return "tls".to_owned();
    }
    String::new()
}

/// Read the greeting a service sends before it waits for a request, bounded
/// and with the control characters taken out.
fn banner_text(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim_end_matches(['\r', '\n', '\0']);
    let mut out = String::new();
    for character in trimmed.chars() {
        if out.chars().count() >= MAX_BANNER_CHARS {
            break;
        }
        if character == '\r' || character == '\n' {
            out.push_str(" | ");
        } else if character.is_control() {
            out.push('.');
        } else {
            out.push(character);
        }
    }
    out.trim().to_owned()
}

/// Capture the certificate a TLS service presents. The capture completes the
/// handshake so the peer proves it holds the certificate's key, and decides
/// nothing else: the digest is what a caller confirms out of band.
fn capture_certificate(host: &str, port: u16, handshake_timeout_ms: u64) -> Result<CertificateFacts, String> {
    let deadline = Instant::now() + Duration::from_millis(handshake_timeout_ms.max(1));
    let stream = crate::tls_client::connect_to_host_with_trust(
        host,
        port,
        host,
        crate::tls_client::Trust::CaptureOnly,
        Some(deadline),
    )
    .map_err(|error| format!("the tls handshake with {host}:{port} did not complete: {error}"))?;
    let certificates = stream.peer_certificates();
    let leaf = certificates
        .first()
        .ok_or_else(|| format!("{host}:{port} completed the handshake and sent no certificate"))?;
    Ok(certificate_facts(leaf))
}

/// The facts of one leaf certificate: what the peer sent, and the SHA-256
/// digest of its DER bytes.
pub fn certificate_facts(leaf: &crate::tls_client::certificate::Certificate) -> CertificateFacts {
    let public_key = crate::tls_client::peer_certificate_rows(std::slice::from_ref(leaf))
        .first()
        .and_then(|row| row.get("public_key").ok().cloned())
        .unwrap_or(Null);
    CertificateFacts {
        sha256: crate::plist::sha256(&leaf.der),
        subject: leaf.subject.clone(),
        issuer: leaf.issuer.clone(),
        common_name: leaf.subject_common_name.clone().unwrap_or_default(),
        dns_names: leaf.subject_alt_dns_names.clone(),
        ip_addresses: leaf.subject_alt_ip_addresses.iter().map(|bytes| ip_text(bytes)).collect(),
        not_before: leaf.not_before,
        not_after: leaf.not_after,
        is_ca: leaf.is_ca,
        public_key,
        der_bytes: leaf.der.len() as u64,
    }
}

/// The text form of a subject alternative name iPAddress value.
fn ip_text(bytes: &[u8]) -> String {
    match bytes.len() {
        4 => format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3]),
        16 => {
            let groups: Vec<String> = bytes.chunks(2).map(|pair| format!("{:02x}{:02x}", pair[0], pair[1])).collect();
            groups.join(":")
        }
        _ => crate::plist::hex(bytes),
    }
}

/// Record a probe into a device map: the address, every port entry the probe
/// observed, the probe run and the evidence line. A port already in the map
/// is updated in place, so a re-probe corrects the map instead of growing it.
pub fn apply_to_map(map: &mut DeviceMap, report: &ProbeReport) {
    if map.address.is_empty() {
        map.address = report.host.clone();
    }
    for entry in report.port_entries() {
        match map.ports.iter_mut().find(|port| port.port == entry.port && port.transport == entry.transport) {
            Some(existing) => *existing = entry,
            None => map.ports.push(entry),
        }
    }
    map.probes_run.push(report.probe_run_entry());
    map.evidence.push(crate::device_map::EvidenceItem {
        source: "probe_device_ports".to_owned(),
        detail: report.finding_line(),
    });
}

// ---------------------------------------------------------------------------
// The tool
// ---------------------------------------------------------------------------

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "probe_device_ports" => probe_device_ports(args),
        other => Err(format!("{other} is not provided by the port probe lane")),
    }
}

fn text_argument(args: &Json, key: &str) -> Option<String> {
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

fn number_argument(args: &Json, key: &str) -> Option<u64> {
    match args.get(key) {
        Ok(value) => match value {
            Num(raw) | Str(raw) => raw.parse::<u64>().ok(),
            _ => None,
        },
        Err(_) => None,
    }
}

fn flag_argument(args: &Json, key: &str) -> Result<Option<bool>, String> {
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

/// The ports a caller named: an array of numbers, a single `port`, or a
/// comma separated list. A named list is used exactly as given.
fn ports_argument(args: &Json) -> Result<Option<Vec<u16>>, String> {
    let mut ports: Vec<u16> = Vec::new();
    match args.get("ports") {
        Err(_) | Ok(Null) => {}
        Ok(Arr(items)) => {
            for item in items {
                let raw = match item {
                    Num(raw) | Str(raw) => raw.trim().to_owned(),
                    _ => return Err("ports entries must be port numbers from 1 to 65535".to_owned()),
                };
                ports.push(parse_port(&raw)?);
            }
        }
        Ok(Str(list)) => {
            for part in list.split([',', ' ']) {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                ports.push(parse_port(part)?);
            }
        }
        _ => return Err("ports must be an array of port numbers or a comma separated list".to_owned()),
    }
    if let Some(port) = number_argument(args, "port") {
        let port = u16::try_from(port).ok().filter(|port| *port >= 1);
        let Some(port) = port else {
            return Err("port must be a port number from 1 to 65535".to_owned());
        };
        ports.push(port);
    }
    if ports.is_empty() {
        Ok(None)
    } else {
        Ok(Some(ports))
    }
}

fn parse_port(raw: &str) -> Result<u16, String> {
    raw.parse::<u16>()
        .ok()
        .filter(|port| *port >= 1)
        .ok_or_else(|| format!("{raw} is not a port number from 1 to 65535"))
}

fn probe_device_ports(args: &Json) -> Result<Json, String> {
    let host = text_argument(args, "host")
        .or_else(|| text_argument(args, "address"))
        .ok_or_else(|| "host is required: name the address to probe".to_owned())?;
    let mut options = ProbeOptions::default();
    if let Some(timeout) = number_argument(args, "timeout_ms") {
        if timeout == 0 {
            return Err("timeout_ms must be at least one millisecond".to_owned());
        }
        options.timeout_ms = timeout.min(MAX_TIMEOUT_MS);
        options.banner_timeout_ms = options.banner_timeout_ms.min(options.timeout_ms);
    }
    if let Some(handshake) = number_argument(args, "handshake_timeout_ms") {
        if handshake == 0 {
            return Err("handshake_timeout_ms must be at least one millisecond".to_owned());
        }
        options.handshake_timeout_ms = handshake.min(MAX_TIMEOUT_MS);
    }
    if let Some(ceiling) = number_argument(args, "max_ports") {
        if ceiling == 0 {
            return Err("max_ports must be at least one".to_owned());
        }
        options.max_ports = ceiling.min(MAX_PROBE_PORTS as u64) as usize;
    }
    if let Some(capture) = flag_argument(args, "capture_certificate")? {
        options.capture_certificate = capture;
    }
    let named = ports_argument(args)?;
    let ports: Vec<u16> = match named {
        Some(ports) => ports,
        None => DEFAULT_PORTS.to_vec(),
    };

    let report = probe_host(&host, &ports, &options);
    let mut fields = vec![
        ("tool", s("probe_device_ports")),
        ("host", s(&report.host)),
        ("at", s(&report.at)),
        ("bounds", report.options.to_json()),
        ("ports_probed", Num(report.observations.len().to_string())),
        (
            "open_count",
            Num(report.observations.iter().filter(|item| item.state == "open").count().to_string()),
        ),
        ("result", s(&report.count_line())),
        (
            "ports",
            Arr(report.observations.iter().map(PortObservation::to_json).collect()),
        ),
        (
            "ports_not_probed",
            Arr(report.ports_not_probed.iter().map(|port| Num(port.to_string())).collect()),
        ),
        (
            "statement",
            s("the probe connects, reads what the service sends first, offers a tls client hello, and captures the certificate a tls service presents; it sends no request that changes the device and keeps no connection open"),
        ),
    ];

    // Recording is explicit: a caller that names a device wants the map
    // updated, and a caller that names none gets observations only.
    if let Some(device) = text_argument(args, "device") {
        crate::device_map::check_device_id(&device)?;
        let updated = crate::device_map::update(&device, |map| {
            if let Some(kind) = text_argument(args, "kind") {
                map.kind = kind;
            }
            apply_to_map(map, &report);
        })?;
        let network = crate::network_map::refresh()?;
        fields.push(("device", s(&updated.device)));
        fields.push(("recorded", Bool(true)));
        fields.push(("map", updated.to_json()));
        fields.push(("map_path", s(&crate::device_map::map_path(&device)?.display().to_string())));
        fields.push(("network_map", crate::network_map::snapshot_summary()));
        fields.push(("network_devices", Num(network.devices.len().to_string())));
    } else {
        fields.push(("recorded", Bool(false)));
    }
    Ok(obj(fields))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::PathBuf;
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
            let path = crate::root_hygiene::test_fixture_root(&format!("iotmap-probe-{name}"));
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

    /// A loopback listener that greets every connection that arrives and then
    /// closes it. The fixture device greets, so a banner read sees it.
    fn greeting_listener(greeting: &'static [u8]) -> (u16, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
        let port = listener.local_addr().expect("the listener address").port();
        let handle = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.write_all(greeting);
                        let _ = stream.flush();
                        let mut discard = [0u8; 256];
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
                        let _ = stream.read(&mut discard);
                        drop(stream);
                    }
                    Err(_) => break,
                }
            }
        });
        (port, handle)
    }

    /// A loopback listener that accepts and never sends anything.
    fn silent_listener() -> (u16, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
        let port = listener.local_addr().expect("the listener address").port();
        let handle = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                match listener.accept() {
                    Ok((stream, _)) => {
                        std::thread::sleep(Duration::from_millis(80));
                        drop(stream);
                    }
                    Err(_) => break,
                }
            }
        });
        (port, handle)
    }

    /// A port on which nothing listens: bind, read the assigned port, close.
    fn closed_port() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
        let port = listener.local_addr().expect("the listener address").port();
        drop(listener);
        port
    }

    #[test]
    fn one_call_returns_the_state_and_banner_of_each_named_port() {
        let (open_port, server) = greeting_listener(b"HTTP/1.1 200 OK\r\nServer: fixture\r\n\r\n");
        let closed = closed_port();
        let report = probe_host("127.0.0.1", &[open_port, closed], &ProbeOptions::default());
        assert_eq!(report.observations.len(), 2);
        let open = &report.observations[0];
        assert_eq!(open.state, "open");
        assert!(open.banner.starts_with("HTTP/1.1 200 OK"), "banner was {:?}", open.banner);
        assert_eq!(open.protocol_hint, "http");
        let tls = open.tls.as_ref().expect("the tls hello answer is recorded");
        assert!(!tls.present, "a clear http greeting is not a tls answer");
        assert!(tls.handshake_detail.contains("did not answer the client hello"), "{}", tls.handshake_detail);
        let refused = &report.observations[1];
        assert_eq!(refused.state, "closed");
        assert!(refused.banner.is_empty());
        assert!(refused.tls.is_none());
        assert_eq!(report.count_line(), "1 open, 1 closed");
        assert_eq!(report.finding_line(), format!("probe of 127.0.0.1: 1 open, 1 closed"));
        let entries = report.port_entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].port, open_port);
        assert_eq!(entries[0].state, "open");
        assert!(entries[0].tls.is_some());
        drop(server);
    }

    #[test]
    fn a_service_that_says_nothing_is_recorded_as_open_with_an_empty_banner() {
        let (silent_port, server) = silent_listener();
        let options = ProbeOptions { timeout_ms: 200, banner_timeout_ms: 150, ..ProbeOptions::default() };
        let report = probe_host("127.0.0.1", &[silent_port], &options);
        let only = &report.observations[0];
        assert_eq!(only.state, "open", "a service that accepts is open even when it greets with nothing");
        assert!(only.banner.is_empty());
        assert_eq!(only.protocol_hint, "", "no banner and no tls answer names no protocol");
        drop(server);
    }

    #[test]
    fn a_tls_answer_with_no_named_protocol_is_a_hint_and_never_a_planable_protocol() {
        // The probe discloses what the peer literally showed: a tls answer is
        // recorded as the hint "tls". The map store's own banner reading names
        // no protocol for the same facts, so the planner has nothing to build
        // an option from and the device lands in the unmapped-device report
        // instead of a plan built on a transport guess. Both sides are the same
        // judgement over the same banner.
        assert_eq!(protocol_hint_of("MAGIC/1.0", true), "tls");
        assert_eq!(crate::device_map::protocol_from_banner("MAGIC/1.0", true), "");
        assert_eq!(protocol_hint_of("", true), "tls");
        assert_eq!(crate::device_map::protocol_from_banner("", true), "");
        // A banner that names an application protocol is named the same way on
        // both sides, and the secure transport narrows it.
        for (banner, tls, expected) in [
            ("HTTP/1.1 200 OK", false, "http"),
            ("HTTP/1.1 200 OK", true, "https"),
            ("RTSP/1.0 200 OK", false, "rtsp"),
            ("SSH-2.0-OpenSSH_9.6", false, "ssh"),
            ("+OK POP3 ready", false, "pop3"),
            ("220 (vsFTPd 3.0.5)", false, "smtp-or-ftp"),
        ] {
            assert_eq!(protocol_hint_of(banner, tls), expected, "hint for {banner:?}");
            assert_eq!(
                crate::device_map::protocol_from_banner(banner, tls),
                expected,
                "store reading for {banner:?}"
            );
        }
    }

    #[test]
    fn the_certificate_facts_carry_the_digest_of_the_der_bytes_the_peer_sent() {
        // The facts of a presented certificate are what a caller confirms out
        // of band, so the digest has to be the SHA-256 of exactly those DER
        // bytes and every other field is carried through unchanged.
        let der: Vec<u8> = vec![0x30, 0x82, 0x01, 0x0a, 0x02, 0x03, 0x01, 0x02, 0x03];
        let expected = crate::plist::sha256(&der);
        assert_eq!(expected.len(), 64);
        let curve = crate::tls_client::encoding::curve_for_size(32).expect("the 256 bit curve");
        let leaf = crate::tls_client::certificate::Certificate {
            der: der.clone(),
            tbs: der.clone(),
            subject: "CN=fixture-device".to_owned(),
            issuer: "CN=fixture-device".to_owned(),
            subject_common_name: Some("fixture-device".to_owned()),
            subject_alt_dns_names: vec!["fixture-device.invalid".to_owned()],
            subject_alt_ip_addresses: vec![vec![127, 0, 0, 1], vec![192, 168, 1, 20]],
            public_key: crate::tls_client::encoding::PublicKey::Ec { curve, point: vec![0x04; 65] },
            signature_algorithm: crate::tls_client::certificate::SignatureAlgorithm::Unsupported,
            signature: vec![0x00; 8],
            not_before: 1_700_000_000,
            not_after: 1_800_000_000,
            is_ca: false,
            path_len: None,
            key_usage: None,
            extended_key_usage: Vec::new(),
            subject_key_id: None,
            authority_key_id: None,
            unknown_critical_extensions: Vec::new(),
        };
        let facts = certificate_facts(&leaf);
        assert_eq!(facts.sha256, expected, "the digest is the sha256 of the der bytes");
        assert_eq!(facts.subject, "CN=fixture-device");
        assert_eq!(facts.issuer, "CN=fixture-device");
        assert_eq!(facts.common_name, "fixture-device");
        assert_eq!(facts.dns_names, vec!["fixture-device.invalid".to_owned()]);
        assert_eq!(facts.ip_addresses, vec!["127.0.0.1".to_owned(), "192.168.1.20".to_owned()]);
        assert_eq!(facts.not_before, 1_700_000_000);
        assert_eq!(facts.not_after, 1_800_000_000);
        assert!(!facts.is_ca);
        assert_eq!(facts.der_bytes, der.len() as u64);
        assert_eq!(facts.public_key.get("algorithm").unwrap().text().unwrap(), "ec");
        // The digest changes when the bytes change, so a substituted
        // certificate cannot reuse a recorded digest.
        let mut other = leaf.clone();
        other.der.push(0x00);
        assert_ne!(certificate_facts(&other).sha256, facts.sha256);
    }

    #[test]
    fn a_port_that_is_not_a_tls_service_is_not_given_a_certificate() {
        let (open_port, server) = greeting_listener(b"220 fixture greeting\r\n");
        let report = probe_host("127.0.0.1", &[open_port], &ProbeOptions::default());
        let only = &report.observations[0];
        assert_eq!(only.state, "open");
        assert_eq!(only.protocol_hint, "smtp-or-ftp");
        let tls = only.tls.as_ref().expect("the hello answer is recorded");
        assert!(!tls.present);
        assert!(tls.certificate.is_none(), "no handshake ran, so there is no certificate to record");
        assert!(!tls.handshake_complete);
        drop(server);
    }

    #[test]
    fn the_port_ceiling_bounds_the_probe_and_names_what_it_did_not_probe() {
        let (open_port, server) = greeting_listener(b"SSH-2.0-fixture\r\n");
        let mut ports: Vec<u16> = vec![open_port];
        for _ in 0..4 {
            ports.push(closed_port());
        }
        let options = ProbeOptions { max_ports: 2, timeout_ms: 200, banner_timeout_ms: 100, ..ProbeOptions::default() };
        let report = probe_host("127.0.0.1", &ports, &options);
        assert_eq!(report.observations.len(), 2, "the ceiling caps the ports probed");
        assert_eq!(report.ports_not_probed.len(), 3, "the ports over the ceiling are named, not dropped");
        assert!(report.count_line().contains("3 over the port ceiling"), "{}", report.count_line());
        drop(server);
    }

    #[test]
    fn the_probe_tool_refuses_a_call_with_no_host_and_a_bad_port() {
        let missing = probe_device_ports(&obj(vec![])).expect_err("a probe with no host is refused");
        assert!(missing.contains("host is required"), "{missing}");
        let bad = probe_device_ports(&obj(vec![("host", s("127.0.0.1")), ("ports", Arr(vec![Num("0".into())]))]))
            .expect_err("port zero is refused");
        assert!(bad.contains("1 to 65535"), "{bad}");
        let bad_timeout =
            probe_device_ports(&obj(vec![("host", s("127.0.0.1")), ("timeout_ms", Num("0".into()))]))
                .expect_err("a zero timeout is refused");
        assert!(bad_timeout.contains("timeout_ms"), "{bad_timeout}");
    }

    #[test]
    fn a_probe_that_names_a_device_records_the_map_and_the_network_map() {
        let _root = FixtureRoot::new("record");
        let (open_port, server) = greeting_listener(b"HTTP/1.1 200 OK\r\n\r\n");
        let closed = closed_port();
        let answer = probe_device_ports(&obj(vec![
            ("device", s("fixture-box")),
            ("kind", s("hub")),
            ("host", s("127.0.0.1")),
            ("ports", Arr(vec![Num(open_port.to_string()), Num(closed.to_string())])),
            ("timeout_ms", Num("300".into())),
        ]))
        .expect("the probe answers");
        drop(server);
        assert_eq!(answer.get("recorded").unwrap(), &Bool(true));
        assert_eq!(answer.get("open_count").unwrap(), &Num("1".to_owned()));
        let map = crate::device_map::load("fixture-box").expect("the map loads").expect("the probe saved the map");
        assert_eq!(map.kind, "hub");
        assert_eq!(map.address, "127.0.0.1");
        assert_eq!(map.ports.len(), 2);
        let open_entry = map.ports.iter().find(|port| port.port == open_port).unwrap();
        assert_eq!(open_entry.state, "open");
        assert!(open_entry.banner.starts_with("HTTP/1.1 200 OK"));
        let closed_entry = map.ports.iter().find(|port| port.port == closed).unwrap();
        assert_eq!(closed_entry.state, "closed");
        assert_eq!(map.probes_run.len(), 1);
        assert_eq!(map.probes_run[0].probe, "probe_device_ports");
        assert_eq!(map.probes_run[0].target, "127.0.0.1");
        assert!(map.evidence.iter().any(|item| item.source == "probe_device_ports"));
        // The network map snapshot was refreshed by the recording.
        let network = crate::network_map::merged();
        assert_eq!(network.devices.len(), 1);
        assert_eq!(network.devices[0].device, "fixture-box");
        assert_eq!(network.devices[0].ports_open, 1);
        // A second probe of the same port updates the entry instead of
        // adding a second one for the same port.
        let again = probe_device_ports(&obj(vec![
            ("device", s("fixture-box")),
            ("host", s("127.0.0.1")),
            ("ports", Arr(vec![Num(closed.to_string())])),
            ("timeout_ms", Num("300".into())),
        ]))
        .expect("the second probe answers");
        assert_eq!(again.get("recorded").unwrap(), &Bool(true));
        let map = crate::device_map::load("fixture-box").unwrap().unwrap();
        assert_eq!(map.ports.iter().filter(|port| port.port == closed).count(), 1);
        assert_eq!(map.probes_run.len(), 2);
    }

    #[test]
    fn a_probe_that_names_no_device_records_nothing() {
        let _root = FixtureRoot::new("observe");
        let closed = closed_port();
        let answer = probe_device_ports(&obj(vec![
            ("host", s("127.0.0.1")),
            ("port", Num(closed.to_string())),
            ("timeout_ms", Num("300".into())),
        ]))
        .expect("the probe answers");
        assert_eq!(answer.get("recorded").unwrap(), &Bool(false));
        assert!(answer.get("map").is_err());
        let (maps, damaged) = crate::device_map::all();
        assert!(maps.is_empty());
        assert!(damaged.is_empty());
    }
}
