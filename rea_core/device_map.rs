//! The per-device IoT map store.
//!
//! One device id, one JSON document, one file under the product data root.
//! The document carries the field set the promise names: the device, its
//! address, the evidence collected about it, the protocols and the ports with
//! their state and banner, how access is obtained, the commands the *agent*
//! may send (recorded as data, never sent by this product), the verification
//! checks the agent can run, the prior art the study cited, the probes that
//! were run, and when the map was first and last written.
//!
//! The store is durable because a map has to outlive the process that built
//! it: a second request reads the saved map instead of probing again, and a
//! restarted REA reads the same bytes. Nothing here keeps a process-wide
//! cache, so a fresh process sees exactly what the previous one wrote.
//!
//! The map is written atomically under a byte ceiling. A map that is absent,
//! unreadable, damaged or over the ceiling reads as absent, and the caller is
//! told which file it looked at — a damaged map is never dressed up as an
//! empty one and never stops the product.
//!
//! REA does not control devices. The `commands` field is a record of what the
//! agent may send; no function in this file sends anything.

use crate::access_engine::knowledge;
use crate::study::provenance::utc_timestamp;
use crate::{obj, s, Json};
use crate::Json::*;
use std::path::PathBuf;

/// The tools this lane publishes for the per-device map.
pub const TOOLS: &[&str] = &["save_device_map", "read_device_map", "list_device_maps"];

/// The stable format name of a device map document. A reader that sees a
/// different name does not read the file as a map of this product.
pub const FORMAT: &str = "rea-device-map";

/// The revision of the document shape. A reader refuses a revision it does
/// not know rather than guessing at fields.
pub const FORMAT_REVISION: u64 = 1;

/// The byte ceiling of one map document.
pub const MAX_MAP_BYTES: usize = 512 * 1024;

/// The longest device id the store accepts, in bytes.
const MAX_DEVICE_ID: usize = 64;

/// The longest text one free-form field may hold, in bytes.
const MAX_TEXT: usize = 4096;

/// The directory the per-device maps live in, under the product data root.
pub fn map_root() -> PathBuf {
    knowledge::data_root().join("iot").join("device-maps")
}

/// The directory saved plans live in, under the product data root.
pub fn plan_root() -> PathBuf {
    knowledge::data_root().join("iot").join("plans")
}

/// The directory unmapped-device reports live in, under the product data root.
pub fn unmapped_root() -> PathBuf {
    knowledge::data_root().join("iot").join("unmapped")
}

/// The path of the merged network map snapshot.
pub fn network_map_path() -> PathBuf {
    knowledge::data_root().join("iot").join("network-map.json")
}

/// A device id is a plain name, never a path.
pub fn check_device_id(device: &str) -> Result<(), String> {
    if device.is_empty() {
        return Err("a device id is required: use a plain name of letters, digits, '-', '_' and '.'".to_owned());
    }
    if device.len() > MAX_DEVICE_ID {
        return Err(format!("the device id is {} bytes; the bound is {MAX_DEVICE_ID}", device.len()));
    }
    if device.starts_with('.') || device.contains("..") {
        return Err(format!("the device id {device} must not start with '.' or contain '..'"));
    }
    if !device
        .chars()
        .all(|item| item.is_ascii_alphanumeric() || item == '-' || item == '_' || item == '.')
    {
        return Err(format!(
            "the device id {device} is not a plain name: use letters, digits, '-', '_' and '.'"
        ));
    }
    Ok(())
}

/// The path of one device map.
pub fn map_path(device: &str) -> Result<PathBuf, String> {
    check_device_id(device)?;
    Ok(map_root().join(format!("{device}.json")))
}

/// One piece of evidence about the device: where it came from and what it says.
#[derive(Clone, Debug, Default)]
pub struct EvidenceItem {
    pub source: String,
    pub detail: String,
}

/// One protocol the device is recorded as speaking.
#[derive(Clone, Debug, Default)]
pub struct ProtocolEntry {
    pub name: String,
    pub port: Option<u16>,
    pub transport: String,
    /// Whether the protocol is recorded as secured, when the study recorded it.
    pub secure: Option<bool>,
    /// Whether the device asks a human to pair, when the study recorded it.
    /// `None` is honest: nobody recorded it.
    pub pairing_prompt: Option<bool>,
    pub auth: String,
}

/// What one TCP handshake against a service showed about TLS.
#[derive(Clone, Debug, Default)]
pub struct TlsFacts {
    /// The service answered the client hello as a TLS service.
    pub present: bool,
    /// The version the hello answer named, when it named one.
    pub version: String,
    /// The cipher suite name the hello answer named, when it named one.
    pub cipher: String,
    /// What the hello probe saw.
    pub hello_detail: String,
    /// The TLS 1.3 handshake completed and the peer proved the key it holds.
    pub handshake_complete: bool,
    /// What the capture path saw: the completed handshake or the reason it did not complete.
    pub handshake_detail: String,
    /// The leaf certificate facts, when a certificate was captured.
    pub certificate: Option<CertificateFacts>,
}

/// The observed facts of the leaf certificate a service presented. Every
/// field is what the peer sent; none of it is a trust decision.
#[derive(Clone, Debug)]
pub struct CertificateFacts {
    /// The SHA-256 digest of the DER bytes, lowercase hex. This is the value
    /// a caller confirms out of band before later connections pin the leaf.
    pub sha256: String,
    pub subject: String,
    pub issuer: String,
    pub common_name: String,
    pub dns_names: Vec<String>,
    pub ip_addresses: Vec<String>,
    pub not_before: i64,
    pub not_after: i64,
    pub is_ca: bool,
    pub public_key: Json,
    pub der_bytes: u64,
}

/// One port the device was observed to answer on (or not).
#[derive(Clone, Debug, Default)]
pub struct PortEntry {
    pub port: u16,
    pub transport: String,
    pub state: String,
    pub banner: String,
    pub tls: Option<TlsFacts>,
}

/// How access to the device is obtained, and where that was learned.
#[derive(Clone, Debug, Default)]
pub struct AuthEntry {
    pub method: String,
    pub how_obtained: String,
}

/// A command the *agent* may send, recorded as data.
#[derive(Clone, Debug, Default)]
pub struct CommandEntry {
    pub name: String,
    pub wire_form: String,
    pub expected_response: String,
}

/// One check the agent can run to verify the device still behaves as mapped.
#[derive(Clone, Debug, Default)]
pub struct VerificationEntry {
    pub name: String,
    pub check: String,
    pub expected: String,
}

/// One prior-art source the study cited for this device.
#[derive(Clone, Debug, Default)]
pub struct PriorArtEntry {
    pub title: String,
    pub link: String,
    pub summary: String,
    pub kind: String,
}

/// One probe that was run against the device.
#[derive(Clone, Debug, Default)]
pub struct ProbeRunEntry {
    pub probe: String,
    pub target: String,
    pub at: String,
    pub result: String,
    pub findings: Vec<String>,
}

/// The per-device map.
#[derive(Clone, Debug, Default)]
pub struct DeviceMap {
    pub device: String,
    pub kind: String,
    pub address: String,
    pub evidence: Vec<EvidenceItem>,
    pub protocols: Vec<ProtocolEntry>,
    pub ports: Vec<PortEntry>,
    pub auth: AuthEntry,
    pub commands: Vec<CommandEntry>,
    pub verification: Vec<VerificationEntry>,
    pub prior_art: Vec<PriorArtEntry>,
    pub probes_run: Vec<ProbeRunEntry>,
    pub created_at: String,
    pub updated_at: String,
}

impl DeviceMap {
    pub fn new(device: &str) -> DeviceMap {
        DeviceMap { device: device.to_owned(), ..DeviceMap::default() }
    }

    /// The document that is written to disk and returned by the tools.
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("format", s(FORMAT)),
            ("format_revision", Num(FORMAT_REVISION.to_string())),
            ("device", s(&self.device)),
            ("kind", s(&self.kind)),
            ("address", s(&self.address)),
            ("evidence", Arr(self.evidence.iter().map(evidence_json).collect())),
            ("protocols", Arr(self.protocols.iter().map(protocol_json).collect())),
            ("ports", Arr(self.ports.iter().map(port_json).collect())),
            ("auth", auth_json(&self.auth)),
            ("commands", Arr(self.commands.iter().map(command_json).collect())),
            ("verification", Arr(self.verification.iter().map(verification_json).collect())),
            ("prior_art", Arr(self.prior_art.iter().map(prior_art_json).collect())),
            ("probes_run", Arr(self.probes_run.iter().map(probe_run_json).collect())),
            ("created_at", s(&self.created_at)),
            ("updated_at", s(&self.updated_at)),
        ])
    }

    /// Read a map document. A document of another format or another revision
    /// is refused rather than read field by field.
    pub fn from_json(value: &Json) -> Option<DeviceMap> {
        let format = value.get("format").ok()?.text().ok()?;
        if format != FORMAT {
            return None;
        }
        let revision = match value.get("format_revision") {
            Ok(Num(raw)) | Ok(Str(raw)) => raw.parse::<u64>().ok()?,
            _ => return None,
        };
        if revision != FORMAT_REVISION {
            return None;
        }
        let device = value.get("device").ok()?.text().ok()?.to_owned();
        check_device_id(&device).ok()?;
        Some(DeviceMap {
            device,
            kind: text_field(value, "kind"),
            address: text_field(value, "address"),
            evidence: array_field(value, "evidence").iter().filter_map(evidence_from).collect(),
            protocols: array_field(value, "protocols").iter().filter_map(protocol_from).collect(),
            ports: array_field(value, "ports").iter().filter_map(port_from).collect(),
            auth: value.get("auth").ok().map(auth_from).unwrap_or_default(),
            commands: array_field(value, "commands").iter().filter_map(command_from).collect(),
            verification: array_field(value, "verification").iter().filter_map(verification_from).collect(),
            prior_art: array_field(value, "prior_art").iter().filter_map(prior_art_from).collect(),
            probes_run: array_field(value, "probes_run").iter().filter_map(probe_run_from).collect(),
            created_at: text_field(value, "created_at"),
            updated_at: text_field(value, "updated_at"),
        })
    }

    /// The alternative options this map supports. One option per recorded
    /// protocol; when no protocol was recorded, one option per open port whose
    /// banner names a protocol REA recognises.
    ///
    /// An open port that greets with nothing REA can name is an observation,
    /// not an access option: no step, command or verification can be written
    /// for a protocol nobody identified, and a plan built on "something
    /// answered on 8443" would be a guess dressed up as a method. Such a
    /// device is what the unmapped-device report is for, and the port with its
    /// banner and tls facts is carried there instead of being promoted into an
    /// option.
    pub fn access_options(&self) -> Vec<ProtocolEntry> {
        let mut options: Vec<ProtocolEntry> = Vec::new();
        for protocol in &self.protocols {
            let mut option = protocol.clone();
            if option.port.is_none() {
                option.port = self.open_port_matching(&protocol.name, &protocol.transport);
            }
            options.push(option);
        }
        if options.is_empty() {
            for port in &self.ports {
                if port.state == "open" {
                    let tls = port.tls.as_ref().map(|tls| tls.present || tls.handshake_complete).unwrap_or(false);
                    let name = protocol_from_banner(&port.banner, tls);
                    if name.is_empty() {
                        continue;
                    }
                    options.push(ProtocolEntry {
                        name,
                        port: Some(port.port),
                        transport: port.transport.clone(),
                        secure: if tls { Some(true) } else { None },
                        pairing_prompt: None,
                        auth: self.auth.method.clone(),
                    });
                }
            }
        }
        options
    }

    /// The first open port whose transport matches, when one is recorded.
    fn open_port_matching(&self, _protocol: &str, transport: &str) -> Option<u16> {
        self.ports
            .iter()
            .find(|port| {
                port.state == "open" && (transport.is_empty() || port.transport == transport)
            })
            .map(|port| port.port)
    }

    /// The port entry for one port number, when the map holds it.
    pub fn port_entry(&self, port: u16) -> Option<&PortEntry> {
        self.ports.iter().find(|entry| entry.port == port)
    }
}

/// The application protocol a banner identifies, when the map recorded only a
/// port. It names only what the banner literally shows, and it is the one
/// place that answers the question: a port probe's hint and the access option
/// the planner ranks both come from here, so the two can never drift apart.
///
/// A tls answer is not a protocol name. The secure transport is recorded on
/// the port's own tls facts and it narrows the name (`http/` over a secure
/// transport is `https`), but a service that shows nothing beyond a handshake
/// names no protocol, and the empty string says so rather than claiming "tls"
/// is something REA can plan over.
pub fn protocol_from_banner(banner: &str, tls: bool) -> String {
    let lowered = banner.trim().to_ascii_lowercase();
    if lowered.starts_with("http/") {
        return if tls { "https".to_owned() } else { "http".to_owned() };
    }
    if lowered.starts_with("rtsp/") {
        return "rtsp".to_owned();
    }
    if lowered.starts_with("ssh-") {
        return "ssh".to_owned();
    }
    if lowered.starts_with("+ok") {
        return "pop3".to_owned();
    }
    if lowered.starts_with("220 ") {
        return "smtp-or-ftp".to_owned();
    }
    String::new()
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

/// Read one saved map. `Ok(None)` means no file is there; a file that is
/// there but cannot be read as a map of this product is reported as an error
/// naming the path, so a damaged map never reads as an absent one.
pub fn load(device: &str) -> Result<Option<DeviceMap>, String> {
    let path = map_path(device)?;
    if !path.exists() {
        return Ok(None);
    }
    let Some(document) = knowledge::read_document(&path, MAX_MAP_BYTES) else {
        return Err(format!(
            "the device map {} is not readable as a map document (it may be damaged or over the {MAX_MAP_BYTES} byte ceiling)",
            path.display()
        ));
    };
    let Some(map) = DeviceMap::from_json(&document) else {
        return Err(format!(
            "the device map {} is not a {FORMAT} document of revision {FORMAT_REVISION}",
            path.display()
        ));
    };
    if map.device != device {
        return Err(format!(
            "the device map {} names the device {} rather than {device}",
            path.display(),
            map.device
        ));
    }
    Ok(Some(map))
}

/// Write one map atomically and refresh the network map so a saved device is
/// in the merged map the moment it is mapped.
pub fn store(map: &DeviceMap) -> Result<PathBuf, String> {
    let path = map_path(&map.device)?;
    knowledge::write_document(&path, &map.to_json(), MAX_MAP_BYTES)
        .map_err(|reason| format!("the device map was not written: {reason}"))?;
    let _ = crate::network_map::refresh();
    Ok(path)
}

/// Load-or-create, change, stamp the time, write. Every writer in this lane
/// goes through here, so `updated_at` and the network map stay in step.
pub fn update<F: FnOnce(&mut DeviceMap)>(device: &str, change: F) -> Result<DeviceMap, String> {
    let mut map = load(device)?.unwrap_or_else(|| DeviceMap::new(device));
    change(&mut map);
    let now = utc_timestamp();
    if map.created_at.is_empty() {
        map.created_at = now.clone();
    }
    map.updated_at = now;
    store(&map)?;
    Ok(map)
}

/// Every saved map in file-name order, plus the names of files that are there
/// but not readable as a map.
pub fn all() -> (Vec<DeviceMap>, Vec<String>) {
    let mut maps = Vec::new();
    let mut damaged = Vec::new();
    let Ok(entries) = std::fs::read_dir(map_root()) else {
        return (maps, damaged);
    };
    let mut names: Vec<String> = Vec::new();
    for entry in entries.flatten() {
        let file = entry.file_name().to_string_lossy().to_string();
        let Some(stem) = file.strip_suffix(".json") else { continue };
        names.push(stem.to_owned());
    }
    names.sort();
    for name in names {
        match load(&name) {
            Ok(Some(map)) => maps.push(map),
            Ok(None) => {}
            Err(_) => damaged.push(name),
        }
    }
    (maps, damaged)
}

// ---------------------------------------------------------------------------
// Serialization of the parts
// ---------------------------------------------------------------------------

fn evidence_json(item: &EvidenceItem) -> Json {
    obj(vec![("source", s(&item.source)), ("detail", s(&item.detail))])
}

fn evidence_from(value: &Json) -> Option<EvidenceItem> {
    if let Ok(text) = value.text() {
        return Some(EvidenceItem { source: String::new(), detail: text.to_owned() });
    }
    Some(EvidenceItem { source: text_field(value, "source"), detail: text_field(value, "detail") })
}

fn protocol_json(item: &ProtocolEntry) -> Json {
    obj(vec![
        ("name", s(&item.name)),
        ("port", item.port.map(|port| Num(port.to_string())).unwrap_or(Null)),
        ("transport", s(&item.transport)),
        ("secure", item.secure.map(Bool).unwrap_or(Null)),
        ("pairing_prompt", item.pairing_prompt.map(Bool).unwrap_or(Null)),
        ("auth", s(&item.auth)),
    ])
}

fn protocol_from(value: &Json) -> Option<ProtocolEntry> {
    if let Ok(text) = value.text() {
        return Some(ProtocolEntry { name: text.to_owned(), ..ProtocolEntry::default() });
    }
    let name = value.get("name").ok()?.text().ok()?.to_owned();
    Some(ProtocolEntry {
        name,
        port: value.get("port").ok().and_then(json_port),
        transport: text_field(value, "transport"),
        secure: value.get("secure").ok().and_then(|item| item.bool().ok()),
        pairing_prompt: value.get("pairing_prompt").ok().and_then(|item| item.bool().ok()),
        auth: text_field(value, "auth"),
    })
}

fn tls_json(item: &TlsFacts) -> Json {
    obj(vec![
        ("present", Bool(item.present)),
        ("version", s(&item.version)),
        ("cipher", s(&item.cipher)),
        ("hello_detail", s(&item.hello_detail)),
        ("handshake_complete", Bool(item.handshake_complete)),
        ("handshake_detail", s(&item.handshake_detail)),
        (
            "certificate",
            match &item.certificate {
                Some(certificate) => certificate_json(certificate),
                None => Null,
            },
        ),
    ])
}

fn certificate_json(item: &CertificateFacts) -> Json {
    obj(vec![
        ("sha256", s(&item.sha256)),
        ("subject", s(&item.subject)),
        ("issuer", s(&item.issuer)),
        ("common_name", s(&item.common_name)),
        ("dns_names", Arr(item.dns_names.iter().map(|name| s(name)).collect())),
        ("ip_addresses", Arr(item.ip_addresses.iter().map(|name| s(name)).collect())),
        ("not_before", Num(item.not_before.to_string())),
        ("not_after", Num(item.not_after.to_string())),
        ("is_ca", Bool(item.is_ca)),
        ("public_key", item.public_key.clone()),
        ("der_bytes", Num(item.der_bytes.to_string())),
    ])
}

fn tls_from(value: &Json) -> Option<TlsFacts> {
    if matches!(value, Null) {
        return None;
    }
    Some(TlsFacts {
        present: value.get("present").ok().and_then(|item| item.bool().ok()).unwrap_or(false),
        version: text_field(value, "version"),
        cipher: text_field(value, "cipher"),
        hello_detail: text_field(value, "hello_detail"),
        handshake_complete: value
            .get("handshake_complete")
            .ok()
            .and_then(|item| item.bool().ok())
            .unwrap_or(false),
        handshake_detail: text_field(value, "handshake_detail"),
        certificate: match value.get("certificate").ok() {
            Some(certificate) if !matches!(certificate, Null) => Some(CertificateFacts {
                sha256: text_field(certificate, "sha256"),
                subject: text_field(certificate, "subject"),
                issuer: text_field(certificate, "issuer"),
                common_name: text_field(certificate, "common_name"),
                dns_names: texts_json(certificate, "dns_names"),
                ip_addresses: texts_json(certificate, "ip_addresses"),
                not_before: number_i64(certificate, "not_before"),
                not_after: number_i64(certificate, "not_after"),
                is_ca: certificate.get("is_ca").ok().and_then(|item| item.bool().ok()).unwrap_or(false),
                public_key: certificate.get("public_key").cloned().unwrap_or(Null),
                der_bytes: number_i64(certificate, "der_bytes").max(0) as u64,
            }),
            _ => None,
        },
    })
}

fn port_json(item: &PortEntry) -> Json {
    obj(vec![
        ("port", Num(item.port.to_string())),
        ("transport", s(&item.transport)),
        ("state", s(&item.state)),
        ("banner", s(&item.banner)),
        (
            "tls",
            match &item.tls {
                Some(tls) => tls_json(tls),
                None => Null,
            },
        ),
    ])
}

fn port_from(value: &Json) -> Option<PortEntry> {
    Some(PortEntry {
        port: json_port(value.get("port").ok()?)?,
        transport: text_field(value, "transport"),
        state: text_field(value, "state"),
        banner: text_field(value, "banner"),
        tls: value.get("tls").ok().and_then(tls_from),
    })
}

fn auth_json(item: &AuthEntry) -> Json {
    obj(vec![("method", s(&item.method)), ("how_obtained", s(&item.how_obtained))])
}

fn auth_from(value: &Json) -> AuthEntry {
    AuthEntry { method: text_field(value, "method"), how_obtained: text_field(value, "how_obtained") }
}

fn command_json(item: &CommandEntry) -> Json {
    obj(vec![
        ("name", s(&item.name)),
        ("wire_form", s(&item.wire_form)),
        ("expected_response", s(&item.expected_response)),
    ])
}

fn command_from(value: &Json) -> Option<CommandEntry> {
    Some(CommandEntry {
        name: value.get("name").ok()?.text().ok()?.to_owned(),
        wire_form: text_field(value, "wire_form"),
        expected_response: text_field(value, "expected_response"),
    })
}

fn verification_json(item: &VerificationEntry) -> Json {
    obj(vec![("name", s(&item.name)), ("check", s(&item.check)), ("expected", s(&item.expected))])
}

fn verification_from(value: &Json) -> Option<VerificationEntry> {
    Some(VerificationEntry {
        name: value.get("name").ok()?.text().ok()?.to_owned(),
        check: text_field(value, "check"),
        expected: text_field(value, "expected"),
    })
}

fn prior_art_json(item: &PriorArtEntry) -> Json {
    obj(vec![
        ("title", s(&item.title)),
        ("link", s(&item.link)),
        ("summary", s(&item.summary)),
        ("kind", s(&item.kind)),
    ])
}

fn prior_art_from(value: &Json) -> Option<PriorArtEntry> {
    if let Ok(link) = value.text() {
        return Some(PriorArtEntry { link: link.to_owned(), ..PriorArtEntry::default() });
    }
    Some(PriorArtEntry {
        title: text_field(value, "title"),
        link: text_field(value, "link"),
        summary: text_field(value, "summary"),
        kind: text_field(value, "kind"),
    })
}

fn probe_run_json(item: &ProbeRunEntry) -> Json {
    obj(vec![
        ("probe", s(&item.probe)),
        ("target", s(&item.target)),
        ("at", s(&item.at)),
        ("result", s(&item.result)),
        ("findings", Arr(item.findings.iter().map(|finding| s(finding)).collect())),
    ])
}

fn probe_run_from(value: &Json) -> Option<ProbeRunEntry> {
    Some(ProbeRunEntry {
        probe: value.get("probe").ok()?.text().ok()?.to_owned(),
        target: text_field(value, "target"),
        at: text_field(value, "at"),
        result: text_field(value, "result"),
        findings: texts_json(value, "findings"),
    })
}

fn text_field(value: &Json, key: &str) -> String {
    value
        .get(key)
        .ok()
        .and_then(|item| item.text().ok())
        .unwrap_or("")
        .to_owned()
}

fn texts_json(value: &Json, key: &str) -> Vec<String> {
    value
        .get(key)
        .ok()
        .and_then(|item| item.array().ok())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.text().ok().map(|text| text.to_owned()))
                .collect()
        })
        .unwrap_or_default()
}

fn number_i64(value: &Json, key: &str) -> i64 {
    match value.get(key) {
        Ok(Num(raw)) | Ok(Str(raw)) => raw.parse::<i64>().unwrap_or(0),
        _ => 0,
    }
}

fn array_field<'a>(value: &'a Json, key: &str) -> &'a [Json] {
    match value.get(key) {
        Ok(Arr(items)) => items.as_slice(),
        _ => &[],
    }
}

fn json_port(value: &Json) -> Option<u16> {
    match value {
        Num(raw) | Str(raw) => raw.parse::<i64>().ok().and_then(|port| u16::try_from(port).ok()),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Tool handlers
// ---------------------------------------------------------------------------

/// The save handler, for a sibling module's tests that need a saved map.
#[cfg(test)]
pub fn save_device_map_for_test(args: &Json) -> Result<Json, String> {
    save_device_map(args)
}

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "save_device_map" => save_device_map(args),
        "read_device_map" => read_device_map(args),
        "list_device_maps" => list_device_maps(args),
        other => Err(format!("{other} is not provided by the device map lane")),
    }
}

fn required_text(args: &Json, key: &str) -> Result<String, String> {
    let value = args
        .get(key)
        .map_err(|_| format!("{key} is required"))?;
    let text = value.text().map_err(|_| format!("{key} must be text"))?.trim().to_owned();
    if text.is_empty() {
        return Err(format!("{key} must not be empty"));
    }
    if text.len() > MAX_TEXT {
        return Err(format!("{key} is {} bytes; the bound is {MAX_TEXT}", text.len()));
    }
    Ok(text)
}

fn optional_text(args: &Json, key: &str) -> Option<String> {
    match args.get(key) {
        Ok(Null) => None,
        Ok(value) => match value.text() {
            Ok(text) => Some(text.trim().to_owned()),
            Err(_) => None,
        },
        Err(_) => None,
    }
}

fn optional_port(args: &Json, key: &str) -> Result<Option<u16>, String> {
    match args.get(key) {
        Err(_) | Ok(Null) => Ok(None),
        Ok(value) => match json_port(value) {
            Some(port) if port >= 1 => Ok(Some(port)),
            _ => Err(format!("{key} must be a port number from 1 to 65535")),
        },
    }
}

fn optional_flag(args: &Json, key: &str) -> Result<Option<bool>, String> {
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

fn optional_array<'a>(args: &'a Json, key: &str) -> Result<Option<&'a [Json]>, String> {
    match args.get(key) {
        Err(_) | Ok(Null) => Ok(None),
        Ok(Arr(items)) => Ok(Some(items.as_slice())),
        _ => Err(format!("{key} must be an array")),
    }
}

fn parse_evidence(value: &Json) -> Result<EvidenceItem, String> {
    if let Ok(text) = value.text() {
        return Ok(EvidenceItem { source: String::new(), detail: text.to_owned() });
    }
    if !matches!(value, Obj(_)) {
        return Err("each evidence entry must be text or an object with source and detail".to_owned());
    }
    Ok(EvidenceItem { source: text_field(value, "source"), detail: text_field(value, "detail") })
}

fn parse_protocol(value: &Json) -> Result<ProtocolEntry, String> {
    if let Ok(text) = value.text() {
        let name = text.trim().to_owned();
        if name.is_empty() {
            return Err("a protocol name must not be empty".to_owned());
        }
        return Ok(ProtocolEntry { name, ..ProtocolEntry::default() });
    }
    if !matches!(value, Obj(_)) {
        return Err("each protocol entry must be a name or an object with a name".to_owned());
    }
    let name = value
        .get("name")
        .map_err(|_| "each protocol entry needs a name".to_owned())?
        .text()
        .map_err(|_| "a protocol name must be text".to_owned())?
        .trim()
        .to_owned();
    if name.is_empty() {
        return Err("a protocol name must not be empty".to_owned());
    }
    Ok(ProtocolEntry {
        name,
        port: optional_port(value, "port")?,
        transport: optional_text(value, "transport").unwrap_or_default(),
        secure: optional_flag(value, "secure")?,
        pairing_prompt: optional_flag(value, "pairing_prompt")?,
        auth: optional_text(value, "auth").unwrap_or_default(),
    })
}

fn parse_port(value: &Json) -> Result<PortEntry, String> {
    if !matches!(value, Obj(_)) {
        return Err("each port entry must be an object".to_owned());
    }
    let port = optional_port(value, "port")?.ok_or("each port entry needs a port number")?;
    Ok(PortEntry {
        port,
        transport: optional_text(value, "transport").unwrap_or_default(),
        state: optional_text(value, "state").unwrap_or_default(),
        banner: optional_text(value, "banner").unwrap_or_default(),
        tls: value.get("tls").ok().and_then(tls_from),
    })
}

fn parse_command(value: &Json) -> Result<CommandEntry, String> {
    if !matches!(value, Obj(_)) {
        return Err("each command entry must be an object".to_owned());
    }
    let name = value
        .get("name")
        .map_err(|_| "each command entry needs a name".to_owned())?
        .text()
        .map_err(|_| "a command name must be text".to_owned())?
        .trim()
        .to_owned();
    if name.is_empty() {
        return Err("a command name must not be empty".to_owned());
    }
    Ok(CommandEntry {
        name,
        wire_form: optional_text(value, "wire_form").unwrap_or_default(),
        expected_response: optional_text(value, "expected_response").unwrap_or_default(),
    })
}

fn parse_verification(value: &Json) -> Result<VerificationEntry, String> {
    if !matches!(value, Obj(_)) {
        return Err("each verification entry must be an object".to_owned());
    }
    let name = value
        .get("name")
        .map_err(|_| "each verification entry needs a name".to_owned())?
        .text()
        .map_err(|_| "a verification name must be text".to_owned())?
        .trim()
        .to_owned();
    if name.is_empty() {
        return Err("a verification name must not be empty".to_owned());
    }
    Ok(VerificationEntry {
        name,
        check: optional_text(value, "check").unwrap_or_default(),
        expected: optional_text(value, "expected").unwrap_or_default(),
    })
}

fn parse_prior_art(value: &Json) -> Result<PriorArtEntry, String> {
    if let Ok(link) = value.text() {
        let link = link.trim().to_owned();
        if link.is_empty() {
            return Err("a prior art link must not be empty".to_owned());
        }
        return Ok(PriorArtEntry { link, ..PriorArtEntry::default() });
    }
    if !matches!(value, Obj(_)) {
        return Err("each prior art entry must be a link or an object with a link".to_owned());
    }
    let link = value
        .get("link")
        .map_err(|_| "each prior art entry needs a link".to_owned())?
        .text()
        .map_err(|_| "a prior art link must be text".to_owned())?
        .trim()
        .to_owned();
    if link.is_empty() {
        return Err("a prior art link must not be empty".to_owned());
    }
    Ok(PriorArtEntry {
        title: optional_text(value, "title").unwrap_or_default(),
        link,
        summary: optional_text(value, "summary").unwrap_or_default(),
        kind: optional_text(value, "kind").unwrap_or_default(),
    })
}

/// One probe-run row as a caller supplies it. A row names the probe that ran;
/// the target, the time, the result line and the findings are its ledger.
fn parse_probe_run(value: &Json) -> Result<ProbeRunEntry, String> {
    if !matches!(value, Obj(_)) {
        return Err("each probes_run row must be an object naming the probe that ran".to_owned());
    }
    let probe = optional_text(value, "probe")
        .ok_or_else(|| "each probes_run row needs the name of the probe that ran".to_owned())?;
    let probe = probe.trim().to_owned();
    if probe.is_empty() {
        return Err("each probes_run row needs the name of the probe that ran".to_owned());
    }
    Ok(ProbeRunEntry {
        probe,
        target: optional_text(value, "target").unwrap_or_default(),
        at: optional_text(value, "at").unwrap_or_default(),
        result: optional_text(value, "result").unwrap_or_default(),
        findings: texts_json(value, "findings"),
    })
}

/// Save or update one device map. Only the fields the caller supplies are
/// replaced; a field the caller omits keeps what the saved map already holds,
/// so a probe that adds ports does not erase the prior art.
fn save_device_map(args: &Json) -> Result<Json, String> {
    let device = required_text(args, "device")?;
    check_device_id(&device)?;
    let kind = optional_text(args, "kind");
    let address = optional_text(args, "address");
    let evidence = match optional_array(args, "evidence")? {
        Some(items) => Some(items.iter().map(parse_evidence).collect::<Result<Vec<_>, _>>()?),
        None => None,
    };
    let protocols = match optional_array(args, "protocols")? {
        Some(items) => Some(items.iter().map(parse_protocol).collect::<Result<Vec<_>, _>>()?),
        None => None,
    };
    let ports = match optional_array(args, "ports")? {
        Some(items) => Some(items.iter().map(parse_port).collect::<Result<Vec<_>, _>>()?),
        None => None,
    };
    let auth = match args.get("auth") {
        Err(_) | Ok(Null) => None,
        Ok(Obj(_)) => Some(AuthEntry {
            method: optional_text(args.get("auth").unwrap(), "method").unwrap_or_default(),
            how_obtained: optional_text(args.get("auth").unwrap(), "how_obtained").unwrap_or_default(),
        }),
        Ok(_) => return Err("auth must be an object with method and how_obtained".to_owned()),
    };
    let commands = match optional_array(args, "commands")? {
        Some(items) => Some(items.iter().map(parse_command).collect::<Result<Vec<_>, _>>()?),
        None => None,
    };
    let verification = match optional_array(args, "verification")? {
        Some(items) => Some(items.iter().map(parse_verification).collect::<Result<Vec<_>, _>>()?),
        None => None,
    };
    let prior_art = match optional_array(args, "prior_art")? {
        Some(items) => Some(items.iter().map(parse_prior_art).collect::<Result<Vec<_>, _>>()?),
        None => None,
    };
    let probes_run = match optional_array(args, "probes_run")? {
        Some(items) => Some(items.iter().map(parse_probe_run).collect::<Result<Vec<_>, _>>()?),
        None => None,
    };
    let mut replaced: Vec<String> = Vec::new();
    let map = update(&device, |map| {
        if let Some(kind) = &kind {
            map.kind = kind.clone();
            replaced.push("kind".to_owned());
        }
        if let Some(address) = &address {
            map.address = address.clone();
            replaced.push("address".to_owned());
        }
        if let Some(items) = evidence {
            map.evidence = items;
            replaced.push("evidence".to_owned());
        }
        if let Some(items) = protocols {
            map.protocols = items;
            replaced.push("protocols".to_owned());
        }
        if let Some(items) = ports {
            map.ports = items;
            replaced.push("ports".to_owned());
        }
        if let Some(auth) = &auth {
            map.auth = auth.clone();
            replaced.push("auth".to_owned());
        }
        if let Some(items) = commands {
            map.commands = items;
            replaced.push("commands".to_owned());
        }
        if let Some(items) = verification {
            map.verification = items;
            replaced.push("verification".to_owned());
        }
        if let Some(items) = prior_art {
            map.prior_art = items;
            replaced.push("prior_art".to_owned());
        }
        if let Some(items) = probes_run {
            map.probes_run = items;
            replaced.push("probes_run".to_owned());
        }
    })?;
    let path = map_path(&device)?;
    let network = crate::network_map::snapshot_summary();
    Ok(obj(vec![
        ("device", s(&device)),
        ("saved", Bool(true)),
        ("path", s(&path.display().to_string())),
        ("updated_fields", Arr(replaced.iter().map(|item| s(item)).collect())),
        ("created_at", s(&map.created_at)),
        ("updated_at", s(&map.updated_at)),
        ("map", map.to_json()),
        ("network_map", network),
        (
            "statement",
            s("the map is saved as one JSON document per device id; commands recorded in the map are reference data for the agent and REA never sends them"),
        ),
    ]))
}

fn read_device_map(args: &Json) -> Result<Json, String> {
    let device = required_text(args, "device")?;
    let path = map_path(&device)?;
    match load(&device)? {
        Some(map) => Ok(obj(vec![
            ("device", s(&device)),
            ("found", Bool(true)),
            ("path", s(&path.display().to_string())),
            ("updated_at", s(&map.updated_at)),
            ("map", map.to_json()),
            (
                "statement",
                s("the saved map is returned as stored; no probe was run to answer this read"),
            ),
        ])),
        None => Ok(obj(vec![
            ("device", s(&device)),
            ("found", Bool(false)),
            ("path", s(&path.display().to_string())),
            ("statement", s("no device map is saved for this device id")),
        ])),
    }
}

fn list_device_maps(_args: &Json) -> Result<Json, String> {
    let (maps, damaged) = all();
    let rows: Vec<Json> = maps
        .iter()
        .map(|map| {
            obj(vec![
                ("device", s(&map.device)),
                ("kind", s(&map.kind)),
                ("address", s(&map.address)),
                ("ports", Num(map.ports.len().to_string())),
                ("protocols", Num(map.protocols.len().to_string())),
                ("commands", Num(map.commands.len().to_string())),
                ("prior_art", Num(map.prior_art.len().to_string())),
                ("updated_at", s(&map.updated_at)),
            ])
        })
        .collect();
    Ok(obj(vec![
        ("store", s(&map_root().display().to_string())),
        ("count", Num(maps.len().to_string())),
        ("maps", Arr(rows)),
        (
            "unreadable",
            Arr(damaged.iter().map(|name| s(name)).collect()),
        ),
    ]))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::perf::REA_DATA_DIR_TEST_LOCK;
    use std::sync::MutexGuard;

    /// A private data root for one test, under the project's fixture tree.
    struct FixtureRoot {
        _gate: MutexGuard<'static, ()>,
        path: PathBuf,
    }

    impl FixtureRoot {
        fn new(name: &str) -> FixtureRoot {
            let gate = REA_DATA_DIR_TEST_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
            let path = crate::root_hygiene::test_fixture_root(&format!("iotmap-{name}"));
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

    fn fixture_map() -> Json {
        obj(vec![
            ("device", s("fixture-tv")),
            ("kind", s("tv")),
            ("address", s("127.0.0.1")),
            (
                "evidence",
                Arr(vec![obj(vec![
                    ("source", s("advertised-service")),
                    ("detail", s("_fixture._tcp.local answered with the model name")),
                ])]),
            ),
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
                    ("method", s("token exchanged over the secure channel")),
                    ("how_obtained", s("the token is minted by the service and displayed by the device")),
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
            ("prior_art", Arr(vec![s("https://example.invalid/fixture-binding")])),
        ])
    }

    #[test]
    fn a_saved_map_round_trips_every_ledger_field() {
        let _root = FixtureRoot::new("roundtrip");
        let saved = save_device_map(&fixture_map()).expect("the map saves");
        assert_eq!(saved.get("saved").unwrap(), &Bool(true));
        let read = read_device_map(&obj(vec![("device", s("fixture-tv"))])).expect("the map reads");
        assert_eq!(read.get("found").unwrap(), &Bool(true));
        let map = read.get("map").unwrap();
        for field in [
            "device", "address", "evidence", "protocols", "ports", "auth", "commands", "verification",
            "prior_art", "probes_run", "created_at", "updated_at",
        ] {
            assert!(map.get(field).is_ok(), "the saved map carries {field}");
        }
        let protocol = map.get("protocols").unwrap().array().unwrap()[0].clone();
        assert_eq!(protocol.get("name").unwrap().text().unwrap(), "fixture-json");
        let auth = map.get("auth").unwrap();
        assert_eq!(auth.get("method").unwrap().text().unwrap(), "token exchanged over the secure channel");
        assert!(!auth.get("how_obtained").unwrap().text().unwrap().is_empty());
        let command = map.get("commands").unwrap().array().unwrap()[0].clone();
        assert_eq!(command.get("name").unwrap().text().unwrap(), "set-input");
        assert!(!command.get("wire_form").unwrap().text().unwrap().is_empty());
        assert!(!command.get("expected_response").unwrap().text().unwrap().is_empty());
        let port = map.get("ports").unwrap().array().unwrap()[0].clone();
        assert_eq!(port.get("state").unwrap().text().unwrap(), "open");
    }

    #[test]
    fn an_update_keeps_the_fields_the_caller_did_not_supply() {
        let _root = FixtureRoot::new("partial-update");
        save_device_map(&fixture_map()).expect("the map saves");
        let second = obj(vec![
            ("device", s("fixture-tv")),
            ("probes_run", Arr(vec![obj(vec![
                ("probe", s("tcp-connect")),
                ("target", s("127.0.0.1:8443")),
                ("at", s("2026-12-23T00:00:00Z")),
                ("result", s("open")),
            ])])),
        ]);
        save_device_map(&second).expect("the probe row saves");
        let map = load("fixture-tv").expect("the map loads").expect("the map is there");
        assert_eq!(map.protocols.len(), 2, "the protocols survive a probe row save");
        assert_eq!(map.commands.len(), 1, "the commands survive a probe row save");
        assert_eq!(map.probes_run.len(), 1);
        assert_eq!(map.prior_art.len(), 1);
        assert!(!map.created_at.is_empty());
        assert!(map.updated_at >= map.created_at);
    }

    #[test]
    fn a_device_id_may_not_be_a_path_and_a_damaged_map_is_not_an_absent_map() {
        let _root = FixtureRoot::new("refusals");
        assert!(check_device_id("../escape").is_err());
        assert!(check_device_id("a/b").is_err());
        assert!(check_device_id("").is_err());
        assert!(save_device_map(&obj(vec![("device", s("../escape"))])).is_err());
        let path = map_path("fixture-light").expect("a plain id");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"{not json").unwrap();
        let refusal = load("fixture-light").expect_err("a damaged map is reported, never read as empty");
        assert!(refusal.contains("fixture-light.json"), "{refusal}");
        // A well-formed JSON document of another format is refused by name too.
        std::fs::write(&path, br#"{"format":"something-else","format_revision":1,"device":"fixture-light"}"#).unwrap();
        assert!(load("fixture-light").is_err());
    }

    #[test]
    fn the_list_names_saved_maps_and_the_unreadable_ones() {
        let _root = FixtureRoot::new("list");
        save_device_map(&fixture_map()).expect("the map saves");
        let damaged = map_path("fixture-broken").unwrap();
        std::fs::create_dir_all(damaged.parent().unwrap()).unwrap();
        std::fs::write(&damaged, b"not a map").unwrap();
        let listed = list_device_maps(&obj(vec![])).expect("the list answers");
        assert_eq!(listed.get("count").unwrap(), &Num("1".to_owned()));
        assert_eq!(listed.get("unreadable").unwrap().array().unwrap().len(), 1);
        let row = listed.get("maps").unwrap().array().unwrap()[0].clone();
        assert_eq!(row.get("device").unwrap().text().unwrap(), "fixture-tv");
        assert_eq!(row.get("kind").unwrap().text().unwrap(), "tv");
    }

    #[test]
    fn options_come_from_recorded_protocols_or_open_ports() {
        let _root = FixtureRoot::new("options");
        save_device_map(&fixture_map()).expect("the map saves");
        let map = load("fixture-tv").unwrap().unwrap();
        let options = map.access_options();
        assert_eq!(options.len(), 2);
        assert_eq!(options[0].name, "fixture-json");
        assert_eq!(options[0].port, Some(8443));
        assert_eq!(options[0].secure, Some(true));
        assert_eq!(options[0].pairing_prompt, Some(false));

        // A map with no recorded protocol yields one option per open port and
        // names the protocol only from what the banner or TLS facts show.
        let port_only = obj(vec![
            ("device", s("fixture-hub")),
            ("kind", s("hub")),
            ("address", s("127.0.0.1")),
            ("ports", Arr(vec![obj(vec![
                ("port", Num("8080".into())),
                ("transport", s("tcp")),
                ("state", s("open")),
                ("banner", s("HTTP/1.1 200 OK")),
            ])])),
        ]);
        save_device_map(&port_only).expect("the port map saves");
        let map = load("fixture-hub").unwrap().unwrap();
        let options = map.access_options();
        assert_eq!(options.len(), 1);
        assert_eq!(options[0].name, "http");
        assert_eq!(options[0].port, Some(8080));
    }

    #[test]
    fn a_port_that_shows_no_protocol_is_evidence_and_never_an_access_option() {
        // A service that answers a tls handshake and greets with a banner REA
        // cannot name is a real observation: the port, its banner and its
        // certificate belong in the map. It is not an access option, because
        // no step, command or check can be written for a protocol nobody
        // identified, and a plan built on "something answered" would be a
        // guess presented as a method. Such a device is what the
        // unmapped-device report is for.
        let _root = FixtureRoot::new("no-option");
        let tls_only = obj(vec![
            ("device", s("fixture-mystery")),
            ("kind", s("mystery-hub")),
            ("address", s("127.0.0.1")),
            (
                "ports",
                Arr(vec![obj(vec![
                    ("port", Num("8443".into())),
                    ("transport", s("tcp")),
                    ("state", s("open")),
                    ("banner", s("MAGIC/1.0")),
                    (
                        "tls",
                        obj(vec![("present", Bool(true)), ("handshake_complete", Bool(true))]),
                    ),
                ])]),
            ),
        ]);
        save_device_map(&tls_only).expect("the mystery map saves");
        let map = load("fixture-mystery").unwrap().unwrap();
        assert_eq!(map.ports.len(), 1, "the port observation is kept");
        assert_eq!(map.ports[0].banner, "MAGIC/1.0", "the banner is kept");
        assert!(
            map.ports[0].tls.as_ref().map(|tls| tls.present).unwrap_or(false),
            "the tls fact is kept on the port"
        );
        assert!(
            map.access_options().is_empty(),
            "no protocol was named, so there is no access option to plan over: {:?}",
            map.access_options().iter().map(|option| option.name.clone()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn the_banner_reading_names_only_what_the_banner_shows() {
        // One authority answers what a banner identifies, for the probe's hint
        // and for the planner's option alike.
        assert_eq!(protocol_from_banner("HTTP/1.1 200 OK", false), "http");
        assert_eq!(protocol_from_banner("HTTP/1.1 200 OK", true), "https");
        assert_eq!(protocol_from_banner("RTSP/1.0 200 OK", false), "rtsp");
        assert_eq!(protocol_from_banner("SSH-2.0-OpenSSH_9.6", false), "ssh");
        assert_eq!(protocol_from_banner("+OK POP3 ready", false), "pop3");
        assert_eq!(protocol_from_banner("220 (vsFTPd 3.0.5)", false), "smtp-or-ftp");
        assert_eq!(protocol_from_banner("MAGIC/1.0", false), "", "an unknown banner names nothing");
        assert_eq!(
            protocol_from_banner("MAGIC/1.0", true),
            "",
            "a tls answer alone is the transport, not a protocol to plan over"
        );
        assert_eq!(protocol_from_banner("", true), "");
    }
}
