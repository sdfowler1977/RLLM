//! The access plan assembled from what the probes observed.
//!
//! A plan names the endpoint, the transport, the protocol, the handshake to
//! perform, the paths that answered, and the order to visit them. It is the
//! blueprint a caller builds a connector from; it carries no connection.

use crate::Json::*;
use crate::{obj, s, Json};

/// The marker a requirement carries when it needs a human at the device
/// before the transport can be used. A study-derived requirement that names
/// a consent window starts with it, so the plan's constraint check reads a
/// declared fact rather than guessing from prose.
pub const HUMAN_CONSENT_REQUIREMENT: &str = "human_consent_window";

/// The caller's limits on the plan. A limit the caller does not name is not
/// applied: the plan is built over everything the engine observed.
#[derive(Clone, Copy, Debug)]
pub struct Constraints {
    /// Whether a human can act on the device. When this is false, a
    /// transport that needs a human consent window is excluded and the
    /// ranking is recomputed over what is left, so changing the constraint
    /// changes the pick and not only the order.
    pub human_pairing_prompt: bool,
}

impl Default for Constraints {
    fn default() -> Self {
        Constraints { human_pairing_prompt: true }
    }
}

pub struct PathFinding {
    pub path: String,
    pub status: u16,
    pub kind: &'static str,
    pub title: Option<String>,
}

pub struct Service {
    pub host: String,
    pub port: u16,
    pub transport: String,
    pub protocol: String,
    pub secure: bool,
    pub banner: Option<String>,
    pub server_banner: Option<String>,
    pub tls_version: Option<String>,
    pub tls_cipher: Option<String>,
    pub paths: Vec<PathFinding>,
    pub identity: Vec<(String, String)>,
    pub requirements: Vec<String>,
    pub notes: Vec<String>,
    /// Handshake steps supplied by a study-derived grammar.
    /// Empty means "use the built-in recipe for this protocol".
    pub handshake_steps: Vec<Json>,
    /// The device description facts the engine observed for this service.
    /// The plan evaluates them with the caller's action preference; None
    /// when the service stated no device description.
    pub evidence: Option<crate::owner_device::DeviceEvidence>,
    /// The evaluation rendered from the evidence under the caller's action
    /// preference: the connection label, the action list, and the conclusion
    /// the confirmed evidence supports. None when the service stated no
    /// device description or the plan has not run.
    pub evaluation: Option<crate::owner_device::DeviceEvaluation>,
}

impl Service {
    pub fn endpoint(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    pub fn has_path(&self) -> bool {
        self.paths.iter().any(|item| item.kind == "present")
    }

    /// The plan prefers a service that answers in a known protocol with a
    /// known path, then one that answers in a known protocol, then the rest.
    pub fn rank(&self) -> (u32, u32, u32) {
        let protocol = match self.protocol.as_str() {
            "http" | "https" | "rpc-json" => 3,
            "websocket" | "session-json" => 2,
            "ssh" => 2,
            "tls" | "datagram" => 1,
            _ => 0,
        };
        let paths = if self.has_path() { 1 } else { 0 };
        let identity = if self.identity.is_empty() { 0 } else { 1 };
        (protocol, paths, identity)
    }

    /// Why this service ranks where it does. The words are generated from the
    /// same three numbers `rank()` returns, so the order and the reason can
    /// never disagree.
    pub fn rank_reason(&self) -> String {
        let (protocol, paths, identity) = self.rank();
        let mut reason = match protocol {
            3 => "structured request/response",
            2 => "structured, but needs a session",
            1 => "a byte stream with no request/response framing",
            _ => "no known protocol",
        }
        .to_owned();
        if self.secure {
            reason.push_str(" over an encrypted channel");
        }
        reason.push_str(if paths == 1 {
            "; answers on a known path"
        } else {
            "; no known path answered"
        });
        reason.push_str(if identity == 1 {
            "; the service states its identity"
        } else {
            "; the service states no identity"
        });
        reason
    }

    /// True when this service needs a human to act on the device before it
    /// can be used. The requirement names itself with the marker below, so
    /// the check never guesses from prose.
    pub fn needs_human(&self) -> bool {
        self.requirements
            .iter()
            .any(|item| item.starts_with(HUMAN_CONSENT_REQUIREMENT))
    }

    pub fn handshake(&self) -> Vec<Json> {
        if !self.handshake_steps.is_empty() {
            return self.handshake_steps.clone();
        }
        let mut steps = Vec::new();
        match self.protocol.as_str() {
            "http" => {
                steps.push(obj(vec![
                    ("step", s("connect")),
                    ("detail", s(&format!("open a tcp connection to {}", self.endpoint()))),
                ]));
                steps.push(obj(vec![
                    ("step", s("request")),
                    ("detail", s(&format!("send \"GET {} HTTP/1.1\" with \"Host: {}\"", self.paths.first().map(|item| item.path.clone()).unwrap_or_else(|| "/".to_owned()), self.endpoint()))),
                ]));
                steps.push(obj(vec![
                    ("step", s("expect")),
                    ("detail", s("an HTTP status line followed by the response body")),
                ]));
            }
            "https" => {
                steps.push(obj(vec![
                    ("step", s("connect")),
                    ("detail", s(&format!("open a tcp connection to {}", self.endpoint()))),
                ]));
                steps.push(obj(vec![
                    ("step", s("handshake")),
                    ("detail", s("complete a tls handshake with the certificate the service presents")),
                ]));
                steps.push(obj(vec![
                    ("step", s("request")),
                    ("detail", s(&format!("send \"GET {} HTTP/1.1\" with \"Host: {}\" over the encrypted channel", self.paths.first().map(|item| item.path.clone()).unwrap_or_else(|| "/".to_owned()), self.endpoint()))),
                ]));
            }
            "websocket" => {
                steps.push(obj(vec![
                    ("step", s("connect")),
                    ("detail", s(&format!("open a tcp connection to {}", self.endpoint()))),
                ]));
                steps.push(obj(vec![
                    ("step", s("handshake")),
                    ("detail", s("send an HTTP upgrade request with \"Connection: Upgrade\" and \"Upgrade: websocket\"")),
                ]));
                steps.push(obj(vec![
                    ("step", s("expect")),
                    ("detail", s("a 101 response with the negotiated websocket key")),
                ]));
            }
            "ssh" => {
                steps.push(obj(vec![
                    ("step", s("connect")),
                    ("detail", s(&format!("open a tcp connection to {}", self.endpoint()))),
                ]));
                steps.push(obj(vec![
                    ("step", s("banner")),
                    ("detail", s("read the service identification line, then send \"SSH-2.0-rea-access-engine\\r\\n\"")),
                ]));
                steps.push(obj(vec![
                    ("step", s("exchange")),
                    ("detail", s("perform the key exchange, then open a session channel")),
                ]));
            }
            "tls" => {
                steps.push(obj(vec![
                    ("step", s("connect")),
                    ("detail", s(&format!("open a tcp connection to {}", self.endpoint()))),
                ]));
                steps.push(obj(vec![
                    ("step", s("handshake")),
                    ("detail", s("complete a tls handshake with the certificate the service presents")),
                ]));
            }
            _ => {
                steps.push(obj(vec![
                    ("step", s("connect")),
                    ("detail", s(&format!("open a tcp connection to {}", self.endpoint()))),
                ]));
                steps.push(obj(vec![
                    ("step", s("observe")),
                    ("detail", s("read the bytes the service sends and match them against the recorded banner")),
                ]));
            }
        }
        steps
    }

    pub fn navigation(&self) -> Vec<Json> {
        let mut out = Vec::new();
        for path in &self.paths {
            let purpose = match path.kind {
                "present" => "the service answered on this path",
                "protected" => "the service answered with an access challenge on this path",
                "redirect" => "the service redirected to this path",
                "method-not-allowed" => "the service answered but refused this method on this path",
                _ => "the service answered on this path",
            };
            out.push(obj(vec![
                ("method", s("GET")),
                ("path", s(&path.path)),
                ("purpose", s(purpose)),
            ]));
        }
        if let Some(location) = self.paths.first().and_then(|item| item.title.clone()) {
            out.push(obj(vec![
                ("method", s("GET")),
                ("path", s(&location)),
                ("purpose", s("the address the service named")),
            ]));
        }
        out
    }

    pub fn to_json(&self) -> Json {
        let mut fields = vec![
            ("endpoint", s(&self.endpoint())),
            ("host", s(&self.host)),
            ("port", Num(self.port.to_string())),
            ("transport", s(&self.transport)),
            ("protocol", s(&self.protocol)),
            ("secure", Bool(self.secure)),
        ];
        if let Some(banner) = &self.banner {
            fields.push(("banner", s(banner)));
        }
        if let Some(server) = &self.server_banner {
            fields.push(("server", s(server)));
        }
        if let Some(version) = &self.tls_version {
            fields.push(("tls_version", s(version)));
        }
        if let Some(cipher) = &self.tls_cipher {
            fields.push(("tls_cipher", s(cipher)));
        }
        fields.push((
            "paths",
            Arr(self
                .paths
                .iter()
                .map(|path| {
                    let mut item = vec![
                        ("path", s(&path.path)),
                        ("status", Num(path.status.to_string())),
                        ("kind", s(path.kind)),
                    ];
                    if let Some(title) = &path.title {
                        item.push(("address", s(title)));
                    }
                    obj(item)
                })
                .collect()),
        ));
        if !self.identity.is_empty() {
            fields.push((
                "identity",
                Arr(self
                    .identity
                    .iter()
                    .map(|(key, value)| obj(vec![("field", s(key)), ("value", s(value))]))
                    .collect()),
            ));
        }
        if !self.requirements.is_empty() {
            fields.push(("requirements", Arr(self.requirements.iter().map(|item| s(item)).collect())));
        }
        if !self.notes.is_empty() {
            fields.push(("notes", Arr(self.notes.iter().map(|item| s(item)).collect())));
        }
        if let Some(evaluation) = &self.evaluation {
            fields.push(("evaluation", evaluation.to_json()));
        }
        fields.push(("rank_reason", s(&self.rank_reason())));
        obj(fields)
    }
}

pub fn build_plan(services: &[Service], target: &str, identity: Vec<(String, String)>, identity_source: &str) -> Json {
    build_plan_with_constraints(services, target, identity, identity_source, Constraints::default())
}

/// The plan over the services the constraints leave standing. A constraint
/// is applied before the ranking, so a service the caller cannot use is
/// excluded outright rather than ranked lower; the excluded service and the
/// reason it was excluded are named in the plan.
pub fn build_plan_with_constraints(
    services: &[Service],
    target: &str,
    identity: Vec<(String, String)>,
    identity_source: &str,
    constraints: Constraints,
) -> Json {
    let mut standing: Vec<&Service> = Vec::new();
    let mut excluded: Vec<Json> = Vec::new();
    for service in services {
        if !constraints.human_pairing_prompt && service.needs_human() {
            excluded.push(obj(vec![
                ("endpoint", s(&service.endpoint())),
                ("protocol", s(&service.protocol)),
                ("why", s("the transport needs a human at the device and the constraint says no human is available")),
            ]));
            continue;
        }
        standing.push(service);
    }
    let mut ranked: Vec<&Service> = standing;
    ranked.sort_by(|left, right| right.rank().cmp(&left.rank()));
    let recommended_service = ranked.first().copied();
    let recommended = recommended_service.map(|service| service.to_json());
    let alternatives: Vec<Json> = ranked
        .iter()
        .skip(1)
        .take(8)
        .map(|service| service.to_json())
        .collect();
    let identity_json = if identity.is_empty() {
        obj(vec![
            ("make", Null),
            ("model", Null),
            ("service", Null),
            ("source", s(identity_source)),
            ("facts", Arr(Vec::new())),
            ("resolved", Bool(false)),
        ])
    } else {
        let facts: Vec<Json> = identity
            .iter()
            .map(|(key, value)| obj(vec![("field", s(key)), ("value", s(value))]))
            .collect();
        obj(vec![
            ("make", identity_value(&identity, &["manufacturer", "manufacturerName", "vendor"])),
            ("model", identity_value(&identity, &["modelName", "model", "modelNumber", "modelDescription", "productName", "deviceName"])),
            ("service", identity_value(&identity, &["friendlyName", "friendly_name", "deviceName", "udn"])),
            ("source", s(identity_source)),
            ("facts", Arr(facts)),
            ("resolved", Bool(true)),
        ])
    };
    let mut fields = vec![("target", s(target)), ("identity", identity_json)];
    let mut plan = vec![
        ("recommended", recommended.unwrap_or(Null)),
        ("alternatives", Arr(alternatives)),
    ];
    // The visit order is named only when the recommended service has one.
    // A plan whose recommended service has no path stays byte for byte the
    // plan it was before this field existed.
    if let Some(service) = recommended_service {
        let navigation = service.navigation();
        if !navigation.is_empty() {
            plan.push(("navigation", Arr(navigation)));
        }
    }
    // The excluded key is present only when a constraint excluded a service.
    // Default constraints add no excluded key.
    if !excluded.is_empty() {
        plan.push(("excluded", Arr(excluded)));
    }
    fields.push(("access_plan", obj(plan)));
    obj(fields)
}

fn identity_value(identity: &[(String, String)], keys: &[&str]) -> Json {
    for key in keys {
        if let Some((_, value)) = identity.iter().find(|(name, _)| name == key) {
            return s(value);
        }
    }
    Null
}
