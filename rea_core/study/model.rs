//! The device-class model: what a class of devices can do, expressed as data.
//!
//! A model is the class, not a device. It names the capabilities the class
//! offers, the states each capability can be in, the commands that move it,
//! and the adapters that carry the traffic. Nothing in this file names a
//! device, a vendor or a protocol: the wire facts live in the grammar, and
//! the compiler below joins the two into the services a plan already ranks.

use crate::Json::*;
use crate::{obj, s, Json};
use crate::access_engine::plan;

use super::grammar::{ConsentSpec, DiscoveryTarget, ProtocolGrammar};
use super::provenance::SourceRef;
use super::verify::Prediction;

/// The kind of a capability: a switch that is on or off, a level that runs
/// between two bounds, a choice among named values, or a plain command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapabilityKind {
    Switch,
    Level,
    Choice,
    Command,
}

impl CapabilityKind {
    pub fn label(&self) -> &'static str {
        match self {
            CapabilityKind::Switch => "switch",
            CapabilityKind::Level => "level",
            CapabilityKind::Choice => "choice",
            CapabilityKind::Command => "command",
        }
    }

    /// The kind a recorded label names. An unknown label reads as a command,
    /// the weakest kind, never as a guess.
    pub fn parse(label: &str) -> CapabilityKind {
        match label.trim() {
            "switch" => CapabilityKind::Switch,
            "level" => CapabilityKind::Level,
            "choice" => CapabilityKind::Choice,
            _ => CapabilityKind::Command,
        }
    }
}

/// One state a capability can be read in.
#[derive(Clone, Debug)]
pub struct StateSpec {
    pub name: String,
    pub values: Vec<String>,
    pub readable: bool,
}

impl StateSpec {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("name", s(&self.name)),
            ("values", Arr(self.values.iter().map(|value| s(value)).collect())),
            ("readable", Bool(self.readable)),
        ])
    }

    pub fn from_json(value: &Json) -> Option<StateSpec> {
        Some(StateSpec {
            name: value.get("name").ok()?.text().ok()?.to_owned(),
            values: super::grammar::texts_of(value, "values"),
            readable: !matches!(value.get("readable"), Ok(Bool(false))),
        })
    }
}

/// One command that moves the device.
///
/// The `agent_only` flag is the A3 invariant carried by the type: a control
/// command is executed by an explicitly named actor, never by REA's own
/// probe and plan surfaces.
#[derive(Clone, Debug)]
pub struct CommandSpec {
    pub name: String,
    /// The message form this command is carried by.
    pub message_form: String,
    /// The slot that carries the operand, when the command takes one.
    pub argument_slot: Option<String>,
    /// The verification id that proves the command took effect.
    pub verification: Option<String>,
    /// True for a control command: only an explicitly named actor may run it.
    pub agent_only: bool,
}

impl CommandSpec {
    /// A control command may only be executed by an explicitly named actor.
    pub fn is_executable_by(&self, actor: &str) -> bool {
        self.agent_only && actor == "agent"
    }

    pub fn to_json(&self) -> Json {
        obj(vec![
            ("name", s(&self.name)),
            ("message_form", s(&self.message_form)),
            (
                "argument_slot",
                match &self.argument_slot {
                    Some(slot) => s(slot),
                    None => Null,
                },
            ),
            (
                "verification",
                match &self.verification {
                    Some(id) => s(id),
                    None => Null,
                },
            ),
            ("agent_only", Bool(self.agent_only)),
            ("executable_by_agent", Bool(self.is_executable_by("agent"))),
        ])
    }

    pub fn from_json(value: &Json) -> Option<CommandSpec> {
        Some(CommandSpec {
            name: value.get("name").ok()?.text().ok()?.to_owned(),
            message_form: value.get("message_form").ok()?.text().ok()?.to_owned(),
            argument_slot: super::grammar::optional_text(value, "argument_slot"),
            verification: super::grammar::optional_text(value, "verification"),
            agent_only: !matches!(value.get("agent_only"), Ok(Bool(false))),
        })
    }
}

/// One capability the class offers.
#[derive(Clone, Debug)]
pub struct Capability {
    pub name: String,
    pub kind: CapabilityKind,
    pub states: Vec<StateSpec>,
    pub commands: Vec<CommandSpec>,
    /// The adapters that carry this capability's traffic.
    pub served_by: Vec<String>,
}

impl Capability {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("name", s(&self.name)),
            ("kind", s(self.kind.label())),
            ("states", Arr(self.states.iter().map(|state| state.to_json()).collect())),
            ("commands", Arr(self.commands.iter().map(|command| command.to_json()).collect())),
            ("served_by", Arr(self.served_by.iter().map(|name| s(name)).collect())),
        ])
    }

    pub fn from_json(value: &Json) -> Option<Capability> {
        let mut states = Vec::new();
        if let Ok(items) = value.get("states").ok()?.array() {
            for item in items {
                if let Some(state) = StateSpec::from_json(item) {
                    states.push(state);
                }
            }
        }
        let mut commands = Vec::new();
        if let Ok(items) = value.get("commands").ok()?.array() {
            for item in items {
                if let Some(command) = CommandSpec::from_json(item) {
                    commands.push(command);
                }
            }
        }
        Some(Capability {
            name: value.get("name").ok()?.text().ok()?.to_owned(),
            kind: CapabilityKind::parse(value.get("kind").ok()?.text().ok()?),
            states,
            commands,
            served_by: super::grammar::texts_of(value, "served_by"),
        })
    }
}

/// The lifecycle an adapter follows: what configuration must be present
/// before it initializes, what it may never do, and how it is polled.
///
/// The three "may" flags are lifecycle promises the type carries, not
/// conventions: an adapter that could block or panic on initialize is not a
/// legal adapter, so the model refuses to describe one.
#[derive(Clone, Debug)]
pub struct LifecycleSpec {
    /// The configuration that must be present before initialize may run.
    pub initialize_requires: Vec<String>,
    /// Whether initialize may block. Always false for a legal adapter.
    pub initialize_may_block: bool,
    /// Whether initialize may panic. Always false for a legal adapter.
    pub initialize_may_panic: bool,
    /// Whether dispose may block. Always false for a legal adapter.
    pub dispose_may_block: bool,
    /// The interval of the scheduled poll the adapter starts at initialize
    /// and cancels at dispose.
    pub poll_interval_ms: Option<u64>,
    /// The statuses an adapter may report.
    pub status_vocabulary: Vec<String>,
}

/// The statuses an adapter may report, when the model does not name its own.
pub const DEFAULT_STATUS_VOCABULARY: &[&str] =
    &["reachable", "unreachable", "uncertain", "withdrawn"];

impl LifecycleSpec {
    /// True when the lifecycle keeps every promise a legal adapter makes.
    pub fn is_legal(&self) -> bool {
        !self.initialize_may_block && !self.initialize_may_panic && !self.dispose_may_block
    }

    pub fn to_json(&self) -> Json {
        obj(vec![
            (
                "initialize_requires",
                Arr(self.initialize_requires.iter().map(|item| s(item)).collect()),
            ),
            ("initialize_may_block", Bool(self.initialize_may_block)),
            ("initialize_may_panic", Bool(self.initialize_may_panic)),
            ("dispose_may_block", Bool(self.dispose_may_block)),
            (
                "poll_interval_ms",
                match self.poll_interval_ms {
                    Some(interval) => Num(interval.to_string()),
                    None => Null,
                },
            ),
            (
                "status_vocabulary",
                Arr(self.status_vocabulary.iter().map(|item| s(item)).collect()),
            ),
            ("legal", Bool(self.is_legal())),
        ])
    }

    pub fn from_json(value: &Json) -> Option<LifecycleSpec> {
        let named = super::grammar::texts_of(value, "status_vocabulary");
        let status_vocabulary = if named.is_empty() {
            DEFAULT_STATUS_VOCABULARY
                .iter()
                .map(|item| (*item).to_owned())
                .collect()
        } else {
            named
        };
        let lifecycle = LifecycleSpec {
            initialize_requires: super::grammar::texts_of(value, "initialize_requires"),
            initialize_may_block: matches!(value.get("initialize_may_block"), Ok(Bool(true))),
            initialize_may_panic: matches!(value.get("initialize_may_panic"), Ok(Bool(true))),
            dispose_may_block: matches!(value.get("dispose_may_block"), Ok(Bool(true))),
            poll_interval_ms: match value.get("poll_interval_ms").ok()? {
                Num(raw) | Str(raw) => raw.parse::<u64>().ok(),
                _ => None,
            },
            status_vocabulary,
        };
        if lifecycle.is_legal() {
            Some(lifecycle)
        } else {
            None
        }
    }
}

/// One adapter: the way a class of device is reached.
#[derive(Clone, Debug)]
pub struct AdapterSpec {
    /// The study's name for the adapter, e.g. a session channel or a request
    /// surface. It is the name a plan reports under `auth.surface`.
    pub name: String,
    /// The grammar that supplies this adapter's wire facts.
    pub grammar: String,
    pub lifecycle: LifecycleSpec,
}

impl AdapterSpec {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("name", s(&self.name)),
            ("grammar", s(&self.grammar)),
            ("lifecycle", self.lifecycle.to_json()),
        ])
    }

    pub fn from_json(value: &Json) -> Option<AdapterSpec> {
        Some(AdapterSpec {
            name: value.get("name").ok()?.text().ok()?.to_owned(),
            grammar: value.get("grammar").ok()?.text().ok()?.to_owned(),
            lifecycle: LifecycleSpec::from_json(value.get("lifecycle").ok()?)?,
        })
    }
}

/// The model of one device class.
#[derive(Clone, Debug)]
pub struct DeviceClassModel {
    pub class_name: String,
    pub capabilities: Vec<Capability>,
    pub adapters: Vec<AdapterSpec>,
    pub consent: ConsentSpec,
    pub discovery: Vec<DiscoveryTarget>,
    /// The sources the class was studied from. They are the citations the
    /// plan carries.
    pub sources: Vec<SourceRef>,
    /// The verification ladder: what the study predicts about a device of
    /// this class, and what an answer must carry to confirm it.
    pub predictions: Vec<Prediction>,
}

impl DeviceClassModel {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("class_name", s(&self.class_name)),
            ("capabilities", Arr(self.capabilities.iter().map(|item| item.to_json()).collect())),
            ("adapters", Arr(self.adapters.iter().map(|item| item.to_json()).collect())),
            ("consent", self.consent.to_json()),
            (
                "discovery",
                Arr(self.discovery.iter().map(|item| item.to_json()).collect()),
            ),
            ("sources", Arr(self.sources.iter().map(|item| item.to_json()).collect())),
            (
                "predictions",
                Arr(self.predictions.iter().map(|item| item.to_json()).collect()),
            ),
        ])
    }

    pub fn from_json(value: &Json) -> Option<DeviceClassModel> {
        let mut capabilities = Vec::new();
        if let Ok(items) = value.get("capabilities").ok()?.array() {
            for item in items {
                if let Some(capability) = Capability::from_json(item) {
                    capabilities.push(capability);
                }
            }
        }
        let mut adapters = Vec::new();
        if let Ok(items) = value.get("adapters").ok()?.array() {
            for item in items {
                if let Some(adapter) = AdapterSpec::from_json(item) {
                    adapters.push(adapter);
                }
            }
        }
        let mut discovery = Vec::new();
        if let Ok(items) = value.get("discovery").ok()?.array() {
            for item in items {
                if let Some(target) = DiscoveryTarget::from_json(item) {
                    discovery.push(target);
                }
            }
        }
        let mut sources = Vec::new();
        if let Ok(items) = value.get("sources").ok()?.array() {
            for item in items {
                if let Some(source) = SourceRef::from_json(item) {
                    sources.push(source);
                }
            }
        }
        let mut predictions = Vec::new();
        if let Ok(items) = value.get("predictions").ok()?.array() {
            for item in items {
                if let Some(prediction) = Prediction::from_json(item) {
                    predictions.push(prediction);
                }
            }
        }
        Some(DeviceClassModel {
            class_name: value.get("class_name").ok()?.text().ok()?.to_owned(),
            capabilities,
            adapters,
            consent: ConsentSpec::from_json(value.get("consent").ok()?)?,
            discovery,
            sources,
            predictions,
        })
    }
}

/// The value of one identity fact, when the device stated it.
fn fact(identity: &[(String, String)], name: &str) -> Option<String> {
    identity
        .iter()
        .find(|(field, _)| field == name)
        .map(|(_, value)| value.clone())
}

/// The protocol REA speaks on a transport, when the transport names one.
///
/// This is REA's own vocabulary, not a device's: a transport word REA knows
/// names the protocol REA probes on it, and a transport REA does not know
/// names no protocol at all.
fn protocol_for_transport(transport: &str) -> &'static str {
    match transport {
        "http" => "http",
        "https" => "https",
        "websocket" => "websocket",
        "tls" => "tls",
        "udp" => "datagram",
        _ => "unknown",
    }
}

/// The requirement a consent window puts on one transport.
///
/// The requirement carries the marker the plan's constraint check reads, so
/// the check is a declared fact and never a guess at prose. A transport
/// that states no window needs no human, and says nothing.
fn consent_requirement(window_ms: u64) -> Vec<String> {
    if window_ms == 0 {
        return Vec::new();
    }
    vec![format!(
        "{}: a human must accept the consent challenge on the device within {} ms",
        plan::HUMAN_CONSENT_REQUIREMENT,
        window_ms
    )]
}

/// The citations the plan carries for a class: the model's own sources when
/// it has them, the grammar's sources otherwise.
fn citations_for(model: &DeviceClassModel, grammar: &ProtocolGrammar) -> Vec<String> {
    let sources = if model.sources.is_empty() { &grammar.sources } else { &model.sources };
    sources.iter().map(|source| source.citation()).collect()
}

/// Turn a class model plus a grammar into the services a plan ranks.
///
/// One service is produced per transport and port: the port is where that
/// transport answers, and the plan ranks the services it is given. The
/// device's address travels in the identity facts under the fact name
/// `address`; a model with no address fact compiles to no service at all,
/// because a plan with an invented host is worse than no plan.
pub fn services_for(
    model: &DeviceClassModel,
    grammar: &ProtocolGrammar,
    identity: Vec<(String, String)>,
) -> Vec<plan::Service> {
    let Some(host) = fact(&identity, "address") else { return Vec::new(); };
    let citations = citations_for(model, grammar);
    let mut services = Vec::new();
    for (index, listed) in grammar.transports.iter().enumerate() {
        // The row the name selects is the transport. A later row that
        // repeats the name is not a second transport.
        let Some(transport) = grammar.transport(&listed.name) else {
            continue;
        };
        if grammar.transports.iter().position(|row| row.name == listed.name) != Some(index) {
            continue;
        }
        let wire_transport = transport.transport.clone();
        let wire_protocol = if transport.protocol.trim().is_empty() {
            protocol_for_transport(&wire_transport).to_owned()
        } else {
            transport.protocol.clone()
        };
        let handshake_steps: Vec<Json> = grammar
            .steps_for(transport)
            .iter()
            .map(|step| step.to_json())
            .collect();
        let mut notes = citations.clone();
        for capability in &model.capabilities {
            let carried = capability.served_by.iter().any(|name| {
                grammar
                    .transport(name)
                    .is_some_and(|row| row.name == transport.name)
            });
            if carried {
                notes.push(format!(
                    "the {} capability is carried by this transport",
                    capability.name
                ));
            }
        }
        let requirements = consent_requirement(transport.consent_window_ms.unwrap_or(0));
        for port in &transport.ports {
            // The path list is built per service: the plan's finding type is
            // not copyable, and a service owns its own findings.
            let mut paths = Vec::new();
            if let Some(path) = &transport.channel_path {
                paths.push(plan::PathFinding {
                    path: path.clone(),
                    status: transport.path_status.unwrap_or(0),
                    kind: "present",
                    title: None,
                });
            }
            services.push(plan::Service {
                host: host.clone(),
                port: *port,
                transport: wire_transport.clone(),
                protocol: wire_protocol.clone(),
                secure: transport.secure,
                banner: fact(&identity, "banner"),
                server_banner: fact(&identity, "server_banner"),
                tls_version: fact(&identity, "tls_version"),
                tls_cipher: fact(&identity, "tls_cipher"),
                paths,
                identity: identity.clone(),
                requirements: requirements.clone(),
                notes: notes.clone(),
                handshake_steps: handshake_steps.clone(),
                evidence: None,
                evaluation: None,
            });
        }
    }
    services
}

/// Proofs for the class model and the plan it compiles into.
///
/// The model has to compile into the plan shape the product already ranks, a
/// service that carries no study steps has to return the plan's own recipe,
/// every ranked service has to carry the reason it ranked where it did, and
/// a constraint that forbids a human has to change the pick and not only the
/// order.
#[cfg(test)]
mod class_model_proof {
    use super::{services_for, DeviceClassModel};
    use crate::access_engine::plan;
    use crate::study::grammar::{ConsentSpec, HandshakeStep, ProtocolGrammar, TransportSpec};

    /// The address the fixture device answers on. It is a documentation
    /// address, never a device's.
    const ADDRESS: &str = "192.0.2.10";

    /// The consent terms of a class that asks for nothing.
    fn no_consent() -> ConsentSpec {
        ConsentSpec {
            challenge: String::new(),
            window_ms: 0,
            outcomes: Vec::new(),
            credential_kind: "none".to_owned(),
            reconnect_after_grant: false,
        }
    }

    /// One transport of the fixture class.
    fn transport(
        name: &str,
        port: u16,
        protocol: &str,
        path: Option<&str>,
        steps: Vec<HandshakeStep>,
        window: Option<u64>,
    ) -> TransportSpec {
        TransportSpec {
            name: name.to_owned(),
            ports: vec![port],
            secure: false,
            channel_path: path.map(|value| value.to_owned()),
            client_name_parameter: None,
            handshake_steps: steps,
            transport: "tcp".to_owned(),
            protocol: protocol.to_owned(),
            path_status: path.map(|_| 101),
            consent_window_ms: window,
        }
    }

    /// The fixture class: two transports, one of them behind a consent
    /// window and one of them not.
    fn grammar() -> ProtocolGrammar {
        ProtocolGrammar {
            class_name: "fixture_class".to_owned(),
            transports: vec![
                transport(
                    "session_channel",
                    40002,
                    "rpc-json",
                    Some("/wire"),
                    vec![
                        HandshakeStep {
                            step: "connect".to_owned(),
                            detail: "open the session".to_owned(),
                        },
                        HandshakeStep {
                            step: "handshake".to_owned(),
                            detail: "name the client".to_owned(),
                        },
                    ],
                    Some(30000),
                ),
                transport(
                    "request_surface",
                    40001,
                    "http",
                    Some("/status"),
                    Vec::new(),
                    None,
                ),
            ],
            message_forms: Vec::new(),
            handshake_steps: Vec::new(),
            key_vocabulary: Vec::new(),
            consent: no_consent(),
            discovery_targets: Vec::new(),
            sources: Vec::new(),
        }
    }

    /// The fixture model.
    fn model() -> DeviceClassModel {
        DeviceClassModel {
            class_name: "fixture_class".to_owned(),
            capabilities: Vec::new(),
            adapters: Vec::new(),
            consent: no_consent(),
            discovery: Vec::new(),
            sources: Vec::new(),
            predictions: Vec::new(),
        }
    }

    /// One service the plan ranks, built by hand.
    fn service(
        port: u16,
        protocol: &str,
        path: Option<&str>,
        requirements: Vec<String>,
    ) -> plan::Service {
        plan::Service {
            host: ADDRESS.to_owned(),
            port,
            transport: "tcp".to_owned(),
            protocol: protocol.to_owned(),
            secure: false,
            banner: None,
            server_banner: None,
            tls_version: None,
            tls_cipher: None,
            paths: path
                .map(|value| {
                    vec![plan::PathFinding {
                        path: value.to_owned(),
                        status: 200,
                        kind: "present",
                        title: None,
                    }]
                })
                .unwrap_or_default(),
            identity: Vec::new(),
            requirements,
            notes: Vec::new(),
            handshake_steps: Vec::new(),
            evidence: None,
            evaluation: None,
        }
    }

    /// One field of a document, by its path.
    fn field<'a>(value: &'a crate::Json, path: &[&str]) -> Option<&'a crate::Json> {
        let mut here = value;
        for key in path {
            here = here.get(key).ok()?;
        }
        Some(here)
    }

    /// The endpoint the plan recommends.
    fn recommended(plan_json: &crate::Json) -> String {
        field(plan_json, &["access_plan", "recommended", "endpoint"])
            .and_then(|endpoint| endpoint.text().ok())
            .unwrap_or("")
            .to_owned()
    }

    #[test]
    fn a_two_transport_class_compiles_into_two_services_that_answered() {
        let services = services_for(
            &model(),
            &grammar(),
            vec![("address".to_owned(), ADDRESS.to_owned())],
        );
        assert_eq!(services.len(), 2, "one service per transport and port");
        for item in &services {
            assert!(
                item.paths.iter().any(|path| path.kind == "present"),
                "a transport the study recorded a path for is present"
            );
        }
        assert_eq!(
            services[0].handshake_steps.len(),
            2,
            "the handshake steps come from the grammar"
        );
        assert_eq!(
            services[0]
                .handshake_steps
                .first()
                .and_then(|step| step.get("step").ok())
                .and_then(|step| step.text().ok()),
            Some("connect"),
            "the first step is the grammar's own"
        );
        assert!(
            services[1].handshake_steps.is_empty(),
            "a transport with no steps of its own uses the class-level sequence, and the fixture class has none"
        );
        assert!(
            services[0].needs_human(),
            "a transport behind a consent window needs a human"
        );
        assert!(
            !services[1].needs_human(),
            "a transport with no consent window needs no human"
        );
    }

    #[test]
    fn a_service_with_no_study_steps_returns_the_recipe_it_returned_before() {
        let service = service(40003, "http", Some("/status"), Vec::new());
        let steps: Vec<String> = service.handshake().iter().map(|step| step.string()).collect();
        let expected = vec![
            r#"{"step":"connect","detail":"open a tcp connection to 192.0.2.10:40003"}"#.to_owned(),
            r#"{"step":"request","detail":"send \"GET /status HTTP/1.1\" with \"Host: 192.0.2.10:40003\""}"#.to_owned(),
            r#"{"step":"expect","detail":"an HTTP status line followed by the response body"}"#.to_owned(),
        ];
        assert_eq!(
            steps, expected,
            "the built-in recipe is byte for byte the one the plan returned before the change"
        );
    }

    #[test]
    fn every_ranked_service_carries_the_reason_it_ranked_where_it_did() {
        let services = vec![
            service(40001, "http", Some("/status"), Vec::new()),
            service(40002, "websocket", None, Vec::new()),
            service(40003, "unknown-wire", Some("/other"), Vec::new()),
        ];
        let plan_json = plan::build_plan(
            &services,
            ADDRESS,
            Vec::new(),
            "the fixture plan",
        );
        assert_eq!(
            recommended(&plan_json),
            format!("{ADDRESS}:40001"),
            "the service that answers in a known protocol with a known path is recommended"
        );
        let alternatives = field(&plan_json, &["access_plan", "alternatives"])
            .and_then(|items| items.array().ok())
            .map(|items| items.to_vec())
            .unwrap_or_default();
        assert_eq!(alternatives.len(), 2, "every other service is an alternative");
        let endpoints: Vec<String> = alternatives
            .iter()
            .filter_map(|item| item.get("endpoint").ok())
            .filter_map(|endpoint| endpoint.text().ok())
            .map(|endpoint| endpoint.to_owned())
            .collect();
        assert_eq!(
            endpoints,
            vec![format!("{ADDRESS}:40002"), format!("{ADDRESS}:40003")],
            "the order of the alternatives is the order rank() gives them"
        );
        for item in field(&plan_json, &["access_plan", "recommended"])
            .into_iter()
            .chain(alternatives.iter())
        {
            let reason = item
                .get("rank_reason")
                .ok()
                .and_then(|reason| reason.text().ok())
                .unwrap_or("");
            assert!(
                !reason.is_empty(),
                "every ranked service carries the reason it ranked where it did"
            );
        }
    }

    #[test]
    fn a_constraint_that_forbids_a_human_moves_the_recommended_transport() {
        let services = vec![
            service(
                40002,
                "rpc-json",
                Some("/wire"),
                vec![format!(
                    "{}: a human must accept the consent challenge on the device",
                    plan::HUMAN_CONSENT_REQUIREMENT
                )],
            ),
            service(40001, "websocket", None, Vec::new()),
        ];
        let open = plan::build_plan(&services, ADDRESS, Vec::new(), "the fixture plan");
        assert_eq!(
            recommended(&open),
            format!("{ADDRESS}:40002"),
            "the transport that answers in a known protocol is recommended while a human is available"
        );
        let closed = plan::build_plan_with_constraints(
            &services,
            ADDRESS,
            Vec::new(),
            "the fixture plan",
            plan::Constraints {
                human_pairing_prompt: false,
            },
        );
        assert_eq!(
            recommended(&closed),
            format!("{ADDRESS}:40001"),
            "a constraint that forbids a human changes the pick, not only the order"
        );
        let excluded = field(&closed, &["access_plan", "excluded"])
            .and_then(|items| items.array().ok())
            .map(|items| items.to_vec())
            .unwrap_or_default();
        assert_eq!(excluded.len(), 1, "the excluded service is named");
        assert_eq!(
            excluded[0]
                .get("endpoint")
                .ok()
                .and_then(|endpoint| endpoint.text().ok()),
            Some(format!("{ADDRESS}:40002").as_str()),
            "the excluded service is the one that needed a human"
        );
        assert!(
            field(&open, &["access_plan", "excluded"]).is_none(),
            "a plan built without a constraint names no excluded service"
        );
    }
}
