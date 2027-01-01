//! The protocol grammar: the machine-usable form of a study.
//!
//! Everything REA needs to talk to a device of a class, expressed as data.
//! The device's own vocabulary — method names, key tokens, channel paths,
//! ports — lives here and in the map data, never as an identifier in code.
//! The grammar is a value: it is written to a store, read back, and handed
//! to the plan builder, which turns it into the services a plan ranks.

use crate::Json::*;
use crate::{obj, s, Json};

use super::provenance::{SourceKind, SourceRef};

/// The handshake verbs a plan may name. They are the same words the engine's
/// own handshake recipe emits, so a study-derived handshake and a built-in
/// one read the same way to whoever follows the plan.
pub const HANDSHAKE_STEPS: &[&str] = &[
    "connect", "handshake", "request", "expect", "banner", "exchange", "observe",
];

/// One step of a handshake: the verb and the prose the plan shows.
#[derive(Clone, Debug)]
pub struct HandshakeStep {
    pub step: String,
    pub detail: String,
}

impl HandshakeStep {
    pub fn to_json(&self) -> Json {
        obj(vec![("step", s(&self.step)), ("detail", s(&self.detail))])
    }

    pub fn from_json(value: &Json) -> Option<HandshakeStep> {
        let step = HandshakeStep {
            step: value.get("step").ok()?.text().ok()?.to_owned(),
            detail: value.get("detail").ok()?.text().ok()?.to_owned(),
        };
        // A verb outside the plan vocabulary is not a step the grammar keeps.
        if step.is_known_step() {
            Some(step)
        } else {
            None
        }
    }

    /// True when the verb is one the plan vocabulary allows.
    pub fn is_known_step(&self) -> bool {
        HANDSHAKE_STEPS.contains(&self.step.as_str())
    }
}

/// One transport the class can be reached on.
#[derive(Clone, Debug)]
pub struct TransportSpec {
    /// The study's own name for the transport, e.g. a session channel or a
    /// request surface. It is the name a plan reports.
    pub name: String,
    pub ports: Vec<u16>,
    pub secure: bool,
    pub channel_path: Option<String>,
    pub client_name_parameter: Option<String>,
    /// The steps that open this transport. A transport with no steps of its
    /// own uses the class-level sequence.
    pub handshake_steps: Vec<HandshakeStep>,
    /// The transport REA itself opens on: `tcp`, `udp`, `websocket`, `tls`,
    /// `http` or `https`. The study's name is not a wire name, so the wire
    /// name travels as data beside it.
    pub transport: String,
    /// The protocol REA speaks on this transport: `http`, `https`,
    /// `websocket`, `ssh`, `tls`, `rpc-json`, `session-json` or `datagram`.
    pub protocol: String,
    /// The status observed on the recorded channel path. Absent when the
    /// study recorded the path without a status; the path is not given one
    /// by invention.
    pub path_status: Option<u16>,
    /// The window in which a human must accept this transport's consent
    /// challenge, in milliseconds. Absent means the transport needs no
    /// human: a class may answer on one surface behind a consent window
    /// and on another without one, and the plan has to be able to tell the
    /// two apart.
    pub consent_window_ms: Option<u64>,
}

impl TransportSpec {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("name", s(&self.name)),
            ("ports", Arr(self.ports.iter().map(|port| Num(port.to_string())).collect())),
            ("secure", Bool(self.secure)),
            ("channel_path", match &self.channel_path {
                Some(path) => s(path),
                None => Null,
            }),
            ("client_name_parameter", match &self.client_name_parameter {
                Some(name) => s(name),
                None => Null,
            }),
            ("handshake_steps", Arr(self.handshake_steps.iter().map(|step| step.to_json()).collect())),
            ("transport", s(&self.transport)),
            ("protocol", s(&self.protocol)),
            (
                "path_status",
                match self.path_status {
                    Some(status) => Num(status.to_string()),
                    None => Null,
                },
            ),
            (
                "consent_window_ms",
                match self.consent_window_ms {
                    Some(window) => Num(window.to_string()),
                    None => Null,
                },
            ),
        ])
    }

    pub fn from_json(value: &Json) -> Option<TransportSpec> {
        Some(TransportSpec {
            name: value.get("name").ok()?.text().ok()?.to_owned(),
            ports: numbers_of(value, "ports"),
            secure: matches!(value.get("secure"), Ok(Bool(true))),
            channel_path: optional_text(value, "channel_path"),
            client_name_parameter: optional_text(value, "client_name_parameter"),
            handshake_steps: steps_of(value, "handshake_steps"),
            transport: optional_text(value, "transport").unwrap_or_else(|| "tcp".to_owned()),
            protocol: optional_text(value, "protocol").unwrap_or_default(),
            path_status: match value.get("path_status").ok()? {
                Num(raw) | Str(raw) => raw.parse::<u16>().ok(),
                _ => None,
            },
            consent_window_ms: match value.get("consent_window_ms").ok()? {
                Num(raw) | Str(raw) => raw.parse::<u64>().ok(),
                _ => None,
            },
        })
    }
}

/// Where a message field's value comes from.
#[derive(Clone, Debug)]
pub enum FieldSource {
    Literal(String),
    FromKeyVocabulary,
    FromSlot(String),
}

impl FieldSource {
    pub fn to_json(&self) -> Json {
        match self {
            FieldSource::Literal(value) => obj(vec![("kind", s("literal")), ("value", s(value))]),
            FieldSource::FromKeyVocabulary => obj(vec![("kind", s("key-vocabulary"))]),
            FieldSource::FromSlot(slot) => obj(vec![("kind", s("slot")), ("value", s(slot))]),
        }
    }

    pub fn from_json(value: &Json) -> Option<FieldSource> {
        match value.get("kind").ok()?.text().ok()? {
            "literal" => Some(FieldSource::Literal(value.get("value").ok()?.text().ok()?.to_owned())),
            "key-vocabulary" => Some(FieldSource::FromKeyVocabulary),
            "slot" => Some(FieldSource::FromSlot(value.get("value").ok()?.text().ok()?.to_owned())),
            _ => None,
        }
    }
}

/// One named slot of a message. The slot is REA's name for the field; the
/// value comes from a literal, from the key vocabulary, or from another slot.
#[derive(Clone, Debug)]
pub struct MessageField {
    pub slot: String,
    pub source: FieldSource,
    pub literal: Option<String>,
}

impl MessageField {
    pub fn to_json(&self) -> Json {
        let mut fields = vec![
            ("slot", s(&self.slot)),
            ("source", self.source.to_json()),
        ];
        if let Some(literal) = &self.literal {
            fields.push(("literal", s(literal)));
        }
        obj(fields)
    }

    pub fn from_json(value: &Json) -> Option<MessageField> {
        Some(MessageField {
            slot: value.get("slot").ok()?.text().ok()?.to_owned(),
            source: FieldSource::from_json(value.get("source").ok()?)?,
            literal: optional_text(value, "literal"),
        })
    }
}

/// One field of a reply the device is expected to send back.
#[derive(Clone, Debug)]
pub struct FieldSpec {
    pub name: String,
    pub required: bool,
}

impl FieldSpec {
    pub fn to_json(&self) -> Json {
        obj(vec![("name", s(&self.name)), ("required", Bool(self.required))])
    }

    pub fn from_json(value: &Json) -> Option<FieldSpec> {
        Some(FieldSpec {
            name: value.get("name").ok()?.text().ok()?.to_owned(),
            required: !matches!(value.get("required"), Ok(Bool(false))),
        })
    }
}

/// What the device's answer must carry for a prediction to count as confirmed.
#[derive(Clone, Debug)]
pub enum ReplyExpectation {
    /// The answer carries no information.
    FireAndForget,
    /// The answer carries the named fields.
    Shape(Vec<FieldSpec>),
}

impl ReplyExpectation {
    pub fn to_json(&self) -> Json {
        match self {
            ReplyExpectation::FireAndForget => obj(vec![("kind", s("fire-and-forget"))]),
            ReplyExpectation::Shape(fields) => obj(vec![
                ("kind", s("shape")),
                ("fields", Arr(fields.iter().map(|field| field.to_json()).collect())),
            ]),
        }
    }

    pub fn from_json(value: &Json) -> Option<ReplyExpectation> {
        match value.get("kind").ok()?.text().ok()? {
            "fire-and-forget" => Some(ReplyExpectation::FireAndForget),
            "shape" => {
                let mut fields = Vec::new();
                if let Ok(items) = value.get("fields").ok()?.array() {
                    for item in items {
                        if let Some(field) = FieldSpec::from_json(item) {
                            fields.push(field);
                        }
                    }
                }
                Some(ReplyExpectation::Shape(fields))
            }
            _ => None,
        }
    }
}

/// The slot whose value selects which form of a message is meant.
#[derive(Clone, Debug)]
pub struct VariantSelector {
    pub slot: String,
    pub values: Vec<String>,
}

impl VariantSelector {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("slot", s(&self.slot)),
            ("values", Arr(self.values.iter().map(|value| s(value)).collect())),
        ])
    }

    pub fn from_json(value: &Json) -> Option<VariantSelector> {
        Some(VariantSelector {
            slot: value.get("slot").ok()?.text().ok()?.to_owned(),
            values: texts_of(value, "values"),
        })
    }
}

/// One message the device understands.
#[derive(Clone, Debug)]
pub struct MessageForm {
    pub name: String,
    pub method: String,
    pub fields: Vec<MessageField>,
    pub variant_selector: Option<VariantSelector>,
    pub reply: ReplyExpectation,
    /// The capability this message carries, when the study names one.
    pub capability: Option<String>,
}

impl MessageForm {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("name", s(&self.name)),
            ("method", s(&self.method)),
            ("fields", Arr(self.fields.iter().map(|field| field.to_json()).collect())),
            (
                "variant_selector",
                match &self.variant_selector {
                    Some(selector) => selector.to_json(),
                    None => Null,
                },
            ),
            ("reply", self.reply.to_json()),
            ("capability", match &self.capability {
                Some(capability) => s(capability),
                None => Null,
            }),
        ])
    }

    pub fn from_json(value: &Json) -> Option<MessageForm> {
        let mut fields = Vec::new();
        if let Ok(items) = value.get("fields").ok()?.array() {
            for item in items {
                if let Some(field) = MessageField::from_json(item) {
                    fields.push(field);
                }
            }
        }
        Some(MessageForm {
            name: value.get("name").ok()?.text().ok()?.to_owned(),
            method: value.get("method").ok()?.text().ok()?.to_owned(),
            fields,
            variant_selector: match value.get("variant_selector") {
                Ok(Null) | Err(_) => None,
                Ok(selector) => VariantSelector::from_json(selector),
            },
            reply: ReplyExpectation::from_json(value.get("reply").ok()?)?,
            capability: optional_text(value, "capability"),
        })
    }
}

/// What the device asks before it will talk, and how long a human has.
#[derive(Clone, Debug)]
pub struct ConsentSpec {
    pub challenge: String,
    pub window_ms: u64,
    pub outcomes: Vec<String>,
    pub credential_kind: String,
    pub reconnect_after_grant: bool,
}

impl ConsentSpec {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("challenge", s(&self.challenge)),
            ("window_ms", Num(self.window_ms.to_string())),
            ("outcomes", Arr(self.outcomes.iter().map(|value| s(value)).collect())),
            ("credential_kind", s(&self.credential_kind)),
            ("reconnect_after_grant", Bool(self.reconnect_after_grant)),
        ])
    }

    pub fn from_json(value: &Json) -> Option<ConsentSpec> {
        Some(ConsentSpec {
            challenge: value.get("challenge").ok()?.text().ok()?.to_owned(),
            window_ms: match value.get("window_ms").ok()? {
                Num(raw) | Str(raw) => raw.parse::<u64>().ok()?,
                _ => 0,
            },
            outcomes: texts_of(value, "outcomes"),
            credential_kind: value.get("credential_kind").ok()?.text().ok()?.to_owned(),
            reconnect_after_grant: matches!(value.get("reconnect_after_grant"), Ok(Bool(true))),
        })
    }
}

/// One key the device understands: REA's neutral name for it, and the
/// device's own token for it.
#[derive(Clone, Debug)]
pub struct KeyEntry {
    pub name: String,
    pub token: String,
    pub group: String,
}

impl KeyEntry {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("name", s(&self.name)),
            ("token", s(&self.token)),
            ("group", s(&self.group)),
        ])
    }

    pub fn from_json(value: &Json) -> Option<KeyEntry> {
        Some(KeyEntry {
            name: value.get("name").ok()?.text().ok()?.to_owned(),
            token: value.get("token").ok()?.text().ok()?.to_owned(),
            group: value.get("group").ok()?.text().ok()?.to_owned(),
        })
    }
}

/// How a device of this class is found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoveryKind {
    MulticastSearch,
    MulticastAnnounce,
    UpnpDescription,
    DhcpHint,
}

impl DiscoveryKind {
    pub fn label(&self) -> &'static str {
        match self {
            DiscoveryKind::MulticastSearch => "multicast-search",
            DiscoveryKind::MulticastAnnounce => "multicast-announce",
            DiscoveryKind::UpnpDescription => "upnp-description",
            DiscoveryKind::DhcpHint => "dhcp-hint",
        }
    }

    pub fn parse(label: &str) -> Option<DiscoveryKind> {
        match label.trim() {
            "multicast-search" => Some(DiscoveryKind::MulticastSearch),
            "multicast-announce" => Some(DiscoveryKind::MulticastAnnounce),
            "upnp-description" => Some(DiscoveryKind::UpnpDescription),
            "dhcp-hint" => Some(DiscoveryKind::DhcpHint),
            _ => None,
        }
    }
}

/// One way of finding a device of this class.
#[derive(Clone, Debug)]
pub struct DiscoveryTarget {
    pub kind: DiscoveryKind,
    pub search_target: String,
    pub yields: Vec<String>,
}

impl DiscoveryTarget {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("kind", s(self.kind.label())),
            ("search_target", s(&self.search_target)),
            ("yields", Arr(self.yields.iter().map(|value| s(value)).collect())),
        ])
    }

    pub fn from_json(value: &Json) -> Option<DiscoveryTarget> {
        Some(DiscoveryTarget {
            kind: DiscoveryKind::parse(value.get("kind").ok()?.text().ok()?)?,
            search_target: value.get("search_target").ok()?.text().ok()?.to_owned(),
            yields: texts_of(value, "yields"),
        })
    }
}

/// The whole grammar for one device class.
#[derive(Clone, Debug)]
pub struct ProtocolGrammar {
    pub class_name: String,
    pub transports: Vec<TransportSpec>,
    pub message_forms: Vec<MessageForm>,
    pub handshake_steps: Vec<HandshakeStep>,
    pub key_vocabulary: Vec<KeyEntry>,
    pub consent: ConsentSpec,
    pub discovery_targets: Vec<DiscoveryTarget>,
    /// The sources the grammar was read from. They are the citations the
    /// plan carries.
    pub sources: Vec<SourceRef>,
}

impl ProtocolGrammar {
    /// The transport with this name.
    pub fn transport(&self, name: &str) -> Option<&TransportSpec> {
        self.transports.iter().find(|transport| transport.name == name)
    }

    /// The steps that open a transport: the transport's own steps when it
    /// has them, the class-level sequence otherwise. A verb the plan
    /// vocabulary does not name is not carried.
    pub fn steps_for(&self, transport: &TransportSpec) -> Vec<HandshakeStep> {
        let steps = if transport.handshake_steps.is_empty() {
            self.handshake_steps.clone()
        } else {
            transport.handshake_steps.clone()
        };
        steps.into_iter().filter(|step| step.is_known_step()).collect()
    }

    pub fn to_json(&self) -> Json {
        obj(vec![
            ("class_name", s(&self.class_name)),
            ("transports", Arr(self.transports.iter().map(|item| item.to_json()).collect())),
            ("message_forms", Arr(self.message_forms.iter().map(|item| item.to_json()).collect())),
            ("handshake_steps", Arr(self.handshake_steps.iter().map(|step| step.to_json()).collect())),
            ("key_vocabulary", Arr(self.key_vocabulary.iter().map(|item| item.to_json()).collect())),
            ("consent", self.consent.to_json()),
            (
                "discovery_targets",
                Arr(self.discovery_targets.iter().map(|item| item.to_json()).collect()),
            ),
            ("sources", Arr(self.sources.iter().map(|item| item.to_json()).collect())),
        ])
    }

    pub fn from_json(value: &Json) -> Option<ProtocolGrammar> {
        let mut transports = Vec::new();
        if let Ok(items) = value.get("transports").ok()?.array() {
            for item in items {
                if let Some(transport) = TransportSpec::from_json(item) {
                    transports.push(transport);
                }
            }
        }
        let mut message_forms = Vec::new();
        if let Ok(items) = value.get("message_forms").ok()?.array() {
            for item in items {
                if let Some(form) = MessageForm::from_json(item) {
                    message_forms.push(form);
                }
            }
        }
        let mut key_vocabulary = Vec::new();
        if let Ok(items) = value.get("key_vocabulary").ok()?.array() {
            for item in items {
                if let Some(entry) = KeyEntry::from_json(item) {
                    key_vocabulary.push(entry);
                }
            }
        }
        let mut discovery_targets = Vec::new();
        if let Ok(items) = value.get("discovery_targets").ok()?.array() {
            for item in items {
                if let Some(target) = DiscoveryTarget::from_json(item) {
                    discovery_targets.push(target);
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
        Some(ProtocolGrammar {
            class_name: value.get("class_name").ok()?.text().ok()?.to_owned(),
            transports,
            message_forms,
            handshake_steps: steps_of(value, "handshake_steps"),
            key_vocabulary,
            consent: ConsentSpec::from_json(value.get("consent").ok()?)?,
            discovery_targets,
            sources,
        })
    }
}

/// The kind a source is recorded under. The intake row and the source
/// document both use this spelling.
pub fn source_kind_label(kind: SourceKind) -> &'static str {
    match kind {
        SourceKind::Integration => "integration",
        SourceKind::WriteUp => "write-up",
        SourceKind::Specification => "specification",
        SourceKind::Documentation => "documentation",
    }
}

/// The text of one field, when it is there and it is text.
pub(crate) fn optional_text(value: &Json, key: &str) -> Option<String> {
    match value.get(key) {
        Ok(Str(text)) => Some(text.clone()),
        _ => None,
    }
}

/// The texts of one array field; an absent or wrong-typed field is empty.
pub(crate) fn texts_of(value: &Json, key: &str) -> Vec<String> {
    let Ok(items) = value.get(key) else { return Vec::new() };
    let Ok(items) = items.array() else { return Vec::new() };
    items
        .iter()
        .filter_map(|item| item.text().ok().map(|text| text.to_owned()))
        .collect()
}

/// The numbers of one array field.
///
/// A number is a number in a document, not text: a port written as `8002` and
/// a port written as `"8002"` are the same port, and a row that carries the
/// number must not be read as carrying nothing. Both forms are read, and a
/// value that is neither is skipped rather than guessed at.
pub(crate) fn numbers_of(value: &Json, key: &str) -> Vec<u16> {
    let Ok(items) = value.get(key) else { return Vec::new() };
    let Ok(items) = items.array() else { return Vec::new() };
    items
        .iter()
        .filter_map(|item| match item {
            Num(raw) | Str(raw) => raw.parse::<u16>().ok(),
            _ => None,
        })
        .collect()
}

/// The steps of one array field.
pub(crate) fn steps_of(value: &Json, key: &str) -> Vec<HandshakeStep> {
    let Ok(items) = value.get(key) else { return Vec::new() };
    let Ok(items) = items.array() else { return Vec::new() };
    items.iter().filter_map(HandshakeStep::from_json).collect()
}
