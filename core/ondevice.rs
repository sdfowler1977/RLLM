//! The one table of on-device providers.
//!
//! An on-device provider is not a hosted API: it has no endpoint, no key and
//! no network path. Every place that used to compare the "aicore" token
//! inline reads this table instead, so a second on-device provider is one more
//! row rather than another string comparison spread across the tree. The
//! measured facts about each provider live in the capability record
//! (core/ondevice_capability.rs); this table never keeps a second copy of
//! them.

use super::*;

/// The protocol token of the device model runtime.
pub const AICORE: &str = "aicore";
/// The protocol token of the runtime that serves a model bundle.
pub const LITERT: &str = "litert";

/// The runtime that serves an on-device provider.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Runtime {
    /// The device model runtime that downloads and serves its own model.
    DeviceModel,
    /// The runtime that serves a model bundle the user chose on this device.
    ModelBundle,
}

/// One row of the shared on-device provider table.
pub struct Provider {
    /// The protocol token a saved profile carries.
    pub protocol: &'static str,
    /// The key of this provider's record in the measured capability registry.
    pub record: &'static str,
    /// The name a person reads for this provider.
    pub label: &'static str,
    /// The model identity the device serves when nothing measured names one.
    pub model: &'static str,
    /// The runtime that serves this provider.
    pub runtime: Runtime,
    /// The short name of the runtime, as a person reads it.
    pub runtime_label: &'static str,
    /// The thinking modes this provider offers, in the order they are listed.
    pub thinking_modes: &'static [&'static str],
    /// The reasoning token the provider's thinking mode maps to.
    pub thinking_reason: &'static str,
    /// The thinking mode a profile gets when it names none.
    pub default_thinking: &'static str,
    /// The normalizer that fills a saved profile of this protocol.
    pub normalizer: fn(&Json) -> Result<Json>,
}

static TABLE: &[Provider] = &[
    Provider {
        protocol: AICORE,
        record: ondevice_capability::AICORE,
        label: "AICore (On-Device)",
        model: "Gemini Nano",
        runtime: Runtime::DeviceModel,
        runtime_label: "AICore",
        thinking_modes: &["", "default", "off", "thinking"],
        thinking_reason: "aicore_thinking",
        default_thinking: "off",
        normalizer: crate::provider::normalize_aicore,
    },
    Provider {
        protocol: LITERT,
        record: ondevice_capability::LITERT,
        label: "LiteRT-LM (On-Device)",
        model: "LiteRT-LM model bundle",
        runtime: Runtime::ModelBundle,
        runtime_label: "LiteRT-LM",
        thinking_modes: &["", "default", "off", "thinking"],
        thinking_reason: "litert_thinking",
        default_thinking: "off",
        normalizer: crate::litert::normalize,
    },
];

/// Every on-device provider this build offers.
pub fn table() -> &'static [Provider] {
    TABLE
}

/// The row that serves a protocol, when that protocol runs on the device.
pub fn for_protocol(protocol: &str) -> Option<&'static Provider> {
    TABLE.iter().find(|row| row.protocol == protocol)
}

/// The row whose measured record carries a provider name.
pub fn for_record(record: &str) -> Option<&'static Provider> {
    TABLE.iter().find(|row| row.record == record)
}

/// Whether a protocol runs a model on the device.
pub fn is_ondevice(protocol: &str) -> bool {
    for_protocol(protocol).is_some()
}

/// The name a person reads for an on-device provider.
pub fn label(protocol: &str) -> String {
    for_protocol(protocol)
        .map(|row| row.label.to_string())
        .unwrap_or_else(|| protocol.to_string())
}

/// The name a person reads for the provider of a measured record.
pub fn label_for_record(record: &str) -> String {
    for_record(record)
        .map(|row| row.label.to_string())
        .unwrap_or_else(|| format!("The {record} on-device provider"))
}

/// The model identity the device serves for an on-device provider.
pub fn model(protocol: &str) -> String {
    let Some(row) = for_protocol(protocol) else {
        return String::new();
    };
    let measured = ondevice_capability::model(row.record);
    if measured.is_empty() {
        row.model.to_string()
    } else {
        measured
    }
}

/// The thinking modes an on-device provider offers.
pub fn thinking_modes(protocol: &str) -> &'static [&'static str] {
    for_protocol(protocol).map(|row| row.thinking_modes).unwrap_or(&[])
}

/// The reasoning token an on-device provider's thinking mode maps to.
pub fn thinking_reason(protocol: &str) -> Option<&'static str> {
    for_protocol(protocol).map(|row| row.thinking_reason)
}

/// The message that refuses an on-device provider on a platform without it.
pub fn android_only_message(record: &str) -> String {
    format!("{} is available only in Android builds.", label_for_record(record))
}

/// The message that refuses the protocol of an on-device provider on a
/// platform without it.
pub fn android_only_message_for_protocol(protocol: &str) -> String {
    for_protocol(protocol)
        .map(|row| format!("{} is available only in Android builds.", row.label))
        .unwrap_or_default()
}

/// The device status effect of an on-device provider. The runtime column of
/// the table says which implementation serves the protocol.
#[cfg(target_os = "android")]
pub fn status_effect(protocol: &str, purpose: &str) -> Result<Json> {
    match for_protocol(protocol).map(|row| row.runtime) {
        Some(Runtime::ModelBundle) => crate::litert::status_effect(purpose),
        _ => crate::aicore::status_effect(purpose),
    }
}
