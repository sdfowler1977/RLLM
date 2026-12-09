//! One measured capability record for every on-device provider.
//!
//! The record replaces the single per-provider status string. It holds the
//! availability, the actual model identity, the context budget, the output
//! ceiling, the supported input modalities, function-calling support with its
//! declaration and schema limits, the accelerator that actually ran, and an
//! execution receipt that keeps advertised capability apart from measured
//! execution. Every provider path reads this record, so a provider that cannot
//! run refuses only the operation that needs it while the CPU baseline, the
//! other profiles and unrelated workflows keep running.
//!
//! The shared limits live here once. The Rust core and the Java layer both read
//! them from the published record instead of repeating them.

use super::*;
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

/// The Android on-device provider.
pub const AICORE: &str = "aicore";
/// The provider row a later lane will publish. No protocol exists for it yet.
pub const LITERT: &str = "litert";

const CONTEXT_BUDGET_TOKENS: usize = 2400;
const MAX_OUTPUT_TOKENS: usize = 4096;
const MAX_IMAGES: usize = 10;
const MAX_IMAGE_BYTES: usize = 128 * 1024;
const MAX_FUNCTION_DECLARATIONS: usize = 16;
const MAX_SCHEMA_PROPERTIES: usize = 64;
const MAX_REQUEST_BYTES: usize = 256 * 1024;

/// How the provider answered the last device check.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Availability {
    /// The provider is not part of this build.
    Unsupported,
    /// The provider is part of this build and no device check has run yet.
    Unchecked,
    /// The provider cannot run on this device right now.
    Unavailable,
    /// The device can fetch the provider model.
    Downloadable,
    /// The provider model is being fetched.
    Downloading,
    /// The provider can run requests now.
    Available,
    /// The last device check failed.
    Faulted,
}

impl Availability {
    pub fn as_str(&self) -> &'static str {
        match self {
            Availability::Unsupported => "UNSUPPORTED",
            Availability::Unchecked => "NOT_CHECKED",
            Availability::Unavailable => "UNAVAILABLE",
            Availability::Downloadable => "DOWNLOADABLE",
            Availability::Downloading => "DOWNLOADING",
            Availability::Available => "AVAILABLE",
            Availability::Faulted => "FAULTED",
        }
    }

    /// Read the word a device report uses for its availability.
    pub fn parse(word: &str) -> Availability {
        match word.trim() {
            "AVAILABLE" => Availability::Available,
            "DOWNLOADABLE" => Availability::Downloadable,
            "DOWNLOADING" => Availability::Downloading,
            "FAULTED" | "ERROR" => Availability::Faulted,
            "UNSUPPORTED" => Availability::Unsupported,
            "UNAVAILABLE" => Availability::Unavailable,
            _ => Availability::Unchecked,
        }
    }

    /// The provider can serve a request right now.
    pub fn runnable(&self) -> bool {
        matches!(self, Availability::Available)
    }
}

/// An input the provider accepts.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Modality {
    Text,
    Image,
    Audio,
}

impl Modality {
    pub fn as_str(&self) -> &'static str {
        match self {
            Modality::Text => "text",
            Modality::Image => "image",
            Modality::Audio => "audio",
        }
    }
}

/// The compute that ran the last measured execution.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Accelerator {
    /// The device did not report which compute ran the model.
    Unknown,
    Cpu,
    Gpu,
    Npu,
}

impl Accelerator {
    pub fn as_str(&self) -> &'static str {
        match self {
            Accelerator::Unknown => "unknown",
            Accelerator::Cpu => "cpu",
            Accelerator::Gpu => "gpu",
            Accelerator::Npu => "npu",
        }
    }

    /// Read the word a device report uses for its compute.
    pub fn parse(word: &str) -> Accelerator {
        match word.trim().to_ascii_lowercase().as_str() {
            "cpu" => Accelerator::Cpu,
            "gpu" => Accelerator::Gpu,
            "npu" => Accelerator::Npu,
            _ => Accelerator::Unknown,
        }
    }
}

/// The bounds the product applies to one provider.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limits {
    pub context_budget_tokens: usize,
    pub max_output_tokens: usize,
    pub max_images: usize,
    pub max_image_bytes: usize,
    pub max_function_declarations: usize,
    pub max_schema_properties: usize,
    pub max_request_bytes: usize,
}

/// The product-wide bounds every on-device provider starts from.
pub fn default_limits() -> Limits {
    Limits {
        context_budget_tokens: CONTEXT_BUDGET_TOKENS,
        max_output_tokens: MAX_OUTPUT_TOKENS,
        max_images: MAX_IMAGES,
        max_image_bytes: MAX_IMAGE_BYTES,
        max_function_declarations: MAX_FUNCTION_DECLARATIONS,
        max_schema_properties: MAX_SCHEMA_PROPERTIES,
        max_request_bytes: MAX_REQUEST_BYTES,
    }
}

/// Structured tool support for one provider.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FunctionCapability {
    pub supported: bool,
    pub max_declarations: usize,
    pub max_schema_properties: usize,
}

/// What the provider advertised and what the product actually measured.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Receipt {
    /// The device advertised the capability.
    pub advertised: bool,
    /// The product completed an execution and measured it.
    pub measured: bool,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub elapsed_ms: u64,
}

/// The measured capability record of one on-device provider.
#[derive(Clone, Debug, PartialEq)]
pub struct ProviderCapability {
    pub provider: String,
    pub availability: Availability,
    /// A device check produced this record.
    pub checked: bool,
    /// The identity of the model the device actually serves.
    pub model: String,
    /// The context the device reports for its model.
    pub context_tokens: usize,
    pub limits: Limits,
    pub input_modalities: Vec<Modality>,
    pub function_calling: FunctionCapability,
    pub accelerator: Accelerator,
    pub accelerator_device: String,
    pub receipt: Receipt,
    pub note: String,
}

impl ProviderCapability {
    fn blank(provider: &str) -> ProviderCapability {
        ProviderCapability {
            provider: provider.to_string(),
            availability: Availability::Unsupported,
            checked: false,
            model: String::new(),
            context_tokens: 0,
            limits: default_limits(),
            input_modalities: vec![Modality::Text],
            function_calling: FunctionCapability {
                supported: false,
                max_declarations: MAX_FUNCTION_DECLARATIONS,
                max_schema_properties: MAX_SCHEMA_PROPERTIES,
            },
            accelerator: Accelerator::Unknown,
            accelerator_device: String::new(),
            receipt: Receipt::default(),
            note: "This provider has no measured record in this build yet.".to_string(),
        }
    }

    fn aicore() -> ProviderCapability {
        let mut record = ProviderCapability::blank(AICORE);
        record.model = "Gemini Nano".to_string();
        record.input_modalities = vec![Modality::Text, Modality::Image];
        if cfg!(target_os = "android") {
            record.availability = Availability::Unchecked;
            record.note = "The device has not reported AICore availability yet.".to_string();
        } else {
            record.availability = Availability::Unsupported;
            record.note = crate::provider::AICORE_UNAVAILABLE.to_string();
        }
        record
    }

    fn litert() -> ProviderCapability {
        let mut record = ProviderCapability::blank(LITERT);
        record.availability = Availability::Unsupported;
        record.note = "No on-device provider serves this row in this build yet. A later provider publishes its own measured record here.".to_string();
        record
    }
}

static RECORDS: OnceLock<Mutex<BTreeMap<String, ProviderCapability>>> = OnceLock::new();

fn registry() -> &'static Mutex<BTreeMap<String, ProviderCapability>> {
    RECORDS.get_or_init(|| {
        let mut map = BTreeMap::new();
        map.insert(AICORE.to_string(), ProviderCapability::aicore());
        map.insert(LITERT.to_string(), ProviderCapability::litert());
        Mutex::new(map)
    })
}

/// Change one measured part of a provider record and keep the rest.
pub fn update<F: FnOnce(&mut ProviderCapability)>(provider: &str, change: F) {
    if let Ok(mut map) = registry().lock() {
        let entry = map.entry(provider.to_string()).or_insert_with(|| ProviderCapability::blank(provider));
        change(entry);
    }
}

/// The measured record of one provider.
pub fn read(provider: &str) -> Option<ProviderCapability> {
    registry().lock().ok().and_then(|map| map.get(provider).cloned())
}

/// Every measured record, ordered by provider.
pub fn records() -> Vec<ProviderCapability> {
    match registry().lock() {
        Ok(map) => map.values().cloned().collect(),
        Err(_) => Vec::new(),
    }
}

/// The availability of one provider. An unknown provider cannot run.
pub fn availability(provider: &str) -> Availability {
    read(provider).map(|record| record.availability).unwrap_or(Availability::Unsupported)
}

/// The provider can serve a request right now.
pub fn runnable(provider: &str) -> bool {
    availability(provider).runnable()
}

/// The bounds of one provider.
pub fn limits(provider: &str) -> Limits {
    read(provider).map(|record| record.limits).unwrap_or_else(default_limits)
}

/// The model identity the device serves for one provider.
pub fn model(provider: &str) -> String {
    read(provider).map(|record| record.model).unwrap_or_default()
}

/// The name a person reads for one provider.
pub fn label(provider: &str) -> String {
    match provider {
        AICORE => "AICore (On-Device)".to_string(),
        other => format!("The {other} on-device provider"),
    }
}

/// The message that refuses the one operation that needs an unavailable provider.
pub fn refusal(provider: &str) -> String {
    if provider == AICORE && !cfg!(target_os = "android") {
        return crate::provider::AICORE_UNAVAILABLE.to_string();
    }
    match read(provider) {
        None => format!("{} is not available on this device.", label(provider)),
        Some(record) => match record.availability {
            Availability::Unsupported => format!("{} is not part of this build.", label(provider)),
            Availability::Unchecked => format!("{} has not reported its availability on this device yet. Check its device status first.", label(provider)),
            Availability::Faulted => format!("{} could not be measured on this device. {}", label(provider), record.note),
            Availability::Available => format!("{} is available on this device.", label(provider)),
            other => format!("{} is not currently available on this device ({}).", label(provider), other.as_str()),
        },
    }
}

fn limits_value(limits: &Limits) -> Json {
    obj(vec![
        ("context_budget_tokens", Num(limits.context_budget_tokens.to_string())),
        ("max_output_tokens", Num(limits.max_output_tokens.to_string())),
        ("max_images", Num(limits.max_images.to_string())),
        ("max_image_bytes", Num(limits.max_image_bytes.to_string())),
        ("max_function_declarations", Num(limits.max_function_declarations.to_string())),
        ("max_schema_properties", Num(limits.max_schema_properties.to_string())),
        ("max_request_bytes", Num(limits.max_request_bytes.to_string())),
    ])
}

/// The measured record of one provider as a value the interface can read.
pub fn record_value(record: &ProviderCapability) -> Json {
    obj(vec![
        ("provider", s(&record.provider)),
        ("availability", s(record.availability.as_str())),
        ("checked", Bool(record.checked)),
        ("model", s(&record.model)),
        ("context_tokens", Num(record.context_tokens.to_string())),
        ("limits", limits_value(&record.limits)),
        ("input_modalities", Arr(record.input_modalities.iter().map(|item| s(item.as_str())).collect())),
        ("function_calling", obj(vec![
            ("supported", Bool(record.function_calling.supported)),
            ("max_declarations", Num(record.function_calling.max_declarations.to_string())),
            ("max_schema_properties", Num(record.function_calling.max_schema_properties.to_string())),
        ])),
        ("accelerator", obj(vec![
            ("kind", s(record.accelerator.as_str())),
            ("device", s(&record.accelerator_device)),
        ])),
        ("receipt", obj(vec![
            ("advertised", Bool(record.receipt.advertised)),
            ("measured", Bool(record.receipt.measured)),
            ("input_tokens", Num(record.receipt.input_tokens.to_string())),
            ("output_tokens", Num(record.receipt.output_tokens.to_string())),
            ("elapsed_ms", Num(record.receipt.elapsed_ms.to_string())),
        ])),
        ("note", s(&record.note)),
    ])
}

/// Every measured record as one value.
pub fn records_value() -> Json {
    let mut fields: Vec<(String, Json)> = Vec::new();
    for record in records() {
        fields.push((record.provider.clone(), record_value(&record)));
    }
    Obj(fields.into_iter().collect())
}

/// The shared limits of every provider, for the layer that reads them.
pub fn limits_value_all() -> Json {
    let mut fields: Vec<(String, Json)> = Vec::new();
    for record in records() {
        fields.push((record.provider.clone(), limits_value(&record.limits)));
    }
    Obj(fields.into_iter().collect())
}

/// The shared limits as text, for the Java layer that reads the same record.
pub fn limits_text() -> String {
    limits_value_all().string()
}

/// Quality check of the record the JNI export publishes for the Java layer: every
/// on-device provider row carries a nested `limits` object with every key the
/// Java layer reads, so a saved on-device connection is never refused with
/// "no limits for this provider".
pub fn published_record_limits_check() -> std::result::Result<(), String> {
    let published = records_value();
    for provider in [AICORE, LITERT] {
        let row = published.get(provider).map_err(|_| format!("the published record has no {provider} row"))?;
        let limits = row.get("limits").map_err(|_| format!("the {provider} row has no limits object"))?;
        for key in ["context_budget_tokens", "max_output_tokens", "max_images", "max_image_bytes", "max_function_declarations", "max_schema_properties", "max_request_bytes"] {
            limits.get(key).map_err(|_| format!("the {provider} limits have no {key}"))?;
        }
    }
    Ok(())
}
