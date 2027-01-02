//! Eight parity tools closing the REA delta against the upstream SoTA
//! parity floor: inspect_file_strings, inspect_python_wheel,
//! cluster_artifacts, inspect_cargo_manifest, inspect_jvm_members,
//! decompile_jvm_artifact, inspect_jvm_decompiler, and
//! verify_solidity_metadata.
//!
//! Every tool is read-only: it inspects bytes on disk and returns a plain
//! object. No evidence record is created for these tools; they follow the
//! plain-object pattern the tree already ships for keyed_archive,
//! strings_index and demangle.
//!
//! Each submodule ports one upstream TypeScript contract:
//! - file_strings   <- src/domain/native/fileStrings.ts and
//!                     src/application/binaryDiagnostics/FileStringsService.ts
//! - wheel          <- src/python/PythonWheelParser.ts and
//!                     src/domain/python/wheel.ts and
//!                     src/domain/python/wheelMetadataText.ts
//! - clusters       <- src/domain/artifactFamilyClustering.ts
//! - cargo_manifest <- src/domain/cargoManifest/cargoManifest.ts and
//!                     parseCargoManifest.ts
//! - jvm_members    <- src/domain/java/jvmMembers.ts and jvmClassFile.ts
//! - decompile      <- src/domain/jvm/jvmAnalysis.ts and src/jvm/Vineflower*.ts
//! - solidity       <- src/evm/SolidityMetadata.ts, EvmBytecodeCarrier.ts,
//!                     IpfsFileHash.ts and
//!                     src/domain/evm/solidityMetadataBinding.ts

pub mod cargo_manifest;
pub mod clusters;
pub mod decompile;
pub mod file_strings;
pub mod jvm_members;
pub mod solidity;
pub mod wheel;

use crate::Json;
use crate::Json::{Arr, Bool, Null, Num, Obj, Str};

pub type Out = std::result::Result<Json, String>;

/// The eight tool names this lane owns, in catalog order.
pub const TOOLS: &[&str] = &[
    "inspect_file_strings",
    "inspect_python_wheel",
    "cluster_artifacts",
    "inspect_cargo_manifest",
    "inspect_jvm_members",
    "decompile_jvm_artifact",
    "inspect_jvm_decompiler",
    "verify_solidity_metadata",
];

#[cfg(not(test))]
crate::register_lane!(TOOLS, call);

/// The lane entry point: dispatch one tool call by name.
pub fn call(tool: &str, args: &Json) -> Out {
    match tool {
        "inspect_file_strings" => file_strings::run(args),
        "inspect_python_wheel" => wheel::run(args),
        "cluster_artifacts" => clusters::run(args),
        "inspect_cargo_manifest" => cargo_manifest::run(args),
        "inspect_jvm_members" => jvm_members::run(args),
        "decompile_jvm_artifact" => decompile::run(args),
        "inspect_jvm_decompiler" => decompile::decompiler_client(),
        "verify_solidity_metadata" => solidity::run(args),
        other => Err(format!("{other} is not a parity tool")),
    }
}

// JSON constructors. The tree ships these constructors on `crate::plist`;
// they are re-exported here so every submodule builds values the same way.
pub use crate::plist::{flag, n_u64, obj, s, strings};

/// Build an array of text.
pub fn text_array(items: &[String]) -> Json {
    strings(items)
}

/// Read a required text argument.
pub fn require_text(args: &Json, key: &str) -> crate::Result<String> {
    match crate::plist::opt_str(args, key)? {
        Some(value) if !value.is_empty() => Ok(value.to_string()),
        _ => Err(format!("{key} is required")),
    }
}

/// Read a required integer argument.
pub fn require_i64(args: &Json, key: &str) -> crate::Result<i64> {
    match args.get(key) {
        Ok(Num(raw)) => raw.parse::<i64>().map_err(|_| format!("{key} must be an integer")),
        Ok(other) => Err(format!("{key} must be an integer, found {}", kind_of(other))),
        Err(_) => Err(format!("{key} is required")),
    }
}

/// Read an optional integer argument with bounds and a default.
pub fn opt_i64(args: &Json, key: &str, default: i64, min: i64, max: i64) -> crate::Result<i64> {
    crate::plist::opt_i64(args, key, default, min, max)
}

/// Read an optional text argument.
pub fn opt_text(args: &Json, key: &str) -> crate::Result<Option<String>> {
    Ok(crate::plist::opt_str(args, key)?.map(str::to_string))
}

/// Read an optional boolean argument with a default.
pub fn opt_bool(args: &Json, key: &str, default: bool) -> crate::Result<bool> {
    match args.get(key) {
        Ok(Bool(value)) => Ok(*value),
        Ok(Num(raw)) => match raw.as_str() {
            "true" => Ok(true),
            "false" => Ok(false),
            _ => Err(format!("{key} must be a boolean")),
        },
        Ok(other) => Err(format!("{key} must be a boolean, found {}", kind_of(other))),
        Err(_) => Ok(default),
    }
}

/// Read a required text-array argument.
pub fn require_text_array(args: &Json, key: &str) -> crate::Result<Vec<String>> {
    match args.get(key) {
        Ok(Arr(items)) => items
            .iter()
            .map(|item| match item {
                Str(value) => Ok(value.clone()),
                other => Err(format!("{key} must hold only text, found {}", kind_of(other))),
            })
            .collect(),
        Ok(other) => Err(format!("{key} must be an array, found {}", kind_of(other))),
        Err(_) => Err(format!("{key} is required")),
    }
}

/// Read an optional text-array argument with a default.
pub fn opt_text_array(args: &Json, key: &str, default: &[&str]) -> crate::Result<Vec<String>> {
    match args.get(key) {
        Ok(Arr(items)) => items
            .iter()
            .map(|item| match item {
                Str(value) => Ok(value.clone()),
                other => Err(format!("{key} must hold only text, found {}", kind_of(other))),
            })
            .collect(),
        Ok(other) => Err(format!("{key} must be an array, found {}", kind_of(other))),
        Err(_) => Ok(default.iter().map(|item| (*item).to_string()).collect()),
    }
}

/// Read an optional object argument.
pub fn opt_object(args: &Json, key: &str) -> crate::Result<Option<Json>> {
    match args.get(key) {
        Ok(value @ Obj(_)) => Ok(Some(value.clone())),
        Ok(Null) | Err(_) => Ok(None),
        Ok(other) => Err(format!("{key} must be an object, found {}", kind_of(other))),
    }
}

fn kind_of(json: &Json) -> &'static str {
    match json {
        crate::Json::Str(_) => "text",
        Num(_) => "number",
        Bool(_) => "boolean",
        Arr(_) => "array",
        Obj(_) => "object",
        crate::Json::Null => "null",
    }
}