//! inventory_managed_features: the managed feature inventory of the
//! REA 7.0.0→7.1.0 npm-delta, ported from
//! src/domain/managed/managedFeatureInventory.ts with the detection
//! semantics of src/dotnet/features/ManagedFeatureInventory.ts.
//!
//! One managed PE assembly is read in process: its enums (TypeDef rows
//! extending System.Enum) with their underlying type, members and constant
//! values; the constants pushed directly before calls to value-type
//! parameters; and the ldstr user strings in GUID form. Nothing is loaded,
//! linked or executed.

use super::cil_scan::{
    constant_text, decode_type_def_or_ref, element_type_name, native_implementation,
    signature_field_kind, CilScan, FIELD_TABLE, METHOD_DEF_TABLE, STATIC_FIELD, TYPE_DEF_TABLE,
    TYPE_REF_TABLE,
};
use super::{n_u64, null, obj, opt_i64, require_text, s, strings};
use crate::Json;
use crate::Json::{Arr, Bool};
use std::collections::{HashMap, HashSet};

const DEFAULT_MAX_ENTRIES: i64 = 65_536;
const MAX_ENTRIES_LIMIT: i64 = 1_048_576;
const DEFAULT_MAX_TEXT_BYTES: i64 = 16 * 1024 * 1024;
const MAX_TEXT_BYTES_LIMIT: i64 = 256 * 1024 * 1024;
const DEFAULT_MAX_SNAPSHOT_BYTES: i64 = 128 * 1024 * 1024;
const DEFAULT_MAX_REPRESENTATION_BYTES: i64 = 64 * 1024 * 1024;

/// The type-name suffixes the upstream kind-name test recognises.
const KIND_NAME_SUFFIXES: [&str; 4] = ["Type", "Kind", "Mode", "Category"];

/// The upstream representation-limit message, verbatim.
fn representation_message(maximum: i64) -> String {
    format!(
        "Managed metadata exceeds max_metadata_representation_bytes={maximum} bytes. Increase max_metadata_representation_bytes on the next inspection (the issue's limit records the control), or select fewer type_names for member inspection. No REA restart is required; snapshot, transport and host memory limits are independent."
    )
}

pub fn run(args: &Json) -> super::Out {
    let path = require_text(args, "path")?;
    let max_entries = opt_i64(args, "max_entries", DEFAULT_MAX_ENTRIES, 1, MAX_ENTRIES_LIMIT)?;
    let max_text_bytes =
        opt_i64(args, "max_text_bytes", DEFAULT_MAX_TEXT_BYTES, 1, MAX_TEXT_BYTES_LIMIT)?;
    let max_snapshot_bytes =
        opt_i64(args, "max_snapshot_bytes", DEFAULT_MAX_SNAPSHOT_BYTES, 1, i64::MAX)?;
    let max_representation = opt_i64(
        args,
        "max_metadata_representation_bytes",
        DEFAULT_MAX_REPRESENTATION_BYTES,
        1,
        i64::MAX,
    )?;

    let bytes = crate::plist::read_bytes(&path, max_snapshot_bytes as usize)?;
    let scan = CilScan::parse(&bytes).map_err(|error| {
        if bytes.get(0..2) == Some(b"MZ") {
            "The file is not a managed assembly with a CLI header".to_string()
        } else {
            error
        }
    })?;
    let image = crate::cil::image::Image::parse(bytes.clone())?;

    let mut recovery = Recovery {
        scan: &scan,
        image: &image,
        owners: scan.method_owners(),
        constants: scan.field_constants(),
        callees: HashMap::new(),
        issues: 0,
    };

    // The enums: TypeDef rows extending System.Enum, in row order.
    let mut enums: Vec<EnumState> = Vec::new();
    for rid in 1..=scan.row_count(TYPE_DEF_TABLE) {
        let Some(def) = scan.type_def(rid) else {
            continue;
        };
        let Some(extends) = def.extends else {
            continue;
        };
        let is_enum = match decode_type_def_or_ref(extends) {
            Some((TYPE_REF_TABLE, base_rid)) => {
                scan.type_ref(base_rid) == Some(("System".to_string(), "Enum".to_string()))
            }
            Some((TYPE_DEF_TABLE, base_rid)) => scan
                .type_def(base_rid)
                .is_some_and(|base| base.namespace == "System" && base.name == "Enum"),
            _ => false,
        };
        if !is_enum {
            continue;
        }
        enums.push(EnumState {
            rid,
            display_name: def.display_name(),
            name: def.name.clone(),
            underlying: None,
            members: Vec::new(),
            argument_sites: 0,
        });
    }

    // The members: an enum's own field range carries one instance field
    // naming the underlying type (the last one wins) and the static fields
    // carrying the constant member values.
    let type_count = scan.row_count(TYPE_DEF_TABLE);
    let field_count = scan.row_count(FIELD_TABLE);
    let mut field_starts: Vec<Option<usize>> = vec![None; type_count];
    for rid in 1..=type_count {
        if let Some(def) = scan.type_def(rid) {
            field_starts[rid - 1] = Some(def.field_list as usize);
        }
    }
    for position in 0..enums.len() {
        let rid = enums[position].rid;
        let Some(start) = field_starts.get(rid - 1).copied().flatten() else {
            continue;
        };
        let end = field_starts
            .get(rid)
            .copied()
            .flatten()
            .unwrap_or(field_count + 1)
            .max(start);
        for field_rid in start..end {
            let Some(field) = scan.field(field_rid) else {
                continue;
            };
            if field.flags & STATIC_FIELD == 0 {
                // The instance field names the underlying type; the upstream
                // reader keeps the last one it sees.
                if let Some(sig) = scan.blob(field.signature) {
                    if let Some(kind) = signature_field_kind(sig) {
                        if let Some(name) = element_type_name(kind) {
                            enums[position].underlying = Some(name.to_string());
                        }
                    }
                }
                continue;
            }
            let Some((_, elem_type, data)) = recovery
                .constants
                .iter()
                .find(|(owner, _, _)| *owner == field_rid)
            else {
                continue;
            };
            let Some(value) = constant_text(*elem_type, data) else {
                continue;
            };
            enums[position].members.push((field.name.clone(), value));
        }
    }

    // The budget the upstream report() charge applies to every row.
    let mut budget = Budget {
        entries: 0,
        text_bytes: 0,
        max_entries,
        max_text_bytes,
    };
    for enum_state in &enums {
        budget.charge(0, &[&enum_state.display_name])?;
        for (name, value) in &enum_state.members {
            budget.charge(1, &[name, value])?;
        }
    }

    // The value lookups the IL scan attributes against: first-wins member
    // names within the enums this assembly defines.
    let mut enum_by_row: HashMap<usize, usize> = HashMap::new();
    for (position, enum_state) in enums.iter().enumerate() {
        enum_by_row.insert(enum_state.rid, position);
    }
    let mut member_by_value: HashMap<usize, HashMap<String, String>> = HashMap::new();
    for enum_state in &enums {
        let mut by_value: HashMap<String, String> = HashMap::new();
        for (name, value) in &enum_state.members {
            by_value.entry(value.clone()).or_insert_with(|| name.clone());
        }
        member_by_value.insert(enum_state.rid, by_value);
    }

    // The method-body scan: GUID literals and the constants pushed directly
    // before calls to value-type parameters.
    let mut enum_arguments: Vec<Json> = Vec::new();
    let mut guid_literals: Vec<Json> = Vec::new();
    let mut undecoded: usize = 0;
    let mut representation: i64 = scan.table_stream_bytes() as i64;

    let method_count = scan.row_count(METHOD_DEF_TABLE);
    for rid in 1..=method_count {
        let Some(method) = scan.method_def(rid) else {
            undecoded += 1;
            recovery.issues += 1;
            continue;
        };
        // An absent body or a non-IL implementation is scanned and empty,
        // not undecoded (ManagedMethodBodyReader.methodBody).
        if method.rva == 0 || native_implementation(method.impl_flags, method.flags) {
            continue;
        }
        let owner = recovery
            .owners
            .get(rid - 1)
            .and_then(|owner| owner.clone())
            .unwrap_or_else(|| "(no declaring type)".to_string());
        let method_name = format!("{owner}.{}", method.name);
        let method_token = format!("0x{:08x}", 0x0600_0000u32 | rid as u32);
        let body = match crate::cil::decode::decode(&image, method.rva) {
            Ok(body) => body,
            Err(_) => {
                undecoded += 1;
                continue;
            }
        };
        let scanned = body.diagnostics.is_empty();
        representation += body.header.code_size as i64;
        if representation > max_representation {
            return Err(representation_message(max_representation));
        }

        let mut targets: HashSet<i64> = HashSet::new();
        for instruction in &body.instructions {
            if let Some(target) = instruction.target {
                targets.insert(target);
            }
            for target in &instruction.targets {
                targets.insert(*target);
            }
        }

        for (index, instruction) in body.instructions.iter().enumerate() {
            if instruction.mnemonic == "ldstr" {
                let Some(text) = scan.us_string(instruction.value as u32) else {
                    continue;
                };
                let Some(guid) = guid_value(&text) else {
                    continue;
                };
                budget.charge(1, &[&guid, &method_name])?;
                guid_literals.push(obj(vec![
                    ("value", s(&guid)),
                    ("method", s(&method_name)),
                    ("method_token", s(&method_token)),
                    ("il_offset", n_u64(instruction.offset as u64)),
                ]));
                continue;
            }
            if !matches!(instruction.mnemonic, "call" | "callvirt" | "newobj") {
                continue;
            }
            let lookup = recovery.callee_of(instruction.value as u32);
            let callee = match lookup {
                // An out-of-range row aborts the method as malformed, the
                // way the upstream reader's throw does.
                CalleeLookup::Malformed => {
                    undecoded += 1;
                    break;
                }
                CalleeLookup::Found(None) => continue,
                CalleeLookup::Found(Some(callee)) => callee,
            };
            if !callee.parameters.iter().any(Option::is_some) {
                continue;
            }
            let pushed = pushed_constants(
                &body.instructions,
                index,
                &targets,
                callee.parameters.len(),
            );
            for push in pushed {
                let Some((table, type_rid)) = callee.parameters[push.parameter] else {
                    continue;
                };
                // A TypeSpec coordinate names no enum row; the upstream
                // reader falls back to its raw token text.
                let type_name = if table == 0x1b {
                    format!("valuetype:{}", type_token(table, type_rid))
                } else {
                    match scan.type_name(type_token(table, type_rid)) {
                        Some(name) => name,
                        None => continue,
                    }
                };
                let definition = if table == TYPE_DEF_TABLE {
                    Some(type_rid)
                } else {
                    None
                };
                let enum_position = definition
                    .and_then(|row| enum_by_row.get(&row).copied());
                let bits = enum_position
                    .and_then(|position| unsigned_bits(enums[position].underlying.as_deref()));
                let value = match bits {
                    Some(bits) => normalize_unsigned(push.value_i64, bits),
                    None => push.value.clone(),
                };
                let member = definition.and_then(|row| {
                    member_by_value
                        .get(&row)
                        .and_then(|by_value| by_value.get(&value).cloned())
                });
                let mut texts = vec![
                    type_name.as_str(),
                    value.as_str(),
                    method_name.as_str(),
                    callee.name.as_str(),
                ];
                if let Some(member_name) = &member {
                    texts.push(member_name);
                }
                budget.charge(1, &texts)?;
                if let Some(position) = enum_position {
                    enums[position].argument_sites += 1;
                }
                enum_arguments.push(obj(vec![
                    ("enum", s(&type_name)),
                    ("defined_here", Bool(enum_position.is_some())),
                    ("value", s(&value)),
                    ("member", member.as_deref().map(s).unwrap_or_else(null)),
                    ("callee", s(&callee.name)),
                    ("parameter", n_u64(push.parameter as u64)),
                    ("method", s(&method_name)),
                    ("method_token", s(&method_token)),
                    ("il_offset", n_u64(push.offset as u64)),
                ]));
            }
        }
        if !scanned {
            undecoded += 1;
        }
    }

    let issues = recovery.issues;
    let status = if undecoded == 0 && issues == 0 {
        "complete"
    } else {
        "partial"
    };
    let mut limitations = vec![
        "Enum arguments are constants pushed directly before a call for a value-type parameter; values computed, loaded from fields or locals, or merged across branches are not attributed.".to_string(),
        "Enums referenced from other assemblies keep their names but not their member names; inventory the defining assembly to resolve them.".to_string(),
        "GUID literals are ldstr strings in GUID form; GUIDs built from integers or byte arrays are not reported.".to_string(),
    ];
    if undecoded > 0 {
        limitations.push(format!(
            "{undecoded} method(s) could not be decoded completely and were not searched in full."
        ));
    }
    if issues > 0 {
        limitations.push(format!(
            "{issues} metadata issue(s) leave some names, signatures, members or literals uncertain."
        ));
    }

    let enums_json: Vec<Json> = enums
        .iter()
        .map(|state| {
            let members: Vec<Json> = state
                .members
                .iter()
                .map(|(name, value)| obj(vec![("name", s(name)), ("value", s(value))]))
                .collect();
            obj(vec![
                ("type", s(&state.display_name)),
                (
                    "token",
                    s(&format!("0x{:08x}", 0x0200_0000u32 | state.rid as u32)),
                ),
                (
                    "underlying_type",
                    state.underlying.as_deref().map(s).unwrap_or_else(null),
                ),
                ("kind_name", Bool(kind_name(&state.name))),
                ("members", Arr(members)),
                ("argument_sites", n_u64(state.argument_sites)),
            ])
        })
        .collect();

    Ok(obj(vec![
        (
            "artifact",
            obj(vec![
                ("path", s(&path)),
                ("sha256", s(&crate::plist::sha256(&bytes))),
                ("bytes", n_u64(bytes.len() as u64)),
            ]),
        ),
        ("enums", Arr(enums_json)),
        ("enum_arguments", Arr(enum_arguments)),
        ("guid_literals", Arr(guid_literals)),
        (
            "coverage",
            obj(vec![
                ("status", s(status)),
                ("methods", n_u64(method_count as u64)),
                ("undecoded_methods", n_u64(undecoded as u64)),
            ]),
        ),
        ("limitations", strings(&limitations)),
    ]))
}

/// One enum under construction; `argument_sites` grows during the scan.
struct EnumState {
    rid: usize,
    display_name: String,
    name: String,
    underlying: Option<String>,
    members: Vec<(String, String)>,
    argument_sites: u64,
}

/// The reader state the callee resolution shares: the scan, the tree image
/// for body decoding, the owner and constant indexes, the callee cache and
/// the accumulated metadata issues.
struct Recovery<'a> {
    scan: &'a CilScan,
    image: &'a crate::cil::image::Image,
    owners: Vec<Option<String>>,
    constants: Vec<(usize, u8, Vec<u8>)>,
    callees: HashMap<u32, Option<Callee>>,
    issues: usize,
}

/// A resolved call target: its display name and the value-type coordinate of
/// each declared parameter, None for a non-value-type parameter.
#[derive(Clone)]
struct Callee {
    name: String,
    parameters: Vec<Option<(usize, usize)>>,
}

/// The row budget the upstream report() charge applies.
struct Budget {
    entries: i64,
    text_bytes: i64,
    max_entries: i64,
    max_text_bytes: i64,
}

impl Budget {
    fn charge(&mut self, rows: i64, texts: &[&str]) -> Result<(), String> {
        self.entries += rows;
        if self.entries > self.max_entries {
            return Err(format!(
                "The inventory has more than max_entries={} rows",
                self.max_entries
            ));
        }
        let mut row_text: i64 = 0;
        for text in texts {
            row_text += json_text_bytes(text) as i64;
        }
        self.text_bytes += row_text;
        if self.text_bytes > self.max_text_bytes {
            return Err(format!(
                "The inventory's names and literals exceed max_text_bytes={}",
                self.max_text_bytes
            ));
        }
        Ok(())
    }
}

fn kind_name(name: &str) -> bool {
    KIND_NAME_SUFFIXES.iter().any(|suffix| name.ends_with(suffix))
}

/// The JSON-escaped byte length of one text, the way the upstream
/// jsonStringByteLength counts it.
fn json_text_bytes(text: &str) -> usize {
    text.chars()
        .map(|c| {
            let code = u32::from(c);
            if c == '"' || c == '\\' {
                2
            } else if code < 0x20 {
                if matches!(code, 0x08 | 0x09 | 0x0a | 0x0c | 0x0d) {
                    2
                } else {
                    6
                }
            } else {
                c.len_utf8()
            }
        })
        .sum()
}

/// The TypeDefOrRef token a (table, rid) coordinate names.
fn type_token(table: usize, rid: usize) -> u32 {
    let tag = match table {
        TYPE_DEF_TABLE => 0u32,
        TYPE_REF_TABLE => 1,
        _ => 2,
    };
    tag | (rid as u32) << 2
}

/// The unsigned bit width an underlying-type name names, when it names one.
fn unsigned_bits(underlying: Option<&str>) -> Option<u32> {
    match underlying {
        Some("u1") => Some(8),
        Some("u2") => Some(16),
        Some("u4") => Some(32),
        Some("u8") => Some(64),
        _ => None,
    }
}

/// The BigInt.asUintN normalisation the upstream reader applies to a pushed
/// constant whose enum has an unsigned underlying type.
fn normalize_unsigned(value: i64, bits: u32) -> String {
    if bits >= 64 {
        return (value as u64).to_string();
    }
    let mask = (1u64 << bits) - 1;
    ((value as u64) & mask).to_string()
}

/// The lowercase GUID text a user string names, braces stripped; None when
/// the string is not in GUID form.
fn guid_value(text: &str) -> Option<String> {
    let body = match text.strip_prefix('{') {
        Some(inner) => inner.strip_suffix('}')?,
        None => text,
    };
    let parts: Vec<&str> = body.split('-').collect();
    if parts.len() != 5 {
        return None;
    }
    let widths = [8usize, 4, 4, 4, 12];
    for (part, width) in parts.iter().zip(widths) {
        if part.len() != width {
            return None;
        }
        if !part.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
    }
    Some(body.to_ascii_lowercase())
}

/// One constant pushed directly before a call.
struct PushedConstant {
    parameter: usize,
    value: String,
    value_i64: i64,
    offset: usize,
}

/// True for the single-push opcodes the upstream backward walk admits.
fn single_push(mnemonic: &str) -> bool {
    if mnemonic.starts_with("ldc.") {
        return true;
    }
    mnemonic.starts_with("ldarg")
        || mnemonic.starts_with("ldloc")
        || matches!(
            mnemonic,
            "ldnull" | "ldstr" | "ldsfld" | "ldsflda" | "ldtoken" | "ldftn"
        )
}

/// The constant an instruction pushes, when it is a literal load.
fn constant_of(mnemonic: &str, value: u64) -> Option<(String, i64)> {
    if let Some(suffix) = mnemonic.strip_prefix("ldc.i4.") {
        return match suffix {
            "m1" => Some(("-1".to_string(), -1)),
            other if other.len() == 1 && other.as_bytes()[0].is_ascii_digit() => {
                let digit = i64::from(other.as_bytes()[0] - b'0');
                Some((digit.to_string(), digit))
            }
            _ => None,
        };
    }
    match mnemonic {
        "ldc.i4.s" => {
            let value = (value as u8) as i8;
            Some((value.to_string(), i64::from(value)))
        }
        "ldc.i4" => {
            let value = (value as u32) as i32;
            Some((value.to_string(), i64::from(value)))
        }
        "ldc.i8" => {
            let value = value as i64;
            Some((value.to_string(), value))
        }
        _ => None,
    }
}

/// Walk backwards from a call and collect the constants each parameter slot
/// receives directly, stopping at a branch target of the instruction after
/// a pusher or at a non-single-push instruction. The result is in parameter
/// order.
fn pushed_constants(
    instructions: &[crate::cil::decode::Instruction],
    call_index: usize,
    targets: &HashSet<i64>,
    parameter_count: usize,
) -> Vec<PushedConstant> {
    let mut pushed: Vec<PushedConstant> = Vec::new();
    let mut previous = call_index as isize - 1;
    let mut parameter = parameter_count as isize - 1;
    while parameter >= 0 && previous >= 0 {
        if targets.contains(&(instructions[previous as usize + 1].offset as i64)) {
            break;
        }
        let pusher = &instructions[previous as usize];
        if !single_push(pusher.mnemonic) {
            break;
        }
        if let Some((value, value_i64)) = constant_of(pusher.mnemonic, pusher.value) {
            pushed.push(PushedConstant {
                parameter: parameter as usize,
                value,
                value_i64,
                offset: pusher.offset,
            });
        }
        parameter -= 1;
        previous -= 1;
    }
    pushed.reverse();
    pushed
}

/// The outcome of resolving one call target token.
enum CalleeLookup {
    /// The token resolved, or names no callee at all.
    Found(Option<Callee>),
    /// The token names a row the metadata does not hold: the upstream
    /// reader throws, and the whole method counts as undecoded.
    Malformed,
}

impl Recovery<'_> {
    /// Resolve a call target token to its callee, memoised per token.
    fn callee_of(&mut self, token: u32) -> CalleeLookup {
        if let Some(cached) = self.callees.get(&token) {
            return CalleeLookup::Found(cached.clone());
        }
        match self.resolve_callee(token) {
            Ok(resolved) => {
                self.callees.insert(token, resolved.clone());
                CalleeLookup::Found(resolved)
            }
            Err(()) => CalleeLookup::Malformed,
        }
    }

    fn resolve_callee(&mut self, token: u32) -> Result<Option<Callee>, ()> {
        let scan = self.scan;
        match token >> 24 {
            0x06 => {
                let rid = (token & 0x00ff_ffff) as usize;
                let Some(method) = scan.method_def(rid) else {
                    return Err(());
                };
                let owner = self
                    .owners
                    .get(rid - 1)
                    .and_then(|owner| owner.clone())
                    .unwrap_or_else(|| "(no declaring type)".to_string());
                let parameters = match scan.blob(method.signature) {
                    Some(sig) => match scan.value_type_parameters(sig) {
                        Some(parameters) => parameters,
                        None => {
                            self.issues += 1;
                            Vec::new()
                        }
                    },
                    None => {
                        self.issues += 1;
                        Vec::new()
                    }
                };
                Ok(Some(Callee {
                    name: format!("{owner}.{}", method.name),
                    parameters,
                }))
            }
            0x0a => {
                let rid = (token & 0x00ff_ffff) as usize;
                let Some(member) = scan.member_ref(rid) else {
                    return Err(());
                };
                let parent = scan.parent_type_name(member.parent);
                if parent.is_none() {
                    self.issues += 1;
                }
                let parent = parent.unwrap_or_else(|| "(unresolved type)".to_string());
                let parameters = match scan.blob(member.signature) {
                    Some(sig) => match scan.value_type_parameters(sig) {
                        Some(parameters) => parameters,
                        None => {
                            self.issues += 1;
                            Vec::new()
                        }
                    },
                    None => {
                        self.issues += 1;
                        Vec::new()
                    }
                };
                Ok(Some(Callee {
                    name: format!("{parent}.{}", member.name),
                    parameters,
                }))
            }
            0x2b => {
                let rid = (token & 0x00ff_ffff) as usize;
                match scan.method_spec_target(rid) {
                    Some(base) if base >> 24 != 0x2b => self.resolve_callee(base),
                    // An invalid or self-referencing MethodSpec target is an
                    // issue, not a malformed method.
                    _ => {
                        self.issues += 1;
                        Ok(None)
                    }
                }
            }
            // An unknown token table names no callee; the upstream reader
            // reserves budget and returns null without an issue.
            _ => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_features_inventories_enum_and_guid_from_synthesized_pe_assembly() {
        let dir = crate::root_hygiene::test_fixture_root("c81-managed-features");
        let dll_path = dir.join("Demo.dll");
        let pe = super::super::cil_scan::build_test_managed_pe(
            "CgpkZW1vLnByb3RvEgdkZW1vLnYxIgYKBFBpbmc=",
            "12345678-9abc-def0-1234-56789abcdef0",
        );
        std::fs::write(&dll_path, pe).expect("write synthetic managed assembly");

        let out = super::super::call(
            "inventory_managed_features",
            &obj(vec![("path", s(dll_path.to_str().unwrap()))]),
        )
        .expect("inventory_managed_features");

        let enums = out.get("enums").unwrap().array().unwrap();
        assert_eq!(enums.len(), 1);
        assert_eq!(
            enums[0].get("type").unwrap().text().unwrap(),
            "Demo.FeatureMode"
        );
        let members = enums[0].get("members").unwrap().array().unwrap();
        assert_eq!(members.len(), 2);
        assert_eq!(members[0].get("name").unwrap().text().unwrap(), "Alpha");
        assert_eq!(members[0].get("value").unwrap().text().unwrap(), "1");
        assert_eq!(members[1].get("name").unwrap().text().unwrap(), "Beta");
        assert_eq!(members[1].get("value").unwrap().text().unwrap(), "2");

        let guids = out.get("guid_literals").unwrap().array().unwrap();
        assert_eq!(guids.len(), 1);
        assert_eq!(
            guids[0].get("value").unwrap().text().unwrap(),
            "12345678-9abc-def0-1234-56789abcdef0"
        );
    }
}