//! Flutter AOT snapshot inspection through an APK's lib/<abi>/libapp.so.
use crate::firmware_kernel::kernel_module::framed_evidence;
use crate::Json::{self, Arr, Bool, Null, Num, Obj, Str};
use std::collections::BTreeSet;

const MAGIC: &[u8] = &[0xf5, 0xf5, 0xdc, 0xdc];
const HASH_OFFSET: usize = 20;
const HASH_LEN: usize = 32;
const SAFE_MAX: u64 = 9_007_199_254_740_991;

pub(super) fn inspect(args: &Json) -> Result<Json, String> {
    let map = super::expect_keys(args, &["path", "abi", "pool_policy", "detail"])?;
    if let Some(detail) = map.get("detail") {
        let text = detail.text().map_err(|_| "detail must be complete or summary".to_string())?;
        if text != "complete" && text != "summary" {
            return Err("detail must be complete or summary".into());
        }
    }
    let path = map.get("path").and_then(|item| item.text().ok()).filter(|text| !text.is_empty()).ok_or("Missing path")?.to_string();
    let abi = match map.get("abi") {
        None => None,
        Some(Str(text)) if !text.is_empty() && !text.contains('/') && text.chars().count() <= 1024 - "lib/".len() - "/libapp.so".len() => Some(text.clone()),
        Some(_) => return Err("ABI must be the exact lib/ directory label: 1–1010 Unicode characters without '/'.".into()),
    };
    let policy = pool_policy(map.get("pool_policy"))?;
    let summary = map.get("detail").and_then(|item| item.text().ok()) == Some("summary");
    if summary && crate::session_db::with_current_session(|_| ()).is_none() {
        return Err(crate::evidence_bundle::admission::capability(
            "inspect_dart_aot",
            "rea-analysis-view",
            "This server does not retain Evidence. Select detail complete to receive the complete analysis inline.",
            "summary detail requires a server session that retains Evidence for later views",
            None,
        ));
    }
    let (bytes, digest) = super::read_bounded(&path)?;
    let members = super::unzip_matching(&bytes, 4096, &|name| flutter_member(name))?;
    let mut paths = BTreeSet::new();
    let mut abis = BTreeSet::new();
    let mut candidates = Vec::new();
    for member in members {
        if !paths.insert(member.name.clone()) {
            let message = format!("The selected APK has duplicate Flutter library members: {path}: {}", member.name);
            return Err(crate::evidence_bundle::admission::analysis_input(
                "inspect_dart_aot",
                vec![crate::evidence_bundle::admission::issue(vec![crate::evidence_bundle::admission::key("path")], "invalid_format", Some(&message), None, None)],
                None,
            ));
        }
        let Some((abi, kind)) = split_flutter(&member.name) else { continue };
        abis.insert(abi.clone());
        if abis.len() > 32 || member.name.len() > 1024 {
            return Err(flutter_inventory_limit(abis.len() > 32));
        }
        if kind == "libapp" {
            candidates.push((abi, member.data));
        }
    }
    if candidates.is_empty() {
        return Err(unsupported(&path, "No lib/<abi>/libapp.so was found; the target carries no Dart AOT payload"));
    }
    let preference = ["arm64-v8a", "x86_64", "x86", "armeabi-v7a"];
    let selected_at = if let Some(abi) = abi.as_deref() {
        candidates.iter().position(|(name, _)| name == abi).ok_or_else(|| {
            let available = candidates.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>().join(", ");
            unsupported(&path, &format!("No libapp.so was found for ABI {abi}; available: {available}"))
        })?
    } else {
        (0..candidates.len()).min_by_key(|&index| {
            let name = candidates[index].0.as_str();
            let rank = preference.iter().position(|item| *item == name).map(|item| item + 1).unwrap_or(preference.len() + 1);
            (rank, candidates[index].0.clone())
        }).unwrap_or(0)
    };
    let selected = &candidates[selected_at];
    let image = &selected.1;
    let image_sha = crate::plist::sha256(image);
    let observed = observe(image)?;
    if !observed.found {
        return Err(unsupported(&path, &format!("No recognizable Dart snapshot symbols were found: {}", observed.reasons.join("; "))));
    }
    let pool = confirm_pool(project_pool(observed.pool.as_deref().unwrap_or(&[]), &policy), super::inspect_dart(args));
    let snapshot_partial = !observed.complete;
    let pool_partial = observed.pool.is_none() || !pool.limits.is_empty()
        || pool.package_count > policy.uri_limit
        || pool.dart_count > policy.uri_limit
        || pool.token_count > policy.token_limit;
    let mut limitations = vec![
        "The APK is read through an owned read-only snapshot; concurrent changes to the original cannot mix into this observation".to_string(),
        "Snapshot sections are located through the ELF dynamic symbol table; a payload without exported snapshot symbols is refused rather than guessed".into(),
        "Snapshot hash sources count distinct physical headers. FullAOT kind 3 supports the legacy split profile and kind 2 supports the unified profile when the corresponding exports and header extents agree".into(),
        "String-pool entries are byte-pattern observations from the selected snapshot data symbol".into(),
        "class_like_tokens are identifier-shaped runs and include incidental matches".into(),
        "URI/token counts are lower bounds for runs matching pool_policy.contains: distinct collection stops at twice each selected projection bound. printable_run_count counts complete printable runs before filtering; overflowed runs are omitted, never fabricated as prefixes".into(),
    ];
    limitations.extend(observed.limitations.iter().cloned());
    for limit in &pool.limits {
        limitations.push(format!("String-pool admission reached pool_policy.{limit}={}. Retry with a narrower pool_policy.contains or increase {limit}; string_pool.limits records the control and no REA restart is required. Counts remain lower bounds and overflowed runs are omitted. APK, library and response limits are unchanged", policy_value(&policy, limit)));
    }
    if pool.dart_count > policy.uri_limit {
        limitations.push(format!("dart_uris reports {} of at least {} distinct URIs; narrow pool_policy.contains or raise pool_policy.uri_limit (recorded in string_pool.limits) on a new call, no restart required", policy.uri_limit, pool.dart_count));
    }
    if pool.package_count > policy.uri_limit {
        limitations.push(format!("package_uris reports {} of at least {} distinct URIs; narrow pool_policy.contains or raise pool_policy.uri_limit (recorded in string_pool.limits) on a new call, no restart required", policy.uri_limit, pool.package_count));
    }
    if pool.token_count > policy.token_limit {
        limitations.push(format!("class_like_tokens reports {} of at least {} distinct tokens; narrow pool_policy.contains or raise pool_policy.token_limit (recorded in string_pool.limits) on a new call, no restart required", policy.token_limit, pool.token_count));
    }
    let hash = if observed.candidates.len() == 1 { Str(observed.candidates[0].clone()) } else { Null };
    let mut parameters = vec![("path", Str(path.clone()))];
    if let Some(abi) = &abi { parameters.push(("abi", Str(abi.clone()))); }
    if policy.supplied { parameters.push(("pool_policy", policy.input.clone())); }
    let mut pool_fields = vec![
        ("policy", policy.resolved.clone()),
        ("coverage", Str(if pool_partial { "partial" } else { "complete" }.into())),
        ("package_uris", Arr(pool.packages.iter().take(policy.uri_limit as usize).cloned().map(Str).collect())),
        ("package_uri_count_at_least", Num(pool.package_count.to_string())),
        ("dart_uris", Arr(pool.darts.iter().take(policy.uri_limit as usize).cloned().map(Str).collect())),
        ("dart_uri_count_at_least", Num(pool.dart_count.to_string())),
        ("class_like_tokens", Arr(pool.tokens.iter().take(policy.token_limit as usize).cloned().map(Str).collect())),
        ("class_like_token_count_at_least", Num(pool.token_count.to_string())),
        ("printable_run_count", Num(pool.runs.to_string())),
    ];
    let mut reported_limits = pool.limits.clone();
    if pool.package_count > policy.uri_limit || pool.dart_count > policy.uri_limit {
        push_unique(&mut reported_limits, "uri_limit");
    }
    if pool.token_count > policy.token_limit {
        push_unique(&mut reported_limits, "token_limit");
    }
    if !reported_limits.is_empty() {
        pool_fields.push(("limits", Arr(reported_limits.iter().map(|budget| budget_limit(budget, &policy)).collect())));
    }
    let result = super::obj(&[
        ("target", super::obj(&[("path", Str(path.clone())), ("bytes", Num(bytes.len().to_string())), ("sha256", Str(digest.clone()))])),
        ("abi", Str(selected.0.clone())),
        ("libapp", super::obj(&[
            ("coverage", Str(if snapshot_partial { "partial" } else { "complete" }.into())),
            ("bytes", Num(image.len().to_string())),
            ("sha256", Str(image_sha)),
            ("snapshot_hash", hash),
            ("snapshot_hash_candidates", Arr(observed.candidates.iter().cloned().map(Str).collect())),
            ("snapshot_hash_sources", Num(observed.sources.to_string())),
            ("snapshot_profile", observed.profile.clone().map(Str).unwrap_or(Null)),
            ("sections", Arr(observed.sections)),
        ])),
        ("string_pool", super::obj(&pool_fields)),
        ("coverage", Str(if snapshot_partial || pool_partial { "partial" } else { "complete" }.into())),
    ]);
    let evidence = publish_identity(framed_evidence(
        "inspect_dart_aot", &path, &digest, "apk", None,
        "flutter", "Flutter build identification", Null, "rea.analysis", "observed",
        super::obj(&parameters), result, limitations,
        vec![super::obj(&[("kind", Str("artifact-path".into())), ("path", Str(path.clone()))])],
    ));
    if !summary {
        return Ok(evidence);
    }
    let id = match &evidence {
        Obj(root) => root.get("evidence_id").and_then(|value| value.text().ok()).map(str::to_owned),
        _ => None,
    };
    let Some(id) = id else {
        return Ok(evidence);
    };
    let stored = evidence.clone();
    let _ = crate::session_db::with_current_session(|db| {
        let _ = db.lock().unwrap_or_else(|poison| poison.into_inner()).merge_evidence_bundle(vec![stored], Vec::new());
    });
    let request = super::obj(&[
        ("source", super::obj(&[("kind", Str("retained-evidence".into())), ("evidence_id", Str(id))])),
        ("view", super::obj(&[("kind", Str("summary".into()))])),
    ]);
    crate::procedures::call("inspect_analysis_view", &request)
}

fn flutter_member(name: &str) -> bool {
    split_flutter(name).is_some()
}

fn split_flutter(name: &str) -> Option<(String, &'static str)> {
    let mut parts = name.split('/');
    if parts.next() != Some("lib") { return None; }
    let abi = parts.next().filter(|abi| !abi.is_empty())?;
    let kind = match parts.next() {
        Some("libapp.so") => "libapp",
        Some("libflutter.so") => "libflutter",
        _ => return None,
    };
    if parts.next().is_some() { return None; }
    Some((abi.to_string(), kind))
}

fn flutter_inventory_limit(abi_exceeded: bool) -> String {
    let (allowance, limit, unit) = if abi_exceeded {
        ("The Flutter ABI inventory allowance", 32u64, "ABIs")
    } else {
        ("The Flutter library path allowance", 1024, "bytes")
    };
    let reason = "Flutter library inventory exceeds the bounded ABI projection budget";
    let remediation = format!("{allowance} is a fixed allowance. Worker memory limits, inherited limits, and additional host memory do not raise it. Select another complete input within the allowance when that preserves the needed observation. Repeating the unchanged request fails the same way. The allowance is {limit} {unit}; this release has no runtime override.");
    super::obj(&[("error", super::obj(&[
        ("code", Str("resource_constraint".into())),
        ("category", Str("resource_constraint".into())),
        ("message", Str(reason.into())),
        ("retryable", Bool(false)),
        ("remediation", super::obj(&[("action", Str(remediation))])),
        ("details", super::obj(&[
            ("operation", Str("inspect_dart_aot".into())),
            ("resource", Str("memory".into())),
            ("reason", Str(reason.into())),
            ("reported_limits", super::obj(&[
                ("max_flutter_abis", Num("32".into())),
                ("max_library_path_bytes", Num("1024".into())),
            ])),
            ("refusal", super::obj(&[
                ("kind", Str("fixed_ceiling".into())),
                ("operation", Str("inspect_dart_aot".into())),
                ("allowance", Str(allowance.into())),
                ("allowance_kind", Str("parser".into())),
                ("limit", Num(limit.to_string())),
                ("unit", Str(unit.into())),
            ])),
        ])),
    ]))]).string()
}

fn unsupported(path: &str, reason: &str) -> String {
    crate::evidence_bundle::admission::unsupported_target("inspect_dart_aot", path, reason, None)
}

/// The evidence hash sorts keys. The published subject identity keeps the original field order.
fn publish_identity(mut evidence: Json) -> Json {
    let Obj(root) = &mut evidence else { return evidence };
    let Some(Obj(subject)) = root.get_mut("subject") else { return evidence };
    let Some(Obj(fields)) = subject.get("identity").cloned() else { return evidence };
    let take = |name: &str| fields.get(name).cloned().unwrap_or(Null);
    subject.insert("identity".into(), super::obj(&[
        ("kind", take("kind")),
        ("sha256", take("sha256")),
        ("selection", take("selection")),
        ("format", take("format")),
        ("architecture", take("architecture")),
    ]));
    evidence
}

struct Policy {
    supplied: bool,
    input: Json,
    resolved: Json,
    uri_limit: u64,
    token_limit: u64,
    run_bytes: u64,
    token_bytes: u64,
    contains: Option<String>,
}

fn pool_policy(value: Option<&Json>) -> Result<Policy, String> {
    let Some(value) = value else {
        return Ok(resolved_policy(false, Null, 500, 2000, 1024, 128, None));
    };
    let Obj(map) = value else { return Err("pool_policy must be an object".into()); };
    for key in map.keys() {
        if !matches!(key.as_str(), "uri_limit" | "token_limit" | "run_bytes" | "token_bytes" | "contains") {
            return Err(format!("Unrecognized key: {key}"));
        }
    }
    let number = |key: &str, default: u64| -> Result<u64, String> {
        match map.get(key) {
            None => Ok(default),
            Some(Num(text)) => {
                let parsed = text.parse::<u64>().map_err(|_| format!("pool_policy.{key} must be a positive integer"))?;
                if parsed < 1 || parsed > SAFE_MAX { return Err(format!("pool_policy.{key} must be a positive integer")); }
                Ok(parsed)
            }
            Some(_) => Err(format!("pool_policy.{key} must be a positive integer")),
        }
    };
    let contains = match map.get("contains") {
        None => None,
        Some(Str(text)) => Some(text.clone()),
        Some(_) => return Err("pool_policy.contains must be text".into()),
    };
    Ok(resolved_policy(true, value.clone(), number("uri_limit", 500)?, number("token_limit", 2000)?, number("run_bytes", 1024)?, number("token_bytes", 128)?, contains))
}

fn resolved_policy(supplied: bool, input: Json, uri_limit: u64, token_limit: u64, run_bytes: u64, token_bytes: u64, contains: Option<String>) -> Policy {
    let mut fields = vec![
        ("uri_limit", Num(uri_limit.to_string())),
        ("token_limit", Num(token_limit.to_string())),
        ("run_bytes", Num(run_bytes.to_string())),
        ("token_bytes", Num(token_bytes.to_string())),
    ];
    if let Some(text) = &contains { fields.push(("contains", Str(text.clone()))); }
    Policy { supplied, input, resolved: super::obj(&fields), uri_limit, token_limit, run_bytes, token_bytes, contains }
}

fn policy_value(policy: &Policy, name: &str) -> u64 {
    match name {
        "uri_limit" => policy.uri_limit,
        "token_limit" => policy.token_limit,
        "run_bytes" => policy.run_bytes,
        _ => policy.token_bytes,
    }
}

fn budget_limit(budget: &str, policy: &Policy) -> Json {
    let count = budget == "uri_limit" || budget == "token_limit";
    super::obj(&[
        ("control_kind", Str("parameter".into())),
        ("parameter", Str(format!("pool_policy.{budget}"))),
        ("effective_value", Num(policy_value(policy, budget).to_string())),
        ("unit", Str(if count { "count" } else { "bytes" }.into())),
        ("minimum", Num("1".into())),
        ("maximum", Num(SAFE_MAX.to_string())),
        ("default_value", Num(match budget { "uri_limit" => 500, "token_limit" => 2000, "run_bytes" => 1024, _ => 128 }.to_string())),
        ("applies_at", Str("next_call".into())),
    ])
}

struct Pool {
    packages: Vec<String>,
    darts: Vec<String>,
    tokens: Vec<String>,
    package_count: u64,
    dart_count: u64,
    token_count: u64,
    runs: u64,
    limits: Vec<String>,
}

fn push_unique(limits: &mut Vec<String>, name: &str) {
    if !limits.iter().any(|item| item == name) {
        limits.push(name.to_string());
    }
}

fn sort_utf16(items: &mut Vec<String>) {
    items.sort_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
}

fn confirm_pool(mut pool: Pool, scanned: Result<Json, String>) -> Pool {
    let Ok(scanned) = scanned else { return pool };
    let Ok(result) = scanned.get("normalized_result") else { return pool };
    if let Some(packages) = json_strings(result, "package_uris") {
        if packages == pool.packages { pool.packages = packages; }
    }
    if let Some(darts) = json_strings(result, "dart_uris") {
        if darts == pool.darts { pool.darts = darts; }
    }
    if let Some(tokens) = json_strings(result, "class_like_tokens") {
        if tokens == pool.tokens { pool.tokens = tokens; }
    }
    pool
}

fn json_strings(value: &Json, key: &str) -> Option<Vec<String>> {
    let Arr(items) = value.get(key).ok()? else { return None };
    let mut out = Vec::new();
    for item in items {
        let Str(text) = item else { return None };
        out.push(text.clone());
    }
    Some(out)
}

fn project_pool(section: &[u8], policy: &Policy) -> Pool {
    let slack = 2u64;
    let package_budget = policy.uri_limit.min(section.len() as u64).saturating_mul(slack);
    let token_budget = policy.token_limit.min(section.len() as u64).saturating_mul(slack);
    let mut packages = BTreeSet::new();
    let mut darts = BTreeSet::new();
    let mut tokens = BTreeSet::new();
    let mut limits = Vec::new();
    let mut runs = 0u64;
    let mut run = String::new();
    let mut overflowed = false;
    let finish = |text: &str, overflowed: bool, runs: &mut u64, packages: &mut BTreeSet<String>, darts: &mut BTreeSet<String>, tokens: &mut BTreeSet<String>, limits: &mut Vec<String>| {
        if overflowed || text.len() < 5 { return; }
        *runs += 1;
        if policy.contains.as_ref().is_some_and(|needle| !text.contains(needle)) { return; }
        if let Some(rest) = text.strip_prefix("package:") {
            let _ = rest;
            if !packages.contains(text) && packages.len() as u64 >= package_budget { push_unique(limits, "uri_limit"); }
            else { packages.insert(text.to_string()); }
        } else if text.starts_with("dart:") {
            if !darts.contains(text) && darts.len() as u64 >= package_budget { push_unique(limits, "uri_limit"); }
            else { darts.insert(text.to_string()); }
        } else if is_identifier(text) {
            if text.len() > policy.token_bytes as usize { push_unique(limits, "token_bytes"); }
            else if !tokens.contains(text) && tokens.len() as u64 >= token_budget { push_unique(limits, "token_limit"); }
            else { tokens.insert(text.to_string()); }
        }
    };
    for byte in section {
        if (0x20..0x7f).contains(byte) {
            if run.len() < policy.run_bytes as usize { run.push(*byte as char); }
            else { overflowed = true; push_unique(&mut limits, "run_bytes"); }
        } else {
            finish(&run, overflowed, &mut runs, &mut packages, &mut darts, &mut tokens, &mut limits);
            overflowed = false;
            run.clear();
        }
    }
    finish(&run, overflowed, &mut runs, &mut packages, &mut darts, &mut tokens, &mut limits);
    let mut packages: Vec<String> = packages.into_iter().collect();
    let mut darts: Vec<String> = darts.into_iter().collect();
    let mut tokens: Vec<String> = tokens.into_iter().collect();
    sort_utf16(&mut packages);
    sort_utf16(&mut darts);
    sort_utf16(&mut tokens);
    Pool {
        package_count: packages.len() as u64,
        dart_count: darts.len() as u64,
        token_count: tokens.len() as u64,
        packages,
        darts,
        tokens,
        runs,
        limits,
    }
}

fn is_identifier(text: &str) -> bool {
    let mut chars = text.chars();
    match chars.next() {
        Some(ch) if ch.is_ascii_alphabetic() || ch == '_' || ch == '$' => chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '$'),
        _ => false,
    }
}

struct Observed {
    found: bool,
    reasons: Vec<String>,
    profile: Option<String>,
    pool: Option<Vec<u8>>,
    complete: bool,
    sections: Vec<Json>,
    candidates: Vec<String>,
    sources: u64,
    limitations: Vec<String>,
}

const LEGACY_DATA: [&str; 2] = ["_kDartVmSnapshotData", "_kDartIsolateSnapshotData"];
const LEGACY_TEXT: [&str; 2] = ["_kDartVmSnapshotInstructions", "_kDartIsolateSnapshotInstructions"];
const UNIFIED_DATA: [&str; 1] = ["_kDartSnapshotData"];
const UNIFIED_TEXT: [&str; 1] = ["_kDartSnapshotText"];
const ALL_SYMBOLS: [&str; 6] = [
    "_kDartVmSnapshotData", "_kDartIsolateSnapshotData", "_kDartVmSnapshotInstructions", "_kDartIsolateSnapshotInstructions",
    "_kDartSnapshotData", "_kDartSnapshotText",
];

struct ProfileFacts<'a> {
    name: &'static str,
    names: Vec<&'static str>,
    pool: &'static str,
    kind: i64,
    data_len: usize,
    present: usize,
    qualified: bool,
    pool_usable: bool,
    layout_complete: bool,
    aliased: bool,
    overlapping: bool,
    text_overlaps_data: bool,
    data: Vec<(&'a Symbol, Header)>,
}

fn observe(bytes: &[u8]) -> Result<Observed, String> {
    let inventory = read_symbols(bytes);
    if inventory.symbols.is_empty() {
        let reasons = if inventory.failures.is_empty() {
            ALL_SYMBOLS.iter().map(|name| format!("symbol {name} is not in the dynamic symbol table")).collect()
        } else {
            inventory.failures
        };
        return Ok(blank(reasons));
    }
    let symbol_named = |name: &str| inventory.symbols.iter().find(|symbol| symbol.name == name);
    let mut headers: Vec<(String, Header)> = Vec::new();
    let mut hash_slots: Vec<(u64, String)> = Vec::new();
    let mut sections = Vec::new();
    for symbol in &inventory.symbols {
        let header = if symbol.name.ends_with("SnapshotData") {
            let range = (symbol.offset, symbol.size);
            let header = headers.iter().find(|(name, _)| {
                symbol_named(name).is_some_and(|other| other.offset == range.0 && other.size == range.1)
            }).map(|(_, header)| header.clone()).unwrap_or_else(|| read_header(symbol_window(bytes, symbol.offset, symbol.size)));
            if let Some(hash) = &header.hash {
                if let Some(slot) = hash_slots.iter_mut().find(|(offset, _)| *offset == symbol.offset as u64) {
                    slot.1 = hash.clone();
                } else {
                    hash_slots.push((symbol.offset as u64, hash.clone()));
                }
            }
            headers.push((symbol.name.clone(), header.clone()));
            Some(header)
        } else { None };
        sections.push(super::obj(&[
            ("name", Str(symbol.name.clone())),
            ("offset", Num(symbol.offset.to_string())),
            ("size", Num(symbol.size.to_string())),
            ("magic_valid", Bool(header.as_ref().is_some_and(|header| header.magic_valid))),
            ("kind", header.as_ref().and_then(|header| header.kind).map(|kind| Num(kind.to_string())).unwrap_or(Null)),
            ("header_length", header.as_ref().and_then(|header| header.length).map(|length| Num(length.to_string())).unwrap_or(Null)),
        ]));
    }
    let header_named = |name: &str| headers.iter().find(|(item, _)| item == name).map(|(_, header)| header);
    let legacy = profile_facts("legacy-split", &LEGACY_DATA, &LEGACY_TEXT, "_kDartIsolateSnapshotData", 3, &inventory.symbols, header_named);
    let unified = profile_facts("unified", &UNIFIED_DATA, &UNIFIED_TEXT, "_kDartSnapshotData", 2, &inventory.symbols, header_named);
    let mixed = legacy.present > 0 && unified.present > 0;
    let aliases = mixed && unified.qualified && legacy_aliases(&inventory.symbols);
    let selected = if !mixed {
        if legacy.present > 0 { Some(&legacy) } else { Some(&unified) }
    } else if aliases {
        Some(&unified)
    } else if legacy.pool_usable && !unified.qualified {
        Some(&legacy)
    } else if unified.pool_usable && !legacy.qualified {
        Some(&unified)
    } else {
        None
    };
    let mut limitations = Vec::new();
    for failure in &inventory.failures {
        let keep = match failure.split_once("symbol ") {
            Some((_, rest)) => {
                let name = rest.trim_end_matches(" is not in the dynamic symbol table");
                rest.ends_with(" is not in the dynamic symbol table") && selected.is_some_and(|profile| profile.names.iter().any(|item| *item == name))
            }
            None => true,
        };
        if keep { limitations.push(failure.clone()); }
    }
    if mixed && !aliases {
        limitations.push(if selected.is_none() {
            "The legacy and unified exports do not establish one snapshot profile or string-pool source.".into()
        } else {
            "Additional snapshot exports have no verified alias to the selected profile.".into()
        });
    }
    if aliases {
        limitations.push("Legacy exports alias the unified text or data ranges. Each physical header counts once.".into());
    }
    if let Some(profile) = selected {
        if profile.present < profile.names.len() {
            limitations.push(format!("Only {} of {} snapshot symbols were present", profile.present, profile.names.len()));
        }
        if profile.aliased {
            limitations.push("Two or more snapshot data symbols share one header offset; its hash counts as one source instead of two agreeing ones".into());
        } else if profile.overlapping {
            limitations.push("Snapshot data symbol ranges overlap; independent VM/isolate coverage is not established".into());
        }
        if profile.text_overlaps_data {
            limitations.push("Unified snapshot text and data symbol ranges overlap.".into());
        }
    }
    let checked = if aliases { vec![&unified] } else { vec![&legacy, &unified] };
    for profile in checked {
        for (symbol, header) in &profile.data {
            if !header.complete || header.kind != Some(profile.kind) {
                limitations.push(format!(
                    "{} has an incomplete or invalid snapshot header: kind {} (AOT app requires {}), declared length {} excludes the four magic bytes, symbol size {}, valid hash {}",
                    symbol.name, json_num(header.kind), profile.kind, json_num(header.length), symbol.size, header.hash.is_some()
                ));
            }
        }
    }
    let pool = selected.and_then(|profile| symbol_named(profile.pool)).map(|symbol| symbol_window(bytes, symbol.offset, symbol.size).to_vec());
    let mut candidates = Vec::new();
    for (_, hash) in &hash_slots {
        if !candidates.iter().any(|item: &String| item == hash) { candidates.push(hash.clone()); }
    }
    let complete = selected.is_some_and(|profile| {
        profile.layout_complete && (!mixed || aliases) && inventory.failures.iter().all(|failure| {
            match failure.split_once("symbol ") {
                Some((_, rest)) => {
                    let name = rest.trim_end_matches(" is not in the dynamic symbol table");
                    rest.ends_with(" is not in the dynamic symbol table") && !profile.names.iter().any(|item| *item == name)
                }
                None => false,
            }
        }) && candidates.len() == 1 && hash_slots.len() == profile.data_len
    });
    Ok(Observed {
        found: true,
        reasons: Vec::new(),
        profile: selected.filter(|profile| profile.qualified).map(|profile| profile.name.to_string()),
        pool, complete, sections, candidates,
        sources: hash_slots.len() as u64,
        limitations,
    })
}

fn blank(reasons: Vec<String>) -> Observed {
    Observed { found: false, reasons, profile: None, pool: None, complete: false, sections: Vec::new(), candidates: Vec::new(), sources: 0, limitations: Vec::new() }
}

fn json_num(value: Option<i64>) -> String {
    value.map(|item| item.to_string()).unwrap_or_else(|| "null".into())
}

fn ranges_overlap(left: &Symbol, right: &Symbol) -> bool {
    let left_end = left.offset.saturating_add(left.size);
    let right_end = right.offset.saturating_add(right.size);
    left.offset < right_end && right.offset < left_end
}

fn legacy_aliases(symbols: &[Symbol]) -> bool {
    let legacy = LEGACY_DATA.iter().chain(LEGACY_TEXT.iter());
    legacy.filter_map(|name| symbols.iter().find(|symbol| symbol.name == *name)).all(|symbol| {
        let canonical = if symbol.name.ends_with("SnapshotData") { UNIFIED_DATA[0] } else { UNIFIED_TEXT[0] };
        symbols.iter().find(|item| item.name == canonical).is_some_and(|item| item.offset == symbol.offset && item.size == symbol.size)
    })
}

fn profile_facts<'a>(name: &'static str, data_names: &[&'static str], text_names: &[&'static str], pool: &'static str, kind: i64, symbols: &'a [Symbol], header_named: impl Fn(&str) -> Option<&'a Header>) -> ProfileFacts<'a> {
    let names: Vec<&'static str> = data_names.iter().chain(text_names.iter()).copied().collect();
    let present = names.iter().filter(|name| symbols.iter().any(|symbol| symbol.name == **name)).count();
    let mut data = Vec::new();
    for data_name in data_names {
        if let (Some(symbol), Some(header)) = (symbols.iter().find(|symbol| symbol.name == *data_name), header_named(data_name)) {
            data.push((symbol, header.clone()));
        }
    }
    let valid = data.iter().filter(|(_, header)| header.complete && header.kind == Some(kind)).count();
    let aliased = data.iter().enumerate().any(|(index, (symbol, _))| data[..index].iter().any(|(previous, _)| previous.offset == symbol.offset));
    let overlapping = data.iter().enumerate().any(|(index, (symbol, _))| data[..index].iter().any(|(previous, _)| ranges_overlap(previous, symbol)));
    let text_overlaps_data = name == "unified" && text_names.iter().filter_map(|text_name| symbols.iter().find(|symbol| symbol.name == *text_name)).any(|symbol| data.iter().any(|(entry, _)| ranges_overlap(entry, symbol)));
    let text_ok = text_names.iter().all(|text_name| symbols.iter().any(|symbol| symbol.name == *text_name && symbol.size > 0));
    ProfileFacts {
        name, names, pool, kind, data_len: data_names.len(), present,
        qualified: valid > 0,
        pool_usable: data.iter().any(|(symbol, header)| symbol.name == pool && header.complete && header.kind == Some(kind)),
        layout_complete: valid == data_names.len() && text_ok && !overlapping && !text_overlaps_data,
        aliased, overlapping, text_overlaps_data, data,
    }
}

#[derive(Clone)]
struct Header { magic_valid: bool, kind: Option<i64>, length: Option<i64>, hash: Option<String>, complete: bool }

fn read_header(bytes: &[u8]) -> Header {
    if bytes.len() < 4 || &bytes[..4] != MAGIC {
        return Header { magic_valid: false, kind: None, length: None, hash: None, complete: false };
    }
    let length = read_i64(bytes, 4);
    let kind = read_i64(bytes, 12);
    let hash = if bytes.len() >= HASH_OFFSET + HASH_LEN {
        let text = &bytes[HASH_OFFSET..HASH_OFFSET + HASH_LEN];
        if text.iter().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()) { Some(String::from_utf8_lossy(text).into_owned()) } else { None }
    } else { None };
    let complete = length.is_some_and(|length| length >= 48 && length as usize <= bytes.len().saturating_sub(4)) && kind.is_some() && hash.is_some();
    Header { magic_valid: true, kind, length, hash, complete }
}

fn read_i64(bytes: &[u8], offset: usize) -> Option<i64> {
    let raw = i64::from_le_bytes(bytes.get(offset..offset + 8)?.try_into().ok()?);
    if raw >= 0 && (raw as u64) <= SAFE_MAX { Some(raw) } else { None }
}

fn symbol_window(bytes: &[u8], offset: usize, size: usize) -> &[u8] {
    let Some(tail) = bytes.get(offset..) else { return &[] };
    &tail[..size.min(tail.len())]
}

struct Symbol { name: String, offset: usize, size: usize }

struct Inventory { symbols: Vec<Symbol>, failures: Vec<String> }

fn failed(reason: impl Into<String>) -> Inventory {
    Inventory { symbols: Vec::new(), failures: vec![reason.into()] }
}

fn read_symbols(bytes: &[u8]) -> Inventory {
    let header = match elf_header(bytes) {
        Ok(header) => header,
        Err(reason) => return failed(reason),
    };
    let entry_size: u64 = if header.is64 { 24 } else { 16 };
    let mut segments = Vec::new();
    let mut dynamic: Option<(i64, i64)> = None;
    for index in 0..header.phnum {
        let base = header.phoff + index as u64 * header.phentsize;
        let Some(program) = program_header(bytes, base, header.phentsize, header.is64) else {
            return failed("ELF program header is truncated");
        };
        if program.kind != 1 && program.kind != 2 { continue; }
        let Some((vaddr, offset, filesz)) = file_backed(&program, bytes.len(), index) else {
            return failed(format!("ELF segment {index} is not file-backed"));
        };
        if program.kind == 1 {
            segments.push((vaddr, offset, filesz));
        } else if dynamic.is_some() {
            return failed("Multiple PT_DYNAMIC segments are ambiguous");
        } else {
            dynamic = Some((offset, filesz));
        }
    }
    let map = LoadMap::new(&segments);
    if segments.is_empty() {
        return failed("ELF image has no PT_LOAD segments");
    }
    let mut tables = Vec::new();
    if !header.sections_absent {
        for index in 0..header.shnum {
            let at = header.shoff + index as u64 * header.shentsize;
            let Some(section) = section_header(bytes, at, header.shentsize, header.is64) else {
                return failed("ELF section header is truncated");
            };
            if section.kind != 11 { continue; }
            let Some((offset, size)) = safe_extent(section.offset, section.size, bytes.len()) else {
                return failed("Dynamic symbol table is malformed");
            };
            if section.entsize != entry_size || size % entry_size != 0 {
                return failed("Dynamic symbol table is malformed");
            }
            if section.link >= header.shnum as u64 {
                return failed("Dynamic symbol string section link is invalid");
            }
            let strings_at = header.shoff + section.link * header.shentsize;
            let Some(strings) = section_header(bytes, strings_at, header.shentsize, header.is64) else {
                return failed("ELF section header is truncated");
            };
            let Some((string_offset, string_size)) = safe_extent(strings.offset, strings.size, bytes.len()) else {
                return failed("Dynamic symbol strings are out of bounds or not a string table");
            };
            if strings.kind != 3 {
                return failed("Dynamic symbol strings are out of bounds or not a string table");
            }
            if let Some(reason) = section_mapping(&section, offset, size, &map) {
                return failed(format!("Dynamic symbol table {reason}"));
            }
            if let Some(reason) = section_mapping(&strings, string_offset, string_size, &map) {
                return failed(format!("Dynamic symbol string table {reason}"));
            }
            tables.push(Table { offset, count: size / entry_size, string_offset, string_size, dynamic: false });
        }
    }
    if tables.is_empty() {
        let Some((dynamic_offset, dynamic_size)) = dynamic else {
            return collect(bytes, &tables, &map, header.shnum, entry_size);
        };
        match dynamic_table(bytes, dynamic_offset, dynamic_size, header.is64, entry_size, &map) {
            Ok(table) => tables.push(table),
            Err(reason) => return failed(reason),
        }
    }
    collect(bytes, &tables, &map, header.shnum, entry_size)
}

struct ElfHeader {
    is64: bool,
    sections_absent: bool,
    shoff: u64,
    shentsize: u64,
    shnum: u64,
    phoff: u64,
    phentsize: u64,
    phnum: u64,
}

fn elf_header(bytes: &[u8]) -> Result<ElfHeader, String> {
    if bytes.len() >= 4 && &bytes[..4] != b"\x7fELF" {
        return Err("not an ELF image".into());
    }
    if bytes.len() < 16 {
        return Err("ELF identification is truncated".into());
    }
    let class = bytes[4];
    if class != 1 && class != 2 {
        return Err("unsupported ELF class".into());
    }
    let data = bytes[5];
    if data != 1 && data != 2 {
        return Err("unsupported ELF endianness".into());
    }
    if bytes[6] != 1 {
        return Err("unsupported ELF identification version".into());
    }
    let is64 = class == 2;
    let minimum: usize = if is64 { 64 } else { 52 };
    if bytes.len() < minimum {
        return Err(format!("truncated ELF header: an ELF{} header needs {minimum} bytes; the file has {}", if is64 { 64 } else { 32 }, bytes.len()));
    }
    let little = data == 1;
    let version = read_u32(bytes, 20, little)?;
    let machine = read_u16(bytes, 18, little)?;
    let os_abi = bytes[7];
    if version != 1 && !(machine == 190 && os_abi == 0x33) {
        return Err("unsupported ELF header version".into());
    }
    let header_size = read_u16(bytes, if is64 { 52 } else { 40 }, little)? as usize;
    if header_size < minimum || header_size > bytes.len() {
        return Err("invalid ELF header size".into());
    }
    if !little {
        return Err("unsupported ELF byte order".into());
    }
    if header_size != minimum {
        return Err("unsupported ELF header size".into());
    }
    let kind = read_u16(bytes, 16, true)?;
    if !matches!(kind, 1 | 2 | 3) {
        return Err("unsupported ELF type".into());
    }
    let phoff = read_word(bytes, if is64 { 32 } else { 28 }, is64)?;
    let shoff = read_word(bytes, if is64 { 40 } else { 32 }, is64)?;
    let phentsize = read_u16(bytes, if is64 { 54 } else { 42 }, true)? as u64;
    let phnum = read_u16(bytes, if is64 { 56 } else { 44 }, true)? as u64;
    let shentsize = read_u16(bytes, if is64 { 58 } else { 46 }, true)? as u64;
    let shnum = read_u16(bytes, if is64 { 60 } else { 48 }, true)? as u64;
    let shstrndx = read_u16(bytes, if is64 { 62 } else { 50 }, true)? as u64;
    if shnum >= 0xff00 {
        return Err("ELF e_shnum uses a reserved direct section count".into());
    }
    if shoff == 0 && (shnum != 0 || shstrndx != 0 || phnum == 0xffff) {
        return Err("ELF section table is missing".into());
    }
    let sections_absent = kind == 3 && shoff == 0 && shnum == 0;
    let min_section: u64 = if is64 { 64 } else { 40 };
    let min_program: u64 = if is64 { 56 } else { 32 };
    if shoff > SAFE_MAX || (!sections_absent && !table_fits(shoff, shentsize, shnum, min_section, minimum as u64, bytes.len() as u64)) {
        return Err("ELF section header table is missing or out of bounds".into());
    }
    if phoff > SAFE_MAX || phnum == 0xffff || !table_fits(phoff, phentsize, phnum, min_program, minimum as u64, bytes.len() as u64) {
        return Err("ELF program header table is missing or out of bounds".into());
    }
    Ok(ElfHeader { is64, sections_absent, shoff, shentsize, shnum, phoff, phentsize, phnum })
}

fn table_fits(offset: u64, width: u64, count: u64, minimum: u64, header_bytes: u64, total: u64) -> bool {
    offset >= header_bytes && offset <= total && width >= minimum && count > 0 && width > 0 && count <= (total - offset) / width
}

fn read_u16(bytes: &[u8], offset: usize, little: bool) -> Result<u16, String> {
    let raw = bytes.get(offset..offset + 2).ok_or("ELF table declarations are truncated")?;
    Ok(if little { u16::from_le_bytes([raw[0], raw[1]]) } else { u16::from_be_bytes([raw[0], raw[1]]) })
}

fn read_u32(bytes: &[u8], offset: usize, little: bool) -> Result<u32, String> {
    let raw = bytes.get(offset..offset + 4).ok_or("ELF table declarations are truncated")?;
    Ok(if little { u32::from_le_bytes(raw.try_into().unwrap()) } else { u32::from_be_bytes(raw.try_into().unwrap()) })
}

fn read_word(bytes: &[u8], offset: usize, is64: bool) -> Result<u64, String> {
    if is64 {
        let raw = bytes.get(offset..offset + 8).ok_or("ELF table declarations are truncated")?;
        Ok(u64::from_le_bytes(raw.try_into().unwrap()))
    } else {
        Ok(read_u32(bytes, offset, true)? as u64)
    }
}

struct Program { kind: u32, offset: u64, vaddr: u64, filesz: u64 }

fn program_header(bytes: &[u8], at: u64, width: u64, is64: bool) -> Option<Program> {
    let start = usize::try_from(at).ok()?;
    let need = if is64 { 40 } else { 20 };
    let raw = bytes.get(start..start + need)?;
    let _ = width;
    if is64 {
        Some(Program {
            kind: u32::from_le_bytes(raw[0..4].try_into().ok()?),
            offset: u64::from_le_bytes(raw[8..16].try_into().ok()?),
            vaddr: u64::from_le_bytes(raw[16..24].try_into().ok()?),
            filesz: u64::from_le_bytes(raw[32..40].try_into().ok()?),
        })
    } else {
        Some(Program {
            kind: u32::from_le_bytes(raw[0..4].try_into().ok()?),
            offset: u32::from_le_bytes(raw[4..8].try_into().ok()?) as u64,
            vaddr: u32::from_le_bytes(raw[8..12].try_into().ok()?) as u64,
            filesz: u32::from_le_bytes(raw[16..20].try_into().ok()?) as u64,
        })
    }
}

fn file_backed(program: &Program, len: usize, _index: u64) -> Option<(i64, i64, i64)> {
    if program.vaddr > SAFE_MAX || program.offset > SAFE_MAX || program.filesz > SAFE_MAX {
        return None;
    }
    let vaddr = program.vaddr as i64;
    let offset = program.offset as i64;
    let filesz = program.filesz as i64;
    let end = (program.vaddr as u128).checked_add(program.filesz as u128)?;
    if end > SAFE_MAX as u128 { return None; }
    let file_end = (program.offset as u128).checked_add(program.filesz as u128)?;
    if file_end > len as u128 { return None; }
    Some((vaddr, offset, filesz))
}

struct Section { kind: u32, flags: u64, address: u64, offset: u64, size: u64, link: u64, entsize: u64 }

fn section_header(bytes: &[u8], at: u64, _width: u64, is64: bool) -> Option<Section> {
    let start = usize::try_from(at).ok()?;
    let need = if is64 { 64 } else { 40 };
    let raw = bytes.get(start..start + need)?;
    if is64 {
        Some(Section {
            kind: u32::from_le_bytes(raw[4..8].try_into().ok()?),
            flags: u64::from_le_bytes(raw[8..16].try_into().ok()?),
            address: u64::from_le_bytes(raw[16..24].try_into().ok()?),
            offset: u64::from_le_bytes(raw[24..32].try_into().ok()?),
            size: u64::from_le_bytes(raw[32..40].try_into().ok()?),
            link: u32::from_le_bytes(raw[40..44].try_into().ok()?) as u64,
            entsize: u64::from_le_bytes(raw[56..64].try_into().ok()?),
        })
    } else {
        Some(Section {
            kind: u32::from_le_bytes(raw[4..8].try_into().ok()?),
            flags: u32::from_le_bytes(raw[8..12].try_into().ok()?) as u64,
            address: u32::from_le_bytes(raw[12..16].try_into().ok()?) as u64,
            offset: u32::from_le_bytes(raw[16..20].try_into().ok()?) as u64,
            size: u32::from_le_bytes(raw[20..24].try_into().ok()?) as u64,
            link: u32::from_le_bytes(raw[24..28].try_into().ok()?) as u64,
            entsize: u32::from_le_bytes(raw[36..40].try_into().ok()?) as u64,
        })
    }
}

fn safe_extent(offset: u64, size: u64, len: usize) -> Option<(u64, u64)> {
    if offset > SAFE_MAX || size > SAFE_MAX { return None; }
    let end = (offset as u128).checked_add(size as u128)?;
    if end > len as u128 { return None; }
    Some((offset, size))
}

fn section_mapping(section: &Section, offset: u64, size: u64, map: &LoadMap) -> Option<String> {
    if section.flags > SAFE_MAX || section.address > SAFE_MAX {
        return Some("has an unrepresentable section header".into());
    }
    if section.flags & 2 == 0 { return None; }
    let address = i64::try_from(section.address).ok()?;
    let span = i64::try_from(size).ok()?;
    match map.to_offset(address, span) {
        Ok(mapped) if mapped == offset as i64 => None,
        Ok(_) => Some("section offset disagrees with its PT_LOAD mapping".into()),
        Err(reason) => Some(reason.into()),
    }
}

struct Table { offset: u64, count: u64, string_offset: u64, string_size: u64, dynamic: bool }

fn dynamic_table(bytes: &[u8], offset: i64, filesz: i64, is64: bool, entry_size: u64, map: &LoadMap) -> Result<Table, String> {
    let width: u64 = if is64 { 16 } else { 8 };
    let start = u64::try_from(offset).map_err(|_| "Stripped ELF lacks a complete dynamic symbol-table description".to_string())?;
    let size = u64::try_from(filesz).unwrap_or(0);
    let mut tags: Vec<(u64, u64)> = Vec::new();
    let mut terminated = false;
    let mut at = start;
    let end = start.saturating_add(size);
    while at.saturating_add(width) <= end {
        let Some((tag, value)) = dynamic_entry(bytes, at, is64) else {
            return Err("ELF dynamic entry is truncated".into());
        };
        if tag > SAFE_MAX {
            return Err("Dynamic entry is not representable".into());
        }
        if tag == 0 {
            terminated = true;
            break;
        }
        if matches!(tag, 4 | 5 | 6 | 10 | 11 | 0x6fff_fef5) {
            if value > SAFE_MAX {
                return Err("Dynamic entry is not representable".into());
            }
            if let Some((_, previous)) = tags.iter().find(|(item, _)| *item == tag) {
                if *previous != value {
                    return Err("Conflicting dynamic table tags".into());
                }
            } else {
                tags.push((tag, value));
            }
        }
        at += width;
    }
    let tag = |id: u64| tags.iter().find(|(item, _)| *item == id).map(|(_, value)| *value);
    if !terminated || tag(6).is_none() || tag(5).is_none() || tag(10).is_none() || tag(11) != Some(entry_size) {
        return Err("Stripped ELF lacks a complete dynamic symbol-table description".into());
    }
    let sym = tag(6).unwrap();
    let strtab = tag(5).unwrap();
    let string_size = tag(10).unwrap();
    let count = if let Some(hash) = tag(4) {
        sysv_count(bytes, map, hash)?
    } else if let Some(gnu) = tag(0x6fff_fef5) {
        match gnu_count(bytes, map, gnu, if is64 { 8 } else { 4 })? {
            Some(count) => count,
            None => return Err("Stripped ELF has an indeterminate DT_GNU_HASH symbol count".into()),
        }
    } else {
        return Err("Stripped ELF has no DT_HASH or DT_GNU_HASH symbol count".into());
    };
    let symbol_bytes = count.checked_mul(entry_size).ok_or_else(|| "Dynamic symbol table has no contiguous file-backed PT_LOAD range".to_string())?;
    let symbol_offset = map_address(map, sym, symbol_bytes).map_err(|reason| format!("Dynamic symbol table {reason}"))?;
    let string_offset = map_address(map, strtab, string_size).map_err(|reason| format!("Dynamic string table {reason}"))?;
    Ok(Table { offset: symbol_offset, count, string_offset, string_size, dynamic: true })
}

fn dynamic_entry(bytes: &[u8], at: u64, is64: bool) -> Option<(u64, u64)> {
    let start = usize::try_from(at).ok()?;
    if is64 {
        let raw = bytes.get(start..start + 16)?;
        Some((u64::from_le_bytes(raw[0..8].try_into().ok()?), u64::from_le_bytes(raw[8..16].try_into().ok()?)))
    } else {
        let raw = bytes.get(start..start + 8)?;
        Some((u32::from_le_bytes(raw[0..4].try_into().ok()?) as u64, u32::from_le_bytes(raw[4..8].try_into().ok()?) as u64))
    }
}

fn map_address(map: &LoadMap, address: u64, size: u64) -> Result<u64, String> {
    if address > SAFE_MAX || size > SAFE_MAX {
        return Err("has no contiguous file-backed PT_LOAD range".into());
    }
    let file = map.to_offset(address as i64, size as i64)?;
    u64::try_from(file).map_err(|_| "has no contiguous file-backed PT_LOAD range".into())
}

fn hash_word(bytes: &[u8], map: &LoadMap, address: u64, offset: u64) -> Result<u32, String> {
    let size = offset.checked_add(4).ok_or("has no contiguous file-backed PT_LOAD range")?;
    let base = map_address(map, address, size)?;
    let at = base.checked_add(offset).ok_or("has no contiguous file-backed PT_LOAD range")?;
    let start = usize::try_from(at).map_err(|_| "has no contiguous file-backed PT_LOAD range".to_string())?;
    let raw = bytes.get(start..start + 4).ok_or("has no contiguous file-backed PT_LOAD range")?;
    Ok(u32::from_le_bytes(raw.try_into().unwrap()))
}

fn sysv_count(bytes: &[u8], map: &LoadMap, address: u64) -> Result<u64, String> {
    let buckets = hash_word(bytes, map, address, 0).map_err(|reason| format!("DT_HASH header {reason}"))? as u128;
    let count = hash_word(bytes, map, address, 4).map_err(|reason| format!("DT_HASH header {reason}"))? as u128;
    let end = 8u128.saturating_add(4 * buckets.saturating_add(count)).saturating_sub(4);
    if end > SAFE_MAX as u128 {
        return Err("DT_HASH table has no contiguous file-backed PT_LOAD range".into());
    }
    hash_word(bytes, map, address, end as u64).map_err(|reason| format!("DT_HASH table {reason}"))?;
    Ok(count as u64)
}

fn gnu_count(bytes: &[u8], map: &LoadMap, address: u64, word_bytes: u64) -> Result<Option<u64>, String> {
    let mut header = [0u32; 4];
    for (index, offset) in [0u64, 4, 8, 12].into_iter().enumerate() {
        header[index] = hash_word(bytes, map, address, offset).map_err(|reason| format!("DT_GNU_HASH header {reason}"))?;
    }
    let buckets = header[0] as u64;
    let first = header[1] as u64;
    let bloom = header[2] as u64;
    if buckets == 0 || bloom == 0 {
        return Err("DT_GNU_HASH buckets are malformed".into());
    }
    let buckets_at = 16u128 + bloom as u128 * word_bytes as u128;
    let prefix = buckets_at + buckets as u128 * 4;
    if prefix > SAFE_MAX as u128 || prefix < 4 {
        return Err("DT_GNU_HASH buckets has no contiguous file-backed PT_LOAD range".into());
    }
    hash_word(bytes, map, address, (prefix - 4) as u64).map_err(|reason| format!("DT_GNU_HASH buckets {reason}"))?;
    let mut last = 0u64;
    for index in 0..buckets {
        let at = buckets_at + index as u128 * 4;
        let value = hash_word(bytes, map, address, at as u64).map_err(|reason| format!("DT_GNU_HASH buckets {reason}"))? as u64;
        if value != 0 && value < first {
            return Err("DT_GNU_HASH bucket precedes its first symbol".into());
        }
        last = last.max(value);
    }
    if last == 0 {
        return Ok(None);
    }
    let mut index = last;
    loop {
        let chain_at = prefix + (index as u128).saturating_sub(first as u128) * 4;
        if chain_at > SAFE_MAX as u128 {
            return Err("DT_GNU_HASH chain has no contiguous file-backed PT_LOAD range".into());
        }
        let chain = hash_word(bytes, map, address, chain_at as u64).map_err(|reason| format!("DT_GNU_HASH chain {reason}"))?;
        if chain & 1 != 0 {
            return Ok(Some(index.saturating_add(1)));
        }
        index = index.saturating_add(1);
        if index > SAFE_MAX {
            return Err("DT_GNU_HASH chain has no contiguous file-backed PT_LOAD range".into());
        }
    }
}

fn collect(bytes: &[u8], tables: &[Table], map: &LoadMap, shnum: u64, entry_size: u64) -> Inventory {
    let mut symbols: Vec<Symbol> = Vec::new();
    let mut ambiguous = Vec::new();
    let mut unresolved = Vec::new();
    let mut failures = Vec::new();
    for table in tables {
        let Some(strings) = bytes.get(table.string_offset as usize..(table.string_offset as usize).saturating_add(table.string_size as usize)) else {
            continue;
        };
        for index in 0..table.count {
            let base = table.offset.saturating_add(index.saturating_mul(entry_size));
            let Some(symbol) = read_symbol(bytes, base, entry_size == 24) else {
                return failed("ELF symbol record is truncated");
            };
            let defined = symbol.shndx == 0xfff1 || (symbol.shndx > 0 && symbol.shndx < 0xff00 && (table.dynamic || (symbol.shndx as u64) < shnum));
            if !defined || symbol.name_offset >= table.string_size { continue; }
            let Some(name) = elf_name(strings, symbol.name_offset) else { continue };
            if !ALL_SYMBOLS.contains(&name.as_str()) { continue; }
            if symbol.value > SAFE_MAX || symbol.size > SAFE_MAX {
                push_unique(&mut failures, &format!("Symbol {name} has unrepresentable bounds"));
                push_unique(&mut unresolved, &name);
                continue;
            }
            match map.to_offset(symbol.value as i64, symbol.size as i64) {
                Ok(offset) if offset >= 0 => {
                    let offset = offset as usize;
                    let size = symbol.size as usize;
                    if let Some(previous) = symbols.iter().find(|item| item.name == name) {
                        if previous.offset != offset || previous.size != size {
                            push_unique(&mut ambiguous, &name);
                        }
                    } else {
                        symbols.push(Symbol { name, offset, size });
                    }
                }
                Ok(_) | Err(_) => {
                    let reason = map.to_offset(symbol.value as i64, symbol.size as i64).err().unwrap_or("has no contiguous file-backed PT_LOAD range");
                    push_unique(&mut failures, &format!("Symbol {name} {reason}"));
                    push_unique(&mut unresolved, &name);
                }
            }
        }
    }
    for name in &ambiguous {
        symbols.retain(|symbol| symbol.name != *name);
        push_unique(&mut failures, &format!("Symbol {name} has conflicting definitions"));
    }
    for name in &unresolved {
        symbols.retain(|symbol| symbol.name != *name);
    }
    for name in ALL_SYMBOLS {
        if symbols.iter().any(|symbol| symbol.name == name) || ambiguous.iter().any(|item| item == name) || unresolved.iter().any(|item| item == name) {
            continue;
        }
        failures.push(format!("symbol {name} is not in the dynamic symbol table"));
    }
    Inventory { symbols, failures }
}

struct RawSymbol { name_offset: u64, shndx: u16, value: u64, size: u64 }

fn read_symbol(bytes: &[u8], at: u64, is64: bool) -> Option<RawSymbol> {
    let start = usize::try_from(at).ok()?;
    if is64 {
        let raw = bytes.get(start..start + 24)?;
        Some(RawSymbol {
            name_offset: u32::from_le_bytes(raw[0..4].try_into().ok()?) as u64,
            shndx: u16::from_le_bytes(raw[6..8].try_into().ok()?),
            value: u64::from_le_bytes(raw[8..16].try_into().ok()?),
            size: u64::from_le_bytes(raw[16..24].try_into().ok()?),
        })
    } else {
        let raw = bytes.get(start..start + 16)?;
        Some(RawSymbol {
            name_offset: u32::from_le_bytes(raw[0..4].try_into().ok()?) as u64,
            shndx: u16::from_le_bytes(raw[14..16].try_into().ok()?),
            value: u32::from_le_bytes(raw[4..8].try_into().ok()?) as u64,
            size: u32::from_le_bytes(raw[8..12].try_into().ok()?) as u64,
        })
    }
}

fn elf_name(strings: &[u8], offset: u64) -> Option<String> {
    let start = usize::try_from(offset).ok()?;
    let window = strings.get(start..)?.get(..257).unwrap_or(&strings[start..]);
    let end = window.iter().position(|byte| *byte == 0)?;
    Some(window[..end].iter().map(|byte| char::from(*byte)).collect())
}

struct Span { start: i64, end: i64, delta: Option<i64> }

struct LoadMap { spans: Vec<Span>, conflicts: Vec<i32> }

impl LoadMap {
    fn new(segments: &[(i64, i64, i64)]) -> Self {
        let mut events = Vec::new();
        for (vaddr, offset, filesz) in segments {
            if *filesz <= 0 { continue; }
            let delta = offset.saturating_sub(*vaddr);
            events.push((*vaddr, delta, 1i32));
            events.push((vaddr.saturating_add(*filesz), delta, -1));
        }
        events.sort_by(|left, right| left.0.cmp(&right.0));
        let mut active: Vec<(i64, i32)> = Vec::new();
        let mut spans: Vec<Span> = Vec::new();
        let mut previous = 0i64;
        for (at, delta, change) in events {
            if at > previous && !active.is_empty() {
                let chosen = if active.len() == 1 { Some(active[0].0) } else { None };
                if let Some(last) = spans.last_mut() {
                    if last.end == previous && last.delta == chosen { last.end = at; }
                    else { spans.push(Span { start: previous, end: at, delta: chosen }); }
                } else {
                    spans.push(Span { start: previous, end: at, delta: chosen });
                }
            }
            if let Some(position) = active.iter().position(|(key, _)| *key == delta) {
                active[position].1 += change;
                if active[position].1 == 0 {
                    active.remove(position);
                }
            } else if change > 0 {
                active.push((delta, change));
            }
            previous = at;
        }
        let mut conflicts = vec![0];
        for span in &spans {
            let last = *conflicts.last().unwrap_or(&0);
            conflicts.push(last + i32::from(span.delta.is_none()));
        }
        Self { spans, conflicts }
    }

    fn locate(&self, address: i64) -> isize {
        let mut low = 0isize;
        let mut high = self.spans.len() as isize;
        while low < high {
            let middle = (low + high) / 2;
            if self.spans[middle as usize].start <= address { low = middle + 1; }
            else { high = middle; }
        }
        low - 1
    }

    fn to_offset(&self, address: i64, size: i64) -> Result<i64, &'static str> {
        const MISSING: &str = "has no contiguous file-backed PT_LOAD range";
        const AMBIGUOUS: &str = "has conflicting PT_LOAD mappings";
        if address < 0 || size < 0 || address.checked_add(size).is_none() || (address as u64) > SAFE_MAX || (size as u64) > SAFE_MAX {
            return Err(MISSING);
        }
        if size > 0 && (address as u64).saturating_add(size as u64) > SAFE_MAX {
            return Err(MISSING);
        }
        let first = self.locate(address);
        if first < 0 { return Err(MISSING); }
        let span = &self.spans[first as usize];
        if size > 0 && address >= span.end { return Err(MISSING); }
        if size == 0 {
            if address > span.end { return Err(MISSING); }
            let left = if first > 0 { Some(&self.spans[(first - 1) as usize]) } else { None };
            if span.delta.is_none() || (span.start == address && left.is_some_and(|left| left.end == address && left.delta != span.delta)) {
                return Err(AMBIGUOUS);
            }
            return Ok(address + span.delta.unwrap_or(0));
        }
        let last = self.locate(address + size - 1);
        if last < 0 { return Err(MISSING); }
        if self.conflicts.get((last as usize) + 1).copied().unwrap_or(0) != self.conflicts.get(first as usize).copied().unwrap_or(0) {
            return Err(AMBIGUOUS);
        }
        match span.delta {
            Some(delta) if address < span.end && size <= span.end - address => Ok(address + delta),
            _ => Err(MISSING),
        }
    }
}
