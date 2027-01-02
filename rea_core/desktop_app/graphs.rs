use crate::Json;
use crate::Json::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::{
    authenticate_evidence, digest_json, evidence_envelope, evidence_envelope_with_metadata, get,
    get_array, n, o, s, text_field,
};

pub(super) fn project_application_graph(tool: &str, args: &Json) -> Result<Json, String> {
    let records = args.get("inventory_evidence")?.array()?;
    let first = records.first().ok_or_else(|| super::error_envelope(
        "invalid_input", "input", "inventory_evidence requires at least one Evidence record", None,
    ).string())?;
    for record in records { authenticate_evidence(record)?; }
    let mut pages = Vec::new();
    for record in records { pages.extend(inventory_pages(record)?); }
    if pages.is_empty() { return Err("Inventory Evidence contains no authenticated inventory pages".into()); }
    let first_page = &pages[0];
    let manifest = get(first_page, "manifest");
    let root_format = text_field(manifest, "root_format");
    let root_sha = text_field(manifest, "root_sha256");
    let apple = tool == "project_apple_application_graph";
    let accepted = if apple { matches!(root_format.as_str(), "ipa" | "directory" | "zip" | "dmg") }
        else { matches!(root_format.as_str(), "hap" | "hsp" | "app-pack") };
    if !accepted {
        let label = if apple { "Apple application projection" } else { "Harmony application projection" };
        let accepted = if apple { "IPA, directory, ZIP, or DMG" } else { "HAP, HSP, or App Pack" };
        let message = format!("{label} requires {accepted} inventory Evidence (got {root_format})");
        return Err(super::error_envelope("invalid_input", "input", &message, None).string());
    }
    if root_sha.len() != 64 || text_field(get(get(first, "subject"), "identity"), "sha256") != root_sha {
        return Err("Inventory Evidence subject does not match the inventory root digest".into());
    }
    let mut source_ids = records.iter().map(|record| text_field(record, "evidence_id")).collect::<Vec<_>>();
    source_ids.sort();
    source_ids.dedup();
    let collected = collect_inventory_pages(&pages)?;
    let subject = get(first, "subject").clone();
    let root_name = text_field(&subject, "name");
    let (normalized, limitations) = if apple {
        project_apple(&root_sha, &root_format, &root_name, collected, source_ids.clone())?
    } else {
        project_harmony(&root_sha, &root_format, collected, source_ids.clone())?
    };
    let locations = Vec::new();
    let parameters = o(vec![("inventory_evidence_ids", Arr(source_ids.iter().map(|id| s(id)).collect()))]);
    let predicate = if apple { "rea.apple-application-graph" } else { "rea.harmony-application-graph" };
    let (provider_id, provider_name) = if apple {
        ("rea-apple-application", "REA Apple application workflows")
    } else {
        ("rea-harmony-application", "REA HarmonyOS application workflows")
    };
    evidence_envelope_with_metadata(tool, parameters, subject, normalized, "inferred", "analyst-inference", limitations, locations, source_ids.iter().map(|id| s(id)).collect(), Null, provider_id, provider_name, predicate)
}

fn inventory_pages(record: &Json) -> Result<Vec<Json>, String> {
    authenticate_evidence(record)?;
    match text_field(record, "operation").as_str() {
        "inventory_artifact" => Ok(vec![get(record, "normalized_result").clone()]),
        "inspect_artifact" => {
            let steps = get_array(get(record, "normalized_result"), "substeps")
                .ok_or_else(|| "Complete inspect_artifact Evidence must contain inventory substeps".to_string())?;
            let mut pages = Vec::with_capacity(steps.len());
            for step in steps {
                let evidence = get(step, "evidence");
                authenticate_evidence(evidence)?;
                if text_field(evidence, "operation") != "inventory_artifact" {
                    return Err("inspect_artifact substeps must contain inventory_artifact Evidence".into());
                }
                pages.push(get(evidence, "normalized_result").clone());
            }
            Ok(pages)
        }
        _ => Err("Inventory Evidence must come from inventory_artifact or inspect_artifact".into()),
    }
}

struct InventoryPages {
    rows: Vec<Json>,
    unresolved: Vec<String>,
    page_limitations: Vec<String>,
    counts_complete: bool,
    coverage_complete: bool,
    occurrence_count: u64,
}

fn collect_inventory_pages(pages: &[Json]) -> Result<InventoryPages, String> {
    let first = pages.first().ok_or_else(|| "Inventory pages are empty".to_string())?;
    let manifest = get(first, "manifest");
    if matches!(manifest, Null) { return Err("Inventory page has no manifest".into()); }
    let mut nodes = BTreeMap::<String, Json>::new();
    let mut occurrences = BTreeMap::<String, Json>::new();
    let mut edges = BTreeSet::<String>::new();
    let mut page_limitations = BTreeSet::<String>::new();
    let coverage = get(first, "coverage").clone();
    for page in pages {
        if get(page, "manifest") != manifest || get(page, "coverage") != &coverage {
            return Err("Inventory pages do not share one manifest and coverage declaration".into());
        }
        for node in get_array(page, "nodes").cloned().unwrap_or_default() {
            let id = text_field(&node, "artifact_id");
            if !id.is_empty() { nodes.entry(id).or_insert(node); }
        }
        for occurrence in get_array(page, "occurrences").cloned().unwrap_or_default() {
            let id = text_field(&occurrence, "occurrence_id");
            if !id.is_empty() { occurrences.entry(id).or_insert(occurrence); }
        }
        for edge in get_array(page, "edges").cloned().unwrap_or_default() {
            let id = text_field(&edge, "edge_id");
            if !id.is_empty() { edges.insert(id); }
        }
        for limitation in get_array(page, "limitations").cloned().unwrap_or_default() {
            if let Ok(text) = limitation.text() { page_limitations.insert(text.to_string()); }
        }
    }
    let declared_nodes = number_field(manifest, "node_count");
    let declared_occurrences = number_field(manifest, "occurrence_count");
    let declared_edges = number_field(manifest, "edge_count");
    let counts_complete = nodes.len() as u64 == declared_nodes
        && occurrences.len() as u64 == declared_occurrences
        && edges.len() as u64 == declared_edges;
    let coverage_complete = counts_complete
        && text_field(&coverage, "scope") == "container-entries"
        && text_field(&coverage, "status") == "complete";
    let nodes_by_id = nodes;
    let mut rows = Vec::new();
    let mut unresolved = Vec::new();
    for occurrence in occurrences.values() {
        let path = text_field(occurrence, "logical_path");
        if path.is_empty() || path == "." { continue; }
        let kind = text_field(occurrence, "entry_kind");
        let format = text_field(occurrence, "artifact_format");
        let artifact = match get(occurrence, "artifact_id") {
            Str(value) if !value.is_empty() => value.clone(),
            _ => String::new(),
        };
        let node = if artifact.is_empty() { None } else { nodes_by_id.get(&artifact) };
        let node_missing = !artifact.is_empty() && node.is_none();
        if node_missing {
            unresolved.push(format!(
                "Inventory occurrence {} references {artifact} ({format}), whose node is outside the supplied pages. Its content SHA-256 and component classification remain unknown; the source Evidence retains the occurrence.",
                Json::Str(path.clone()).string(),
            ));
        }
        let digest = node.map(|item| text_field(item, "sha256")).unwrap_or_default();
        let encrypted = matches!(get(occurrence, "encrypted"), Bool(true));
        let limitations = get_array(occurrence, "limitations").cloned().unwrap_or_default();
        let mut row = vec![
            ("path", s(&path)), ("kind", s(&kind)), ("format", s(&format)),
            ("occurrence_id", s(&text_field(occurrence, "occurrence_id"))),
            ("artifact_id", if artifact.is_empty() { Null } else { s(&artifact) }),
            ("sha256", if digest.is_empty() { Null } else { s(&digest) }),
            ("encrypted", Bool(encrypted)),
            ("node_missing", Bool(node_missing)),
            ("limitations", Arr(limitations)),
        ];
        if let Ok(source_path) = occurrence.get("source_path") { row.push(("source_path", source_path.clone())); }
        rows.push(o(row));
    }
    rows.sort_by_key(|row| (text_field(row, "path"), text_field(row, "occurrence_id")));
    Ok(InventoryPages {
        rows,
        unresolved,
        page_limitations: page_limitations.into_iter().collect(),
        counts_complete,
        coverage_complete,
        occurrence_count: occurrences.len() as u64,
    })
}

fn number_field(value: &Json, key: &str) -> u64 {
    match get(value, key) { Num(raw) | Str(raw) => raw.parse().unwrap_or(0), _ => 0 }
}

fn artifact_id(row: &Json, path: &str, digest: &str) -> Result<String, String> {
    let provided = text_field(row, "artifact_id");
    if provided.starts_with("art_") && !digest.is_empty() { return Ok(provided); }
    let _ = (path, digest);
    Err("Inventory component has no authenticated artifact identity".into())
}

fn row_sha(row: &Json) -> String {
    for key in ["sha256", "digest", "content_sha256"] {
        let value = text_field(row, key);
        if value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) { return value.to_ascii_lowercase(); }
    }
    text_field(get(row, "identity"), "sha256")
}

fn row_format(row: &Json) -> String {
    let format = text_field(row, "format");
    if !format.is_empty() { return format; }
    let path = text_field(row, "path").to_ascii_lowercase();
    if path.ends_with(".plist") { "plist".into() }
    else if path.ends_with(".dylib") || path.ends_with(".so") || path.ends_with(".framework") { "mach-o".into() }
    else if path.ends_with(".js") || path.ends_with(".mjs") || path.ends_with(".cjs") { "javascript".into() }
    else if path.ends_with(".abc") { "ark-bytecode".into() }
    else if path.ends_with(".hap") { "hap".into() }
    else if path.ends_with(".hsp") { "hsp".into() }
    else { "unknown".into() }
}

fn inventory_component(row: &Json, path: &str) -> Result<Json, String> {
    let sha = row_sha(row);
    let id = artifact_id(row, path, &sha)?;
    Ok(o(vec![
        ("path", s(path)), ("artifact_id", s(&id)), ("sha256", s(&sha)), ("format", s(&row_format(row))),
    ]))
}

fn without_field(value: &Json, key: &str) -> Json {
    match value {
        Obj(fields) => {
            let mut fields = fields.clone();
            fields.remove(key);
            Obj(fields)
        }
        _ => value.clone(),
    }
}

fn is_within(path: &str, root: &str) -> bool {
    root == "." || path == root || path.starts_with(&format!("{root}/"))
}

fn is_sidecar(path: &str) -> bool {
    path.split('/').any(|part| part == "__MACOSX") || path.rsplit('/').next().is_some_and(|name| name.starts_with("._"))
}

fn inventory_directories(rows: &[Json]) -> BTreeSet<String> {
    let mut directories = BTreeSet::new();
    for row in rows {
        let path = text_field(row, "path").replace('\\', "/");
        let segments = path.split('/').collect::<Vec<_>>();
        let is_directory = text_field(row, "kind") == "directory";
        let count = if is_directory { segments.len() } else { segments.len().saturating_sub(1) };
        for end in 1..=count {
            directories.insert(segments[..end].join("/"));
        }
    }
    directories
}

fn apple_application_roots(rows: &[Json], root_format: &str, root_name: &str) -> Vec<String> {
    if root_format == "directory" && root_name.to_ascii_lowercase().ends_with(".app") { return vec![".".into()]; }
    let directories = inventory_directories(rows);
    let mut candidates = BTreeSet::new();
    for path in &directories {
        let parts = path.split('/').collect::<Vec<_>>();
        if root_format == "ipa" {
            if parts.len() >= 2 && parts[0].eq_ignore_ascii_case("Payload") && parts[1].to_ascii_lowercase().ends_with(".app") {
                candidates.insert(format!("{}/{}", parts[0], parts[1]));
            }
        } else {
            for index in 0..parts.len().saturating_sub(1) {
                if parts[index].to_ascii_lowercase().ends_with(".app") && parts[index + 1].eq_ignore_ascii_case("Contents") {
                    candidates.insert(parts[..=index].join("/"));
                }
            }
        }
    }
    let candidates = candidates.into_iter().collect::<Vec<_>>();
    candidates.iter().filter(|root| !candidates.iter().any(|other| other != *root && is_within(root, other))).cloned().collect()
}

fn row_has_identity(row: &Json) -> bool {
    let id = text_field(row, "artifact_id");
    id.starts_with("art_") && row_sha(row).len() == 64
}

fn unavailable_component(row: &Json) -> Json {
    let format = row_format(row);
    o(vec![
        ("path", s(&text_field(row, "path"))), ("artifact_id", Null), ("sha256", Null),
        ("format", s(if format.is_empty() { "unknown" } else { &format })),
        ("encrypted", Bool(matches!(get(row, "encrypted"), Bool(true)))),
        ("limitations", Arr(get_array(row, "limitations").cloned().unwrap_or_default())),
    ])
}

fn node_missing(row: &Json) -> bool { matches!(get(row, "node_missing"), Bool(true)) }

fn is_macho_format(format: &str) -> bool { matches!(format, "mach-o" | "mach-o-universal") }
fn is_native_library_path(path: &str) -> bool { path.to_ascii_lowercase().ends_with(".dylib") || path.to_ascii_lowercase().ends_with(".so") }
fn eq_name(left: &str, right: &str) -> bool { left.eq_ignore_ascii_case(right) }
fn anatomy_child_path(rows: &[Json], parent: &str, expected: &str, child_kind: &str) -> Option<String> {
    let prefix = if parent.is_empty() { String::new() } else { format!("{parent}/") };
    let mut matches = Vec::<(bool, String)>::new();
    for row in rows {
        let kind = text_field(row, "kind");
        let kind_matches = if child_kind == "file" { kind == "file" || kind == "slice" } else { kind == child_kind };
        if !kind_matches { continue; }
        let path = text_field(row, "path").replace('\\', "/");
        let Some(child) = path.strip_prefix(&prefix) else { continue; };
        if child.contains('/') || !child.eq_ignore_ascii_case(expected) { continue; }
        matches.push((child == expected, path));
    }
    matches.iter().find(|(exact, _)| *exact).map(|(_, path)| path.clone())
        .or_else(|| matches.into_iter().map(|(_, path)| path).min())
}
fn within_tail(path: &str, expected: &[&str]) -> bool {
    let parts = path.split('/').collect::<Vec<_>>();
    if parts.len() < expected.len() { return false; }
    parts[parts.len() - expected.len()..].iter().zip(expected).all(|(actual, wanted)| wanted == &"*" || actual.eq_ignore_ascii_case(wanted))
}
fn is_signing_path(path: &str) -> bool {
    within_tail(path, &["_CodeSignature", "CodeResources"])
        || path.rsplit('/').next().is_some_and(|leaf| leaf.eq_ignore_ascii_case("embedded.mobileprovision") || leaf.eq_ignore_ascii_case("embedded.provisionprofile"))
}
fn launchd_domain(path: &str) -> Option<&'static str> {
    if within_tail(path, &["Contents", "Library", "LaunchAgents", "*"]) { Some("agent") }
    else if within_tail(path, &["Contents", "Library", "LaunchDaemons", "*"]) { Some("daemon") }
    else { None }
}
fn apple_runtime_convention(path: &str) -> Option<&'static str> {
    let lower = path.to_ascii_lowercase();
    let segments = lower.split('/').collect::<Vec<_>>();
    let leaf = segments.last().copied().unwrap_or("");
    let framework = |names: &[&str]| segments.iter().any(|segment| names.contains(segment));
    if ["libreactnative.so", "libreactnativejni.so", "libhermes_executor.so", "libhermes.so"].contains(&leaf)
        || framework(&["react.framework", "reactnative.framework", "hermes.framework"])
    { return Some("react-native"); }
    if leaf == "libflutter.so" || framework(&["flutter.framework"]) { return Some("flutter"); }
    if leaf == "libunity.so" || framework(&["unityframework.framework"]) { return Some("unity"); }
    None
}
fn harmony_runtime_convention(path: &str) -> Option<&'static str> {
    apple_runtime_convention(path)
}
fn is_harmony_library_path(path: &str) -> bool {
    harmony_library_suffix(path, false)
}
fn harmony_library_suffix(path: &str, napi_only: bool) -> bool {
    let lower = path.to_ascii_lowercase();
    let parts = lower.split('/').collect::<Vec<_>>();
    if parts.len() < 3 { return false; }
    let tail = &parts[parts.len() - 3..];
    tail[0] == "libs" && !tail[1].is_empty() && tail[2].len() > 3 && tail[2].ends_with(".so")
        && (!napi_only || (tail[2].starts_with("lib") && tail[2].len() > 6))
}
fn is_harmony_signing_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let Some((parent, leaf)) = lower.rsplit_once('/') else { return false; };
    parent == "meta-inf" && [".p7b", ".sig", ".cer", ".crt", ".pem", ".provision", ".rsa", ".dsa", ".ec"].iter().any(|extension| leaf.ends_with(extension))
}
fn is_harmony_resource_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if lower == "resources.index" || lower.ends_with("/resources.index") || lower.starts_with("resources/") {
        return true;
    }
    let parts: Vec<&str> = lower.split('/').collect();
    parts.len() >= 3 && parts[0] == "assets" && !parts[1].is_empty() && parts[2] == "resources"
}
fn harmony_bridge_basis(path: &str) -> &'static str {
    if harmony_library_suffix(path, true) { "napi-library-convention" }
    else { "managed-and-native-content" }
}
fn apple_runtime_families(components: &[Json]) -> BTreeSet<&'static str> {
    let mut out = BTreeSet::new();
    if components.iter().any(|item| is_macho_format(&text_field(item, "format"))) { out.insert("native"); }
    if components.iter().any(|item| text_field(item, "format") == "javascript-bundle") { out.insert("javascript"); }
    if components.iter().any(|item| {
        let path = text_field(item, "path").to_ascii_lowercase();
        path.rsplit('/').next().is_some_and(|leaf| leaf.starts_with("libswift") && leaf.ends_with(".dylib") && leaf.len() > 11)
    }) { out.insert("swift-objective-c"); }
    for item in components {
        if let Some(family) = apple_runtime_convention(&text_field(item, "path")) { out.insert(family); }
    }
    out
}
fn apple_platforms(bundles: &BTreeMap<String, Json>) -> Vec<&'static str> {
    let mut platforms = BTreeSet::new();
    for (path, bundle) in bundles {
        if text_field(bundle, "role") != "application" { continue; }
        let layout = text_field(bundle, "layout");
        let plist = text_field(bundle, "info_plist_path");
        if layout == "macos-deep" { platforms.insert("macos"); }
        else if layout == "shallow" && !plist.is_empty() && parent_path(&plist) == directory_path(path) { platforms.insert("ios"); }
    }
    platforms.into_iter().collect()
}
fn directory_path(path: &str) -> &str { if path == "." { "" } else { path } }
fn parent_path(path: &str) -> &str { path.rsplit_once('/').map(|(parent, _)| parent).unwrap_or("") }
fn apple_bridge_basis(path: &str) -> &'static str {
    apple_runtime_convention(path).map(|family| match family {
        "react-native" => "react-native-convention",
        "flutter" => "flutter-convention",
        "unity" => "unity-convention",
        _ => "javascript-and-native-content",
    }).unwrap_or("javascript-and-native-content")
}
fn apple_bridge_groups(left: &[String], right: &[String], roots: &BTreeSet<String>) -> Vec<(Vec<String>, Vec<String>)> {
    let owners = |path: &str| roots.iter().find(|root| is_within(path, root)).cloned();
    let mut groups = BTreeMap::<Option<String>, (Vec<String>, Vec<String>)>::new();
    for path in left { groups.entry(owners(path)).or_default().0.push(path.clone()); }
    for path in right { groups.entry(owners(path)).or_default().1.push(path.clone()); }
    groups.into_values().collect()
}

fn bridge_candidates(groups: &[(Vec<String>, Vec<String>)], mut build: impl FnMut(&str, &str) -> Json) -> Result<(Vec<Json>, Json), String> {
    const MAX_BYTES: usize = 2 * 1024 * 1024;
    let total = groups.iter().fold(0u64, |sum, (left, right)| sum.saturating_add((left.len() as u64).saturating_mul(right.len() as u64)));
    let mut output = Vec::new();
    let mut retained_bytes = 2usize;
    'groups: for (left, right) in groups {
        for source in left {
            for target in right {
                let candidate = build(source, target);
                let candidate_bytes = candidate.string().len();
                let additional = candidate_bytes.saturating_add(if output.is_empty() { 0 } else { 1 });
                if retained_bytes.saturating_add(additional) > MAX_BYTES { break 'groups; }
                retained_bytes += additional;
                output.push(candidate);
            }
        }
    }
    let omitted = total.saturating_sub(output.len() as u64);
    let coverage = o(vec![
        ("status", s(if omitted == 0 { "complete" } else { "partial" })),
        ("total_candidates", n(total)), ("emitted_candidates", n(output.len() as u64)), ("omitted_candidates", n(omitted)),
    ]);
    Ok((output, coverage))
}

fn project_apple(root_sha: &str, root_format: &str, root_name: &str, collected: InventoryPages, sources: Vec<String>) -> Result<(Json, Vec<String>), String> {
    let InventoryPages { mut rows, unresolved, page_limitations, counts_complete, coverage_complete: inventory_coverage_complete, occurrence_count } = collected;
    let uninventoried_image = root_format == "dmg" && occurrence_count == 1;
    if root_format == "directory" && root_name.to_ascii_lowercase().ends_with(".app") {
        rows.push(o(vec![("path", s(".")), ("kind", s("directory")), ("format", s("directory")), ("artifact_id", Null), ("sha256", Null)]));
    }
    let reconstructed_directories = inventory_directories(&rows);
    let mut represented_directories = rows.iter()
        .filter(|row| text_field(row, "kind") == "directory")
        .map(|row| text_field(row, "path").replace('\\', "/"))
        .collect::<BTreeSet<_>>();
    for path in reconstructed_directories {
        if represented_directories.insert(path.clone()) {
            rows.push(o(vec![
                ("path", s(&path)), ("kind", s("directory")), ("format", s("directory")),
                ("artifact_id", Null), ("sha256", Null),
            ]));
        }
    }
    let mut directory_rows = Vec::new();
    let mut member_rows = Vec::new();
    for row in rows {
        if text_field(&row, "kind") == "directory" { directory_rows.push(row); }
        else { member_rows.push(row); }
    }
    directory_rows.extend(member_rows);
    let rows = directory_rows;
    let mut all = Vec::new();
    let mut unavailable = Vec::new();
    let mut symlinks = Vec::new();
    let mut bundles = BTreeMap::<String, Json>::new();
    let app_roots = apple_application_roots(&rows, root_format, root_name).into_iter().collect::<BTreeSet<_>>();
    let mut bundle_paths = app_roots.clone();
    for row in &rows {
        if text_field(row, "kind") != "directory" { continue; }
        let path = text_field(row, "path").replace('\\', "/");
        if app_roots.iter().any(|root| is_within(&path, root))
            && is_bundle_name(path.rsplit('/').next().unwrap_or(&path))
        {
            bundle_paths.insert(path);
        }
    }
    let mut categories = BTreeMap::<String, Vec<Json>>::new();
    let mut launchd = Vec::new();
    let mut unattributed = 0u64;
    for row in &rows {
        let path = text_field(row, "path").replace('\\', "/");
        if path.is_empty() { continue; }
        let format = row_format(row);
        let kind = text_field(row, "kind");
        if kind == "symlink" { symlinks.push(s(&path)); continue; }
        if is_sidecar(&path) { continue; }
        if !matches!(kind.as_str(), "file" | "slice" | "directory") { continue; }
        let within_root = app_roots.iter().any(|root| is_within(&path, root));
        if root_format != "ipa" && !within_root {
            if matches!(kind.as_str(), "file" | "slice") && !node_missing(row) { unattributed += 1; }
            continue;
        }
        let filename = if path == "." { root_name } else { path.rsplit('/').next().unwrap_or(&path) };
        if node_missing(row) && kind != "directory" { continue; }
        if !row_has_identity(row) && kind != "directory" {
            unavailable.push(unavailable_component(row));
            continue;
        }
        let component = if kind == "directory" { Null } else { inventory_component(row, &path)? };
        if kind != "directory" { all.push(component.clone()); }
        let filename_lower = filename.to_ascii_lowercase();
        if is_bundle_name(filename) {
            let immediate_parent = path.rsplit_once('/').map(|(parent, _)| parent.to_owned());
            let parent = enclosing_bundle_path(&path, &bundle_paths);
            let role = if app_roots.contains(&path) { "application" }
                else if filename_lower.ends_with(".appex") { "app-extension" }
                else if filename_lower.ends_with(".xpc") { "xpc-service" }
                else if filename_lower.ends_with(".framework") { "framework" }
                else if filename_lower.ends_with(".systemextension") { "system-extension" }
                else if filename_lower.ends_with(".dext") { "driver-extension" }
                else if filename_lower.ends_with(".bundle") && immediate_parent.as_ref().is_some_and(|value| value.rsplit('/').next().is_some_and(|leaf| leaf.eq_ignore_ascii_case("PlugIns"))) { "plug-in" }
                else if filename_lower.ends_with(".bundle") && immediate_parent.as_ref().is_some_and(|value| value.rsplit('/').next().is_some_and(|leaf| leaf.eq_ignore_ascii_case("Resources"))) { "resource-bundle" }
                else if filename_lower.ends_with(".bundle") { "bundle" }
                else if filename_lower.ends_with(".app") && immediate_parent.as_ref().is_some_and(|value| within_tail(value, &["Library", "LoginItems"])) { "login-item" }
                else if filename_lower.ends_with(".app") && immediate_parent.as_ref().is_some_and(|value| within_tail(value, &["Helpers"])) { "helper-application" }
                else if !filename_lower.ends_with(".app") { "plug-in" }
                else { "nested-application" };
            let bundle_relative = if path == "." { "" } else { path.as_str() };
            let contents_path = anatomy_child_path(&rows, bundle_relative, "Contents", "directory");
            let versions_path = anatomy_child_path(&rows, bundle_relative, "Versions", "directory");
            let real_versions = versions_path.as_ref().map(|versions_path| {
                let prefix = format!("{versions_path}/");
                rows.iter().filter_map(|candidate| {
                    if text_field(candidate, "kind") != "directory" { return None; }
                    let candidate_path = text_field(candidate, "path").replace('\\', "/");
                    let child = candidate_path.strip_prefix(&prefix)?;
                    (!child.is_empty() && !child.contains('/') && !child.eq_ignore_ascii_case("Current"))
                        .then(|| child.to_owned())
                }).collect::<BTreeSet<_>>()
            }).unwrap_or_default();
            let selected_version = if real_versions.len() == 1 { real_versions.iter().next().cloned() } else { None };
            let layout = if contents_path.is_some() { "macos-deep" }
                else if versions_path.is_some() { "versioned-framework" }
                else { "shallow" };
            let version_info_path = if layout == "versioned-framework" {
                selected_version.as_ref().and_then(|version| {
                    let versions = versions_path.as_ref()?;
                    let version_path = format!("{versions}/{version}");
                    let resources = anatomy_child_path(&rows, &version_path, "Resources", "directory")?;
                    anatomy_child_path(&rows, &resources, "Info.plist", "file")
                })
            } else { None };
            let info_path = match layout {
                "macos-deep" => contents_path.as_ref().and_then(|contents| anatomy_child_path(&rows, contents, "Info.plist", "file")),
                "shallow" => anatomy_child_path(&rows, bundle_relative, "Info.plist", "file").or_else(|| {
                    anatomy_child_path(&rows, bundle_relative, "Resources", "directory")
                        .and_then(|resources| anatomy_child_path(&rows, &resources, "Info.plist", "file"))
                }),
                _ => None,
            };
            let content_directories = match layout {
                "macos-deep" => contents_path.iter().cloned().collect::<Vec<_>>(),
                "versioned-framework" => versions_path.as_ref().map(|versions| real_versions.iter().map(|version| format!("{versions}/{version}")).collect()).unwrap_or_default(),
                _ => vec![bundle_relative.to_owned()],
            };
            let executable_directories = if layout == "macos-deep" {
                content_directories.iter().filter_map(|contents| anatomy_child_path(&rows, contents, "MacOS", "directory")).collect::<Vec<_>>()
            } else { content_directories.clone() };
            let mut executables = BTreeSet::new();
            for directory in &executable_directories {
                for candidate in &rows {
                    if text_field(candidate, "kind") != "file" || !row_has_identity(candidate) || node_missing(candidate) { continue; }
                    let candidate_path = text_field(candidate, "path").replace('\\', "/");
                    if parent_path(&candidate_path) == directory && matches!(row_format(candidate).as_str(), "mach-o" | "mach-o-universal") {
                        executables.insert(candidate_path);
                    }
                }
            }
            let mut signing = BTreeSet::new();
            for directory in &content_directories {
                if let Some(signature) = anatomy_child_path(&rows, directory, "_CodeSignature", "directory") {
                    if let Some(code_resources) = anatomy_child_path(&rows, &signature, "CodeResources", "file") { signing.insert(code_resources); }
                }
                for profile in ["embedded.mobileprovision", "embedded.provisionprofile"] {
                    if let Some(profile_path) = anatomy_child_path(&rows, directory, profile, "file") { signing.insert(profile_path); }
                }
            }
            bundles.insert(path.clone(), o(vec![
                ("path", s(&path)), ("parent_path", parent.map_or(Null, |value| s(&value))),
                ("layout", s(layout)), ("role", s(role)), ("role_basis", s("path-convention")),
                ("info_plist_path", version_info_path.or(info_path).map_or(Null, |value| s(&value))),
                ("executable_candidates", Arr(executables.into_iter().map(|value| s(&value)).collect())),
                ("signing_paths", Arr(signing.into_iter().map(|value| s(&value)).collect())),
            ]));
        }
        if kind == "directory" { continue; }
        let in_framework = bundles.values().any(|bundle| text_field(bundle, "role") == "framework" && is_within(&path, &text_field(bundle, "path")));
        if in_framework {
            categories.entry("frameworks".to_string()).or_default().push(component.clone());
        }
        let within_application = app_roots.iter().any(|root| is_within(&path, root));
        if eq_name(filename, "info.plist") { categories.entry("bundle_metadata".to_string()).or_default().push(component.clone()); }
        if is_signing_path(&path) { categories.entry("signing".to_string()).or_default().push(component.clone()); }
        if is_native_library_path(&path) { categories.entry("native_libraries".to_string()).or_default().push(component.clone()); }
        if format == "javascript-bundle" { categories.entry("javascript".to_string()).or_default().push(component.clone()); }
        if kind == "file" && within_tail(&path, &["Contents", "Library", "LaunchServices", "*"]) { categories.entry("privileged_helpers".to_string()).or_default().push(component.clone()); }
        if kind == "file" && within_tail(&path, &["Contents", "Helpers", "*"]) { categories.entry("helpers".to_string()).or_default().push(component.clone()); }
        if is_macho_format(&format) && (within_application || (root_format == "ipa" && !is_native_library_path(&path))) {
            categories.entry("executables".to_string()).or_default().push(component.clone());
        }
        if kind == "file" && within_application && path.ends_with(".plist") {
            if let Some(domain) = launchd_domain(&path) {
                launchd.push(o(vec![
                    ("path", s(&path)), ("artifact_id", get(&component, "artifact_id").clone()),
                    ("sha256", get(&component, "sha256").clone()), ("format", s(&format)),
                    ("domain", s(domain)),
                ]));
            }
        }
    }
    let runtimes = apple_runtime_families(&all);
    let js_paths: Vec<String> = categories.get("javascript").map(|items| items.iter().map(|item| text_field(item, "path")).collect()).unwrap_or_default();
    let mut native_paths = categories.get("executables").into_iter().flatten().chain(categories.get("native_libraries").into_iter().flatten()).map(|item| text_field(item, "path")).collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>();
    native_paths.sort();
    let mut component_object = Vec::new();
    for name in ["bundle_metadata", "executables", "frameworks", "native_libraries", "javascript", "signing", "privileged_helpers", "helpers"] {
        component_object.push((name, Arr(categories.remove(name).unwrap_or_default())));
    }
    component_object.push(("launchd_plists", Arr(launchd)));
    symlinks.sort_by(|left, right| match (left, right) { (Str(left), Str(right)) => left.cmp(right), _ => std::cmp::Ordering::Equal });
    let groups = apple_bridge_groups(&js_paths, &native_paths, &app_roots);
    let (bridges, bridge_coverage) = bridge_candidates(&groups, |source, native| o(vec![
        ("source_path", s(source)), ("native_path", s(native)), ("basis", s(apple_bridge_basis(native))),
    ]))?;
    let platforms = apple_platforms(&bundles);
    let saw_sidecar = rows.iter().any(|row| is_sidecar(&text_field(row, "path")));
    let saw_symlink = rows.iter().any(|row| text_field(row, "kind") == "symlink");
    let ambiguous_framework = bundles.values().any(|bundle| text_field(bundle, "layout") == "versioned-framework" && matches!(get(bundle, "info_plist_path"), Null));
    let projection_complete = inventory_coverage_complete && !uninventoried_image && unavailable.is_empty() && text_field(&bridge_coverage, "status") == "complete";
    let mut limitations = Vec::new();
    limitations.extend(unresolved);
    limitations.extend(page_limitations);
    if !inventory_coverage_complete { limitations.push("Source inventory coverage is partial; absence is unknown.".into()); }
    if uninventoried_image { limitations.push("The DMG's contents were not inventoried on this host; bundle absence is unknown.".into()); }
    if app_roots.is_empty() { limitations.push("No application bundle (Payload/*.app or *.app/Contents) was present in the supplied inventory pages.".into()); }
    if ambiguous_framework { limitations.push("A versioned framework has several version directories or no Versions/*/Resources/Info.plist; the Info.plist that Versions/Current selects is unknown because symlink targets are not inventoried.".into()); }
    if saw_symlink { limitations.push("Symlinks are reported by path only; their targets are not inventoried, so bundles are reported at their real paths.".into()); }
    if unattributed > 0 { limitations.push(format!("{unattributed} inventoried entries outside every application root are not attributed to the application.")); }
    if saw_sidecar { limitations.push("AppleDouble sidecar entries (._* files and __MACOSX/) describe neighbouring files and are excluded from bundle roles.".into()); }
    if text_field(&bridge_coverage, "status") == "partial" {
        limitations.push(format!("Bridge candidate pairs exceeded the projection safety budget; {} hypotheses are omitted. Component arrays still include every component from the supplied inventory pages.", number_field(&bridge_coverage, "omitted_candidates")));
    }
    if !unavailable.is_empty() { limitations.push("Some inventoried files have no authenticated content identity. Their paths and limitations are retained in unavailable_components; component absence is unknown.".into()); }
    limitations.extend([
        "Bundle roles follow path conventions. Read each info_plist_path with inspect_plist for CFBundleExecutable, identifiers, and declared services.".to_string(),
        "Bundle identifiers and signing claims require dedicated plist and CMS parsing; this projection reports only exact paths and hashes.".to_string(),
        "Runtime families are inferred from inventory formats and bounded framework path conventions, not observed runtime loading.".to_string(),
        "Generic framework and dylib paths do not establish Swift or Objective-C; this inventory projection does not decode language metadata.".to_string(),
        "Bridge candidates are path-based hypotheses, not observed runtime calls.".to_string(),
        "A bridge basis is inferred from the native path and is repeated for every managed component.".to_string(),
    ]);
    let source_ids = Arr(sources.iter().map(|id| s(id)).collect());
    let mut normalized = o(vec![
        ("projection_id", Null), ("root_sha256", s(root_sha)), ("root_format", s(root_format)),
        ("platforms", Arr(platforms.into_iter().map(s).collect())), ("source_evidence_ids", source_ids),
        ("application_roots", Arr(app_roots.into_iter().map(|path| s(&path)).collect())),
        ("bundles", Arr(bundles.into_values().collect())), ("components", Obj(component_object.into_iter().map(|(key, value)| (key.to_string(), value)).collect())),
        ("unavailable_components", Arr(unavailable)), ("symlinks", Arr(symlinks)),
        ("runtime_families", Arr(runtimes.into_iter().map(s).collect())), ("bridge_candidates", Arr(bridges)),
        ("bridge_candidate_coverage", bridge_coverage),
        ("coverage", o(vec![("status", s(if projection_complete { "complete-within-inventory" } else { "partial" })), ("inventory_complete", Bool(counts_complete))])),
        ("limitations", Arr(limitations.iter().map(|value| s(value)).collect())),
    ]);
    let projection_id = format!("aap_{}", digest_json(&without_field(&normalized, "projection_id"))?);
    if let Obj(fields) = &mut normalized { fields.insert("projection_id".into(), s(&projection_id)); }
    Ok((normalized, limitations))
}

fn project_harmony(root_sha: &str, root_format: &str, collected: InventoryPages, sources: Vec<String>) -> Result<(Json, Vec<String>), String> {
    let InventoryPages { rows, unresolved, page_limitations, counts_complete, coverage_complete: inventory_coverage_complete, .. } = collected;
    let mut components = BTreeMap::<String, Vec<Json>>::new();
    let mut unclassified = Vec::new();
    let mut unavailable = Vec::new();
    let mut children = Vec::new();
    let mut javascript = Vec::new();
    let mut native = Vec::new();
    let mut managed = Vec::new();
    let mut all_components = Vec::new();
    let mut runtimes = BTreeSet::new();
    let mut manifest_stage = false;
    let mut manifest_fa = false;
    let mut classified_paths = BTreeSet::new();
    for row in &rows {
        let path = text_field(row, "path").replace('\\', "/");
        if path.is_empty() { continue; }
        if !matches!(text_field(row, "kind").as_str(), "file" | "slice") { continue; }
        let lower = path.to_ascii_lowercase();
        let format = row_format(row);
        let sha = row_sha(row);
        let identified = sha.len() == 64 && text_field(row, "artifact_id").starts_with("art_") && !node_missing(row);
        let source_path = text_field(row, "source_path");
        let root_manifest = (source_path.is_empty() || source_path == path) && matches!(path.as_str(), "module.json" | "config.json" | "pack.info");
        if root_manifest {
            if path == "module.json" { manifest_stage = true; }
            else if path == "config.json" && !manifest_stage { manifest_fa = true; }
        }
        if !identified {
            if node_missing(row) { continue; }
            let missing = unavailable_component(row);
            if root_format == "app-pack" && (lower.ends_with(".hap") || lower.ends_with(".hsp")) { children.push(missing.clone()); }
            unavailable.push(missing);
            continue;
        }
        let component = inventory_component(row, &path)?;
        all_components.push(component.clone());
        let leaf = path.rsplit('/').next().unwrap_or(&path).to_ascii_lowercase();
        let child_package = root_format == "app-pack" && (leaf.ends_with(".hap") || leaf.ends_with(".hsp"));
        if child_package { children.push(component.clone()); }
        let mut classified = false;
        if root_manifest {
            components.entry("manifests".to_string()).or_default().push(component.clone());
            classified = true;
        }
        if lower.ends_with(".abc") || lower.ends_with(".pa") {
            managed.push(path.clone());
            components.entry("bytecode".to_string()).or_default().push(component.clone());
            classified = true;
        }
        if format == "elf" || is_harmony_library_path(&path) {
            native.push(path.clone());
            components.entry("native_libraries".to_string()).or_default().push(component.clone());
            classified = true;
        }
        if format == "javascript-bundle" || [".js", ".mjs", ".cjs"].iter().any(|extension| lower.ends_with(extension)) {
            javascript.push(path.clone());
            components.entry("javascript".to_string()).or_default().push(component.clone());
            classified = true;
        }
        if is_harmony_signing_path(&path) {
            components.entry("signing".to_string()).or_default().push(component.clone());
            classified = true;
        }
        if is_harmony_resource_path(&path) {
            components.entry("resources".to_string()).or_default().push(component.clone());
            classified = true;
        }
        if classified || child_package { classified_paths.insert(path); }
    }
    if !managed.is_empty() { runtimes.insert("ark"); }
    if all_components.iter().any(|component| text_field(component, "format") == "elf") { runtimes.insert("native"); }
    if !javascript.is_empty() { runtimes.insert("javascript"); }
    for component in &all_components {
        if let Some(family) = harmony_runtime_convention(&text_field(component, "path")) { runtimes.insert(family); }
    }
    let bridge_groups = vec![(managed.clone(), native.clone())];
    let (bridges, bridge_coverage) = bridge_candidates(&bridge_groups, |managed_path, native_path| o(vec![
        ("managed_path", s(managed_path)), ("native_path", s(native_path)), ("basis", s(harmony_bridge_basis(native_path))),
    ]))?;
    let child_paths = children.iter().map(|child| text_field(child, "path")).collect::<BTreeSet<_>>();
    for component in &all_components {
        let path = text_field(component, "path");
        if !classified_paths.contains(&path) && !child_paths.contains(&path) { unclassified.push(component.clone()); }
    }
    for name in ["manifests", "bytecode", "resources", "native_libraries", "javascript", "signing"] {
        components.entry(name.to_string()).or_default();
    }
    let comp_object = Obj(components.into_iter().map(|(key, rows)| (key, Arr(rows))).collect());
    let pkg_context = rows.iter().any(|row| {
        let path = text_field(row, "path");
        path.eq_ignore_ascii_case("pkgContextInfo.json") || path.to_ascii_lowercase().ends_with("/pkgcontextinfo.json")
    });
    let mut limitations = Vec::new();
    limitations.extend(unresolved);
    limitations.extend(page_limitations);
    if !inventory_coverage_complete { limitations.push("Source inventory coverage is partial; absence is unknown.".into()); }
    if !unavailable.is_empty() { limitations.push("Some inventoried files or slices have no authenticated content identity. Their paths and limitations are retained in unavailable_components; component and runtime absence is unknown.".into()); }
    limitations.push("Manifest, module, resource, and signing semantics require a dedicated HarmonyOS provider; this projection reports exact inventory paths and hashes only.".into());
    limitations.push("The packaging model is a path-presence heuristic: root module.json indicates Stage and root config.json indicates FA. Both declarations can coexist in unusual layouts.".into());
    limitations.push("Runtime families are inferred from inventory formats and paths; filename suffixes do not establish valid Ark bytecode.".into());
    limitations.push("The signing component lists META-INF certificate-entry suffixes only; signatures applied by the packaging tool live in the ZIP signing block rather than archive entries, so an empty signing list does not mean the package is unsigned.".into());
    limitations.push("Bridge candidates are path-based hypotheses, not decoded N-API declarations or observed runtime calls.".into());
    if pkg_context { limitations.push("pkgContextInfo.json is inventoried but not read, so bridge_candidates are not narrowed by its isSO declarations; narrowing requires parsed file content that this projection does not receive.".into()); }
    if root_format == "app-pack" {
        limitations.push("App Pack child packages are listed by inventory path only; their contents are not recursively inventoried by this projection.".into());
        limitations.push("The app-pack root classification is a verified-ZIP-magic plus .app suffix rule; the projection does not require pack.info or child packages before reporting the root format.".into());
    }
    limitations.push("HarmonyOS .har shared libraries are not identified by this projection; the .har suffix also names HTTP Archive JSON, so that classification requires verified ZIP bytes.".into());
    if text_field(&bridge_coverage, "status") == "partial" {
        limitations.push(format!("Bridge candidate pairs exceeded the projection safety budget; {} hypotheses are omitted. Component arrays still include every component from the supplied inventory pages.", number_field(&bridge_coverage, "omitted_candidates")));
    }
    let packaging = if manifest_stage { "stage" } else if manifest_fa { "fa" } else { "unknown" };
    let projection_complete = inventory_coverage_complete && unavailable.is_empty() && text_field(&bridge_coverage, "status") == "complete";
    let source_ids = Arr(sources.iter().map(|id| s(id)).collect());
    let mut normalized = o(vec![
        ("projection_id", Null), ("root_sha256", s(root_sha)), ("root_format", s(root_format)),
        ("source_evidence_ids", source_ids), ("packaging_model", s(packaging)), ("components", comp_object),
        ("unclassified_components", Arr(unclassified)), ("unavailable_components", Arr(unavailable)),
        ("app_pack_children", Arr(children)), ("runtime_families", Arr(runtimes.into_iter().map(s).collect())),
        ("bridge_candidates", Arr(bridges)), ("bridge_candidate_coverage", bridge_coverage),
        ("coverage", o(vec![("status", s(if projection_complete { "complete-within-inventory" } else { "partial" })), ("inventory_complete", Bool(counts_complete))])),
        ("limitations", Arr(limitations.iter().map(|value| s(value)).collect())),
    ]);
    let projection_id = format!("hmp_{}", digest_json(&without_field(&normalized, "projection_id"))?);
    if let Obj(fields) = &mut normalized { fields.insert("projection_id".into(), s(&projection_id)); }
    Ok((normalized, limitations))
}

fn is_bundle_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [".app", ".appex", ".xpc", ".framework", ".bundle", ".plugin", ".systemextension", ".dext", ".qlgenerator", ".mdimporter"]
        .iter().any(|extension| lower.ends_with(extension))
}

fn enclosing_bundle_path(path: &str, bundles: &BTreeSet<String>) -> Option<String> {
    if path == "." { return None; }
    let segments = path.split('/').collect::<Vec<_>>();
    for length in (1..segments.len()).rev() {
        let candidate = segments[..length].join("/");
        if bundles.contains(&candidate) { return Some(candidate); }
    }
    bundles.contains(".").then(|| ".".to_string())
}

pub(super) fn trace_application_feature(args: &Json) -> Result<Json, String> {
    let evidence = args.get("application")?;
    authenticate_evidence(evidence)?;
    let normalized = get(evidence, "normalized_result");
    let graph = get(normalized, "graph");
    let graph = if matches!(graph, Null) { normalized } else { graph };
    let nodes = get_array(graph, "nodes").ok_or_else(|| super::error_envelope(
        "invalid_input", "input", "Application Evidence does not contain a retained JavaScript graph", None,
    ).string())?;
    let edges = get_array(graph, "edges").cloned().unwrap_or_default();
    let seed_input = args.get("seed")?;
    let seed_kind = text_field(seed_input, "kind");
    let seed_value = text_field(seed_input, "value");
    let mode = text_field(seed_input, "match");
    let mode = if mode.is_empty() { if seed_kind == "string" { "contains" } else { "exact" } } else { &mode };
    let case_sensitive = matches!(get(seed_input, "case_sensitive"), Bool(true));
    let direction = text_field(args, "direction");
    let direction = if direction.is_empty() { "both" } else { &direction };
    if !matches!(direction, "outgoing" | "incoming" | "both") {
        return Err("direction must be outgoing, incoming or both".into());
    }
    let mut starts = Vec::new();
    for node in nodes {
        let node_id = text_field(node, "node_id");
        let kind = text_field(node, "kind");
        let mut labels = Vec::new();
        collect_text(node, &mut labels);
        let kind_matches = seed_kind == "node-id" || seed_kind == "route" || seed_kind == "string" || seed_kind == "channel" || seed_kind == "module" || seed_kind == "native-export" || seed_kind == "api";
        let value_match = if !kind_matches { false } else if seed_kind == "node-id" { node_id == seed_value }
            else if seed_value.is_empty() { false }
            else if mode == "contains" { labels.iter().any(|label| text_match(label, &seed_value, case_sensitive, true)) }
            else { labels.iter().any(|label| text_match(label, &seed_value, case_sensitive, false)) };
        let kind_match = match seed_kind.as_str() {
            "route" => kind == "endpoint" || kind == "url-scheme",
            "string" => true,
            "channel" => kind == "ipc-channel" || kind == "ipc-handler",
            "module" => matches!(kind.as_str(), "javascript-module" | "javascript-chunk" | "electron-main" | "electron-preload" | "electron-renderer" | "electron-utility"),
            "native-export" => kind == "native-export",
            "api" => true,
            "node-id" => true,
            _ => false,
        };
        if value_match && kind_match { starts.push(node.clone()); }
    }
    let mut reachable = BTreeSet::new();
    let mut queue = VecDeque::new();
    for node in &starts { let id = text_field(node, "node_id"); if reachable.insert(id.clone()) { queue.push_back(id); } }
    let mut reached_edges = Vec::new();
    while let Some(node_id) = queue.pop_front() {
        for edge in &edges {
            let source = text_field(edge, "source_node_id");
            let target = text_field(edge, "target_node_id");
            let next = if direction == "outgoing" { (source == node_id).then_some(target.clone()) }
                else if direction == "incoming" { (target == node_id).then_some(source.clone()) }
                else if source == node_id { Some(target.clone()) } else if target == node_id { Some(source.clone()) } else { None };
            if let Some(next) = next {
                reached_edges.push(edge.clone());
                if reachable.insert(next.clone()) { queue.push_back(next); }
            }
        }
    }
    let trace_nodes = nodes.iter().filter(|node| reachable.contains(&text_field(node, "node_id"))).cloned().collect::<Vec<_>>();
    reached_edges.sort_by_key(|edge| text_field(edge, "edge_id")); reached_edges.dedup_by_key(|edge| text_field(edge, "edge_id"));
    let source_graph_id = text_field(graph, "graph_id");
    let source_evidence_id = text_field(evidence, "evidence_id");
    let source_graph_id = if source_graph_id.is_empty() { format!("jag_{}", digest_json(graph)?) } else { source_graph_id };
    let trace_seed = o(vec![
        ("kind", s(&seed_kind)), ("value", s(&seed_value)), ("match", s(mode)), ("case_sensitive", Bool(case_sensitive)),
    ]);
    let mut seed_matches = Vec::new();
    for node in &starts {
        seed_matches.push(o(vec![
            ("node_id", get(node, "node_id").clone()), ("kind", get(node, "kind").clone()),
            ("identity", get(node, "identity").clone()), ("observations", get(node, "observations").clone()),
        ]));
    }
    let source_status = text_field(get(graph, "coverage"), "status");
    let source_status = if matches!(source_status.as_str(), "complete" | "partial" | "unknown" | "unavailable") { source_status.as_str() } else { "unknown" };
    let trace_status = if starts.is_empty() { "no-match" } else if source_status == "complete" { "complete-within-source" } else { "partial" };
    let limitations = if source_status == "complete" { Vec::new() } else { vec!["The source application graph reports partial or unknown coverage; unreached nodes and edges remain unknown.".to_string()] };
    let normalized_result = o(vec![
        ("trace_id", s(&format!("jatr_{}", digest_json(&o(vec![("source_evidence_id", s(&source_evidence_id)), ("seed", trace_seed.clone()), ("direction", s(direction))]))?))),
        ("source_evidence_id", s(&source_evidence_id)), ("source_graph_id", s(&source_graph_id)), ("seed", trace_seed), ("direction", s(direction)),
        ("seed_matches", Arr(seed_matches)), ("semantic_discovery", Null),
        ("graph", if starts.is_empty() { Null } else { o(vec![
            ("schema", get(graph, "schema").clone()),
            ("root_node_ids", Arr(starts.iter().map(|node| get(node, "node_id").clone()).collect())),
            ("nodes", Arr(trace_nodes.clone())), ("edges", Arr(reached_edges.clone())),
            ("coverage", get(graph, "coverage").clone()), ("limitations", get(graph, "limitations").clone()), ("graph_id", s(&source_graph_id)),
        ]) }),
        ("paths", Arr(Vec::new())), ("native_handoffs", Arr(Vec::new())),
        ("summary", o(vec![
            ("matched_seeds", n(starts.len() as u64)), ("traced_nodes", n(trace_nodes.len() as u64)), ("traced_edges", n(reached_edges.len() as u64)),
            ("terminal_paths", n(0)), ("native_handoffs", n(0)), ("observed_facts", n(0)), ("inferred_facts", n(0)), ("unknown_facts", n(0)), ("unavailable_facts", n(0)),
        ])),
        ("coverage", o(vec![("status", s(trace_status)), ("source_graph_status", s(source_status)), ("total_seed_matches", n(starts.len() as u64))])),
        ("evidence_links", Arr(vec![s(&source_evidence_id)])), ("limitations", Arr(limitations.iter().map(|value| s(value)).collect())),
    ]);
    let subject = get(evidence, "subject").clone();
    let mut parameters = args.clone();
    if let Obj(fields) = &mut parameters { fields.insert("application".into(), s(&source_evidence_id)); }
    evidence_envelope("trace_application_feature", parameters, subject, normalized_result, "derived", "shipped-artifact", limitations, Vec::new(), vec![s(&source_evidence_id)], Null)
}

fn text_match(value: &str, query: &str, case_sensitive: bool, contains: bool) -> bool {
    if case_sensitive { if contains { value.contains(query) } else { value == query } }
    else if contains { value.to_lowercase().contains(&query.to_lowercase()) } else { value.eq_ignore_ascii_case(query) }
}

fn collect_text(value: &Json, output: &mut Vec<String>) {
    match value {
        Str(text) => output.push(text.clone()),
        Obj(fields) => for child in fields.values() { collect_text(child, output); },
        Arr(items) => for child in items { collect_text(child, output); },
        _ => {}
    }
}
