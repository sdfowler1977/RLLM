use crate::Json;
use crate::Json::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use super::{digest_bytes, evidence_envelope, get, n, o, s, text_field};

#[derive(Clone)]
struct Load {
    command: &'static str,
    encoding: &'static str,
    install_name: String,
    weak: bool,
    upward: bool,
    reexport: bool,
    lazy: bool,
    delayed_init: bool,
    current: Option<String>,
    compatibility: Option<String>,
}

#[derive(Clone)]
struct Slice {
    architecture: String,
    cpu: u32,
    subtype: u32,
    fat_cpu: Option<u32>,
    fat_subtype: Option<u32>,
    fat_align: Option<u32>,
    file_type: u32,
    platform: Option<u32>,
    platforms: Vec<u32>,
    install_name: Option<String>,
    rpaths: Vec<String>,
    environment: Vec<String>,
    code_signature: bool,
    offset: u64,
    size: u64,
    hidden: bool,
    loads: Vec<Load>,
}

#[derive(Clone)]
struct Image {
    relative: String,
    absolute: PathBuf,
    sha256: String,
    slices: Vec<Slice>,
    status: &'static str,
    reason: Option<String>,
}

#[derive(Default)]
struct Discovery {
    skipped_symlinks: BTreeSet<String>,
    unclassified_images: BTreeSet<String>,
    unreadable_paths: BTreeSet<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DyldOverridePhase {
    Override,
    Fallback,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DyldOverrideScope {
    Library,
    Framework,
    All,
    Prefix,
}

#[derive(Clone)]
struct DyldOverride {
    variable: String,
    value: String,
    phase: DyldOverridePhase,
    scope: DyldOverrideScope,
}

pub(super) fn trace(args: &Json) -> Result<Json, String> {
    let active = crate::session_db::active_document().ok_or_else(|| super::no_active_app().unwrap_err())?;
    let active_path = active.path.to_string_lossy().into_owned();
    crate::image_load::bind_open_image(&active_path)?;
    let source = crate::image_load::call("inspect_native_load_image", &o(Vec::new()))?;
    let subject = source.get("subject").cloned().map_err(|_| "The active image provider returned no target identity".to_string())?;
    let identity = get(&subject, "identity");
    let target_format = text_field(identity, "format");
    if !matches!(target_format.as_str(), "mach-o" | "mach-o-universal") {
        let message = format!("Dynamic library resolution requires an active Mach-O target; the active image is {target_format}");
        return Err(super::error_envelope("invalid_input", "input", &message, None).string());
    }
    let target_path = PathBuf::from(text_field(&source, "caller_input_path"));
    let target_sha = text_field(identity, "sha256");
    let root = bundle_root(&target_path);
    let root_path = root.to_string_lossy().replace('\\', "/");
    let root_canonical = fs::canonicalize(&root).unwrap_or(root.clone());
    let target_canonical = fs::canonicalize(&target_path).unwrap_or(target_path.clone());
    let target_rel = relative(&root_canonical, &target_canonical);
    let auto_enumerate_app_executables = args.get("roots").is_err() && is_app_bundle(&root);
    let mut selected_roots = Vec::new();
    if let Ok(requested) = args.get("roots").and_then(Json::array) {
        for entry in requested {
            let raw = entry.text()?;
            let relative = safe_relative(raw)?;
            selected_roots.push((relative.clone(), root.join(relative)));
        }
    } else {
        selected_roots.push((target_rel.clone(), target_path.clone()));
    }
    let architecture_filter = match args.get("architecture") { Ok(value) => Some(value.text()?.to_owned()), Err(_) => None };
    let mut all_paths = BTreeMap::<String, PathBuf>::new();
    all_paths.insert(target_rel.clone(), target_canonical.clone());
    let mut discovery = Discovery::default();
    collect_macho_candidates(&root, &root_canonical, &mut all_paths, &mut discovery);
    let mut images = BTreeMap::<String, Image>::new();
    for (relative, absolute) in all_paths {
        match inspect_image(relative.clone(), absolute.clone()) {
            Ok(image) => { images.insert(relative, image); }
            Err(_) => { discovery.unreadable_paths.insert(relative); }
        }
    }
    if !images.contains_key(&target_rel) {
        images.insert(target_rel.clone(), inspect_image(target_rel.clone(), target_path.clone())?);
    }
    if auto_enumerate_app_executables {
        let executable_roots = images.iter().filter(|(_, image)| image.status == "parsed" && image.slices.iter().any(|slice| slice.file_type == 2))
            .map(|(relative, image)| (relative.clone(), image.absolute.clone())).collect::<Vec<_>>();
        if !executable_roots.is_empty() { selected_roots = executable_roots; }
    }
    let mut roots_json = Vec::new();
    let mut unparsed = images.values().filter(|image| image.status != "parsed").map(|image| image.relative.clone()).collect::<BTreeSet<_>>();
    let mut roots_without_architecture = BTreeSet::new();
    let mut edges = Vec::new();
    let mut findings = Vec::new();
    let mut dyld_resolution_uncertain = false;
    let mut slice_compatibility_uncertain = false;
    for (selected_relative, path) in selected_roots {
        let relative_key = relative(&root_canonical, &path);
        let image = images.get(&selected_relative).or_else(|| images.get(&relative_key)).ok_or_else(|| format!("Selected root is not an inventoried image: {selected_relative}"))?;
        let root_slices = if auto_enumerate_app_executables {
            image.slices.iter().filter(|slice| slice.file_type == 2 && architecture_filter.as_deref().is_none_or(|architecture| architecture_family(&slice.architecture) == architecture)).collect::<Vec<_>>()
        } else {
            choose_arch(&image.slices, architecture_filter.as_deref())
        };
        if root_slices.is_empty() {
            roots_without_architecture.insert(selected_relative.clone());
        } else {
            for slice in root_slices {
                roots_json.push(o(vec![("image", s(&image.relative)), ("architecture", s(&slice.architecture))]));
                let root_is_executable = slice.file_type == 2;
                let search_overrides = if root_is_executable {
                    embedded_dyld_overrides(&slice.environment, &slice.platforms)
                } else {
                    Vec::new()
                };
                if search_overrides.iter().any(|value| value.variable == "DYLD_INSERT_LIBRARIES" && !value.value.is_empty()) {
                    dyld_resolution_uncertain = true;
                }
                let root_image = image.relative.clone();
                let architecture = slice.architecture.clone();
                let executable_path = image.absolute.clone();
                let mut pending = vec![(image.relative.clone(), slice.offset, vec![image.relative.clone()], false)];
                let mut expanded = BTreeSet::<String>::new();
                let mut loaded_slices = BTreeMap::<String, u64>::from([(image.relative.clone(), slice.offset)]);
                let mut loaded_conditionals = BTreeMap::<String, bool>::from([(image.relative.clone(), false)]);
                let mut by_install_name = BTreeMap::<String, (String, u64)>::new();
                if let Some(install_name) = slice.install_name.as_ref().filter(|name| name.starts_with("@rpath/")) {
                    by_install_name.insert(install_name.clone(), (image.relative.clone(), slice.offset));
                }
                while let Some((loader_path, loader_slice_offset, via, inherited_conditional)) = pending.pop() {
                    if !expanded.insert(loader_path.clone()) { continue; }
                    let Some(loader) = images.get(&loader_path).cloned() else { unparsed.insert(loader_path.clone()); continue; };
                    if loader.status != "parsed" { unparsed.insert(loader_path.clone()); continue; }
                    let Some(loader_slice) = loader.slices.iter().find(|candidate| candidate.offset == loader_slice_offset).cloned() else { continue; };
                    let loader_conditional = inherited_conditional || loaded_conditionals.get(&loader_path).copied().unwrap_or(false);
                    let mut dependents = Vec::<(String, u64, Vec<String>, bool)>::new();
                    for load in &loader_slice.loads {
                        let already_loaded = load.install_name.starts_with("@rpath/") && by_install_name.contains_key(&load.install_name);
                        let (mut candidates, mut resolved, earlier_absent, compatibility_uncertain) = if load.install_name.starts_with("@rpath/") {
                            if let Some((loaded_path, loaded_offset)) = by_install_name.get(&load.install_name).cloned() {
                                (vec![o(vec![
                                    ("path", s(&load.install_name)), ("source", s("already-loaded")),
                                    ("rpath", Null), ("rpath_owner", Null), ("outcome", s("resolved")),
                                    ("resolved_path", s(&loaded_path)), ("platform_basis", Null),
                                ])], Some((loaded_path, loaded_offset)), Vec::new(), false)
                            } else {
                                resolve_load(&load.install_name, &loader, &executable_path, &via, &loaded_slices,
                                    &root_canonical, &images, &slice, root_is_executable)
                            }
                        } else {
                            resolve_load(&load.install_name, &loader, &executable_path, &via, &loaded_slices,
                                &root_canonical, &images, &slice, root_is_executable)
                        };
                        if compatibility_uncertain { slice_compatibility_uncertain = true; }
                        let external_uncertainty = candidates.iter().any(candidate_has_external_uncertainty);
                        let edge_override = !already_loaded
                            && has_applicable_dyld_overrides(&search_overrides, &load.install_name, resolved.is_some());
                        if edge_override { dyld_resolution_uncertain = true; }
                        let mut resolution_status = if resolved.is_some() {
                            if external_uncertainty || edge_override { "conditional" } else { "resolved" }
                        } else if external_uncertainty || edge_override
                            || candidates.iter().any(|candidate| text_field(candidate, "outcome") == "undetermined")
                        {
                            "undetermined"
                        } else {
                            "unresolved"
                        };
                        if let Some((resolved_path, _)) = resolved.as_ref() {
                            if resolution_status == "resolved" && loaded_conditionals.get(resolved_path).copied().unwrap_or(false) {
                                resolution_status = "conditional";
                            }
                        }
                        let edge_index = edges.len();
                        let resolved_image = resolved.as_ref().map(|(path, _)| path.clone());
                        let install_name_matches = resolved.as_ref().and_then(|(path, offset)| images.get(path).and_then(|image| image.slices.iter().find(|candidate| candidate.offset == *offset)).and_then(|candidate| candidate.install_name.as_ref())).map_or(Null, |name| Bool(name == &load.install_name));
                        edges.push(o(vec![
                            ("root", s(&root_image)),
                            ("architecture", s(&architecture)), ("loader", s(&loader_path)), ("via", Arr(via.iter().map(|value| s(value)).collect())),
                            ("command", s(load.command)), ("encoding", s(load.encoding)), ("install_name", s(&load.install_name)),
                            ("weak", Bool(load.weak)), ("upward", Bool(load.upward)), ("reexport", Bool(load.reexport)), ("delayed_init", Bool(load.delayed_init)),
                            ("current_version", load.current.as_ref().map_or(Null, |value| s(value))), ("compatibility_version", load.compatibility.as_ref().map_or(Null, |value| s(value))),
                            ("candidates", Arr(std::mem::take(&mut candidates))),
                            ("resolution", o(vec![("status", s(resolution_status)), ("image", resolved_image.as_ref().map_or(Null, |path| s(path)))])),
                            ("install_name_matches", install_name_matches),
                            ("loader_conditional", Bool(loader_conditional)),
                        ]));
                        if let Some((resolved_path, resolved_slice_offset)) = resolved.take() {
                            if !load.lazy {
                                let next_conditional = loader_conditional || resolution_status == "conditional";
                                let mut next_via = via.clone();
                                next_via.push(resolved_path.clone());
                                dependents.push((resolved_path.clone(), resolved_slice_offset, next_via, next_conditional));
                                loaded_slices.entry(resolved_path.clone()).or_insert(resolved_slice_offset);
                                loaded_conditionals.entry(resolved_path.clone()).or_insert(next_conditional);
                                if let Some(install_name) = images.get(&resolved_path)
                                    .and_then(|image| image.slices.iter().find(|candidate| candidate.offset == resolved_slice_offset))
                                    .and_then(|candidate| candidate.install_name.as_ref())
                                    .filter(|name| name.starts_with("@rpath/"))
                                {
                                    by_install_name.entry(install_name.clone()).or_insert((resolved_path, resolved_slice_offset));
                                }
                            }
                        } else if resolution_status == "unresolved" {
                            findings.push(o(vec![
                                ("kind", s(if load.lazy { "lazy-load-unresolved" } else if load.weak { "weak-load-unresolved" } else { "required-load-unresolved" })),
                                ("edge_index", n(edge_index as u64)), ("image", s(&loader_path)), ("basis", s("derived")),
                                ("explanation", s(&format!("No in-target candidate resolved {}", load.install_name))),
                            ]));
                        }
                        for candidate_index in earlier_absent {
                            findings.push(o(vec![
                                ("kind", s("earlier-rpath-candidate-absent")), ("edge_index", n(edge_index as u64)),
                                ("image", s(&loader_path)), ("basis", s("derived")),
                                ("explanation", s(&format!("An earlier @rpath candidate was absent before candidate {}", candidate_index))),
                            ]));
                        }
                    }
                    if !loader_slice.environment.is_empty() {
                        findings.push(o(vec![
                            ("kind", s("dyld-environment-present")), ("edge_index", Null), ("image", s(&loader_path)),
                            ("basis", s("derived")), ("explanation", s("The image declares dyld environment command values.")),
                        ]));
                    }
                    for dependent in dependents.into_iter().rev() { pending.push(dependent); }
                }
            }
        }
    }
    let image_rows = images.values().map(image_json).collect::<Vec<_>>();
    let limitations = vec![
        "Only in-root filesystem candidates are resolved; absolute or system paths outside the target remain undetermined.".to_string(),
        "The static resolver reads Mach-O headers and load commands; it does not execute the target or prove runtime loading.".to_string(),
        "Chained fixups and runtime loader state can alter resolution after these static path observations.".to_string(),
    ];
    let status = if !dyld_resolution_uncertain && !slice_compatibility_uncertain && unparsed.is_empty() && roots_without_architecture.is_empty() && discovery.skipped_symlinks.is_empty()
        && discovery.unclassified_images.is_empty() && discovery.unreadable_paths.is_empty() { "complete" } else { "partial" };
    let normalized = o(vec![
        ("root_path", s(&root_path)), ("target_sha256", s(&target_sha)), ("roots", Arr(roots_json)),
        ("images", Arr(image_rows)), ("edges", Arr(edges)), ("findings", Arr(findings)),
        ("coverage", o(vec![
            ("status", s(status)),
            ("dyld_resolution_uncertain", Bool(dyld_resolution_uncertain)),
            ("slice_compatibility_uncertain", Bool(slice_compatibility_uncertain)),
            ("unparsed_images", Arr(unparsed.into_iter().map(|value| s(&value)).collect())),
            ("roots_without_architecture", Arr(roots_without_architecture.into_iter().map(|value| s(&value)).collect())),
            ("skipped_symlinks", Arr(discovery.skipped_symlinks.into_iter().map(|value| s(&value)).collect())),
            ("unclassified_images", Arr(discovery.unclassified_images.into_iter().map(|value| s(&value)).collect())),
            ("unreadable_paths", Arr(discovery.unreadable_paths.into_iter().map(|value| s(&value)).collect())),
        ])),
        ("limitations", Arr(limitations.iter().map(|value| s(value)).collect())),
    ]);
    let mut parameters = args.clone();
    if let Obj(fields) = &mut parameters { fields.insert("root_path".into(), s(&root_path)); }
    let location = o(vec![("kind", s("artifact-path")), ("path", s(&target_path.to_string_lossy()))]);
    evidence_envelope("trace_dylib_resolution", parameters, subject, normalized, "derived", "shipped-artifact", limitations, vec![location], Vec::new(), Null)
}

fn bundle_root(target: &Path) -> PathBuf {
    let mut current = target.parent().unwrap_or(target).to_path_buf();
    loop {
        if current.file_name().and_then(|name| name.to_str()).is_some_and(|name| name.to_ascii_lowercase().ends_with(".app")) { return current; }
        let Some(parent) = current.parent() else { return target.parent().unwrap_or(target).to_path_buf(); };
        if parent == current { return target.parent().unwrap_or(target).to_path_buf(); }
        current = parent.to_path_buf();
    }
}

fn is_app_bundle(root: &Path) -> bool {
    root.file_name().and_then(|name| name.to_str()).is_some_and(|name| name.to_ascii_lowercase().ends_with(".app"))
}

fn relative(root: &Path, target: &Path) -> String {
    target.strip_prefix(root).unwrap_or(target).to_string_lossy().replace('\\', "/")
}

fn safe_relative(path: &str) -> Result<String, String> {
    let value = Path::new(path);
    if value.is_absolute() || value.components().any(|part| !matches!(part, Component::Normal(_))) {
        return Err(format!("Root selection must be a relative in-target path: {path}"));
    }
    Ok(path.replace('\\', "/"))
}

fn collect_macho_candidates(root: &Path, canonical_root: &Path, out: &mut BTreeMap<String, PathBuf>, discovery: &mut Discovery) {
    let Ok(entries) = fs::read_dir(root) else {
        discovery.unreadable_paths.insert(relative(canonical_root, root));
        return;
    };
    let mut entries = entries.filter_map(Result::ok).collect::<Vec<_>>();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            discovery.unreadable_paths.insert(relative(canonical_root, &path));
            continue;
        };
        if kind.is_symlink() {
            discovery.skipped_symlinks.insert(relative(canonical_root, &path));
            continue;
        }
        if kind.is_dir() { collect_macho_candidates(&path, canonical_root, out, discovery); continue; }
        if !kind.is_file() { continue; }
        let rel = relative(canonical_root, &path);
        let mut prefix = [0u8; 4];
        let mut file = match fs::File::open(&path) {
            Ok(file) => file,
            Err(_) => {
                if is_native_candidate_path(&path) { discovery.unreadable_paths.insert(rel); }
                continue;
            }
        };
        let bytes_read = match file.read(&mut prefix) {
            Ok(count) => count,
            Err(_) => {
                if is_native_candidate_path(&path) { discovery.unreadable_paths.insert(rel); }
                continue;
            }
        };
        if bytes_read == prefix.len() && is_macho_magic(&prefix) {
            if let Ok(canonical) = fs::canonicalize(&path) {
                if canonical.starts_with(canonical_root) { out.insert(relative(canonical_root, &canonical), canonical); }
            }
        } else if is_native_candidate_path(&path) {
            discovery.unclassified_images.insert(rel);
        }
    }
}

fn is_native_candidate_path(path: &Path) -> bool {
    let lower = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    let extension = path.extension().and_then(|value| value.to_str()).unwrap_or("").to_ascii_lowercase();
    matches!(extension.as_str(), "dylib" | "so" | "bundle" | "appex" | "xpc")
        || lower.split('/').any(|part| part.ends_with(".framework") || part.ends_with(".appex") || part.ends_with(".xpc") || part.ends_with(".bundle"))
            && (lower.split('/').any(|part| part == "macos") || !matches!(extension.as_str(), "plist" | "strings" | "png" | "jpg" | "car"))
}

fn is_macho_magic(prefix: &[u8; 4]) -> bool {
    matches!(u32::from_be_bytes(*prefix), 0xcafebabe | 0xcafebabf | 0xbebafeca | 0xbfbafeca | 0xcefaedfe | 0xcffaedfe | 0xfeedface | 0xfeedfacf)
}

fn inspect_image(relative: String, absolute: PathBuf) -> Result<Image, String> {
    let bytes = fs::read(&absolute).map_err(|error| format!("Could not read {}: {error}", absolute.display()))?;
    let sha256 = digest_bytes(&bytes)?;
    let supported_magic = bytes.get(..4).is_some_and(|prefix| {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(prefix);
        is_macho_magic(&magic)
    });
    match parse_slices(&bytes) {
        Ok(slices) => Ok(Image { relative, absolute, sha256, slices, status: "parsed", reason: None }),
        Err(error) => Ok(Image { relative, absolute, sha256, slices: Vec::new(), status: if supported_magic { "malformed" } else { "unsupported" }, reason: Some(error) }),
    }
}

fn architecture_family(architecture: &str) -> &str {
    match architecture {
        "arm64e.x1" => "arm64e",
        "arm64v8" => "arm64",
        _ => architecture,
    }
}

fn choose_arch<'a>(slices: &'a [Slice], requested: Option<&str>) -> Vec<&'a Slice> {
    if let Some(requested) = requested {
        slices.iter().filter(|slice| architecture_family(&slice.architecture) == requested).collect()
    } else {
        slices.iter().collect()
    }
}

enum SliceCompatibility<'a> {
    Selected(&'a Slice),
    Missing,
    Unknown,
}

fn subtype_base(subtype: u32) -> u32 { subtype & !0xff00_0000 }

fn compatible_slice<'a>(slices: &'a [Slice], process: &Slice) -> SliceCompatibility<'a> {
    if process.cpu == 12 {
        let subtype = subtype_base(process.subtype);
        let preferences: Option<&[u32]> = match subtype {
            0 => Some(&[0]),
            5 => Some(&[5, 0]),
            6 => Some(&[6, 7, 5, 0]),
            7 => Some(&[7, 5, 0]),
            8 => Some(&[8, 7, 5, 0]),
            9 => Some(&[9, 6, 7, 5, 0]),
            10 => Some(&[10, 9, 6, 7, 5, 0]),
            11 => Some(&[11, 9, 10, 6, 7, 5, 0]),
            12 => Some(&[12]),
            _ => None,
        };
        let Some(preferences) = preferences else {
            return if slices.iter().any(|slice| slice.cpu == 12) { SliceCompatibility::Unknown } else { SliceCompatibility::Missing };
        };
        for preferred in preferences {
            if let Some(slice) = slices.iter().find(|slice| slice.cpu == 12 && subtype_base(slice.subtype) == *preferred) {
                return SliceCompatibility::Selected(slice);
            }
        }
        return SliceCompatibility::Missing;
    }

    let process_family = architecture_family(&process.architecture);
    let preferred_families: &[&str] = if process_family == "x86_64h" { &["x86_64h", "x86_64"] } else { &[process_family] };
    for preferred_family in preferred_families {
        if let Some(slice) = slices.iter().find(|slice| {
            architecture_family(&slice.architecture) == *preferred_family
                && (process_family != "arm64e"
                    || (slice.cpu == process.cpu && subtype_base(slice.subtype) == subtype_base(process.subtype)))
        }) {
            return SliceCompatibility::Selected(slice);
        }
    }
    SliceCompatibility::Missing
}

fn embedded_dyld_overrides(environment: &[String], platforms: &[u32]) -> Vec<DyldOverride> {
    let mut overrides = Vec::new();
    for setting in environment {
        let Some((variable, value)) = setting.split_once('=') else { continue; };
        if variable.is_empty() { continue; }
        let (phase, scope) = match variable {
            "DYLD_LIBRARY_PATH" => (DyldOverridePhase::Override, DyldOverrideScope::Library),
            "DYLD_FRAMEWORK_PATH" => (DyldOverridePhase::Override, DyldOverrideScope::Framework),
            "DYLD_FALLBACK_LIBRARY_PATH" => (DyldOverridePhase::Fallback, DyldOverrideScope::Library),
            "DYLD_FALLBACK_FRAMEWORK_PATH" => (DyldOverridePhase::Fallback, DyldOverrideScope::Framework),
            "DYLD_VERSIONED_LIBRARY_PATH" | "DYLD_VERSIONED_FRAMEWORK_PATH" | "DYLD_IMAGE_SUFFIX"
                if value.chars().any(|character| character != ':') =>
                    (DyldOverridePhase::Override, DyldOverrideScope::All),
            "DYLD_INSERT_LIBRARIES" if !value.is_empty() =>
                (DyldOverridePhase::Override, DyldOverrideScope::All),
            "DYLD_ROOT_PATH" | "DYLD_OVERLAY_PATH" if !value.is_empty() =>
                (DyldOverridePhase::Override, DyldOverrideScope::Prefix),
            _ => continue,
        };
        if variable == "DYLD_ROOT_PATH"
            && !platforms.is_empty()
            && platforms.iter().all(|platform| (1..=12).contains(platform))
            && !platforms.iter().any(|platform| matches!(*platform, 7 | 8 | 9 | 12))
        {
            continue;
        }
        overrides.push(DyldOverride {
            variable: variable.to_owned(),
            value: value.to_owned(),
            phase,
            scope,
        });
    }
    overrides
}

fn has_applicable_dyld_overrides(overrides: &[DyldOverride], install_name: &str, ordinary_search_found_image: bool) -> bool {
    let framework = is_framework_install_name(install_name, overrides);
    let kind = if framework { DyldOverrideScope::Framework } else { DyldOverrideScope::Library };
    overrides.iter().any(|override_rule| {
        (override_rule.phase == DyldOverridePhase::Override || !ordinary_search_found_image)
            && (override_rule.scope == DyldOverrideScope::All
                || override_rule.scope == kind
                || (override_rule.scope == DyldOverrideScope::Prefix && !install_name.starts_with('@')))
    })
}

fn is_framework_install_name(install_name: &str, overrides: &[DyldOverride]) -> bool {
    let Some(separator) = install_name.rfind(".framework/") else { return false; };
    let framework = install_name[..separator].rsplit('/').next().unwrap_or("");
    let leaf = install_name.rsplit('/').next().unwrap_or("");
    leaf == framework
        || overrides.iter().any(|override_rule| {
            override_rule.variable == "DYLD_IMAGE_SUFFIX"
                && leaf == format!("{}{suffix}", framework, suffix = override_rule.value)
        })
}

fn resolve_load(
    name: &str,
    loader: &Image,
    executable: &Path,
    chain: &[String],
    loaded_slices: &BTreeMap<String, u64>,
    root: &Path,
    images: &BTreeMap<String, Image>,
    process: &Slice,
    root_is_executable: bool,
) -> (Vec<Json>, Option<(String, u64)>, Vec<usize>, bool) {
    let loader_dir = loader.absolute.parent().unwrap_or(root);
    let executable_path = root_is_executable.then_some(executable);
    let mut paths = Vec::<(String, Option<PathBuf>, &'static str, Option<String>, Option<String>)>::new();
    if let Some(rest) = name.strip_prefix("@rpath/") {
        for owner in chain.iter().rev() {
            let Some(owner_image) = images.get(owner) else { continue; };
            let Some(owner_offset) = loaded_slices.get(owner) else { continue; };
            let Some(owner_slice) = owner_image.slices.iter().find(|slice| slice.offset == *owner_offset) else { continue; };
            let owner_dir = owner_image.absolute.parent().unwrap_or(root);
            for rpath in &owner_slice.rpaths {
                let (base_display, base_path) = expand_owned_path(rpath, owner_dir, executable_path);
                let display = append_path_text(&base_display, rest);
                let path = base_path.map(|base| base.join(rest));
                paths.push((display, path, "rpath", Some(rpath.clone()), Some(owner.clone())));
            }
        }
    } else if let Some((source, _)) = token_path(name) {
        let (display, path) = match source {
            "loader_path" => expand_owned_path(name, loader_dir, executable_path),
            "executable_path" => expand_owned_path(name, loader_dir, executable_path),
            _ => unreachable!(),
        };
        paths.push((display, path, source, None, None));
    } else if is_absolute_path_text(name) {
        let absolute = PathBuf::from(name);
        paths.push((name.to_owned(), Some(absolute), "literal", None, None));
    } else {
        paths.push((name.to_owned(), None, "literal", None, None));
    }
    let mut candidate_rows = Vec::new();
    let mut resolved = None;
    let mut earlier_absent = Vec::new();
    let mut compatibility_uncertain = false;
    for (index, (candidate_text, path, source, rpath, owner)) in paths.iter().enumerate() {
        let mut outcome = path.as_ref().map_or("undetermined", |path| candidate_scope(root, path).unwrap_or("absent"));
        let mut resolved_path = None;
        let mut platform_basis = None;
        let canonical = if outcome == "absent" { path.as_ref().and_then(|path| fs::canonicalize(path).ok()) } else { None };
        if let Some(canonical) = canonical {
            if !canonical.starts_with(root) {
                outcome = "outside-target";
            } else if !canonical.is_file() {
                outcome = "absent";
            } else {
                let image = images.iter().find(|(_, image)| image.absolute == canonical).map(|(_, image)| image.clone())
                    .or_else(|| inspect_image(relative(root, &canonical), canonical.clone()).ok());
                if let Some(image) = image {
                    if image.status != "parsed" { outcome = if image.status == "unsupported" { "not-mach-o" } else { image.status }; }
                    else {
                        match compatible_slice(&image.slices, process) {
                            SliceCompatibility::Missing => outcome = "architecture-missing",
                            SliceCompatibility::Unknown => { outcome = "undetermined"; compatibility_uncertain = true; }
                            SliceCompatibility::Selected(candidate) if candidate.file_type != 6 => outcome = "not-loadable",
                            SliceCompatibility::Selected(candidate) => {
                                let (platform_outcome, basis) = candidate_platform_outcome(candidate, &process.platforms, root_is_executable);
                                outcome = platform_outcome;
                                platform_basis = basis;
                                if outcome == "undetermined" { compatibility_uncertain = true; }
                                if outcome == "resolved" {
                                    let relative = image.relative.clone();
                                    resolved_path = Some(relative.clone());
                                    resolved = Some((relative, candidate.offset));
                                }
                            }
                        }
                    }
                } else {
                    outcome = "undetermined";
                }
            }
        } else if outcome == "absent" {
            let path = path.as_ref().expect("an absent candidate has a path");
            match fs::metadata(path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => outcome = "undetermined",
                Ok(metadata) if !metadata.is_file() => outcome = "absent",
                Ok(_) => match inspect_image(relative(root, path), path.clone()) {
                    Ok(image) if image.status != "parsed" => outcome = if image.status == "unsupported" { "not-mach-o" } else { image.status },
                    _ => outcome = "undetermined",
                },
            }
        }
        if outcome == "absent" && *source == "rpath" { earlier_absent.push(index); }
        candidate_rows.push(o(vec![
            ("path", s(candidate_text)), ("source", s(source)), ("rpath", rpath.as_ref().map_or(Null, |value| s(value))),
            ("rpath_owner", owner.as_ref().map_or(Null, |value| s(value))), ("outcome", s(outcome)),
            ("resolved_path", resolved_path.map_or(Null, |value| s(&value))), ("platform_basis", platform_basis.map_or(Null, s)),
        ]));
        if outcome == "resolved" { break; }
    }
    (candidate_rows, resolved, earlier_absent, compatibility_uncertain)
}

fn token_path(value: &str) -> Option<(&'static str, &str)> {
    for (token, source) in [("@loader_path", "loader_path"), ("@executable_path", "executable_path")] {
        if value == token { return Some((source, "")); }
        if let Some(rest) = value.strip_prefix(token).and_then(|rest| rest.strip_prefix('/')) { return Some((source, rest)); }
    }
    None
}

fn expand_owned_path(raw: &str, owner_dir: &Path, executable: Option<&Path>) -> (String, Option<PathBuf>) {
    if let Some((source, rest)) = token_path(raw) {
        let base = match source {
            "loader_path" => Some(owner_dir),
            "executable_path" => executable.and_then(Path::parent),
            _ => None,
        };
        if let Some(base) = base {
            let path = if rest.is_empty() { base.to_path_buf() } else { base.join(rest) };
            return (path.to_string_lossy().to_string(), Some(path));
        }
        return (raw.to_owned(), None);
    }
    if is_absolute_path_text(raw) { (raw.to_owned(), Some(PathBuf::from(raw))) }
    else { (raw.to_owned(), None) }
}

fn append_path_text(base: &str, rest: &str) -> String {
    if base.is_empty() { rest.to_owned() }
    else if base.ends_with('/') || base.ends_with('\\') { format!("{base}{rest}") }
    else { format!("{base}/{rest}") }
}

fn candidate_scope(root: &Path, path: &Path) -> Option<&'static str> {
    let path_text = path.to_string_lossy();
    if !path.is_absolute() && !path_text.starts_with('/') { return Some("undetermined"); }
    if path_text.starts_with('/') && !path.is_absolute() {
        let root_text = root.to_string_lossy();
        if !root_text.starts_with('/') { return Some("outside-target"); }
    }
    let Ok(relative) = path.strip_prefix(root) else { return Some("outside-target"); };
    let mut depth = 0usize;
    for component in relative.components() {
        match component {
            Component::Normal(_) => depth += 1,
            Component::ParentDir if depth == 0 => return Some("escapes-target"),
            Component::ParentDir => depth -= 1,
            Component::CurDir => {}
            Component::Prefix(_) | Component::RootDir => return Some("outside-target"),
        }
    }
    None
}

fn is_absolute_path_text(value: &str) -> bool {
    value.starts_with('/') || Path::new(value).is_absolute()
}

fn candidate_has_external_uncertainty(candidate: &Json) -> bool {
    matches!(text_field(candidate, "outcome").as_str(), "outside-target" | "escapes-target" | "unsupported" | "undetermined")
}

fn candidate_platform_outcome(candidate: &Slice, process_platforms: &[u32], root_is_executable: bool) -> (&'static str, Option<&'static str>) {
    if candidate.file_type != 6 { return ("not-loadable", None); }
    let implicit_platform = [1u32];
    let (candidate_platforms, basis) = if candidate.platforms.is_empty() {
        if root_is_executable && process_platforms.len() == 1 && process_platforms[0] == 1
            && matches!(candidate.cpu, 7 | 0x0100_0007 | 0x0100_000c)
        {
            (&implicit_platform[..], Some("macos-dyld-implicit"))
        }
        else { return ("undetermined", None); }
    } else {
        (&candidate.platforms[..], None)
    };
    if process_platforms.is_empty() { return ("undetermined", basis); }
    let outcomes = process_platforms.iter().map(|platform| platform_loadability(*platform, candidate_platforms, candidate.file_type, &candidate.architecture)).collect::<Vec<_>>();
    if outcomes.iter().all(|outcome| *outcome == "compatible") { ("resolved", basis) }
    else if outcomes.iter().all(|outcome| *outcome == "incompatible") { ("platform-mismatch", basis) }
    else { ("undetermined", basis) }
}

fn platform_loadability(process_platform: u32, image_platforms: &[u32], file_type: u32, architecture: &str) -> &'static str {
    if image_platforms.contains(&process_platform) { return "compatible"; }
    if process_platform == 6 && image_platforms.contains(&1) { return "compatible"; }
    if process_platform == 2 && (image_platforms.contains(&6) || image_platforms.contains(&11)) { return "compatible"; }
    if process_platform == 7 && image_platforms.contains(&12) { return "compatible"; }
    if process_platform == 1 && file_type == 2 && image_platforms.contains(&6) { return "compatible"; }
    if (process_platform == 2 && image_platforms.contains(&1) && architecture.starts_with("arm64"))
        || (matches!(process_platform, 7 | 8 | 9) && image_platforms.contains(&1))
    {
        return "unknown";
    }
    let known = |platform: u32| (1..=12).contains(&platform);
    if known(process_platform) && image_platforms.iter().all(|platform| known(*platform)) { "incompatible" }
    else { "unknown" }
}

fn choose_platform_outcome(checks: &[(&'static str, Option<&'static str>)]) -> &'static str {
    if checks.iter().any(|(outcome, _)| *outcome == "resolved") { "resolved" }
    else if checks.iter().any(|(outcome, _)| *outcome == "undetermined") { "undetermined" }
    else if checks.iter().all(|(outcome, _)| *outcome == "platform-mismatch") { "platform-mismatch" }
    else { "not-loadable" }
}

fn image_json(image: &Image) -> Json {
    o(vec![
        ("path", s(&image.relative)), ("sha256", s(&image.sha256)), ("parse_status", s(image.status)),
        ("reason", image.reason.as_ref().map_or(Null, |value| s(value))),
        ("slices", Arr(image.slices.iter().map(slice_json).collect())),
    ])
}

fn slice_json(slice: &Slice) -> Json {
    o(vec![
        ("architecture", s(&slice.architecture)), ("hidden", Bool(slice.hidden)), ("slice_offset", n(slice.offset)), ("slice_size", n(slice.size)),
        ("cpu_type", n(slice.cpu as u64)), ("cpu_subtype", n(slice.subtype as u64)),
        ("fat_cpu_type", slice.fat_cpu.map_or(Null, |value| n(value as u64))), ("fat_cpu_subtype", slice.fat_subtype.map_or(Null, |value| n(value as u64))),
        ("fat_alignment_exponent", slice.fat_align.map_or(Null, |value| n(value as u64))),
        ("file_type", s(match slice.file_type { 2 => "execute", 6 => "dylib", 8 => "bundle", _ => "other" })),
        ("file_type_code", n(slice.file_type as u64)), ("platform", slice.platform.map_or(Null, |value| n(value as u64))),
        ("platforms", Arr(slice.platforms.iter().map(|value| n(*value as u64)).collect())),
        ("install_name", slice.install_name.as_ref().map_or(Null, |value| s(value))),
        ("rpaths", Arr(slice.rpaths.iter().map(|value| s(value)).collect())),
        ("dyld_environment", Arr(slice.environment.iter().map(|value| s(value)).collect())),
        ("code_signature_present", Bool(slice.code_signature)),
    ])
}

fn parse_slices(bytes: &[u8]) -> Result<Vec<Slice>, String> {
    if bytes.len() < 4 { return Err("Mach-O header is shorter than its magic".into()); }
    let magic = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
    let fat = matches!(magic, 0xcafebabe | 0xcafebabf | 0xbebafeca | 0xbfbafeca);
    if !fat { return parse_macho_slice(bytes, 0, bytes.len(), None, false); }
    let little = matches!(magic, 0xbebafeca | 0xbfbafeca);
    let is64 = matches!(magic, 0xcafebabf | 0xbfbafeca);
    if bytes.len() < 8 { return Err("Universal image header is truncated".into()); }
    let count = read_u32(bytes, 4, little)? as usize;
    let stride = if is64 { 32 } else { 20 };
    if count > 4096 { return Err("Universal image architecture table is invalid".into()); }
    let mut slices = Vec::new();
    let mut declared = Vec::<(u32, u32, u64, u64, u32)>::new();
    for index in 0..count {
        let at = 8usize.checked_add(index.checked_mul(stride).ok_or("Universal image table overflow")?).ok_or("Universal image table overflow")?;
        let cpu = read_u32(bytes, at, little)?;
        let subtype = read_u32(bytes, at + 4, little)?;
        let (offset, size, align) = if is64 {
            (read_u64(bytes, at + 8, little)?, read_u64(bytes, at + 16, little)?, read_u32(bytes, at + 24, little)?)
        } else {
            (read_u32(bytes, at + 8, little)? as u64, read_u32(bytes, at + 12, little)? as u64, read_u32(bytes, at + 16, little)?)
        };
        let start = usize::try_from(offset).map_err(|_| "Universal slice offset exceeds this host")?;
        let length = usize::try_from(size).map_err(|_| "Universal slice size exceeds this host")?;
        if length == 0 || start.checked_add(length).is_none_or(|end| end > bytes.len()) { return Err("Universal image contains a truncated slice".into()); }
        declared.push((cpu, subtype, offset, size, align));
        let mut parsed = parse_macho_slice(bytes, start, length, Some((cpu, subtype, align)), false)?;
        slices.append(&mut parsed);
    }
    if !is64 {
        let table_end = 8usize.checked_add(count.checked_mul(stride).ok_or("Universal image table overflow")?)
            .ok_or("Universal image table overflow")?;
        let first_slice_offset = declared.iter().map(|row| row.2).min().unwrap_or(u64::MAX);
        let hidden_row_end = table_end.checked_add(stride).ok_or("Universal image table overflow")?;
        if hidden_row_end <= bytes.len() && (hidden_row_end as u64) <= first_slice_offset {
            let cpu = read_u32(bytes, table_end, little)?;
            if cpu == 0x0100_000c {
                let subtype = read_u32(bytes, table_end + 4, little)?;
                let offset = read_u32(bytes, table_end + 8, little)? as u64;
                let size = read_u32(bytes, table_end + 12, little)? as u64;
                let align = read_u32(bytes, table_end + 16, little)?;
                let start = usize::try_from(offset).map_err(|_| "Universal hidden slice offset exceeds this host")?;
                let length = usize::try_from(size).map_err(|_| "Universal hidden slice size exceeds this host")?;
                if length == 0 || start.checked_add(length).is_none_or(|end| end > bytes.len()) { return Err("Universal image contains a truncated hidden ARM64 slice".into()); }
                let mut parsed = parse_macho_slice(bytes, start, length, Some((cpu, subtype, align)), true)?;
                slices.append(&mut parsed);
            }
        }
    }
    Ok(slices)
}

fn parse_macho_slice(bytes: &[u8], base: usize, size: usize, fat: Option<(u32, u32, u32)>, hidden: bool) -> Result<Vec<Slice>, String> {
    let end = base.checked_add(size).ok_or("Mach-O slice range overflow")?;
    if end > bytes.len() || size < 28 { return Err("Mach-O slice header is truncated".into()); }
    let magic_be = u32::from_be_bytes(bytes[base..base + 4].try_into().unwrap());
    let little = match magic_be { 0xcefaedfe | 0xcffaedfe => true, 0xfeedface | 0xfeedfacf => false, _ => return Err("Image slice is not a supported Mach-O image".into()) };
    let wide = matches!(magic_be, 0xcffaedfe | 0xfeedfacf);
    let header_size = if wide { 32usize } else { 28usize };
    if size < header_size { return Err("Mach-O header is truncated".into()); }
    let cpu = read_u32(bytes, base + 4, little)?;
    let subtype = read_u32(bytes, base + 8, little)?;
    let file_type = read_u32(bytes, base + 12, little)?;
    let command_count = read_u32(bytes, base + 16, little)? as usize;
    let command_bytes = read_u32(bytes, base + 20, little)? as usize;
    if command_count > 100_000 || header_size.checked_add(command_bytes).is_none_or(|stop| stop > size) { return Err("Mach-O load command table is malformed".into()); }
    let mut slice = Slice {
        architecture: architecture(cpu, subtype), cpu, subtype,
        fat_cpu: fat.map(|value| value.0), fat_subtype: fat.map(|value| value.1), fat_align: fat.map(|value| value.2),
        file_type, platform: None, platforms: Vec::new(), install_name: None, rpaths: Vec::new(), environment: Vec::new(),
        code_signature: false, offset: base as u64, size: size as u64, hidden, loads: Vec::new(),
    };
    let mut cursor = base + header_size;
    let command_end = cursor + command_bytes;
    let mut segment_spans = Vec::<(String, u64, u64)>::new();
    let mut unreadable_segment = None;
    let mut lazy_commands = Vec::<(usize, usize, u32, u32)>::new();
    let mut loads = Vec::<Option<Load>>::new();
    for command_index in 0..command_count {
        if cursor.checked_add(8).is_none_or(|stop| stop > command_end) { return Err("Mach-O load command header is truncated".into()); }
        let command = read_u32(bytes, cursor, little)?;
        let length = read_u32(bytes, cursor + 4, little)? as usize;
        if length < 8 || cursor.checked_add(length).is_none_or(|stop| stop > command_end) { return Err("Mach-O load command length is malformed".into()); }
        let base_command = command & 0x7fff_ffff;
        if matches!(base_command, 0xc | 0x18 | 0x1f | 0x20 | 0x23 | 0xd) {
            if length < 24 { return Err("Mach-O dylib command is truncated".into()); }
            let name_offset = read_u32(bytes, cursor + 8, little)? as usize;
            let name_start = cursor.checked_add(name_offset).ok_or("Mach-O dylib name offset overflow")?;
            let name = c_string(bytes, name_start, cursor + length)?;
            let current = version(read_u32(bytes, cursor + 16, little)?);
            let compatibility = version(read_u32(bytes, cursor + 20, little)?);
            if base_command == 0xd { slice.install_name = Some(name); }
            else {
                let command_name = match base_command { 0x18 => "LC_LOAD_WEAK_DYLIB", 0x1f => "LC_REEXPORT_DYLIB", 0x20 => "LC_LAZY_LOAD_DYLIB", 0x23 => "LC_LOAD_UPWARD_DYLIB", _ => "LC_LOAD_DYLIB" };
                let dylib_use = matches!(base_command, 0xc | 0x18 | 0x1f | 0x23)
                    && name_offset == 28
                    && read_u32(bytes, cursor + 12, little)? == DYLIB_USE_MARKER;
                if dylib_use && length < 28 { return Err(format!("load command {command_index} dylib-use command is truncated")); }
                let use_flags = if dylib_use { read_u32(bytes, cursor + 24, little)? } else { 0 };
                loads.push(Some(Load {
                    command: command_name,
                    encoding: if dylib_use { "dylib_use" } else { "dylib_command" },
                    install_name: name,
                    weak: (dylib_use && use_flags & DYLIB_USE_WEAK_LINK != 0) || base_command == 0x18,
                    upward: (dylib_use && use_flags & DYLIB_USE_UPWARD != 0) || base_command == 0x23,
                    reexport: (dylib_use && use_flags & DYLIB_USE_REEXPORT != 0) || base_command == 0x1f,
                    lazy: base_command == 0x20,
                    delayed_init: dylib_use && use_flags & DYLIB_USE_DELAYED_INIT != 0,
                    current: Some(current), compatibility: Some(compatibility),
                }));
            }
        } else if base_command == 0x3a {
            if length < 16 { return Err(format!("load command {command_index} is too short for LC_LAZY_LOAD_DYLIB_INFO")); }
            if lazy_commands.len() >= 1024 { return Err("LC_LAZY_LOAD_DYLIB_INFO commands exceed the 1024-dependency limit".into()); }
            lazy_commands.push((command_index, loads.len(), read_u32(bytes, cursor + 8, little)?, read_u32(bytes, cursor + 12, little)?));
            loads.push(None);
        } else if base_command == 0x1 {
            if length < 56 { unreadable_segment.get_or_insert(command_index); }
            else {
                let raw_name = &bytes[cursor + 8..cursor + 24];
                let name_end = raw_name.iter().position(|byte| *byte == 0).unwrap_or(raw_name.len());
                let name = String::from_utf8_lossy(&raw_name[..name_end]).into_owned();
                segment_spans.push((name, read_u32(bytes, cursor + 24, little)? as u64, read_u32(bytes, cursor + 28, little)? as u64));
            }
        } else if base_command == 0x19 {
            if length < 72 { unreadable_segment.get_or_insert(command_index); }
            else {
                let raw_name = &bytes[cursor + 8..cursor + 24];
                let name_end = raw_name.iter().position(|byte| *byte == 0).unwrap_or(raw_name.len());
                let name = String::from_utf8_lossy(&raw_name[..name_end]).into_owned();
                segment_spans.push((name, read_u64(bytes, cursor + 24, little)?, read_u64(bytes, cursor + 32, little)?));
            }
        } else if base_command == 0x1c {
            if length < 12 { return Err("Mach-O run-path command is truncated".into()); }
            let name_offset = read_u32(bytes, cursor + 8, little)? as usize;
            let name_start = cursor.checked_add(name_offset).ok_or("Mach-O run-path offset overflow")?;
            slice.rpaths.push(c_string(bytes, name_start, cursor + length)?);
        } else if base_command == 0x1d {
            if length < 16 { return Err("Mach-O code-signature command is truncated".into()); }
            slice.code_signature = true;
        } else if base_command == 0x32 {
            if length < 24 { return Err("Mach-O build-version command is truncated".into()); }
            let platform = read_u32(bytes, cursor + 8, little)?;
            let tool_count = read_u32(bytes, cursor + 20, little)? as usize;
            if tool_count > (length - 24) / 8 { return Err("Mach-O build-version tool records exceed the command".into()); }
            slice.platform = Some(platform); slice.platforms.push(platform);
        } else if matches!(base_command, 0x24 | 0x25 | 0x2f | 0x30) {
            if length < 16 { return Err("Mach-O version-min command is truncated".into()); }
            let platform = match base_command { 0x24 => 1, 0x25 => 2, 0x2f => 3, _ => 4 };
            slice.platform = Some(platform); slice.platforms.push(platform);
        } else if base_command == 0x27 {
            if length < 12 { return Err("Mach-O dyld-environment command is truncated".into()); }
            let name_offset = read_u32(bytes, cursor + 8, little)? as usize;
            let name_start = cursor.checked_add(name_offset).ok_or("Mach-O environment offset overflow")?;
            slice.environment.push(c_string(bytes, name_start, cursor + length)?);
        }
        cursor += length;
    }
    if !lazy_commands.is_empty() {
        if let Some(index) = unreadable_segment {
            return Err(format!("load command {index} is too short to establish the slice VM range for LC_LAZY_LOAD_DYLIB_INFO"));
        }
        let max_vm_offset = maximum_vm_offset(&segment_spans);
        let mut budget = LazyInfoBudget::default();
        let mut decoded = BTreeMap::<(u32, u32), Load>::new();
        for (command_index, slot, data_offset, data_size) in lazy_commands {
            if let Some(load) = decoded.get(&(data_offset, data_size)) { loads[slot] = Some(load.clone()); continue; }
            if data_size < 24 { return Err(format!("load command {command_index} LC_LAZY_LOAD_DYLIB_INFO payload is shorter than its 24-byte header")); }
            if data_size as usize > MAX_LAZY_INFO_BYTES { return Err(format!("LC_LAZY_LOAD_DYLIB_INFO payload occupies {data_size} bytes, above the {MAX_LAZY_INFO_BYTES}-byte limit")); }
            let data_offset = data_offset as usize;
            let data_size = data_size as usize;
            if data_offset > size || data_size > size - data_offset { return Err(format!("load command {command_index} LC_LAZY_LOAD_DYLIB_INFO payload extends beyond the Mach-O slice")); }
            let data_start = base.checked_add(data_offset).ok_or("LC_LAZY_LOAD_DYLIB_INFO payload offset overflow")?;
            let data_end = data_start.checked_add(data_size).ok_or("LC_LAZY_LOAD_DYLIB_INFO payload range overflow")?;
            let payload_bytes = budget.payload_bytes.saturating_add(data_size);
            if payload_bytes > MAX_LAZY_INFO_BYTES { return Err(format!("LC_LAZY_LOAD_DYLIB_INFO payloads occupy {payload_bytes} bytes, above the {MAX_LAZY_INFO_BYTES}-byte aggregate limit")); }
            budget.payload_bytes = payload_bytes;
            let payload = bytes.get(data_start..data_end).ok_or("LC_LAZY_LOAD_DYLIB_INFO payload is truncated")?;
            let load = decode_lazy_load(payload, data_start as u64, command_index, max_vm_offset, &mut budget)?;
            decoded.insert((data_offset as u32, data_size as u32), load.clone());
            loads[slot] = Some(load);
        }
    }
    slice.loads = loads.into_iter().map(|load| load.ok_or_else(|| "Lazy load command was not decoded".to_string())).collect::<Result<Vec<_>, _>>()?;
    Ok(vec![slice])
}

const DYLIB_USE_MARKER: u32 = 0x1a74_1800;
const DYLIB_USE_WEAK_LINK: u32 = 0x1;
const DYLIB_USE_REEXPORT: u32 = 0x2;
const DYLIB_USE_UPWARD: u32 = 0x4;
const DYLIB_USE_DELAYED_INIT: u32 = 0x8;

const MAX_LAZY_INFO_BYTES: usize = 16 * 1024 * 1024;
const MAX_LAZY_INFO_SYMBOLS: usize = 64 * 1024;

#[derive(Default)]
struct LazyInfoBudget {
    payload_bytes: usize,
    string_bytes: usize,
    symbol_references: usize,
    strings: BTreeMap<u64, (String, u64)>,
}

fn maximum_vm_offset(segments: &[(String, u64, u64)]) -> u64 {
    let text_vmaddr = segments.iter().find(|(name, _, _)| name == "__TEXT").map(|(_, address, _)| *address).unwrap_or(0);
    segments.iter().filter(|(name, _, _)| name != "__LINKEDIT")
        .fold(0x4000u64, |maximum, (_, address, size)| maximum.max(address.saturating_sub(text_vmaddr).saturating_add(*size)))
}

fn decode_lazy_load(payload: &[u8], file_offset: u64, command_index: usize, max_vm_offset: u64, budget: &mut LazyInfoBudget) -> Result<Load, String> {
    if payload.len() < 24 { return Err(format!("load command {command_index} LC_LAZY_LOAD_DYLIB_INFO payload is shorter than its 24-byte header")); }
    let path_offset = read_u32(payload, 0, true)?;
    let flag_image_offset = read_u32(payload, 4, true)?;
    let flags = read_u16(payload, 8, true)?;
    let chain_start_offset = read_u32(payload, 12, true)?;
    let symbol_count = read_u32(payload, 16, true)? as usize;
    let symbol_array_offset = read_u32(payload, 20, true)? as usize;
    if flag_image_offset as u64 > max_vm_offset { return Err(format!("load command {command_index} LC_LAZY_LOAD_DYLIB_INFO flag image offset 0x{flag_image_offset:x} is beyond the slice VM range 0x{max_vm_offset:x}")); }
    if chain_start_offset as u64 > max_vm_offset { return Err(format!("load command {command_index} LC_LAZY_LOAD_DYLIB_INFO chain start image offset 0x{chain_start_offset:x} is beyond the slice VM range 0x{max_vm_offset:x}")); }
    if flags & !1 != 0 { return Err(format!("load command {command_index} LC_LAZY_LOAD_DYLIB_INFO flags 0x{flags:x} include unrecognized bits")); }
    if symbol_array_offset > payload.len() || symbol_count > (payload.len() - symbol_array_offset) / 4 { return Err(format!("load command {command_index} LC_LAZY_LOAD_DYLIB_INFO symbol table extends beyond the payload")); }
    let install_name = lazy_payload_string(payload, file_offset, path_offset, true, command_index, "load path", budget)?;
    let symbol_references = budget.symbol_references.saturating_add(symbol_count);
    if symbol_references > MAX_LAZY_INFO_SYMBOLS { return Err(format!("LC_LAZY_LOAD_DYLIB_INFO symbol validation exceeds the {MAX_LAZY_INFO_SYMBOLS}-reference limit")); }
    budget.symbol_references = symbol_references;
    for symbol in 0..symbol_count {
        let offset = read_u32(payload, symbol_array_offset + symbol * 4, true)?;
        let _ = lazy_payload_string(payload, file_offset, offset, false, command_index, "symbol", budget)?;
    }
    Ok(Load {
        command: "LC_LAZY_LOAD_DYLIB_INFO", encoding: "lazy_load_dylib_info", install_name,
        weak: flags & 1 != 0, upward: false, reexport: false, lazy: true, delayed_init: false,
        current: None, compatibility: None,
    })
}

fn lazy_payload_string(payload: &[u8], file_offset: u64, offset: u32, exclude_final_byte: bool, command_index: usize, label: &str, budget: &mut LazyInfoBudget) -> Result<String, String> {
    let offset = offset as usize;
    if offset < 24 { return Err(format!("load command {command_index} LC_LAZY_LOAD_DYLIB_INFO {label} offset {offset} is inside the payload header")); }
    if offset >= payload.len() { return Err(format!("load command {command_index} LC_LAZY_LOAD_DYLIB_INFO {label} offset {offset} is outside the payload")); }
    let terminator_limit = if exclude_final_byte { payload.len().saturating_sub(1) } else { payload.len() };
    if offset >= terminator_limit { return Err(format!("load command {command_index} LC_LAZY_LOAD_DYLIB_INFO {label} is unterminated")); }
    let absolute = file_offset.saturating_add(offset as u64);
    if let Some((value, end)) = budget.strings.get(&absolute) {
        if *end < absolute || (*end - file_offset) as usize >= terminator_limit { return Err(format!("load command {command_index} LC_LAZY_LOAD_DYLIB_INFO {label} is unterminated")); }
        let charge = end.saturating_sub(absolute).saturating_add(1) as usize;
        let occupied = budget.string_bytes.saturating_add(charge);
        if occupied > MAX_LAZY_INFO_BYTES { return Err(format!("LC_LAZY_LOAD_DYLIB_INFO string validation occupies {occupied} bytes, above the {MAX_LAZY_INFO_BYTES}-byte limit")); }
        budget.string_bytes = occupied;
        return Ok(value.clone());
    }
    let Some(relative_end) = payload[offset..terminator_limit].iter().position(|byte| *byte == 0).map(|index| offset + index) else {
        return Err(format!("load command {command_index} LC_LAZY_LOAD_DYLIB_INFO {label} is unterminated"));
    };
    let charge = relative_end.saturating_sub(offset).saturating_add(1);
    let occupied = budget.string_bytes.saturating_add(charge);
    if occupied > MAX_LAZY_INFO_BYTES { return Err(format!("LC_LAZY_LOAD_DYLIB_INFO string validation occupies {occupied} bytes, above the {MAX_LAZY_INFO_BYTES}-byte limit")); }
    budget.string_bytes = occupied;
    let value = String::from_utf8(payload[offset..relative_end].to_vec()).map_err(|_| format!("load command {command_index} LC_LAZY_LOAD_DYLIB_INFO {label} is not UTF-8"))?;
    budget.strings.insert(absolute, (value.clone(), file_offset.saturating_add(relative_end as u64)));
    Ok(value)
}

fn architecture(cpu: u32, subtype: u32) -> String {
    let subtype = subtype_base(subtype);
    match cpu {
        0x01000007 if subtype == 8 => "x86_64h".into(),
        0x01000007 => "x86_64".into(),
        0x0100000c => match subtype {
            1 => "arm64v8".into(),
            2 => "arm64e".into(),
            12 => "arm64e.x1".into(),
            _ => "arm64".into(),
        },
        0x0200000c => "arm64_32".into(),
        7 => "i386".into(),
        12 => "arm".into(),
        _ => format!("cpu-{cpu:x}-{}", subtype & 0x00ff_ffff),
    }
}

fn read_u32(bytes: &[u8], at: usize, little: bool) -> Result<u32, String> {
    let raw: [u8; 4] = bytes.get(at..at.saturating_add(4)).ok_or("Mach-O integer field is truncated")?.try_into().map_err(|_| "Mach-O integer field is truncated")?;
    Ok(if little { u32::from_le_bytes(raw) } else { u32::from_be_bytes(raw) })
}

fn read_u16(bytes: &[u8], at: usize, little: bool) -> Result<u16, String> {
    let raw: [u8; 2] = bytes.get(at..at.saturating_add(2)).ok_or("Mach-O integer field is truncated")?.try_into().map_err(|_| "Mach-O integer field is truncated")?;
    Ok(if little { u16::from_le_bytes(raw) } else { u16::from_be_bytes(raw) })
}

fn read_u64(bytes: &[u8], at: usize, little: bool) -> Result<u64, String> {
    let raw: [u8; 8] = bytes.get(at..at.saturating_add(8)).ok_or("Mach-O integer field is truncated")?.try_into().map_err(|_| "Mach-O integer field is truncated")?;
    Ok(if little { u64::from_le_bytes(raw) } else { u64::from_be_bytes(raw) })
}

fn c_string(bytes: &[u8], start: usize, end: usize) -> Result<String, String> {
    if start >= end || end > bytes.len() { return Err("Mach-O command string offset is outside its command".into()); }
    let raw = &bytes[start..end];
    let length = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
    String::from_utf8(raw[..length].to_vec()).map_err(|_| "Mach-O command string is not UTF-8".into())
}

fn version(value: u32) -> String { format!("{}.{}.{}", value >> 16, (value >> 8) & 0xff, value & 0xff) }
