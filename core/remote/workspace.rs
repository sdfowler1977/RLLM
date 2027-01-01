//! Remote control area: workspace, files, editor, device/network storage,
//! project snapshots, exports, imports, artifacts, APK install, and tracked jobs.

use super::*;
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

const MAX_LIST: usize = 500;
const MAX_DOWNLOADS: usize = 200;
const MAX_TEXT_BYTES: usize = 64 * 1024;

// --------------------------------------------------------------- helpers

fn source_allowed(st: &Json, provider: &str) -> bool {
    match get(get(st, "storage_access"), provider) {
        Bool(false) => false,
        Str(v) => !matches!(v.to_ascii_lowercase().as_str(), "false" | "0" | "off" | "no"),
        _ => true,
    }
}

fn bound_text(value: &str) -> (String, bool) {
    if value.len() <= MAX_TEXT_BYTES {
        return (value.to_string(), false);
    }
    let mut end = MAX_TEXT_BYTES;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    (value[..end].to_string(), true)
}

fn is_ordinary_file(meta: &std::fs::Metadata) -> bool {
    if !meta.is_file() || meta.file_type().is_symlink() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return false;
        }
    }
    true
}

fn is_native_dir(path: &str) -> bool {
    if path.is_empty()
        || path.starts_with("content://")
        || path.chars().any(char::is_control)
    {
        return false;
    }
    let p = Path::new(path);
    p.is_absolute() && p.is_dir()
}

fn safe_relative_join(base: &Path, rel: &str) -> Option<PathBuf> {
    let trimmed = rel.trim();
    if trimmed.is_empty()
        || trimmed.len() > 1024
        || trimmed.contains('\0')
        || trimmed.contains('\\')
        || trimmed.starts_with('/')
    {
        return None;
    }
    let mut out = base.to_path_buf();
    let mut pushed = false;
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(part) => {
                out.push(part);
                pushed = true;
            }
            Component::CurDir => {}
            _ => return None,
        }
    }
    if pushed { Some(out) } else { None }
}

fn push_download_in(
    out: &mut Vec<Json>,
    seen: &mut BTreeSet<PathBuf>,
    base: &Path,
    path: &Path,
    display_name: Option<&str>,
    kind: &str,
) {
    let Ok(canon_base) = std::fs::canonicalize(base) else {
        return;
    };
    let Ok(canon_path) = std::fs::canonicalize(path) else {
        return;
    };
    if !canon_path.starts_with(&canon_base) {
        return;
    }
    push_download(out, seen, &canon_path, display_name, kind);
}

fn push_download(
    out: &mut Vec<Json>,
    seen: &mut BTreeSet<PathBuf>,
    path: &Path,
    display_name: Option<&str>,
    kind: &str,
) {
    if out.len() >= MAX_DOWNLOADS {
        return;
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if !is_ordinary_file(&meta) {
        return;
    }
    let Ok(key) = std::fs::canonicalize(path) else {
        return;
    };
    if !seen.insert(key) {
        return;
    }
    let fallback = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    let name = display_name
        .filter(|n| !n.trim().is_empty())
        .map(str::to_string)
        .unwrap_or(fallback);
    out.push(obj(vec![
        ("name", s(&name)),
        ("path", s(&path.to_string_lossy())),
        ("size", Num(meta.len().to_string())),
        ("kind", s(kind)),
    ]));
}

fn classify_rllm_file(name: &str) -> &'static str {
    if name.starts_with("RLLM__Project-Snapshot-")
        || name.starts_with("RLLM__Project-Archive__")
        || name.starts_with("rllm-snapshot-")
        || name.to_ascii_lowercase().ends_with(".zip")
    {
        "archive"
    } else if name.starts_with("RLLM__Artifact-")
        || name.starts_with("RLLM__Media__")
        || name.starts_with("RLLM__File-Revision-")
        || name.starts_with("RLLM__Device-Revision__")
    {
        "artifact"
    } else {
        "export"
    }
}

fn scan_produced_dir(
    out: &mut Vec<Json>,
    seen: &mut BTreeSet<PathBuf>,
    dir: &Path,
    prefixes: &[&str],
) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<(std::time::SystemTime, PathBuf, String)> = Vec::new();
    let Ok(canon_dir) = std::fs::canonicalize(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !prefixes.iter().any(|p| name.starts_with(p)) {
            continue;
        }
        let p = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if !is_ordinary_file(&meta) {
            continue;
        }
        let modified = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
        entries.push((modified, p, name));
    }
    entries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.2.cmp(&b.2)));
    for (_, p, name) in entries {
        let kind = classify_rllm_file(&name);
        push_download_in(out, seen, &canon_dir, &p, Some(&name), kind);
        if out.len() >= MAX_DOWNLOADS {
            break;
        }
    }
}

fn push_artifact_record(
    out: &mut Vec<Json>,
    seen: &mut BTreeSet<PathBuf>,
    root: &Path,
    root_identity: &str,
    record: &Json,
) {
    if *record == Null {
        return;
    }
    let rec_root = text(record, "root");
    if !root_identity.is_empty() && !rec_root.is_empty() && rec_root != root_identity {
        return;
    }
    let rel = text(record, "path");
    if let Some(full) = safe_relative_join(root, &rel) {
        let name = text(record, "name");
        push_download_in(
            out,
            seen,
            root,
            &full,
            if name.is_empty() { None } else { Some(&name) },
            "artifact",
        );
    }
}

fn collect_downloads(st: &Json) -> Vec<Json> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let root_str = text(st, "approval_root");
    let root_id = text(st, "approval_root_identity");
    let root_dir = if !root_str.is_empty() && Path::new(&root_str).is_dir() {
        Some(PathBuf::from(&root_str))
    } else {
        None
    };
    let phone_uri = text(st, "phone_uri");
    let phone_dir = if is_native_dir(&phone_uri) {
        Some(PathBuf::from(&phone_uri))
    } else {
        None
    };

    let remote_export = text(st, "remote_export_file");
    if !remote_export.is_empty() {
        let p = Path::new(&remote_export);
        if p.is_absolute() && p.is_file() && p.parent().is_some_and(|parent| parent.file_name().is_some_and(|name| name == "remote-exports")) {
            if let Some(base) = p.parent() {
                push_download_in(&mut out, &mut seen, base, p, None, "export");
            }
        }
    }

    // 1. Staged or completed export with a real host path.
    let exp = get(st, "export_pending");
    if *exp != Null {
        let exp_path = text(exp, "path");
        if !exp_path.is_empty() && Path::new(&exp_path).is_absolute() {
            let name = text(exp, "name");
            let p = Path::new(&exp_path);
            let allowed_base = root_dir.as_deref().filter(|b| {
                std::fs::canonicalize(b).ok().zip(std::fs::canonicalize(p).ok()).is_some_and(|(cb, cp)| cp.starts_with(&cb))
            }).or_else(|| phone_dir.as_deref().filter(|b| {
                std::fs::canonicalize(b).ok().zip(std::fs::canonicalize(p).ok()).is_some_and(|(cb, cp)| cp.starts_with(&cb))
            }));
            if let Some(base) = allowed_base {
                push_download_in(
                    &mut out,
                    &mut seen,
                    base,
                    p,
                    if name.is_empty() { None } else { Some(&name) },
                    "export",
                );
            }
        }
    }

    // 2. Pending / active project transfers and preparations.
    let pt = get(st, "project_transfer");
    if *pt != Null {
        if boolean(pt, "phone") {
            let tree = text(pt, "tree");
            let target = text(pt, "target");
            if is_native_dir(&tree) {
                if let Some(full) = safe_relative_join(Path::new(&tree), &target) {
                    let kind = if text(pt, "source").is_empty() {
                        "archive"
                    } else {
                        "artifact"
                    };
                    push_download_in(&mut out, &mut seen, Path::new(&tree), &full, Some(&target), kind);
                }
            }
        }
        if let Some(root) = &root_dir {
            let src = text(pt, "source");
            if let Some(full) = safe_relative_join(root, &src) {
                push_download_in(&mut out, &mut seen, root, &full, None, "artifact");
            }
        }
    }
    let pp = get(st, "project_prepare");
    if *pp != Null {
        if let Some(root) = &root_dir {
            let src = text(pp, "source");
            if let Some(full) = safe_relative_join(root, &src) {
                let kind = if src.to_ascii_lowercase().ends_with(".zip") {
                    "archive"
                } else {
                    "artifact"
                };
                push_download_in(&mut out, &mut seen, root, &full, None, kind);
            }
        }
    }

    // 3. Device conversation snapshot.
    let ps = get(st, "phone_snapshot");
    if *ps != Null {
        let tree = text(ps, "tree");
        let rel = text(ps, "path");
        if is_native_dir(&tree) {
            if let Some(full) = safe_relative_join(Path::new(&tree), &rel) {
                push_download_in(&mut out, &mut seen, Path::new(&tree), &full, None, "export");
            }
        }
    }

    // 4. Service / media artifacts (active, chats, and tracked jobs).
    if let Some(root) = &root_dir {
        push_artifact_record(&mut out, &mut seen, root, &root_id, get(st, "service_artifact"));
        for chat_rec in array(st, "chats").iter().rev() {
            for art in array(chat_rec, "service_artifacts").iter().rev() {
                push_artifact_record(&mut out, &mut seen, root, &root_id, art);
            }
        }
        for job in array(st, "service_jobs").iter().rev() {
            if !root_id.is_empty() && text(job, "root") != root_id {
                continue;
            }
            push_artifact_record(&mut out, &mut seen, root, &root_id, get(job, "artifact"));
        }
    }

    // 5. Currently open reader / editor / inspection / revision files (only when actually opened, never while pending/rejected approval).
    let dialog = text(st, "dialog");
    let edit = get(st, "edit");
    let edit_path = text(edit, "path");
    if !edit_path.is_empty() {
        if matches!(
            dialog.as_str(),
            "phone_reader" | "phone_editor" | "phone_update_editor"
        ) {
            if let Some(pdir) = &phone_dir {
                if let Some(full) = safe_relative_join(pdir, &edit_path) {
                    push_download_in(&mut out, &mut seen, pdir, &full, None, "file");
                }
            }
        } else if matches!(
            dialog.as_str(),
            "reader" | "editor" | "investigation" | "revision"
        ) {
            if let Some(root) = &root_dir {
                if let Some(full) = safe_relative_join(root, &edit_path) {
                    push_download_in(&mut out, &mut seen, root, &full, None, "file");
                }
            }
        }
    }
    if dialog == "investigation" {
        if let Some(root) = &root_dir {
            let other = text(edit, "other");
            if let Some(full) = safe_relative_join(root, &other) {
                push_download_in(&mut out, &mut seen, root, &full, None, "file");
            }
        }
    }
    let rev = get(st, "phone_revision");
    if *rev != Null {
        if let Some(pdir) = &phone_dir {
            for key in ["path", "backup"] {
                let rel = text(rev, key);
                if let Some(full) = safe_relative_join(pdir, &rel) {
                    let kind = if key == "backup" { "artifact" } else { "file" };
                    push_download_in(&mut out, &mut seen, pdir, &full, None, kind);
                }
            }
        }
    }

    // 6. Produced RLLM archives, exports, and artifacts on disk.
    if let Some(pdir) = &phone_dir {
        scan_produced_dir(&mut out, &mut seen, pdir, &["RLLM__"]);
    }
    if let Some(root) = &root_dir {
        scan_produced_dir(&mut out, &mut seen, root, &["RLLM__", "rllm-snapshot-"]);
        let revisions = root.join("revisions");
        if revisions.is_dir() {
            let inside = std::fs::canonicalize(root).ok().zip(std::fs::canonicalize(&revisions).ok()).is_some_and(|(base, dir)| dir.starts_with(&base));
            if inside {
                scan_produced_dir(&mut out, &mut seen, &revisions, &["RLLM__"]);
            }
        }
    }

    out
}

fn workspace_name_for(st: &Json) -> String {
    let id = text(st, "workspace_selected");
    if id.is_empty() {
        return "Original workspace".into();
    }
    array(st, "workspaces")
        .into_iter()
        .find(|w| text(w, "id") == id)
        .map(|w| text(&w, "name"))
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "Workspace".into())
}

fn jobs_for_workspace(st: &Json) -> Vec<Json> {
    let root_id = get(st, "approval_root_identity");
    array(st, "service_jobs")
        .into_iter()
        .filter(|j| get(j, "root") == root_id)
        .collect()
}

// --------------------------------------------------------------- choice options

fn workspace_options(st: &Json) -> Vec<(String, String)> {
    let mut opts = vec![("default".to_string(), "Original workspace".to_string())];
    for w in array(st, "workspaces").iter().take(32) {
        let id = text(w, "id");
        let name = text(w, "name");
        if !id.is_empty() {
            opts.push((id.clone(), if name.is_empty() { id } else { name }));
        }
    }
    opts
}

fn source_provider_options(_st: &Json) -> Vec<(String, String)> {
    let mut opts = vec![
        ("phone".to_string(), "Device storage".to_string()),
        ("network".to_string(), "Network storage".to_string()),
    ];
    if cfg!(target_os = "android") {
        opts.push(("cloud".to_string(), "Document providers".to_string()));
    }
    opts
}

fn inspect_mode_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("".to_string(), "Header and structure samples".to_string()),
        (
            "complete_digest".to_string(),
            "Complete selected-file digest".to_string(),
        ),
    ]
}

fn remote_index_options(st: &Json) -> Vec<(String, String)> {
    array(st, "remote")
        .iter()
        .enumerate()
        .take(MAX_LIST)
        .map(|(i, item)| {
            let name = text(item, "name");
            let suffix = if boolean(item, "folder") { "/" } else { "" };
            let label = if name.is_empty() {
                format!("#{}", i + 1)
            } else {
                format!("{name}{suffix}")
            };
            (i.to_string(), label)
        })
        .collect()
}

fn job_id_options(st: &Json) -> Vec<(String, String)> {
    jobs_for_workspace(st)
        .into_iter()
        .rev()
        .take(MAX_LIST)
        .map(|j| {
            let id = text(&j, "id");
            let state = text(&j, "state");
            let archived = if boolean(&j, "archived") {
                " · archived"
            } else {
                ""
            };
            (id.clone(), format!("{id} · {state}{archived}"))
        })
        .collect()
}

// --------------------------------------------------------------- params

static P_CREATE: &[Param] = &[Param {
    key: "name",
    label: "Workspace name",
    kind: Kind::Text,
    required: true,
}];

static P_SELECT: &[Param] = &[Param {
    key: "id",
    label: "Workspace",
    kind: Kind::Choice(workspace_options),
    required: true,
}];

static P_ACCESS: &[Param] = &[
    Param {
        key: "phone",
        label: "Device storage access",
        kind: Kind::Check,
        required: false,
    },
    Param {
        key: "network",
        label: "Network storage access",
        kind: Kind::Check,
        required: false,
    },
    Param {
        key: "cloud",
        label: "Document provider access",
        kind: Kind::Check,
        required: false,
    },
    Param {
        key: "mcp",
        label: "MCP server access",
        kind: Kind::Check,
        required: false,
    },
];

static P_SOURCE_ACCESS: &[Param] = &[
    Param {
        key: "provider",
        label: "Storage source",
        kind: Kind::Choice(source_provider_options),
        required: true,
    },
    Param {
        key: "access",
        label: "Allow access",
        kind: Kind::Check,
        required: true,
    },
];

static P_DEFAULTS: &[Param] = &[
    Param {
        key: "phone_default",
        label: "Use selected device folder",
        kind: Kind::Check,
        required: false,
    },
    Param {
        key: "autosave",
        label: "Save completed replies",
        kind: Kind::Check,
        required: false,
    },
];

static P_PATH: &[Param] = &[Param {
    key: "path",
    label: "File path",
    kind: Kind::Path,
    required: true,
}];

static P_PATH_CONTENT: &[Param] = &[
    Param {
        key: "path",
        label: "File path",
        kind: Kind::Path,
        required: true,
    },
    Param {
        key: "content",
        label: "File contents",
        kind: Kind::Multiline,
        required: false,
    },
];

static P_SEARCH: &[Param] = &[
    Param {
        key: "query",
        label: "Search text",
        kind: Kind::Text,
        required: true,
    },
    Param {
        key: "path",
        label: "Directory or file path",
        kind: Kind::Path,
        required: false,
    },
];

static P_INSPECT: &[Param] = &[
    Param {
        key: "path",
        label: "Project-relative path",
        kind: Kind::Path,
        required: true,
    },
    Param {
        key: "mode",
        label: "File observation",
        kind: Kind::Choice(inspect_mode_options),
        required: false,
    },
];

static P_COMPARE: &[Param] = &[
    Param {
        key: "path",
        label: "Project-relative path",
        kind: Kind::Path,
        required: true,
    },
    Param {
        key: "other",
        label: "Comparison path",
        kind: Kind::Path,
        required: true,
    },
    Param {
        key: "mode",
        label: "File observation",
        kind: Kind::Choice(inspect_mode_options),
        required: false,
    },
];

static P_ATTACH_FILE: &[Param] = &[
    Param {
        key: "file",
        label: "Upload file",
        kind: Kind::File,
        required: false,
    },
    Param {
        key: "path",
        label: "Host file path",
        kind: Kind::Path,
        required: false,
    },
];

static P_DRIVE_SAVE: &[Param] = &[
    Param {
        key: "url",
        label: "WebDAV URL or network share",
        kind: Kind::Text,
        required: false,
    },
    Param {
        key: "tls_name",
        label: "Certificate DNS hostname",
        kind: Kind::Text,
        required: false,
    },
    Param {
        key: "user",
        label: "Username",
        kind: Kind::Text,
        required: false,
    },
    Param {
        key: "password",
        label: "Password",
        kind: Kind::Secret,
        required: false,
    },
    Param {
        key: "clear_password",
        label: "Clear saved password",
        kind: Kind::Check,
        required: false,
    },
    Param {
        key: "key",
        label: "Access key/token",
        kind: Kind::Secret,
        required: false,
    },
    Param {
        key: "clear_key",
        label: "Clear saved access key",
        kind: Kind::Check,
        required: false,
    },
    Param {
        key: "auth_header",
        label: "Key/token header name",
        kind: Kind::Text,
        required: false,
    },
    Param {
        key: "auth_prefix",
        label: "Header value prefix",
        kind: Kind::Text,
        required: false,
    },
    Param {
        key: "plain",
        label: "Allow HTTP on LAN or VPN",
        kind: Kind::Check,
        required: false,
    },
    Param {
        key: "access",
        label: "Allow network storage access",
        kind: Kind::Check,
        required: false,
    },
];

static P_REMOTE_OPEN: &[Param] = &[Param {
    key: "index",
    label: "Network entry",
    kind: Kind::Choice(remote_index_options),
    required: true,
}];

static P_DRIVE_COPY: &[Param] = &[
    Param {
        key: "path",
        label: "Network source path",
        kind: Kind::Path,
        required: true,
    },
    Param {
        key: "destination",
        label: "Project destination path",
        kind: Kind::Path,
        required: true,
    },
];

static P_IMPORT_PROJECT: &[Param] = &[
    Param {
        key: "archive",
        label: "Project ZIP archive",
        kind: Kind::File,
        required: false,
    },
    Param {
        key: "archive_path",
        label: "Host archive path",
        kind: Kind::Path,
        required: false,
    },
];

static P_APK_INSTALL: &[Param] = &[Param {
    key: "apk_path",
    label: "Workspace APK path",
    kind: Kind::Path,
    required: true,
}];

static P_JOB_ID: &[Param] = &[Param {
    key: "id",
    label: "Generation job",
    kind: Kind::Choice(job_id_options),
    required: true,
}];

// --------------------------------------------------------------- plans

fn plan_create(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("workspace_new"),
        step("workspace_create", obj(vec![("name", s(&param_text(p, "name")))])),
    ])
}

fn plan_select(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare(&format!("workspace_select:{}", param_text(p, "id")))])
}

fn plan_save_access(st: &Json, p: &Json) -> Result<Vec<Step>> {
    let flag = |key: &str| {
        if get(p, key) != &Null {
            boolean(p, key)
        } else {
            source_allowed(st, key)
        }
    };
    Ok(vec![
        bare("workspace_permissions"),
        step(
            "workspace_access_save",
            obj(vec![
                ("phone", Bool(flag("phone"))),
                ("network", Bool(flag("network"))),
                ("cloud", Bool(flag("cloud"))),
                ("mcp", Bool(flag("mcp"))),
            ]),
        ),
    ])
}

fn plan_set_source_access(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    let provider = param_text(p, "provider");
    let opener = match provider.as_str() {
        "phone" => "phone_access",
        "cloud" => "cloud_setup",
        "network" => "network_locations",
        _ => return Err("Choose a storage source".into()),
    };
    Ok(vec![
        bare(opener),
        step(
            &format!("workspace_source_access:{provider}"),
            obj(vec![("access", Bool(boolean(p, "access")))]),
        ),
    ])
}

fn plan_save_defaults(st: &Json, p: &Json) -> Result<Vec<Step>> {
    let drive = get(st, "drive");
    let phone_default = if get(p, "phone_default") != &Null {
        boolean(p, "phone_default")
    } else {
        boolean(drive, "phone_default")
    };
    let autosave = if get(p, "autosave") != &Null {
        boolean(p, "autosave")
    } else {
        boolean(drive, "autosave")
    };
    Ok(vec![
        bare("workspace_defaults"),
        step(
            "workspace_defaults_save",
            obj(vec![
                ("phone_default", Bool(phone_default)),
                ("autosave", Bool(autosave)),
            ]),
        ),
    ])
}

fn plan_storage_oauth(_st: &Json, _p: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("storage_oauth_settings")])
}

const STORAGE_OAUTH_SAVE_PARAMS: &[Param] = &[
    Param { key: "authorization_endpoint", label: "Browser authorization endpoint", kind: Kind::Text, required: false },
    Param { key: "device_endpoint", label: "Device authorization endpoint", kind: Kind::Text, required: false },
    Param { key: "token_endpoint", label: "Token endpoint", kind: Kind::Text, required: true },
    Param { key: "client_id", label: "Public client identifier", kind: Kind::Text, required: true },
    Param { key: "scope", label: "Requested scopes", kind: Kind::Text, required: false },
    Param { key: "issuer", label: "Expected authorization issuer", kind: Kind::Text, required: false },
    Param { key: "plain", label: "Allow HTTP on a trusted private server", kind: Kind::Check, required: false },
];

fn plan_storage_oauth_save(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let mut o = obj(vec![]);
    for key in ["authorization_endpoint", "device_endpoint", "token_endpoint", "client_id", "scope", "issuer"] {
        let v = get(params, key);
        if *v != Null {
            put(&mut o, key, v.clone());
        }
    }
    if let Bool(b) = get(params, "plain") {
        put(&mut o, "plain", Bool(*b));
    }
    Ok(vec![bare("storage_oauth_settings"), step("oauth_save", o)])
}

fn plan_storage_oauth_sign_in(_st: &Json, _p: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("storage_oauth_settings"), bare("oauth_sign_in")])
}

fn plan_storage_oauth_device_start(_st: &Json, _p: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("storage_oauth_settings"), bare("oauth_device_start")])
}

fn plan_storage_oauth_refresh(_st: &Json, _p: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("storage_oauth_settings"), bare("oauth_refresh")])
}

fn plan_list_files(_st: &Json, _p: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("files")])
}

fn plan_read_file(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("reader"),
        step("manual_tool", obj(vec![("path", s(&param_text(p, "path")))])),
    ])
}

fn plan_editor_read(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("editor"),
        step("editor_read", obj(vec![("path", s(&param_text(p, "path")))])),
    ])
}

fn plan_editor_save(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("editor"),
        step(
            "editor_save",
            obj(vec![
                ("path", s(&param_text(p, "path"))),
                ("content", s(&param_text(p, "content"))),
            ]),
        ),
    ])
}

fn plan_search_files(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("search"),
        step(
            "manual_tool",
            obj(vec![
                ("path", s(&param_text(p, "path"))),
                ("query", s(&param_text(p, "query"))),
            ]),
        ),
    ])
}

fn plan_inspect_file(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    let mut inputs = obj(vec![("path", s(&param_text(p, "path")))]);
    let mode = param_text(p, "mode");
    if !mode.is_empty() {
        put(&mut inputs, "content", s(&mode));
    }
    Ok(vec![bare("investigation"), step("inspect_file", inputs)])
}

fn plan_compare_files(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    let mut inputs = obj(vec![
        ("path", s(&param_text(p, "path"))),
        ("other", s(&param_text(p, "other"))),
    ]);
    let mode = param_text(p, "mode");
    if !mode.is_empty() {
        put(&mut inputs, "content", s(&mode));
    }
    Ok(vec![bare("investigation"), step("compare_files", inputs)])
}

fn plan_choose_device_folder(_st: &Json, _p: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("phone_folder")])
}

fn plan_list_device_files(_st: &Json, _p: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("phone_files")])
}

fn plan_attach_device_file(st: &Json, p: &Json) -> Result<Vec<Step>> {
    let uploaded = param_text(p, "file");
    if !uploaded.is_empty() {
        return Ok(vec![step("phone_file", obj(vec![("path", s(&uploaded))]))]);
    }
    let host_path = param_text(p, "path");
    if host_path.is_empty() {
        return Ok(vec![bare("phone_file")]);
    }
    let mut allowed_bases: Vec<PathBuf> = Vec::new();
    let approval_root = text(st, "approval_root");
    if !approval_root.is_empty() {
        if let Ok(c) = std::fs::canonicalize(&approval_root) {
            allowed_bases.push(c);
        }
    }
    let phone_root = text(st, "phone_uri");
    if !phone_root.is_empty() {
        if let Ok(c) = std::fs::canonicalize(&phone_root) {
            allowed_bases.push(c);
        }
    }
    let candidate = Path::new(&host_path);
    let resolved = if candidate.is_absolute() {
        std::fs::canonicalize(candidate).map_err(|_| "Host file is not accessible".to_string())?
    } else if let Some(base) = allowed_bases.first() {
        std::fs::canonicalize(base.join(candidate)).map_err(|_| "Host file is not accessible".to_string())?
    } else {
        return Err("No active workspace root for relative file path".into());
    };
    if !allowed_bases.iter().any(|b| resolved.starts_with(b)) {
        return Err("Remote attach path must be inside the active workspace or device folder".into());
    }
    Ok(vec![step("phone_file", obj(vec![("path", s(&resolved.to_string_lossy()))]))])
}

fn plan_read_device_file(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("phone_reader"),
        step("manual_tool", obj(vec![("path", s(&param_text(p, "path")))])),
    ])
}

fn plan_create_device_file(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("phone_editor"),
        step(
            "phone_create_review",
            obj(vec![
                ("path", s(&param_text(p, "path"))),
                ("content", s(&param_text(p, "content"))),
            ]),
        ),
    ])
}

fn plan_load_device_file(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("phone_update_editor"),
        step(
            "phone_update_load",
            obj(vec![("path", s(&param_text(p, "path")))]),
        ),
    ])
}

fn plan_update_device_file(st: &Json, p: &Json) -> Result<Vec<Step>> {
    let path = param_text(p, "path");
    let inputs = obj(vec![
        ("path", s(&path)),
        ("content", s(&param_text(p, "content"))),
    ]);
    // Preserve `edit.expected` when the same device file was already loaded via `phone_update_load`.
    if text(st, "dialog") == "phone_update_editor" && text(get(st, "edit"), "path") == path {
        Ok(vec![step("phone_update_review", inputs)])
    } else {
        Ok(vec![
            bare("phone_update_editor"),
            step("phone_update_review", inputs),
        ])
    }
}

fn plan_save_drive(st: &Json, p: &Json) -> Result<Vec<Step>> {
    let existing = get(st, "drive");
    let mut inputs = obj(vec![]);
    let url = if get(p, "url") != &Null {
        param_text(p, "url")
    } else {
        text(existing, "url")
    };
    put(&mut inputs, "url", s(&url));

    let plain = if get(p, "plain") != &Null {
        boolean(p, "plain")
    } else {
        boolean(existing, "plain")
    };
    put(&mut inputs, "plain", Bool(plain));

    let tls_name = if get(p, "tls_name") != &Null {
        param_text(p, "tls_name")
    } else {
        text(existing, "tls_name")
    };
    put(&mut inputs, "tls_name", s(&tls_name));

    for key in ["user", "auth_header", "auth_prefix"] {
        if get(p, key) != &Null {
            put(&mut inputs, key, s(&param_text(p, key)));
        }
    }
    let url_changed = url.trim() != text(existing, "url").trim();
    if boolean(p, "clear_password") {
        put(&mut inputs, "password", s(""));
    } else {
        let pw = param_text(p, "password");
        if !pw.is_empty() {
            put(&mut inputs, "password", s(&pw));
        } else if url_changed {
            put(&mut inputs, "password", s(""));
        }
    }
    if boolean(p, "clear_key") {
        put(&mut inputs, "key", s(""));
    } else {
        let key = param_text(p, "key");
        if !key.is_empty() {
            put(&mut inputs, "key", s(&key));
        } else if url_changed {
            put(&mut inputs, "key", s(""));
        }
    }
    if get(p, "access") != &Null {
        put(&mut inputs, "access", Bool(boolean(p, "access")));
    }

    Ok(vec![bare("drive_edit"), step("drive_save", inputs)])
}

fn plan_list_drive(_st: &Json, _p: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("drive_list")])
}

fn plan_open_remote(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare(&format!("remote:{}", param_text(p, "index")))])
}

fn plan_read_drive_file(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("drive_reader"),
        step("manual_tool", obj(vec![("path", s(&param_text(p, "path")))])),
    ])
}

fn plan_create_drive_file(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("drive_editor"),
        step(
            "drive_create_review",
            obj(vec![
                ("path", s(&param_text(p, "path"))),
                ("content", s(&param_text(p, "content"))),
            ]),
        ),
    ])
}

fn plan_load_drive_file(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("drive_update_editor"),
        step(
            "drive_update_load",
            obj(vec![("path", s(&param_text(p, "path")))]),
        ),
    ])
}

fn plan_update_drive_file(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("drive_update_editor"),
        step(
            "drive_update_review",
            obj(vec![
                ("path", s(&param_text(p, "path"))),
                ("content", s(&param_text(p, "content"))),
            ]),
        ),
    ])
}

fn plan_create_drive_folder(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("drive_folder"),
        step(
            "drive_folder_review",
            obj(vec![("path", s(&param_text(p, "path")))]),
        ),
    ])
}

fn plan_copy_drive_file(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("drive_copy"),
        step(
            "drive_copy_fetch",
            obj(vec![
                ("path", s(&param_text(p, "path"))),
                ("destination", s(&param_text(p, "destination"))),
            ]),
        ),
    ])
}

fn plan_save_conversation(_st: &Json, _p: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("save_drive")])
}

fn plan_export_project(_st: &Json, _p: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("project_export")])
}

fn plan_import_project(st: &Json, p: &Json) -> Result<Vec<Step>> {
    let uploaded = param_text(p, "archive");
    let host_path = param_text(p, "archive_path");
    if !uploaded.is_empty() {
        return Ok(vec![step(
            "project_import",
            obj(vec![("archive_path", s(&uploaded))]),
        )]);
    }
    if host_path.is_empty() {
        return Ok(vec![bare("project_import")]);
    }
    let mut allowed_bases: Vec<PathBuf> = Vec::new();
    for base in [text(st, "approval_root"), text(st, "phone_uri")] {
        if !base.is_empty() {
            if let Ok(c) = std::fs::canonicalize(&base) {
                allowed_bases.push(c);
            }
        }
    }
    let candidate = Path::new(&host_path);
    let resolved = if candidate.is_absolute() {
        std::fs::canonicalize(candidate).map_err(|_| "Host archive is not accessible".to_string())?
    } else if let Some(base) = allowed_bases.first() {
        std::fs::canonicalize(base.join(candidate)).map_err(|_| "Host archive is not accessible".to_string())?
    } else {
        return Err("No active workspace root for relative archive path".into());
    };
    if !allowed_bases.iter().any(|b| resolved.starts_with(b)) {
        return Err("Remote import path must be inside the active workspace or device folder".into());
    }
    Ok(vec![step(
        "project_import",
        obj(vec![("archive_path", s(&resolved.to_string_lossy()))]),
    )])
}

fn plan_accept_archive(_st: &Json, _p: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("archive_accept")])
}

fn plan_reject_archive(_st: &Json, _p: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("archive_reject")])
}

fn plan_save_project(_st: &Json, _p: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("project_save")])
}

fn plan_save_project_drive(_st: &Json, _p: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("project_save_drive")])
}

fn plan_save_artifact(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("artifact"),
        step("artifact_save", obj(vec![("path", s(&param_text(p, "path")))])),
    ])
}

fn plan_verify_project_transfer(_st: &Json, _p: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("project_transfer_verify")])
}

fn plan_retry_project_transfer(_st: &Json, _p: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("project_transfer_retry")])
}

fn plan_discard_project_transfer(_st: &Json, _p: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("project_transfer_discard_review"),
        bare("project_transfer_discard"),
    ])
}

fn plan_resume_export(_st: &Json, _p: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("export_resume")])
}

fn plan_cancel_export(_st: &Json, _p: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("export_cancel")])
}

fn plan_discard_export(_st: &Json, _p: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("export_discard_review"),
        bare("export_discard"),
    ])
}

fn plan_install_apk(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("apk_install_open"),
        step(
            "apk_install_workspace",
            obj(vec![("apk_path", s(&param_text(p, "apk_path")))]),
        ),
    ])
}

fn plan_pick_apk(_st: &Json, _p: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("apk_install_open"), bare("apk_install_pick")])
}

fn plan_job_status(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare(&format!("job_view:{}", param_text(p, "id"))),
        bare("job_status"),
    ])
}

fn plan_job_result(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare(&format!("job_view:{}", param_text(p, "id"))),
        bare("job_result"),
    ])
}

fn plan_job_cancel(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare(&format!("job_view:{}", param_text(p, "id"))),
        bare("job_cancel"),
    ])
}

fn plan_job_archive(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare(&format!("job_view:{}", param_text(p, "id"))),
        bare("job_archive"),
    ])
}

fn plan_job_restore(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare(&format!("job_view:{}", param_text(p, "id"))),
        bare("job_restore"),
    ])
}

fn plan_job_forget(_st: &Json, p: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare(&format!("job_view:{}", param_text(p, "id"))),
        bare("job_forget"),
        bare("job_forget_confirm"),
    ])
}

// --------------------------------------------------------------- commands

static COMMANDS: &[Command] = &[
    Command {
        id: "workspace.create",
        title: "Create workspace",
        scope: Scope::Configure,
        params: P_CREATE,
        plan: plan_create,
        covers: &["workspace_new", "workspace_create"],
    },
    Command {
        id: "workspace.select",
        title: "Switch workspace",
        scope: Scope::Configure,
        params: P_SELECT,
        plan: plan_select,
        covers: &["workspace_select:*"],
    },
    Command {
        id: "workspace.save_access",
        title: "Save source access permissions",
        scope: Scope::Configure,
        params: P_ACCESS,
        plan: plan_save_access,
        covers: &["workspace_permissions", "workspace_access_save"],
    },
    Command {
        id: "workspace.set_source_access",
        title: "Set storage source access",
        scope: Scope::Configure,
        params: P_SOURCE_ACCESS,
        plan: plan_set_source_access,
        covers: &["workspace_source_access:*"],
    },
    Command {
        id: "workspace.save_defaults",
        title: "Save default storage",
        scope: Scope::Configure,
        params: P_DEFAULTS,
        plan: plan_save_defaults,
        covers: &["workspace_defaults", "workspace_defaults_save"],
    },
    Command {
        id: "workspace.storage_oauth",
        title: "Select storage authorization",
        scope: Scope::Configure,
        params: &[],
        plan: plan_storage_oauth,
        covers: &["storage_oauth_settings"],
    },
    Command {
        id: "workspace.storage_oauth_save",
        title: "Save storage authorization",
        scope: Scope::Configure,
        params: STORAGE_OAUTH_SAVE_PARAMS,
        plan: plan_storage_oauth_save,
        covers: &["storage_oauth_settings", "oauth_save"],
    },
    Command {
        id: "workspace.storage_oauth_sign_in",
        title: "Sign in to storage with browser",
        scope: Scope::Configure,
        params: &[],
        plan: plan_storage_oauth_sign_in,
        covers: &["storage_oauth_settings", "oauth_sign_in"],
    },
    Command {
        id: "workspace.storage_oauth_device_start",
        title: "Sign in to storage with device code",
        scope: Scope::Configure,
        params: &[],
        plan: plan_storage_oauth_device_start,
        covers: &["storage_oauth_settings", "oauth_device_start"],
    },
    Command {
        id: "workspace.storage_oauth_refresh",
        title: "Refresh storage authorization",
        scope: Scope::Configure,
        params: &[],
        plan: plan_storage_oauth_refresh,
        covers: &["storage_oauth_settings", "oauth_refresh"],
    },
    Command {
        id: "workspace.list_files",
        title: "List project files",
        scope: Scope::Read,
        params: &[],
        plan: plan_list_files,
        covers: &["files"],
    },
    Command {
        id: "workspace.read_file",
        title: "Read project file",
        scope: Scope::Read,
        params: P_PATH,
        plan: plan_read_file,
        covers: &["reader"],
    },
    Command {
        id: "workspace.editor_read",
        title: "Load file into editor",
        scope: Scope::Read,
        params: P_PATH,
        plan: plan_editor_read,
        covers: &["editor", "editor_read"],
    },
    Command {
        id: "workspace.editor_save",
        title: "Save project file",
        scope: Scope::Operate,
        params: P_PATH_CONTENT,
        plan: plan_editor_save,
        covers: &["editor", "editor_save"],
    },
    Command {
        id: "workspace.search_files",
        title: "Search project files",
        scope: Scope::Read,
        params: P_SEARCH,
        plan: plan_search_files,
        covers: &["search"],
    },
    Command {
        id: "workspace.inspect_file",
        title: "Inspect file or folder",
        scope: Scope::Read,
        params: P_INSPECT,
        plan: plan_inspect_file,
        covers: &["inspect_file"],
    },
    Command {
        id: "workspace.compare_files",
        title: "Compare files or folders",
        scope: Scope::Read,
        params: P_COMPARE,
        plan: plan_compare_files,
        covers: &["compare_files"],
    },
    Command {
        id: "workspace.choose_device_folder",
        title: "Choose device folder",
        scope: Scope::Configure,
        params: &[],
        plan: plan_choose_device_folder,
        covers: &["phone_folder"],
    },
    Command {
        id: "workspace.list_device_files",
        title: "List device files",
        scope: Scope::Read,
        params: &[],
        plan: plan_list_device_files,
        covers: &["phone_files"],
    },
    Command {
        id: "workspace.attach_device_file",
        title: "Attach file to chat",
        scope: Scope::Operate,
        params: P_ATTACH_FILE,
        plan: plan_attach_device_file,
        covers: &["phone_file"],
    },
    Command {
        id: "workspace.read_device_file",
        title: "Read device file",
        scope: Scope::Read,
        params: P_PATH,
        plan: plan_read_device_file,
        covers: &["phone_reader"],
    },
    Command {
        id: "workspace.create_device_file",
        title: "Create device file",
        scope: Scope::Operate,
        params: P_PATH_CONTENT,
        plan: plan_create_device_file,
        covers: &["phone_editor", "phone_create_review"],
    },
    Command {
        id: "workspace.load_device_file",
        title: "Load device file for revision",
        scope: Scope::Read,
        params: P_PATH,
        plan: plan_load_device_file,
        covers: &["phone_update_editor", "phone_update_load"],
    },
    Command {
        id: "workspace.update_device_file",
        title: "Update device file",
        scope: Scope::Operate,
        params: P_PATH_CONTENT,
        plan: plan_update_device_file,
        covers: &["phone_update_editor", "phone_update_review"],
    },
    Command {
        id: "workspace.save_drive",
        title: "Save network drive connection",
        scope: Scope::Configure,
        params: P_DRIVE_SAVE,
        plan: plan_save_drive,
        covers: &["drive_edit", "drive_save"],
    },
    Command {
        id: "workspace.list_drive",
        title: "Browse network drive",
        scope: Scope::Read,
        params: &[],
        plan: plan_list_drive,
        covers: &["drive_list"],
    },
    Command {
        id: "workspace.open_remote",
        title: "Open network drive entry",
        scope: Scope::Read,
        params: P_REMOTE_OPEN,
        plan: plan_open_remote,
        covers: &["remote:*"],
    },
    Command {
        id: "workspace.read_drive_file",
        title: "Read network file",
        scope: Scope::Read,
        params: P_PATH,
        plan: plan_read_drive_file,
        covers: &["drive_reader"],
    },
    Command {
        id: "workspace.create_drive_file",
        title: "Create network file",
        scope: Scope::Operate,
        params: P_PATH_CONTENT,
        plan: plan_create_drive_file,
        covers: &["drive_editor", "drive_create_review"],
    },
    Command {
        id: "workspace.load_drive_file",
        title: "Load network file for revision",
        scope: Scope::Read,
        params: P_PATH,
        plan: plan_load_drive_file,
        covers: &["drive_update_editor", "drive_update_load"],
    },
    Command {
        id: "workspace.update_drive_file",
        title: "Update network file",
        scope: Scope::Operate,
        params: P_PATH_CONTENT,
        plan: plan_update_drive_file,
        covers: &["drive_update_editor", "drive_update_review"],
    },
    Command {
        id: "workspace.create_drive_folder",
        title: "Create network folder",
        scope: Scope::Operate,
        params: P_PATH,
        plan: plan_create_drive_folder,
        covers: &["drive_folder", "drive_folder_review"],
    },
    Command {
        id: "workspace.copy_drive_file",
        title: "Copy network file to project",
        scope: Scope::Operate,
        params: P_DRIVE_COPY,
        plan: plan_copy_drive_file,
        covers: &["drive_copy", "drive_copy_fetch"],
    },
    Command {
        id: "workspace.save_conversation",
        title: "Save conversation to default storage",
        scope: Scope::Operate,
        params: &[],
        plan: plan_save_conversation,
        covers: &["save_drive"],
    },
    Command {
        id: "workspace.export_project",
        title: "Export project ZIP",
        scope: Scope::Operate,
        params: &[],
        plan: plan_export_project,
        covers: &["project_export"],
    },
    Command {
        id: "workspace.import_project",
        title: "Import project ZIP",
        scope: Scope::Operate,
        params: P_IMPORT_PROJECT,
        plan: plan_import_project,
        covers: &["project_import"],
    },
    Command {
        id: "workspace.accept_archive",
        title: "Accept project import",
        scope: Scope::Operate,
        params: &[],
        plan: plan_accept_archive,
        covers: &["archive_accept"],
    },
    Command {
        id: "workspace.reject_archive",
        title: "Cancel project import",
        scope: Scope::Operate,
        params: &[],
        plan: plan_reject_archive,
        covers: &["archive_reject"],
    },
    Command {
        id: "workspace.save_project",
        title: "Save project to default storage",
        scope: Scope::Operate,
        params: &[],
        plan: plan_save_project,
        covers: &["project_save"],
    },
    Command {
        id: "workspace.save_project_drive",
        title: "Save project to network storage",
        scope: Scope::Operate,
        params: &[],
        plan: plan_save_project_drive,
        covers: &["project_save_drive"],
    },
    Command {
        id: "workspace.save_artifact",
        title: "Save project file snapshot",
        scope: Scope::Operate,
        params: P_PATH,
        plan: plan_save_artifact,
        covers: &["artifact", "artifact_save"],
    },
    Command {
        id: "workspace.verify_project_transfer",
        title: "Verify pending project snapshot",
        scope: Scope::Operate,
        params: &[],
        plan: plan_verify_project_transfer,
        covers: &["project_transfer_verify"],
    },
    Command {
        id: "workspace.retry_project_transfer",
        title: "Retry pending project snapshot",
        scope: Scope::Operate,
        params: &[],
        plan: plan_retry_project_transfer,
        covers: &["project_transfer_retry"],
    },
    Command {
        id: "workspace.discard_project_transfer",
        title: "Discard pending project snapshot",
        scope: Scope::Operate,
        params: &[],
        plan: plan_discard_project_transfer,
        covers: &["project_transfer_discard_review", "project_transfer_discard"],
    },
    Command {
        id: "workspace.resume_export",
        title: "Resume saved export",
        scope: Scope::Operate,
        params: &[],
        plan: plan_resume_export,
        covers: &["export_resume"],
    },
    Command {
        id: "workspace.cancel_export",
        title: "Cancel active export",
        scope: Scope::Operate,
        params: &[],
        plan: plan_cancel_export,
        covers: &["export_cancel"],
    },
    Command {
        id: "workspace.discard_export",
        title: "Discard saved export",
        scope: Scope::Operate,
        params: &[],
        plan: plan_discard_export,
        covers: &["export_discard_review", "export_discard"],
    },
    Command {
        id: "workspace.install_apk",
        title: "Install workspace APK",
        scope: Scope::Admin,
        params: P_APK_INSTALL,
        plan: plan_install_apk,
        covers: &["apk_install_open", "apk_install_workspace"],
    },
    Command {
        id: "workspace.pick_apk",
        title: "Choose APK to install",
        scope: Scope::Admin,
        params: &[],
        plan: plan_pick_apk,
        covers: &["apk_install_open", "apk_install_pick"],
    },
    Command {
        id: "workspace.job_status",
        title: "Refresh job status",
        scope: Scope::Read,
        params: P_JOB_ID,
        plan: plan_job_status,
        covers: &["job_view:*", "job_status"],
    },
    Command {
        id: "workspace.job_result",
        title: "Retrieve job result",
        scope: Scope::Operate,
        params: P_JOB_ID,
        plan: plan_job_result,
        covers: &["job_view:*", "job_result"],
    },
    Command {
        id: "workspace.job_cancel",
        title: "Cancel server job",
        scope: Scope::Operate,
        params: P_JOB_ID,
        plan: plan_job_cancel,
        covers: &["job_view:*", "job_cancel"],
    },
    Command {
        id: "workspace.job_archive",
        title: "Archive job record",
        scope: Scope::Operate,
        params: P_JOB_ID,
        plan: plan_job_archive,
        covers: &["job_view:*", "job_archive"],
    },
    Command {
        id: "workspace.job_restore",
        title: "Restore job record",
        scope: Scope::Operate,
        params: P_JOB_ID,
        plan: plan_job_restore,
        covers: &["job_view:*", "job_restore"],
    },
    Command {
        id: "workspace.job_forget",
        title: "Remove local job record",
        scope: Scope::Configure,
        params: P_JOB_ID,
        plan: plan_job_forget,
        covers: &["job_view:*", "job_forget", "job_forget_confirm"],
    },
];

static VIEWS: &[&str] = &[
    "workspace",
    "workspace_projects",
    "workspace_locations",
    "workspace_files",
    "workspace_storage",
    "workspace_setup",
    "workspace_permissions",
    "workspace_programs",
    "workspace_research",
    "workspace_snapshots",
    "storage_settings",
    "document_providers",
    "phone_locations",
    "phone_revision_status",
    "project_transfer",
    "export_review",
    "jobs_menu",
];

static INTERNAL: &[(&str, &str)] = &[
    ("apk_install_result", "Android APK installer completion callback"),
    ("archive_built", "host project snapshot archive built callback"),
    ("archive_done", "host archive import completion callback"),
    ("archive_ready", "host archive export staged callback"),
    ("archive_review", "host archive preview callback after zip selection"),
    ("artifact_built", "host file artifact snapshot built callback"),
    ("artifact_failed", "host file artifact snapshot failure callback"),
    ("document_cancel", "host document picker cancellation callback"),
    ("document_failure", "host document picker failure callback"),
    ("document_result", "host document attachment content callback"),
    ("export_discarded", "host export snapshot discard completion callback"),
    ("export_done", "host export write and readback completion callback"),
    ("export_failed", "host export write failure callback"),
    ("export_stage_failed", "host export staging failure callback"),
    ("export_staged", "host encrypted export staged callback"),
    ("export_started", "host export write started callback"),
    ("folder_result", "host device folder picker callback"),
    ("phone_revision_result", "host device file revision step callback"),
    ("project_cleared", "host pending project transfer cleanup callback"),
    ("project_phone_result", "host device project transfer result callback"),
    ("project_recovered", "host startup recovery callback for pending project transfer"),
];

// --------------------------------------------------------------- projection

fn project_drive(st: &Json) -> Json {
    let d = get(st, "drive");
    let mut out = pick(
        d,
        &[
            "url",
            "tls_name",
            "user",
            "password",
            "key",
            "auth_header",
            "auth_prefix",
            "plain",
            "phone_default",
            "autosave",
            "oauth_enabled",
        ],
    );
    let url = text(d, "url");
    let url_summary = super::super::endpoint_summary(&url);
    put(&mut out, "url", s(&url_summary));
    put(&mut out, "url_summary", s(&url_summary));
    let tokens = get(d, "oauth_tokens");
    let oauth_signed_in = !text(tokens, "access_token").is_empty();
    put(&mut out, "oauth_signed_in", Bool(oauth_signed_in));
    let auth_status = if boolean(d, "oauth_enabled") {
        if oauth_signed_in {
            "Storage authorization active; manual credentials retained"
        } else {
            "Storage authorization enabled; sign in required"
        }
    } else if boolean(&out, "key_set") {
        "Key/token header active; username/password retained"
    } else if !text(d, "user").is_empty() {
        "Username/password credentials active"
    } else {
        "No network credentials configured"
    };
    put(&mut out, "auth_status", s(auth_status));
    out
}

fn project_editor(st: &Json) -> Json {
    let dialog = text(st, "dialog");
    let workspace_dialog = matches!(
        dialog.as_str(),
        "editor"
            | "reader"
            | "search"
            | "artifact"
            | "investigation"
            | "phone_editor"
            | "phone_reader"
            | "phone_update_editor"
            | "drive_editor"
            | "drive_reader"
            | "drive_update_editor"
            | "drive_folder"
            | "drive_copy"
            | "apk_install"
    );
    if !workspace_dialog {
        return obj(vec![
            ("dialog", s("")),
            ("path", s("")),
            ("content", s("")),
            ("content_truncated", Bool(false)),
        ]);
    }
    let e = get(st, "edit");
    let content = text(e, "content");
    let truncated = false;
    obj(vec![
        ("dialog", s(&dialog)),
        ("path", s(&text(e, "path"))),
        ("other", s(&text(e, "other"))),
        ("destination", s(&text(e, "destination"))),
        ("query", s(&text(e, "query"))),
        ("content", s(&content)),
        ("content_truncated", Bool(truncated)),
        ("has_expected", Bool(get(e, "expected") != &Null)),
    ])
}

fn project(st: &Json) -> Json {
    let all_workspaces = array(st, "workspaces");
    let workspaces_total = all_workspaces.len();
    let workspaces: Vec<Json> = all_workspaces
        .iter()
        .take(32)
        .map(|w| pick(w, &["id", "name"]))
        .collect();

    let all_remote = array(st, "remote");
    let remote_total = all_remote.len();
    let remote: Vec<Json> = all_remote
        .iter()
        .enumerate()
        .take(MAX_LIST)
        .map(|(i, item)| {
            obj(vec![
                ("index", Num(i.to_string())),
                ("name", s(&text(item, "name"))),
                ("folder", Bool(boolean(item, "folder"))),
                ("url", s(&super::super::endpoint_summary(&text(item, "url")))),
            ])
        })
        .collect();

    let all_jobs = jobs_for_workspace(st);
    let jobs_total = all_jobs.len();
    let jobs: Vec<Json> = all_jobs
        .iter()
        .rev()
        .take(MAX_LIST)
        .map(|j| {
            let mut row = pick(
                j,
                &[
                    "id",
                    "server_id",
                    "route",
                    "state",
                    "server_state",
                    "archived",
                    "last_error",
                    "chat",
                ],
            );
            put(
                &mut row,
                "has_cancel",
                Bool(!text(get(j, "mapping"), "cancel_route").is_empty()),
            );
            let art = get(j, "artifact");
            if *art != Null {
                put(
                    &mut row,
                    "artifact",
                    pick(art, &["name", "path", "kind", "mime", "bytes"]),
                );
            }
            row
        })
        .collect();

    let export_pending = {
        let ep = get(st, "export_pending");
        if *ep == Null {
            Null
        } else {
            pick(ep, &["name", "mime", "phase", "bytes"])
        }
    };

    let project_transfer = {
        let pt = get(st, "project_transfer");
        if *pt == Null {
            Null
        } else {
            let phone = boolean(pt, "phone");
            let dest = if phone {
                format!("{} · {}", text(pt, "tree"), text(pt, "target"))
            } else {
                super::super::endpoint_summary(&text(pt, "target"))
            };
            obj(vec![
                ("destination", s(&dest)),
                ("phone", Bool(phone)),
                ("phase", s(&text(pt, "phase"))),
                ("bytes", get(pt, "bytes").clone()),
                ("source", s(&text(pt, "source"))),
                ("partial_reason", s(&text(pt, "partial_reason"))),
                ("resident", Bool(boolean(pt, "resident"))),
            ])
        }
    };

    let archive_names_all = array(st, "archive_names");
    let archive_active = text(st, "dialog") == "archive_review" || !archive_names_all.is_empty();
    let archive_review = if archive_active {
        let names: Vec<Json> = archive_names_all
            .iter()
            .take(MAX_LIST)
            .map(|n| s(&n.text().unwrap_or("").to_string()))
            .collect();
        obj(vec![
            ("active", Bool(true)),
            ("total", Num(archive_names_all.len().to_string())),
            ("bytes", get(st, "archive_bytes").clone()),
            ("names", Arr(names)),
        ])
    } else {
        obj(vec![("active", Bool(false))])
    };

    let phone_revision = {
        let pr = get(st, "phone_revision");
        if *pr == Null {
            Null
        } else {
            pick(pr, &["path", "backup", "phase"])
        }
    };

    let (output, output_truncated) = bound_text(&text(st, "output"));
    let downloads = collect_downloads(st);
    let selected = text(st, "workspace_selected");
    let pending = get(st, "pending");

    obj(vec![
        ("busy", Bool(boolean(st, "busy"))),
        ("dialog", s(&text(st, "dialog"))),
        ("notice", s(&text(st, "notice"))),
        ("notice_error", Bool(boolean(st, "notice_error"))),
        (
            "pending_tool",
            s(&if *pending == Null {
                String::new()
            } else {
                text(pending, "tool")
            }),
        ),
        (
            "workspace_selected",
            s(if selected.is_empty() { "default" } else { &selected }),
        ),
        ("workspace_name", s(&workspace_name_for(st))),
        ("approval_root", s(&text(st, "approval_root"))),
        ("workspaces_total", Num(workspaces_total.to_string())),
        ("workspaces", Arr(workspaces)),
        ("phone_uri", s(&text(st, "phone_uri"))),
        ("phone_access_mode", s(&text(st, "phone_access_mode"))),
        ("phone_access_granted", Bool(boolean(st, "phone_access_granted"))),
        (
            "storage_access",
            obj(vec![
                ("phone", Bool(source_allowed(st, "phone"))),
                ("network", Bool(source_allowed(st, "network"))),
                ("cloud", Bool(source_allowed(st, "cloud"))),
                ("mcp", Bool(source_allowed(st, "mcp"))),
            ]),
        ),
        ("drive", project_drive(st)),
        ("oauth_target", s(&text(st, "oauth_target"))),
        (
            "remote_url",
            s(&super::super::endpoint_summary(&text(st, "remote_url"))),
        ),
        ("remote_total", Num(remote_total.to_string())),
        ("remote", Arr(remote)),
        ("editor", project_editor(st)),
        ("output", s(&output)),
        ("output_truncated", Bool(output_truncated)),
        ("phone_revision", phone_revision),
        ("export_pending", export_pending),
        ("project_transfer", project_transfer),
        ("archive_review", archive_review),
        ("jobs_total", Num(jobs_total.to_string())),
        ("jobs", Arr(jobs)),
        ("downloads", Arr(downloads)),
        ("android", Bool(cfg!(target_os = "android"))),
    ])
}

// --------------------------------------------------------------- screens

fn status_details(d: &Json) -> Vec<(&'static str, String)> {
    let mut details = vec![("Workspace", text(d, "workspace_name"))];
    let root = text(d, "approval_root");
    if !root.is_empty() {
        details.push(("Root", root));
    }
    if boolean(d, "busy") {
        details.push(("Status", "Operation in progress".into()));
    }
    let pending_tool = text(d, "pending_tool");
    if !pending_tool.is_empty() {
        details.push(("Pending approval", pending_tool));
    }
    let notice = text(d, "notice");
    if !notice.is_empty() {
        details.push((
            if boolean(d, "notice_error") {
                "Error"
            } else {
                "Notice"
            },
            notice,
        ));
    }
    details
}

fn screen_home(sc: &Screen) -> Json {
    let d = sc.data;
    let details = status_details(d);
    let dl_count = array(d, "downloads").len();
    let jobs_total = number(d, "jobs_total");
    let mut actions = vec![
        view(
            &format!("Workspaces · {}", text(d, "workspace_name")),
            "workspace",
            "projects",
            "",
        ),
        view("Project files & editor", "workspace", "files", ""),
        view(
            &if dl_count > 0 {
                format!("Downloads ({dl_count})")
            } else {
                "Downloads".into()
            },
            "workspace",
            "downloads",
            "",
        ),
        view("Device storage", "workspace", "device", ""),
        view("Network drive", "workspace", "drive", ""),
        view("Snapshots, exports & imports", "workspace", "snapshots", ""),
        view(
            &if jobs_total > 0 {
                format!("Generation jobs ({jobs_total})")
            } else {
                "Generation jobs".into()
            },
            "workspace",
            "jobs",
            "",
        ),
        view("Storage setup & permissions", "workspace", "setup", ""),
    ];
    if boolean(get(d, "archive_review"), "active") {
        actions.insert(0, view("Review project import", "workspace", "archive", ""));
    }
    if get(d, "export_pending") != &Null {
        actions.insert(0, view("Pending saved export", "workspace", "export", ""));
    }
    if get(d, "project_transfer") != &Null {
        actions.insert(
            0,
            view("Pending snapshot transfer", "workspace", "transfer", ""),
        );
    }
    if !text(d, "pending_tool").is_empty() {
        actions.insert(0, view("Review pending operation", "approvals", "", ""));
    }
    if !text(d, "output").is_empty() {
        actions.push(view("Last output", "workspace", "output", ""));
    }
    if boolean(d, "android") {
        actions.push(view("Install APK", "workspace", "apk", ""));
    }
    let fields = details
        .iter()
        .map(|(label, value)| {
            field_ui(
                &label.to_lowercase().replace(' ', "_"),
                label,
                value,
                "readonly",
            )
        })
        .collect();
    modal("Workspace", fields, actions)
}

fn screen_projects(sc: &Screen) -> Json {
    let d = sc.data;
    let current = text(d, "workspace_selected");
    let mut details = vec![("Current workspace", text(d, "workspace_name"))];
    let root = text(d, "approval_root");
    if !root.is_empty() {
        details.push(("Root", root));
    }
    let mut actions = vec![
        form_button("Create workspace", "workspace.create", &[]),
        view(
            if current == "default" {
                "Original workspace (active)"
            } else {
                "Original workspace"
            },
            "workspace",
            "project",
            "default",
        ),
    ];
    for w in array(d, "workspaces") {
        let id = text(&w, "id");
        let name = text(&w, "name");
        let label = if id == current {
            format!("{name} (active)")
        } else {
            name
        };
        actions.push(view(&label, "workspace", "project", &id));
    }
    card("Workspaces", &details, actions)
}

fn screen_project_detail(sc: &Screen, rec: &str) -> Json {
    let d = sc.data;
    let current = text(d, "workspace_selected");
    let name = if rec == "default" || rec.is_empty() {
        "Original workspace".to_string()
    } else {
        array(d, "workspaces")
            .into_iter()
            .find(|w| text(w, "id") == rec)
            .map(|w| text(&w, "name"))
            .unwrap_or_else(|| rec.to_string())
    };
    let active = current == rec || (rec.is_empty() && current == "default");
    let details = vec![
        ("Name", name.clone()),
        (
            "Identifier",
            if rec.is_empty() {
                "default".into()
            } else {
                rec.to_string()
            },
        ),
        (
            "State",
            if active {
                "Active workspace".into()
            } else {
                "Available".into()
            },
        ),
    ];
    let mut actions = Vec::new();
    if !active {
        let id = if rec.is_empty() { "default" } else { rec };
        actions.push(call(
            "Switch to this workspace",
            "workspace.select",
            &[("id", id)],
        ));
    }
    card(&name, &details, actions)
}

fn screen_files(sc: &Screen) -> Json {
    let d = sc.data;
    let ed = get(d, "editor");
    let mut details = vec![("Workspace", text(d, "workspace_name"))];
    let ed_path = text(ed, "path");
    if !ed_path.is_empty() {
        details.push(("Open file", ed_path));
    }
    let notice = text(d, "notice");
    if !notice.is_empty() {
        details.push(("Notice", notice));
    }
    let mut actions = vec![
        call("List project files", "workspace.list_files", &[]),
        view("Edit project file", "workspace", "editor_form", ""),
        form_button("Load file into editor", "workspace.editor_read", &[]),
        form_button("Read project file", "workspace.read_file", &[]),
        form_button("Search project files", "workspace.search_files", &[]),
        form_button("Inspect file or folder", "workspace.inspect_file", &[]),
        form_button("Compare files or folders", "workspace.compare_files", &[]),
    ];
    if !text(d, "output").is_empty() {
        actions.push(view("View last output", "workspace", "output", ""));
    }
    card("Project files", &details, actions)
}

fn screen_downloads(sc: &Screen) -> Json {
    let list = array(sc.data, "downloads");
    let details = vec![(
        "Available files",
        if list.is_empty() {
            "No exports, artifacts, archives, or open files ready for download yet.".into()
        } else {
            format!("{} file(s) ready to download from the host", list.len())
        },
    )];
    let mut actions = Vec::new();
    for (i, item) in list.iter().enumerate() {
        let label = format!(
            "{} · {} · {} B",
            text(item, "name"),
            text(item, "kind"),
            number(item, "size")
        );
        actions.push(view(&label, "workspace", "download", &i.to_string()));
    }
    card("Downloads", &details, actions)
}

fn screen_download_detail(sc: &Screen, rec: &str) -> Json {
    let list = array(sc.data, "downloads");
    let idx = rec.parse::<usize>().ok();
    let Some(item) = idx.and_then(|i| list.get(i)) else {
        return card("Download", &[("Status", "File is no longer listed".into())], vec![]);
    };
    let name = text(item, "name");
    let path = text(item, "path");
    let details = vec![
        ("Name", name.clone()),
        ("Kind", text(item, "kind")),
        ("Size", format!("{} bytes", number(item, "size"))),
        ("Host path", path.clone()),
    ];
    let actions = vec![rc_button(
        "Download to this device",
        &format!("rc_download:{}", encode(&path)),
    )];
    card(&name, &details, actions)
}

fn screen_device(sc: &Screen) -> Json {
    let d = sc.data;
    let folder = text(d, "phone_uri");
    let mut details = vec![
        (
            "Selected folder",
            if folder.is_empty() {
                "None selected".into()
            } else {
                folder
            },
        ),
        (
            "Access mode",
            {
                let m = text(d, "phone_access_mode");
                if m.is_empty() { "default".into() } else { m }
            },
        ),
        (
            "Device storage",
            if boolean(get(d, "storage_access"), "phone") {
                "Allowed".into()
            } else {
                "Off".into()
            },
        ),
    ];
    let rev = get(d, "phone_revision");
    if *rev != Null {
        details.push((
            "Last revision",
            format!(
                "{} · {} (backup: {})",
                text(rev, "path"),
                text(rev, "phase"),
                text(rev, "backup")
            ),
        ));
    }
    let actions = vec![
        call("Choose device folder", "workspace.choose_device_folder", &[]),
        call("List device files", "workspace.list_device_files", &[]),
        form_button("Read device file", "workspace.read_device_file", &[]),
        form_button("Create device file", "workspace.create_device_file", &[]),
        form_button(
            "Load device file for revision",
            "workspace.load_device_file",
            &[],
        ),
        view("Update device file", "workspace", "phone_update_form", ""),
        form_button("Attach file to chat", "workspace.attach_device_file", &[]),
    ];
    card("Device storage", &details, actions)
}

fn screen_drive(sc: &Screen) -> Json {
    let d = sc.data;
    let drv = get(d, "drive");
    let mut details = vec![
        (
            "Network folder",
            {
                let summary = text(drv, "url_summary");
                if summary.is_empty() {
                    "Not configured".into()
                } else {
                    summary
                }
            },
        ),
        ("Credentials", text(drv, "auth_status")),
    ];
    let remote_url = text(d, "remote_url");
    if !remote_url.is_empty() {
        details.push(("Current listing", remote_url));
    }
    let mut actions = vec![
        call("Browse network drive", "workspace.list_drive", &[]),
        view("Edit network drive connection", "workspace", "drive_form", ""),
        form_button("Read network file", "workspace.read_drive_file", &[]),
        form_button("Create network file", "workspace.create_drive_file", &[]),
        form_button(
            "Load network file for revision",
            "workspace.load_drive_file",
            &[],
        ),
        view("Update network file", "workspace", "drive_update_form", ""),
        form_button("Create network folder", "workspace.create_drive_folder", &[]),
        form_button(
            "Copy network file to project",
            "workspace.copy_drive_file",
            &[],
        ),
    ];
    for item in array(d, "remote") {
        let idx = number(&item, "index").to_string();
        let name = text(&item, "name");
        let label = if boolean(&item, "folder") {
            format!("Folder · {name}")
        } else {
            format!("File · {name}")
        };
        actions.push(view(&label, "workspace", "remote_entry", &idx));
    }
    card("Network drive", &details, actions)
}

fn screen_remote_entry(sc: &Screen, rec: &str) -> Json {
    let idx = rec.parse::<usize>().ok();
    let list = array(sc.data, "remote");
    let Some(item) = idx.and_then(|i| list.get(i)) else {
        return card("Network entry", &[("Status", "Entry not found".into())], vec![]);
    };
    let name = text(item, "name");
    let folder = boolean(item, "folder");
    let details = vec![
        ("Name", name.clone()),
        (
            "Type",
            if folder { "Folder".into() } else { "File".into() },
        ),
        ("Location", text(item, "url")),
    ];
    let actions = vec![call(
        if folder { "Open folder" } else { "Open file" },
        "workspace.open_remote",
        &[("index", rec)],
    )];
    card(&name, &details, actions)
}

fn screen_snapshots(sc: &Screen) -> Json {
    let d = sc.data;
    let mut details = vec![("Workspace", text(d, "workspace_name"))];
    if get(d, "export_pending") != &Null {
        let ep = get(d, "export_pending");
        details.push((
            "Pending export",
            format!("{} ({})", text(ep, "name"), text(ep, "phase")),
        ));
    }
    if get(d, "project_transfer") != &Null {
        let pt = get(d, "project_transfer");
        details.push((
            "Pending snapshot",
            format!("{} ({})", text(pt, "destination"), text(pt, "phase")),
        ));
    }
    if boolean(get(d, "archive_review"), "active") {
        let ar = get(d, "archive_review");
        details.push((
            "Pending import",
            format!("{} entries awaiting review", number(ar, "total")),
        ));
    }
    let mut actions = vec![
        call("Export project ZIP", "workspace.export_project", &[]),
        form_button("Import project ZIP", "workspace.import_project", &[]),
        call(
            "Save project to default storage",
            "workspace.save_project",
            &[],
        ),
        call(
            "Save project to network storage",
            "workspace.save_project_drive",
            &[],
        ),
        form_button("Save project file snapshot", "workspace.save_artifact", &[]),
        call(
            "Save conversation to default storage",
            "workspace.save_conversation",
            &[],
        ),
    ];
    if get(d, "export_pending") != &Null {
        actions.insert(0, view("Manage pending export", "workspace", "export", ""));
    }
    if get(d, "project_transfer") != &Null {
        actions.insert(
            0,
            view("Manage pending snapshot", "workspace", "transfer", ""),
        );
    }
    if boolean(get(d, "archive_review"), "active") {
        actions.insert(0, view("Review project import", "workspace", "archive", ""));
    }
    card("Project snapshots & exports", &details, actions)
}

fn screen_export(sc: &Screen) -> Json {
    let ep = get(sc.data, "export_pending");
    if *ep == Null {
        return card("Saved export", &[("Status", "No export is pending".into())], vec![]);
    }
    let phase = text(ep, "phase");
    let details = vec![
        ("Filename", text(ep, "name")),
        ("Type", text(ep, "mime")),
        ("Size", format!("{} bytes", number(ep, "bytes"))),
        ("Phase", phase.clone()),
    ];
    let mut actions = vec![
        call("Resume saved export", "workspace.resume_export", &[]),
        call("Discard saved export", "workspace.discard_export", &[]),
    ];
    if phase == "writing" {
        actions.insert(0, call("Cancel active export", "workspace.cancel_export", &[]));
    }
    card("Saved export", &details, actions)
}

fn screen_transfer(sc: &Screen) -> Json {
    let pt = get(sc.data, "project_transfer");
    if *pt == Null {
        return card(
            "Pending project snapshot",
            &[("Status", "No snapshot transfer is pending".into())],
            vec![],
        );
    }
    let mut details = vec![
        ("Destination", text(pt, "destination")),
        ("Phase", text(pt, "phase")),
        ("Size", format!("{} bytes", number(pt, "bytes"))),
    ];
    let src = text(pt, "source");
    if !src.is_empty() {
        details.push(("Source", src));
    }
    let reason = text(pt, "partial_reason");
    if !reason.is_empty() {
        details.push(("Detail", reason));
    }
    let actions = vec![
        call(
            "Verify existing snapshot",
            "workspace.verify_project_transfer",
            &[],
        ),
        call(
            "Retry pending snapshot",
            "workspace.retry_project_transfer",
            &[],
        ),
        call(
            "Discard pending snapshot",
            "workspace.discard_project_transfer",
            &[],
        ),
    ];
    card("Pending project snapshot", &details, actions)
}

fn screen_archive(sc: &Screen) -> Json {
    let ar = get(sc.data, "archive_review");
    if !boolean(ar, "active") {
        return card(
            "Project import",
            &[("Status", "No project import awaiting review".into())],
            vec![form_button("Import project ZIP", "workspace.import_project", &[])],
        );
    }
    let names: Vec<String> = array(ar, "names")
        .iter()
        .take(40)
        .map(|v| v.text().unwrap_or("").to_string())
        .collect();
    let mut preview = names.join("\n");
    let total = number(ar, "total");
    if total > names.len() {
        preview.push_str(&format!("\n… and {} more", total - names.len()));
    }
    let details = vec![
        ("Entries", format!("{total} entries")),
        ("Size", format!("{} bytes", number(ar, "bytes"))),
        ("Files", preview),
    ];
    let actions = vec![
        call("Accept project import", "workspace.accept_archive", &[]),
        call("Cancel project import", "workspace.reject_archive", &[]),
    ];
    card("Review project import", &details, actions)
}

fn screen_jobs(sc: &Screen) -> Json {
    let list = array(sc.data, "jobs");
    let details = vec![(
        "Tracked jobs",
        if list.is_empty() {
            "No generation jobs in this workspace".into()
        } else {
            format!("{} job(s) in this workspace", number(sc.data, "jobs_total"))
        },
    )];
    let mut actions = Vec::new();
    for j in list {
        let id = text(&j, "id");
        let label = format!(
            "{} · {}{}",
            id,
            text(&j, "state"),
            if boolean(&j, "archived") {
                " · archived"
            } else {
                ""
            }
        );
        actions.push(view(&label, "workspace", "job", &id));
    }
    card("Generation jobs", &details, actions)
}

fn screen_job_detail(sc: &Screen, rec: &str) -> Json {
    let found = array(sc.data, "jobs")
        .into_iter()
        .find(|j| text(j, "id") == rec);
    let Some(j) = found else {
        return card("Generation job", &[("Status", "Job not found".into())], vec![]);
    };
    let mut details = vec![
        ("Job", text(&j, "id")),
        ("Server ID", text(&j, "server_id")),
        ("Route", text(&j, "route")),
        ("State", text(&j, "state")),
        (
            "Archived",
            if boolean(&j, "archived") {
                "Yes".into()
            } else {
                "No".into()
            },
        ),
    ];
    let err = text(&j, "last_error");
    if !err.is_empty() {
        details.push(("Last error", err));
    }
    let art = get(&j, "artifact");
    if *art != Null {
        details.push((
            "Artifact",
            format!("{} ({} bytes)", text(art, "name"), number(art, "bytes")),
        ));
    }
    let archived = boolean(&j, "archived");
    let mut actions = vec![
        call("Refresh job status", "workspace.job_status", &[("id", rec)]),
        call("Retrieve job result", "workspace.job_result", &[("id", rec)]),
        call(
            if archived {
                "Restore in history"
            } else {
                "Archive in history"
            },
            if archived {
                "workspace.job_restore"
            } else {
                "workspace.job_archive"
            },
            &[("id", rec)],
        ),
    ];
    if boolean(&j, "has_cancel") {
        actions.push(call("Cancel server job", "workspace.job_cancel", &[("id", rec)]));
    }
    actions.push(call(
        "Remove local job record",
        "workspace.job_forget",
        &[("id", rec)],
    ));
    card(&text(&j, "id"), &details, actions)
}

fn screen_setup(sc: &Screen) -> Json {
    let d = sc.data;
    let acc = get(d, "storage_access");
    let drv = get(d, "drive");
    let on_off = |b: bool| if b { "On" } else { "Off" };
    let details = vec![
        (
            "Access permissions",
            format!(
                "Device: {} · Network: {} · Providers: {} · MCP: {}",
                on_off(boolean(acc, "phone")),
                on_off(boolean(acc, "network")),
                on_off(boolean(acc, "cloud")),
                on_off(boolean(acc, "mcp")),
            ),
        ),
        (
            "Default saves",
            format!(
                "Device folder default: {} · Autosave replies: {}",
                on_off(boolean(drv, "phone_default")),
                on_off(boolean(drv, "autosave")),
            ),
        ),
        ("Network drive", text(drv, "auth_status")),
        (
            "Document providers",
            if boolean(d, "android") {
                "Available on Android via installed document providers".into()
            } else {
                "Not available on this host platform".into()
            },
        ),
    ];
    let actions = vec![
        view("Edit access permissions", "workspace", "access_form", ""),
        form_button(
            "Toggle one storage source",
            "workspace.set_source_access",
            &[],
        ),
        view("Edit default saves", "workspace", "defaults_form", ""),
        view("Network drive connection", "workspace", "drive_form", ""),
        call(
            "Select storage authorization",
            "workspace.storage_oauth",
            &[],
        ),
        form_button("Save storage authorization", "workspace.storage_oauth_save", &[]),
        call("Sign in to storage with browser", "workspace.storage_oauth_sign_in", &[]),
        call("Sign in to storage with device code", "workspace.storage_oauth_device_start", &[]),
        call("Refresh storage authorization", "workspace.storage_oauth_refresh", &[]),
    ];
    card("Storage setup", &details, actions)
}

fn screen(sc: &Screen) -> Json {
    let p = page(sc.view);
    let rec = record(sc.view);
    match p.as_str() {
        "" => screen_home(sc),
        "projects" => screen_projects(sc),
        "project" => screen_project_detail(sc, &rec),
        "files" => screen_files(sc),
        "editor_form" => {
            let ed = get(sc.data, "editor");
            let vals = obj(vec![
                ("path", s(&text(ed, "path"))),
                ("content", s(&text(ed, "content"))),
            ]);
            form(sc.catalog, "workspace.editor_save", &vals, Some("Project file editor"))
        }
        "output" => {
            let mut details = vec![("Output", text(sc.data, "output"))];
            if boolean(sc.data, "output_truncated") {
                details.push(("Note", "Output truncated to 64 KiB".into()));
            }
            card("Last output", &details, vec![])
        }
        "downloads" => screen_downloads(sc),
        "download" => screen_download_detail(sc, &rec),
        "device" => screen_device(sc),
        "phone_update_form" => {
            let ed = get(sc.data, "editor");
            let vals = if text(ed, "dialog") == "phone_update_editor" {
                obj(vec![
                    ("path", s(&text(ed, "path"))),
                    ("content", s(&text(ed, "content"))),
                ])
            } else {
                obj(vec![])
            };
            form(
                sc.catalog,
                "workspace.update_device_file",
                &vals,
                Some("Update device file"),
            )
        }
        "drive" => screen_drive(sc),
        "remote_entry" => screen_remote_entry(sc, &rec),
        "drive_form" => {
            let drv = get(sc.data, "drive");
            let mut vals = pick(
                drv,
                &[
                    "url",
                    "tls_name",
                    "user",
                    "auth_header",
                    "auth_prefix",
                    "plain",
                ],
            );
            put(&mut vals, "password_set", Bool(boolean(drv, "password_set")));
            put(&mut vals, "key_set", Bool(boolean(drv, "key_set")));
            put(
                &mut vals,
                "access",
                Bool(boolean(get(sc.data, "storage_access"), "network")),
            );
            form(
                sc.catalog,
                "workspace.save_drive",
                &vals,
                Some("Network drive connection"),
            )
        }
        "drive_update_form" => {
            let ed = get(sc.data, "editor");
            let vals = if text(ed, "dialog") == "drive_update_editor" {
                obj(vec![
                    ("path", s(&text(ed, "path"))),
                    ("content", s(&text(ed, "content"))),
                ])
            } else {
                obj(vec![])
            };
            form(
                sc.catalog,
                "workspace.update_drive_file",
                &vals,
                Some("Update network file"),
            )
        }
        "snapshots" => screen_snapshots(sc),
        "export" => screen_export(sc),
        "transfer" => screen_transfer(sc),
        "archive" => screen_archive(sc),
        "jobs" => screen_jobs(sc),
        "job" => screen_job_detail(sc, &rec),
        "setup" => screen_setup(sc),
        "access_form" => form(
            sc.catalog,
            "workspace.save_access",
            get(sc.data, "storage_access"),
            Some("Access permissions"),
        ),
        "defaults_form" => {
            let drv = get(sc.data, "drive");
            let vals = pick(drv, &["phone_default", "autosave"]);
            form(
                sc.catalog,
                "workspace.save_defaults",
                &vals,
                Some("Default saves"),
            )
        }
        "apk" => card(
            "Install APK",
            &[(
                "Platform",
                if boolean(sc.data, "android") {
                    "Android APK installer available".into()
                } else {
                    "Android only".into()
                },
            )],
            vec![
                form_button("Install workspace APK", "workspace.install_apk", &[]),
                call("Choose APK to install", "workspace.pick_apk", &[]),
            ],
        ),
        _ => screen_home(sc),
    }
}

pub(super) static AREA: Area = Area {
    id: "workspace",
    title: "Workspace",
    commands: COMMANDS,
    views: VIEWS,
    internal: INTERNAL,
    project,
    screen,
};

// --------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn fresh() -> Json {
        super::super::coverage_tests::fresh_state()
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rllm_ws_remote_test_{}_{}_{}",
            tag,
            std::process::id(),
            id
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn invoke_with_root(
        st: &mut Json,
        scope: Scope,
        id: &str,
        params: &Json,
        root: &str,
    ) -> Result<(Json, Vec<Json>)> {
        let mut effects = Vec::new();
        let out = invoke(st, scope, id, params, &mut |state, action, inputs| {
            let out = super::super::super::event(&obj(vec![
                ("state", state.clone()),
                ("action", s(action)),
                ("inputs", inputs),
                ("root", s(root)),
            ]))?;
            *state = get(&out, "state").clone();
            effects.push(get(&out, "effect").clone());
            Ok(out)
        })?;
        Ok((out, effects))
    }

    fn seed_drive(st: &mut Json) {
        put(
            st,
            "drive",
            obj(vec![
                ("url", s("https://dav.example.com/share/")),
                ("user", s("alice")),
                ("password", s("initial-pw")),
                ("plain", Bool(false)),
            ]),
        );
    }

    fn seed_job(st: &mut Json) -> String {
        let root_id = get(st, "approval_root_identity").clone();
        put(
            st,
            "service_connections",
            obj(vec![
                ("version", Num("1".into())),
                (
                    "hosts",
                    Arr(vec![obj(vec![
                        ("id", s("h1")),
                        ("url", s("https://jobs.example.com")),
                        ("plain", Bool(false)),
                        ("enabled", Bool(true)),
                    ])]),
                ),
                (
                    "routes",
                    Arr(vec![
                        obj(vec![
                            ("id", s("r_status")),
                            ("host", s("h1")),
                            ("capability", s("jobs")),
                            ("method", s("GET")),
                            ("path", s("/jobs/{job}/status")),
                            ("response", s("json")),
                            ("enabled", Bool(true)),
                        ]),
                        obj(vec![
                            ("id", s("r_result")),
                            ("host", s("h1")),
                            ("capability", s("jobs")),
                            ("method", s("GET")),
                            ("path", s("/jobs/{job}/result")),
                            ("response", s("binary")),
                            ("enabled", Bool(true)),
                        ]),
                        obj(vec![
                            ("id", s("r_cancel")),
                            ("host", s("h1")),
                            ("capability", s("jobs")),
                            ("method", s("POST")),
                            ("path", s("/jobs/{job}/cancel")),
                            ("response", s("json")),
                            ("enabled", Bool(true)),
                        ]),
                    ]),
                ),
                ("defaults", obj(vec![])),
            ]),
        );
        let id = "job-100".to_string();
        put(
            st,
            "service_jobs",
            Arr(vec![obj(vec![
                ("id", s(&id)),
                ("server_id", s("srv-99")),
                ("root", root_id),
                ("chat", get(st, "active").clone()),
                ("route", s("r_submit")),
                ("state", s("accepted")),
                (
                    "mapping",
                    obj(vec![
                        ("status_route", s("r_status")),
                        ("result_route", s("r_result")),
                        ("cancel_route", s("r_cancel")),
                    ]),
                ),
                ("inputs", obj(vec![])),
                (
                    "origins",
                    obj(vec![
                        ("status_route", s("https://jobs.example.com:443")),
                        ("result_route", s("https://jobs.example.com:443")),
                        ("cancel_route", s("https://jobs.example.com:443")),
                    ]),
                ),
            ])]),
        );
        id
    }

    #[test]
    fn workspace_create_and_select() {
        let base = temp_dir("create_select");
        let orig = base.join("workspace");
        std::fs::create_dir_all(&orig).unwrap();
        let root = orig.to_string_lossy().into_owned();
        let mut st = fresh();

        let (_, effects) = invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.create",
            &obj(vec![("name", s("Alpha"))]),
            &root,
        )
        .unwrap();
        assert_eq!(text(effects.last().unwrap(), "kind"), "workspace_selected");
        let created_id = text(&st, "workspace_selected");
        assert!(!created_id.is_empty());
        assert_eq!(array(&st, "workspaces").len(), 1);
        assert!(base.join(format!("workspace-{created_id}")).is_dir());

        let (_, effects2) = invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.select",
            &obj(vec![("id", s("default"))]),
            &root,
        )
        .unwrap();
        assert_eq!(text(effects2.last().unwrap(), "kind"), "workspace_selected");
        assert_eq!(text(&st, "workspace_selected"), "");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn workspace_access_defaults_and_oauth() {
        let mut st = fresh();
        let (_, effects) = invoke_locally(
            &mut st,
            "workspace.save_access",
            &obj(vec![
                ("phone", Bool(false)),
                ("network", Bool(true)),
                ("mcp", Bool(false)),
            ]),
        )
        .unwrap();
        assert_eq!(text(effects.last().unwrap(), "kind"), "storage_policy");
        assert!(!source_allowed(&st, "phone"));
        assert!(source_allowed(&st, "network"));
        assert!(!source_allowed(&st, "mcp"));

        let (_, effects2) = invoke_locally(
            &mut st,
            "workspace.set_source_access",
            &obj(vec![("provider", s("phone")), ("access", Bool(true))]),
        )
        .unwrap();
        assert_eq!(text(effects2.last().unwrap(), "kind"), "storage_policy");
        assert!(source_allowed(&st, "phone"));

        let (_, effects3) = invoke_locally(
            &mut st,
            "workspace.set_source_access",
            &obj(vec![("provider", s("network")), ("access", Bool(false))]),
        )
        .unwrap();
        assert_eq!(text(effects3.last().unwrap(), "kind"), "storage_policy");
        assert!(!source_allowed(&st, "network"));

        // Save defaults with a configured device folder.
        put(&mut st, "phone_uri", s("/tmp/device-folder"));
        invoke_locally(
            &mut st,
            "workspace.save_defaults",
            &obj(vec![("phone_default", Bool(true)), ("autosave", Bool(true))]),
        )
        .unwrap();
        assert!(boolean(get(&st, "drive"), "phone_default"));
        assert!(boolean(get(&st, "drive"), "autosave"));

        // Storage OAuth selection targets storage when drive URL is configured.
        seed_drive(&mut st);
        invoke_locally(&mut st, "workspace.storage_oauth", &obj(vec![])).unwrap();
        assert_eq!(text(&st, "oauth_target"), "storage");
        assert_eq!(text(&st, "dialog"), "oauth_settings");
    }

    #[test]
    fn files_editor_reader_search_inspect_compare() {
        let dir = temp_dir("files_ops");
        let root = dir.to_string_lossy().into_owned();
        let mut st = fresh();

        let (_, eff) =
            invoke_with_root(&mut st, Scope::Admin, "workspace.list_files", &obj(vec![]), &root)
                .unwrap();
        assert_eq!(text(&eff[0], "kind"), "tool");
        assert_eq!(text(&eff[0], "tool"), "list");
        put(&mut st, "busy", Bool(false));

        let (_, eff) = invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.editor_read",
            &obj(vec![("path", s("notes.txt"))]),
            &root,
        )
        .unwrap();
        assert_eq!(text(eff.last().unwrap(), "tool"), "read");
        assert!(boolean(eff.last().unwrap(), "editor"));
        put(&mut st, "busy", Bool(false));

        invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.editor_save",
            &obj(vec![("path", s("notes.txt")), ("content", s("line 1\nline 2"))]),
            &root,
        )
        .unwrap();
        assert_eq!(text(get(&st, "pending"), "tool"), "write");
        assert_eq!(text(get(get(&st, "pending"), "args"), "content"), "line 1\nline 2");
        assert_eq!(text(&st, "dialog"), "approval");
        put(&mut st, "pending", Null);

        invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.read_file",
            &obj(vec![("path", s("notes.txt"))]),
            &root,
        )
        .unwrap();
        assert_eq!(text(get(&st, "pending"), "tool"), "read");
        put(&mut st, "pending", Null);

        invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.search_files",
            &obj(vec![("query", s("needle")), ("path", s("src"))]),
            &root,
        )
        .unwrap();
        assert_eq!(text(get(&st, "pending"), "tool"), "search");
        assert_eq!(text(get(get(&st, "pending"), "args"), "query"), "needle");
        put(&mut st, "pending", Null);

        invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.inspect_file",
            &obj(vec![("path", s("notes.txt")), ("mode", s("complete_digest"))]),
            &root,
        )
        .unwrap();
        assert_eq!(text(get(&st, "pending"), "tool"), "inspect");
        assert_eq!(
            text(get(get(&st, "pending"), "args"), "content"),
            "complete_digest"
        );
        put(&mut st, "pending", Null);

        invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.compare_files",
            &obj(vec![("path", s("a.txt")), ("other", s("b.txt"))]),
            &root,
        )
        .unwrap();
        assert_eq!(text(get(&st, "pending"), "tool"), "compare");
        assert_eq!(text(get(get(&st, "pending"), "args"), "other"), "b.txt");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn phone_device_storage_commands() {
        let mut st = fresh();
        let root_dir = temp_dir("phone_root");
        let root = root_dir.to_string_lossy().into_owned();
        let dir = temp_dir("phone");
        let dir_str = dir.to_string_lossy().into_owned();
        put(&mut st, "phone_uri", s(&dir_str));
        put(&mut st, "phone_access_mode", s("limited"));

        let (_, eff) = invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.choose_device_folder",
            &obj(vec![]),
            &root,
        )
        .unwrap();
        assert_eq!(text(&eff[0], "kind"), "document_tree");

        let (_, eff) = invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.list_device_files",
            &obj(vec![]),
            &root,
        )
        .unwrap();
        assert_eq!(text(&eff[0], "tool"), "phone_list");
        put(&mut st, "busy", Bool(false));

        let _ = std::fs::write(format!("{dir_str}/sample.txt"), "sample");
        put(&mut st, "approval_root", s(&dir_str));
        let (_, eff) = invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.attach_device_file",
            &obj(vec![("path", s(&format!("{dir_str}/sample.txt")))]),
            &root,
        )
        .unwrap();
        assert_eq!(text(&eff[0], "kind"), "document");
        assert!(invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.attach_device_file",
            &obj(vec![("path", s("/etc/passwd"))]),
            &root,
        ).is_err());

        invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.read_device_file",
            &obj(vec![("path", s("doc.txt"))]),
            &root,
        )
        .unwrap();
        assert_eq!(text(get(&st, "pending"), "tool"), "phone_read");
        put(&mut st, "pending", Null);

        invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.create_device_file",
            &obj(vec![("path", s("new.txt")), ("content", s("hello"))]),
            &root,
        )
        .unwrap();
        assert_eq!(text(get(&st, "pending"), "tool"), "phone_create");
        put(&mut st, "pending", Null);

        let (_, eff) = invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.load_device_file",
            &obj(vec![("path", s("doc.txt"))]),
            &root,
        )
        .unwrap();
        assert_eq!(text(eff.last().unwrap(), "tool"), "phone_read");
        assert_eq!(
            text(eff.last().unwrap(), "editor_dialog"),
            "phone_update_editor"
        );
        put(&mut st, "busy", Bool(false));

        // Seed expected text as if tool_result populated it, then verify update preserves expected.
        put(&mut st, "dialog", s("phone_update_editor"));
        put(
            &mut st,
            "edit",
            obj(vec![
                ("path", s("doc.txt")),
                ("expected", s("old content")),
            ]),
        );
        invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.update_device_file",
            &obj(vec![("path", s("doc.txt")), ("content", s("new content"))]),
            &root,
        )
        .unwrap();
        assert_eq!(text(get(&st, "pending"), "tool"), "phone_update");
        assert_eq!(
            text(get(get(&st, "pending"), "args"), "expected"),
            "old content"
        );

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn drive_save_preserves_secrets_and_drive_operations() {
        let root_dir = temp_dir("drive_root");
        let root = root_dir.to_string_lossy().into_owned();
        let mut st = fresh();

        // Save initial drive connection with secret password and key.
        invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.save_drive",
            &obj(vec![
                ("url", s("https://dav.example.com/root/")),
                ("user", s("bob")),
                ("password", s("top-secret-pw")),
                ("key", s("top-secret-key")),
                ("plain", Bool(false)),
                ("access", Bool(true)),
            ]),
            &root,
        )
        .unwrap();
        assert_eq!(text(get(&st, "drive"), "password"), "top-secret-pw");
        assert_eq!(text(get(&st, "drive"), "key"), "top-secret-key");
        assert_eq!(text(&st, "dialog"), "");

        // Update user with blank secrets -> saved secrets are kept.
        invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.save_drive",
            &obj(vec![
                ("user", s("bob2")),
                ("password", s("")),
                ("key", s("")),
            ]),
            &root,
        )
        .unwrap();
        assert_eq!(text(get(&st, "drive"), "user"), "bob2");
        assert_eq!(text(get(&st, "drive"), "password"), "top-secret-pw");
        assert_eq!(text(get(&st, "drive"), "key"), "top-secret-key");

        // Explicit clear_key clears the key while keeping password.
        invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.save_drive",
            &obj(vec![("clear_key", Bool(true))]),
            &root,
        )
        .unwrap();
        assert_eq!(text(get(&st, "drive"), "key"), "");
        assert_eq!(text(get(&st, "drive"), "password"), "top-secret-pw");

        // List drive root.
        let (_, eff) = invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.list_drive",
            &obj(vec![]),
            &root,
        )
        .unwrap();
        assert_eq!(text(&eff[0], "kind"), "network");
        assert_eq!(text(&eff[0], "purpose"), "listing");
        put(&mut st, "busy", Bool(false));

        // Open remote entry.
        put(
            &mut st,
            "remote",
            Arr(vec![obj(vec![
                ("name", s("readme.txt")),
                ("url", s("https://dav.example.com/root/readme.txt")),
                ("folder", Bool(false)),
            ])]),
        );
        let (_, eff) = invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.open_remote",
            &obj(vec![("index", s("0"))]),
            &root,
        )
        .unwrap();
        assert_eq!(text(&eff[0], "kind"), "network");
        assert_eq!(text(&eff[0], "purpose"), "file");
        put(&mut st, "busy", Bool(false));

        invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.read_drive_file",
            &obj(vec![("path", s("readme.txt"))]),
            &root,
        )
        .unwrap();
        assert_eq!(text(get(&st, "pending"), "tool"), "drive_read");
        put(&mut st, "pending", Null);

        invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.create_drive_file",
            &obj(vec![("path", s("a.txt")), ("content", s("hello"))]),
            &root,
        )
        .unwrap();
        assert_eq!(text(get(&st, "pending"), "tool"), "drive_create");
        put(&mut st, "pending", Null);

        let (_, eff) = invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.load_drive_file",
            &obj(vec![("path", s("a.txt"))]),
            &root,
        )
        .unwrap();
        assert_eq!(text(eff.last().unwrap(), "purpose"), "drive_editor_read");
        put(&mut st, "busy", Bool(false));

        invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.update_drive_file",
            &obj(vec![("path", s("a.txt")), ("content", s("updated"))]),
            &root,
        )
        .unwrap();
        assert_eq!(text(get(&st, "pending"), "tool"), "drive_update");
        put(&mut st, "pending", Null);

        invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.create_drive_folder",
            &obj(vec![("path", s("subdir"))]),
            &root,
        )
        .unwrap();
        assert_eq!(text(get(&st, "pending"), "tool"), "drive_folder");
        put(&mut st, "pending", Null);

        let (_, eff) = invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.copy_drive_file",
            &obj(vec![("path", s("a.txt")), ("destination", s("local.txt"))]),
            &root,
        )
        .unwrap();
        assert_eq!(text(eff.last().unwrap(), "purpose"), "drive_project_read");
        assert_eq!(text(&st, "copy_destination"), "local.txt");
        put(&mut st, "busy", Bool(false));

        // Save conversation snapshot to drive.
        let (_, eff) = invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.save_conversation",
            &obj(vec![]),
            &root,
        )
        .unwrap();
        assert_eq!(text(&eff[0], "kind"), "network");
        assert_eq!(text(&eff[0], "purpose"), "saved");
        let _ = std::fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn project_exports_imports_transfers_and_artifacts() {
        let dir = temp_dir("proj_io");
        let root_str = dir.to_string_lossy().into_owned();
        std::fs::write(dir.join("hello.txt"), "hello world").unwrap();

        // Build a valid project ZIP on disk for import testing.
        let built = crate::archive::build(&obj(vec![("root", s(&root_str))])).unwrap();
        let zip_bytes = crate::network::unbase64(&text(&built, "archive")).unwrap();
        let zip_path = dir.join("sample.zip");
        std::fs::write(&zip_path, &zip_bytes).unwrap();

        let target_dir = temp_dir("proj_import_target");
        let target_root = target_dir.to_string_lossy().into_owned();

        let mut st = fresh();
        seed_drive(&mut st);

        // Export project ZIP.
        let (_, eff) = invoke_locally(&mut st, "workspace.export_project", &obj(vec![])).unwrap();
        assert_eq!(text(&eff[0], "kind"), "archive");
        assert!(get(&st, "export_pending") != &Null);
        put(&mut st, "busy", Bool(false));

        // Resume export (after marking phase ready).
        let mut ep = get(&st, "export_pending").clone();
        put(&mut ep, "phase", s("ready"));
        put(&mut st, "export_pending", ep);
        let (_, eff) = invoke_locally(&mut st, "workspace.resume_export", &obj(vec![])).unwrap();
        assert_eq!(text(&eff[0], "kind"), "export_picker");

        // Cancel writing export.
        let mut ep = get(&st, "export_pending").clone();
        put(&mut ep, "phase", s("writing"));
        put(&mut st, "export_pending", ep);
        let (_, eff) = invoke_locally(&mut st, "workspace.cancel_export", &obj(vec![])).unwrap();
        assert_eq!(text(&eff[0], "kind"), "export_cancel");

        // Discard export (when interrupted).
        let mut ep = get(&st, "export_pending").clone();
        put(&mut ep, "phase", s("interrupted"));
        put(&mut st, "export_pending", ep);
        let (_, eff) = invoke_locally(&mut st, "workspace.discard_export", &obj(vec![])).unwrap();
        assert_eq!(text(eff.last().unwrap(), "kind"), "export_discard");
        put(&mut st, "export_pending", Null);

        // Import project ZIP, then reject; then re-import and accept.
        invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.import_project",
            &obj(vec![("archive", s(&zip_path.to_string_lossy()))]),
            &target_root,
        )
        .unwrap();
        assert_eq!(text(&st, "dialog"), "archive_review");
        assert!(!array(&st, "archive_names").is_empty());

        let (_, eff) = invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.reject_archive",
            &obj(vec![]),
            &target_root,
        )
        .unwrap();
        assert_eq!(text(&eff[0], "kind"), "archive_clear");
        assert_eq!(text(&st, "dialog"), "");

        let outside = invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.import_project",
            &obj(vec![("archive_path", s(&zip_path.to_string_lossy()))]),
            &target_root,
        );
        assert!(outside.is_err(), "host archive outside the workspace must be refused");
        let inside_zip = target_dir.join("sample.zip");
        std::fs::copy(&zip_path, &inside_zip).unwrap();
        invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.import_project",
            &obj(vec![("archive_path", s(&inside_zip.to_string_lossy()))]),
            &target_root,
        )
        .unwrap();
        assert_eq!(text(&st, "dialog"), "archive_review");
        invoke_with_root(
            &mut st,
            Scope::Admin,
            "workspace.accept_archive",
            &obj(vec![]),
            &target_root,
        )
        .unwrap();
        assert_eq!(text(&st, "dialog"), "");
        assert!(target_dir.join("hello.txt").is_file());

        // Project save & save_project_drive.
        let (_, eff) = invoke_locally(&mut st, "workspace.save_project", &obj(vec![])).unwrap();
        assert_eq!(text(&eff[0], "kind"), "archive_drive");
        put(&mut st, "busy", Bool(false));
        put(&mut st, "project_prepare", Null);

        let (_, eff) =
            invoke_locally(&mut st, "workspace.save_project_drive", &obj(vec![])).unwrap();
        assert_eq!(text(&eff[0], "kind"), "archive_drive");
        put(&mut st, "busy", Bool(false));
        put(&mut st, "project_prepare", Null);

        // Save artifact (with empty approval_root so it returns artifact_file effect).
        let (_, eff) = invoke_locally(
            &mut st,
            "workspace.save_artifact",
            &obj(vec![("path", s("hello.txt"))]),
        )
        .unwrap();
        assert_eq!(text(eff.last().unwrap(), "kind"), "artifact_file");
        put(&mut st, "busy", Bool(false));
        put(&mut st, "project_prepare", Null);

        // Project transfer verify, retry, discard.
        let b64 = crate::network::b64(b"zipdata");
        let drive_conn = get(&st, "drive").clone();
        put(
            &mut st,
            "project_transfer",
            obj(vec![
                ("mime", s("application/zip")),
                ("phone", Bool(false)),
                ("connection", drive_conn),
                ("target", s("https://dav.example.com/share/snap.zip")),
                ("archive", s(&b64)),
                ("bytes", Num("7".into())),
                ("phase", s("interrupted")),
            ]),
        );
        let (_, eff) =
            invoke_locally(&mut st, "workspace.verify_project_transfer", &obj(vec![])).unwrap();
        assert_eq!(text(&eff[0], "kind"), "network");
        put(&mut st, "busy", Bool(false));

        let (_, eff) =
            invoke_locally(&mut st, "workspace.retry_project_transfer", &obj(vec![])).unwrap();
        assert_eq!(text(&eff[0], "kind"), "network");
        put(&mut st, "busy", Bool(false));

        invoke_locally(&mut st, "workspace.discard_project_transfer", &obj(vec![])).unwrap();
        assert_eq!(get(&st, "project_transfer"), &Null);

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&target_dir);
    }

    #[test]
    fn tracked_job_commands() {
        let mut st = fresh();
        let id = seed_job(&mut st);

        invoke_locally(&mut st, "workspace.job_status", &obj(vec![("id", s(&id))])).unwrap();
        assert_eq!(text(get(&st, "pending"), "tool"), "service");
        assert_eq!(
            text(get(get(&st, "pending"), "args"), "job_action"),
            "status"
        );
        put(&mut st, "pending", Null);

        invoke_locally(&mut st, "workspace.job_result", &obj(vec![("id", s(&id))])).unwrap();
        assert_eq!(
            text(get(get(&st, "pending"), "args"), "job_action"),
            "result"
        );
        put(&mut st, "pending", Null);

        invoke_locally(&mut st, "workspace.job_cancel", &obj(vec![("id", s(&id))])).unwrap();
        assert_eq!(
            text(get(get(&st, "pending"), "args"), "job_action"),
            "cancel"
        );
        put(&mut st, "pending", Null);

        invoke_locally(&mut st, "workspace.job_archive", &obj(vec![("id", s(&id))])).unwrap();
        assert!(boolean(&array(&st, "service_jobs")[0], "archived"));

        invoke_locally(&mut st, "workspace.job_restore", &obj(vec![("id", s(&id))])).unwrap();
        assert!(!boolean(&array(&st, "service_jobs")[0], "archived"));

        invoke_locally(&mut st, "workspace.job_forget", &obj(vec![("id", s(&id))])).unwrap();
        assert!(array(&st, "service_jobs").is_empty());
    }

    #[test]
    fn apk_commands_plan_and_scope() {
        let st = fresh();
        let (_, install_cmd) = find("workspace.install_apk").unwrap();
        let steps = (install_cmd.plan)(&st, &obj(vec![("apk_path", s("app.apk"))])).unwrap();
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0].action, "apk_install_open");
        assert_eq!(steps[1].action, "apk_install_workspace");
        assert_eq!(text(&steps[1].inputs, "apk_path"), "app.apk");

        let (_, pick_cmd) = find("workspace.pick_apk").unwrap();
        let steps = (pick_cmd.plan)(&st, &obj(vec![])).unwrap();
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0].action, "apk_install_open");
        assert_eq!(steps[1].action, "apk_install_pick");

        // Scope enforcement checks.
        let mut st = fresh();
        let err = invoke_with_root(
            &mut st,
            Scope::Configure,
            "workspace.install_apk",
            &obj(vec![("apk_path", s("app.apk"))]),
            "",
        )
        .unwrap_err();
        assert!(err.contains("admin"));

        let err2 = invoke_with_root(
            &mut st,
            Scope::Operate,
            "workspace.save_drive",
            &obj(vec![("url", s("https://dav.example.com/"))]),
            "",
        )
        .unwrap_err();
        assert!(err2.contains("configure"));

        let err3 = invoke_with_root(
            &mut st,
            Scope::Read,
            "workspace.editor_save",
            &obj(vec![("path", s("a.txt")), ("content", s("x"))]),
            "",
        )
        .unwrap_err();
        assert!(err3.contains("operate"));
    }

    #[test]
    fn projection_redacts_secrets_and_populates_downloads() {
        let root = temp_dir("proj_dl");
        let phone = temp_dir("proj_phone");
        std::fs::create_dir_all(root.join("service-files")).unwrap();
        std::fs::write(root.join("open.txt"), "open editor text").unwrap();
        std::fs::write(root.join("service-files/art1.bin"), "artifact-bytes").unwrap();
        std::fs::write(phone.join("RLLM__Project-Snapshot-1.zip"), "zip-bytes").unwrap();
        std::fs::write(phone.join("RLLM__Conversation__c1__t1.json"), "{}").unwrap();

        let mut st = fresh();
        let secret = "SUPER-SECRET-TOKEN-9942";
        put(&mut st, "approval_root", s(&root.to_string_lossy()));
        put(&mut st, "approval_root_identity", s("9:9"));
        put(&mut st, "phone_uri", s(&phone.to_string_lossy()));
        put(&mut st, "dialog", s("editor"));
        put(
            &mut st,
            "edit",
            obj(vec![
                ("path", s("open.txt")),
                ("content", s("open editor text")),
                ("key", s(secret)),
            ]),
        );
        put(
            &mut st,
            "drive",
            obj(vec![
                ("url", s("https://dav.example.com/files/")),
                ("user", s("u")),
                ("password", s(secret)),
                ("key", s(secret)),
                (
                    "oauth_tokens",
                    obj(vec![
                        ("access_token", s(secret)),
                        ("refresh_token", s(secret)),
                    ]),
                ),
            ]),
        );
        let drive_conn = get(&st, "drive").clone();
        put(
            &mut st,
            "project_transfer",
            obj(vec![
                ("phone", Bool(false)),
                ("target", s("https://dav.example.com/files/s.zip")),
                ("connection", drive_conn),
                ("phase", s("interrupted")),
                ("bytes", Num("12".into())),
            ]),
        );
        put(
            &mut st,
            "service_artifact",
            obj(vec![
                ("name", s("result.bin")),
                ("path", s("service-files/art1.bin")),
                ("root", s("9:9")),
            ]),
        );

        put(&mut st, "dialog", s("reader"));
        let proj = project(&st);
        let serialized = proj.string();
        assert!(!serialized.contains(secret), "projection leaked a secret!");
        assert!(boolean(get(&proj, "drive"), "password_set"));
        assert!(boolean(get(&proj, "drive"), "key_set"));
        assert!(boolean(get(&proj, "drive"), "oauth_signed_in"));

        let downloads = array(&proj, "downloads");
        assert!(downloads.len() >= 4, "expected >=4 downloads, got {}", downloads.len());
        assert!(downloads
            .iter()
            .any(|d| text(d, "kind") == "file" && text(d, "name") == "open.txt"));
        assert!(downloads
            .iter()
            .any(|d| text(d, "kind") == "artifact" && text(d, "name") == "result.bin"));
        assert!(downloads
            .iter()
            .any(|d| text(d, "kind") == "archive" && text(d, "name") == "RLLM__Project-Snapshot-1.zip"));
        assert!(downloads.iter().any(|d| {
            text(d, "kind") == "export" && text(d, "name") == "RLLM__Conversation__c1__t1.json"
        }));

        // Verify all screen pages render with a title.
        let cat = catalog(&st);
        let ws_cat = array(&cat, "areas")
            .into_iter()
            .find(|a| text(a, "id") == "workspace")
            .unwrap();
        for (pg, rec) in [
            ("", ""),
            ("projects", ""),
            ("project", "default"),
            ("files", ""),
            ("editor_form", ""),
            ("output", ""),
            ("downloads", ""),
            ("download", "0"),
            ("device", ""),
            ("phone_update_form", ""),
            ("drive", ""),
            ("remote_entry", "0"),
            ("drive_form", ""),
            ("drive_update_form", ""),
            ("snapshots", ""),
            ("export", ""),
            ("transfer", ""),
            ("archive", ""),
            ("jobs", ""),
            ("job", "missing"),
            ("setup", ""),
            ("access_form", ""),
            ("defaults_form", ""),
            ("apk", ""),
        ] {
            let ui = screen(&Screen {
                data: &proj,
                catalog: &ws_cat,
                view: &obj(vec![("page", s(pg)), ("record", s(rec))]),
            });
            assert!(
                !text(&ui, "title").is_empty(),
                "screen page '{pg}' rendered without a title"
            );
        }

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&phone);
    }
}
