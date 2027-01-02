//! Bounded Debian .deb reader. ar container, control.tar, and data.tar.
//! gzip, zstd, xz, and uncompressed members are decoded in-process.
use crate::{
    obj, s,
    Json::{self, Arr, Bool, Null, Num},
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

const OP: &str = "inspect_deb_package";
const FILE_MAX: u64 = 536_870_912;
const AR_MAX: u64 = 256;
const ENTRY_MAX: u64 = 65_536;
const CONTROL_BYTES_MAX: u64 = 16 * 1024 * 1024;
const DATA_BYTES_MAX: u64 = 256 * 1024 * 1024;
const FILE_DEFAULT: u64 = 64 * 1024 * 1024;
const AR_DEFAULT: u64 = 32;
const ENTRY_DEFAULT: u64 = 4096;
const CONTROL_BYTES_DEFAULT: u64 = 1024 * 1024;
const DATA_BYTES_DEFAULT: u64 = 32 * 1024 * 1024;
const AR_MAGIC: &[u8] = b"!<arch>\n";
const AR_HEADER: usize = 60;
const MAX_AR_NAME: usize = 4096;
const TAR_BLOCK: usize = 512;
const MAX_EXTENSIONS: u64 = 8;
const MAX_RELATION_ITEMS: u64 = 65_536;
const MAX_SAFE: u64 = 9_007_199_254_740_991;
const XZ_DICT_MAX: u64 = 128 * 1024 * 1024;
const ZSTD_WINDOW_MAX: u64 = 128 * 1024 * 1024;

const BASE_LIMITATIONS: [&str; 4] = [
    "This workflow reads the .deb ar container and its control/data tars without installing the package or running maintainer scripts.",
    "Package signatures (debsig/dpkg-sig) are not verified.",
    "Maintainer-script text is not returned; only the interpreter line and byte length are observed.",
    "md5sums cross-check compares listed paths to the data inventory and does not hash file contents.",
];

const RELATION_FIELDS: [(&str, &str); 9] = [
    ("depends", "Depends"),
    ("pre_depends", "Pre-Depends"),
    ("recommends", "Recommends"),
    ("suggests", "Suggests"),
    ("conflicts", "Conflicts"),
    ("breaks", "Breaks"),
    ("replaces", "Replaces"),
    ("provides", "Provides"),
    ("enhances", "Enhances"),
];

const SCRIPTS: [&str; 6] = ["preinst", "postinst", "prerm", "postrm", "config", "triggers"];

struct Budgets {
    file: u64,
    ar: usize,
    control_entries: usize,
    data_entries: usize,
    control_bytes: usize,
    data_bytes: usize,
}

struct Member {
    name: String,
    role: &'static str,
    size: u64,
    offset: u64,
    bytes: Vec<u8>,
}

struct TarEntry {
    path: String,
    kind: &'static str,
    mode: Option<String>,
    size: u64,
    uid: Option<u64>,
    gid: Option<u64>,
    user: Option<String>,
    group: Option<String>,
    link_target: Option<String>,
}

struct TarParse {
    entries: Vec<TarEntry>,
    files: HashMap<String, Vec<u8>>,
    undecodable: u64,
    error: Option<Stop>,
}

struct Issue {
    kind: &'static str,
    member: Option<String>,
    field: Option<String>,
    detail: String,
}

struct Dep {
    name: String,
    arch_qualifier: Option<String>,
    operator: Option<String>,
    version: Option<String>,
    negated: bool,
    architectures: Vec<String>,
    restricted: bool,
}

enum StopKind {
    Malformed,
    Truncated,
    Unsupported,
    Capacity,
    Allowance,
}

struct Stop {
    kind: StopKind,
    detail: String,
    boundary: &'static str,
    maximum: u64,
    allowance_label: &'static str,
}

struct Draft {
    artifact: Json,
    members: Vec<Json>,
    extra: Vec<String>,
    format_version: Option<String>,
    control: Option<Json>,
    data_entries: Vec<Json>,
    issues: Vec<Issue>,
    control_entries: u64,
    examined_control: u64,
    examined_data: u64,
    limitations: Vec<String>,
}

pub(super) fn inspect(args: &Json) -> Result<Json, String> {
    strict_keys(
        args,
        &[
            "path",
            "max_file_bytes",
            "max_ar_members",
            "max_control_entries",
            "max_data_entries",
            "max_control_bytes",
            "max_data_bytes",
        ],
    )?;
    let path = required_text(args, "path")?;
    if !Path::new(&path).is_absolute() {
        return Err(crate::evidence_bundle::admission::analysis_input(
            OP,
            vec![crate::evidence_bundle::admission::issue(
                crate::evidence_bundle::admission::text_path(&["path"]),
                "invalid_value",
                Some("path must be an absolute local path"),
                None,
                None,
            )],
            None,
        ));
    }
    let budgets = Budgets {
        file: optional_u64(args, "max_file_bytes", FILE_DEFAULT, 16, FILE_MAX)?,
        ar: optional_u64(args, "max_ar_members", AR_DEFAULT, 1, AR_MAX)? as usize,
        control_entries: optional_u64(args, "max_control_entries", ENTRY_DEFAULT, 1, ENTRY_MAX)? as usize,
        data_entries: optional_u64(args, "max_data_entries", ENTRY_DEFAULT, 1, ENTRY_MAX)? as usize,
        control_bytes: optional_u64(args, "max_control_bytes", CONTROL_BYTES_DEFAULT, 1, CONTROL_BYTES_MAX)? as usize,
        data_bytes: optional_u64(args, "max_data_bytes", DATA_BYTES_DEFAULT, 1, DATA_BYTES_MAX)? as usize,
    };
    let bytes = read_bounded(&path, budgets.file)?;
    let digest = crate::plist::sha256(&bytes);
    let parameters = obj(vec![
        ("path", s(&path)),
        ("max_file_bytes", n(budgets.file)),
        ("max_ar_members", n(budgets.ar as u64)),
        ("max_control_entries", n(budgets.control_entries as u64)),
        ("max_data_entries", n(budgets.data_entries as u64)),
        ("max_control_bytes", n(budgets.control_bytes as u64)),
        ("max_data_bytes", n(budgets.data_bytes as u64)),
    ]);
    let artifact = obj(vec![
        ("path", s(&path)),
        ("sha256", s(&digest)),
        ("bytes", n(bytes.len() as u64)),
    ]);
    let report = match parse_deb(&bytes, artifact, &budgets) {
        Ok(report) => report,
        Err(message) => return Err(message),
    };
    let limitations = string_list(report.get("limitations").unwrap_or(&Arr(Vec::new())));
    let end = bytes.len() as u64;
    let locations = vec![
        obj(vec![("kind", s("artifact-path")), ("path", s(&path))]),
        obj(vec![("kind", s("file-offset-range")), ("start", n(0)), ("end", n(end))]),
    ];
    Ok(evidence(&path, &digest, parameters, report, limitations, locations))
}

fn parse_deb(bytes: &[u8], artifact: Json, budgets: &Budgets) -> Result<Json, String> {
    let parsed = parse_ar(bytes, budgets.ar).map_err(|stop| envelope(&artifact_path(&artifact), stop, None))?;
    let (raw_members, ar_stop) = parsed;
    let mut public = Vec::new();
    let mut payloads = Vec::new();
    for member in &raw_members {
        let compression = detect_compression(&member.name, &member.bytes);
        public.push(obj(vec![
            ("name", s(&member.name)),
            ("role", s(member.role)),
            ("size", n(member.size)),
            ("offset", n(member.offset)),
            ("compression", s(compression)),
        ]));
        payloads.push((member.role, member.name.clone(), member.bytes.clone(), compression));
    }
    let mut seen = HashSet::new();
    let mut repeated = Vec::new();
    let mut extra = Vec::new();
    for member in &raw_members {
        if member.role == "unknown" {
            extra.push(member.name.clone());
        } else if seen.insert(member.role) {
        } else {
            repeated.push(member.name.clone());
            extra.push(member.name.clone());
        }
    }
    let debian = raw_members.iter().find(|member| member.role == "debian-binary");
    let format_version = debian.and_then(|member| format_version_of(&member.bytes));
    let mut limitations: Vec<String> = BASE_LIMITATIONS.iter().map(|item| (*item).to_string()).collect();
    for name in &repeated {
        limitations.push(format!("ar member {name} repeats an earlier member's role and was not read."));
    }
    let mut draft = Draft {
        artifact,
        members: public,
        extra,
        format_version,
        control: None,
        data_entries: Vec::new(),
        issues: Vec::new(),
        control_entries: 0,
        examined_control: 0,
        examined_data: 0,
        limitations,
    };
    if let Some(stop) = ar_stop {
        return Err(envelope(&artifact_path(&draft.artifact), stop, Some(draft.snapshot(None))));
    }
    let control_slot = payloads.iter().find(|item| item.0 == "control").cloned();
    let data_slot = payloads.iter().find(|item| item.0 == "data").cloned();
    let mut control_tar: Option<TarParse> = None;
    let mut data_tar: Option<TarParse> = None;
    let mut control_present = false;
    let mut md5_text: Option<String> = None;
    if let Some((_, name, bytes, compression)) = control_slot {
        match expand_archive(&name, "control", compression, &bytes, budgets.control_bytes) {
            Err(stop) => return Err(envelope(&artifact_path(&draft.artifact), stop, Some(draft.snapshot(None)))),
            Ok(expanded) => {
                draft.examined_control = expanded.len() as u64;
                let tar = parse_tar(&expanded, budgets.control_entries, &name, "max_control_bytes", budgets.control_bytes, true);
                draft.control_entries = tar.entries.len() as u64;
                if !tar.entries.is_empty() || !tar.files.is_empty() {
                    match parse_control(&tar, &mut draft.issues, &mut draft.limitations) {
                        Err(stop) => return Err(envelope(&artifact_path(&draft.artifact), stop, Some(draft.snapshot(None)))),
                        Ok((present, control, md5)) => {
                            control_present = present;
                            md5_text = md5;
                            draft.control = Some(control);
                        }
                    }
                }
                if let Some(stop) = tar.clone_stop() {
                    return Err(envelope(&artifact_path(&draft.artifact), stop, Some(draft.snapshot(None))));
                }
                control_tar = Some(tar);
            }
        }
    }
    if let Some((_, name, bytes, compression)) = data_slot.clone() {
        match expand_archive(&name, "data", compression, &bytes, budgets.data_bytes) {
            Err(stop) => return Err(envelope(&artifact_path(&draft.artifact), stop, Some(draft.snapshot(None)))),
            Ok(expanded) => {
                draft.examined_data = expanded.len() as u64;
                let tar = parse_tar(&expanded, budgets.data_entries, &name, "max_data_bytes", budgets.data_bytes, false);
                draft.data_entries = tar.entries.iter().map(entry_json).collect();
                if let Some(stop) = tar.clone_stop() {
                    return Err(envelope(&artifact_path(&draft.artifact), stop, Some(draft.snapshot(None))));
                }
                data_tar = Some(tar);
            }
        }
    }
    let mut cross = Null;
    if draft.control.is_some() && md5_present(&draft.control) && md5_text.is_none() {
        draft.limitations.push("md5sums is not readable UTF-8 text; the md5sums cross-check is unknown.".into());
    } else if md5_text.is_some() && data_tar.is_none() {
        draft.limitations.push("No data.tar inventory was read; the md5sums cross-check is unknown.".into());
    }
    if let (Some(text), Some(data)) = (md5_text.as_deref(), data_tar.as_ref()) {
        let (listed, unread) = md5_paths(text);
        if unread > 0 {
            draft.limitations.push(format!("{unread} md5sums line(s) are not md5sum digest lines and were not compared."));
        }
        let mut inventory = HashSet::new();
        for entry in &data.entries {
            if entry.kind == "file" || entry.kind == "hardlink" {
                inventory.insert(logical_tar_path(&entry.path));
            }
        }
        let mut present = 0u64;
        let mut missing_inventory = 0u64;
        for path in &listed {
            if inventory.contains(path) {
                present += 1;
            } else {
                missing_inventory += 1;
            }
        }
        let listed_set: HashSet<&str> = listed.iter().map(String::as_str).collect();
        let mut missing_md5 = 0u64;
        for path in &inventory {
            if !listed_set.contains(path.as_str()) {
                missing_md5 += 1;
            }
        }
        cross = obj(vec![
            ("listed", n(listed.len() as u64)),
            ("present", n(present)),
            ("missing_from_inventory", n(missing_inventory)),
            ("missing_from_md5sums", n(missing_md5)),
        ]);
    }
    if let Some(tar) = control_tar.as_ref() {
        if tar.undecodable > 0 {
            draft.limitations.push(undecodable_limitation(tar.undecodable));
        }
    }
    if let Some(tar) = data_tar.as_ref() {
        if tar.undecodable > 0 {
            draft.limitations.push(undecodable_limitation(tar.undecodable));
        }
    }
    if let Some(tar) = control_tar.as_ref() {
        push_mode_issue(&mut draft.issues, tar, control_name(&payloads));
    }
    if let Some(tar) = data_tar.as_ref() {
        push_mode_issue(&mut draft.issues, tar, data_name(&payloads));
    }
    if payloads.iter().all(|item| item.0 != "control") {
        draft.limitations.push("No control.tar member was present.".into());
    }
    if data_slot.is_none() {
        draft.limitations.push("No data.tar member was present.".into());
    }
    if control_tar.is_some() && !control_present {
        draft.limitations.push("control.tar held no control file.".into());
    }
    if debian.is_none() {
        draft.limitations.push("No debian-binary member was present.".into());
    }
    if draft.format_version.is_none() {
        draft.limitations.push("debian-binary format version is unknown.".into());
    }
    let complete = draft.issues.is_empty()
        && draft.extra.is_empty()
        && draft.format_version.is_some()
        && control_present
        && data_slot.is_some();
    Ok(draft.snapshot(Some((cross, complete))))
}

fn control_name(payloads: &[( &str, String, Vec<u8>, &str)]) -> String {
    payloads.iter().find(|item| item.0 == "control").map(|item| item.1.clone()).unwrap_or_else(|| "control.tar".into())
}

fn data_name(payloads: &[( &str, String, Vec<u8>, &str)]) -> String {
    payloads.iter().find(|item| item.0 == "data").map(|item| item.1.clone()).unwrap_or_else(|| "data.tar".into())
}

fn md5_present(control: &Option<Json>) -> bool {
    control.as_ref().and_then(|item| item.get("md5sums").ok()).and_then(|item| item.get("present").ok()).and_then(|item| match item {
        Bool(flag) => Some(*flag),
        _ => None,
    }).unwrap_or(false)
}

fn push_mode_issue(issues: &mut Vec<Issue>, tar: &TarParse, member: String) {
    let unreadable = tar.entries.iter().filter(|entry| entry.mode.is_none()).count();
    if unreadable > 0 {
        issues.push(Issue {
            kind: "malformed",
            member: Some(member.clone()),
            field: Some("mode".into()),
            detail: format!("{unreadable} tar entries in {member} have a mode field that is not octal; their mode is reported as null."),
        });
    }
}

fn undecodable_limitation(count: u64) -> String {
    format!("{count} tar entry names or link targets are not UTF-8; they are shown with U+FFFD replacements and may not match md5sums.")
}

impl Draft {
    fn snapshot(&self, final_bits: Option<(Json, bool)>) -> Json {
        let (cross, complete) = final_bits.unwrap_or((Null, false));
        obj(vec![
            ("artifact", self.artifact.clone()),
            ("ar", obj(vec![
                ("magic", s("!<arch>\n")),
                ("format_version", opt_text(self.format_version.as_deref())),
                ("members", Arr(self.members.clone())),
                ("extra_member_names", Arr(self.extra.iter().map(|name| s(name)).collect())),
            ])),
            ("control", self.control.clone().unwrap_or(Null)),
            ("data_entries", Arr(self.data_entries.clone())),
            ("md5sums_cross_check", cross),
            ("issues", Arr(self.issues.iter().map(issue_json).collect())),
            ("coverage", obj(vec![
                ("status", s(if complete { "complete" } else { "partial" })),
                ("ar_members", n(self.members.len() as u64)),
                ("control_entries", n(self.control_entries)),
                ("data_entries", n(self.data_entries.len() as u64)),
                ("examined_control_bytes", n(self.examined_control)),
                ("examined_data_bytes", n(self.examined_data)),
            ])),
            ("limitations", Arr(self.limitations.iter().map(|item| s(item)).collect())),
        ])
    }
}

impl TarParse {
    fn clone_stop(&self) -> Option<Stop> {
        self.error.as_ref().map(|stop| Stop {
            kind: match stop.kind {
                StopKind::Malformed => StopKind::Malformed,
                StopKind::Truncated => StopKind::Truncated,
                StopKind::Unsupported => StopKind::Unsupported,
                StopKind::Capacity => StopKind::Capacity,
                StopKind::Allowance => StopKind::Allowance,
            },
            detail: stop.detail.clone(),
            boundary: stop.boundary,
            maximum: stop.maximum,
            allowance_label: stop.allowance_label,
        })
    }
}

fn artifact_path(artifact: &Json) -> String {
    artifact.get("path").and_then(Json::text).unwrap_or("").to_string()
}

fn envelope(path: &str, stop: Stop, partial: Option<Json>) -> String {
    match stop.kind {
        StopKind::Malformed | StopKind::Truncated | StopKind::Unsupported => format_envelope(path, &stop, partial),
        StopKind::Capacity => capacity_envelope(path, &stop, partial, false),
        StopKind::Allowance => capacity_envelope(path, &stop, partial, true),
    }
}

fn format_envelope(path: &str, stop: &Stop, partial: Option<Json>) -> String {
    let (title, kind, remediation) = match stop.kind {
        StopKind::Truncated => (
            "Truncated",
            "truncated",
            "The selected target's deb bytes end before a structure they declare. The request arguments are not at fault. Re-acquire the complete file and retry; do not pad or cut the bytes.",
        ),
        StopKind::Unsupported => (
            "Unsupported",
            "unsupported",
            "The selected target's deb form is outside what inspect_deb_package reads. Choose another operation or provider for this target.",
        ),
        _ => (
            "Malformed",
            "malformed",
            "The selected target's deb bytes break that format's rules where inspect_deb_package reads them. The request arguments are not at fault, so changing them will not help. Choose another operation or provider for this target, or select a well-formed copy.",
        ),
    };
    let message = format!("{title} deb target for {OP} at {path}: {}", stop.detail);
    let mut details = vec![
        ("operation", s(OP)),
        ("failure_kind", s(kind)),
        ("format", s("deb")),
    ];
    if let Some(partial) = partial {
        details.push(("diagnostics", obj(vec![("partial", partial)])));
    }
    crate::evidence_bundle::admission::envelope(
        "unsupported_target",
        "unsupported_target",
        &message,
        false,
        remediation,
        None,
        Some(obj(details)),
    )
}

fn capacity_envelope(path: &str, stop: &Stop, partial: Option<Json>, allowance: bool) -> String {
    let reason = format!("Selected artifact {path}: {}", stop.detail);
    let message = format!("Resource constraint during {OP}: {reason}");
    let resource = if stop.boundary == "max_file_bytes" { "file-size" } else { "capacity" };
    let mut details = vec![
        ("operation", s(OP)),
        ("resource", s(resource)),
        ("reason", s(&reason)),
        ("reported_limits", obj(vec![
            ("boundary", s(stop.boundary)),
            ("maximum", n(stop.maximum)),
        ])),
    ];
    if allowance {
        details.push(("fixedAllowance", obj(vec![
            ("name", s(stop.allowance_label)),
            ("kind", s("parser")),
            ("limit", n(stop.maximum)),
        ])));
    }
    if let Some(partial) = partial {
        details.push(("diagnostics", obj(vec![("partial", partial)])));
    }
    let remediation = if allowance {
        format!(
            "{} is a fixed allowance. Worker memory limits, inherited limits, and additional host memory do not raise it. Select another complete input within the allowance when that preserves the needed observation. Repeating the unchanged request fails the same way.",
            stop.allowance_label
        )
    } else {
        "Raise the reported budget within its maximum, or select a smaller complete input, then retry. Repeating the unchanged request fails the same way.".to_string()
    };
    crate::evidence_bundle::admission::envelope(
        "resource_constraint",
        "resource_constraint",
        &message,
        false,
        &remediation,
        None,
        Some(obj(details)),
    )
}

fn host_io(path: &str, detail: &str) -> String {
    let message = format!("Unreadable deb target for {OP} at {path}: {detail}");
    crate::evidence_bundle::admission::envelope(
        "host_io_failed",
        "execution_failure",
        &message,
        false,
        "The host could not read the target. Check the device and file before retrying.",
        None,
        Some(obj(vec![
            ("operation", s(OP)),
            ("failure_kind", s("io")),
            ("format", s("deb")),
        ])),
    )
}

fn format_stop(kind: StopKind, detail: impl Into<String>) -> Stop {
    Stop { kind, detail: detail.into(), boundary: "", maximum: 0, allowance_label: "" }
}

fn capacity_stop(boundary: &'static str, maximum: u64, detail: impl Into<String>) -> Stop {
    Stop { kind: StopKind::Capacity, detail: detail.into(), boundary, maximum, allowance_label: "" }
}

fn allowance_stop(boundary: &'static str, label: &'static str, maximum: u64, detail: impl Into<String>) -> Stop {
    Stop { kind: StopKind::Allowance, detail: detail.into(), boundary, maximum, allowance_label: label }
}

fn parse_ar(bytes: &[u8], max_members: usize) -> Result<(Vec<Member>, Option<Stop>), Stop> {
    if bytes.len() < AR_MAGIC.len() || &bytes[..AR_MAGIC.len()] != AR_MAGIC {
        return Err(format_stop(StopKind::Malformed, "File does not begin with Debian ar magic !<arch>\\n."));
    }
    let mut members = Vec::new();
    let mut offset = AR_MAGIC.len();
    let mut string_table: Option<Vec<u8>> = None;
    while offset < bytes.len() {
        if offset + AR_HEADER > bytes.len() {
            if bytes[offset..].iter().all(|byte| *byte == 0) {
                break;
            }
            return Ok((members, Some(format_stop(StopKind::Truncated, "ar member header extends past the end of the file."))));
        }
        let header = &bytes[offset..offset + AR_HEADER];
        if header[58] != 0x60 || header[59] != 0x0a {
            return Ok((members, Some(format_stop(StopKind::Malformed, "ar member header is missing the `\\n terminator."))));
        }
        let raw_name = latin1(&header[..16]);
        let size = match parse_decimal(&trim_field(&latin1(&header[48..58]))) {
            Some(size) => size,
            None => return Ok((members, Some(format_stop(StopKind::Malformed, "ar member size is not a decimal integer.")))),
        };
        let mut data_start = offset + AR_HEADER;
        let mut name = trim_field(&raw_name);
        let mut data_size = size;
        if let Some(rest) = name.strip_prefix("#1/") {
            let name_length = match js_nonneg(rest) {
                Some(value) if value <= size => value,
                _ => return Ok((members, Some(format_stop(StopKind::Malformed, "BSD ar long name length is invalid.")))),
            };
            if name_length > MAX_AR_NAME as u64 {
                return Ok((members, Some(name_allowance(name_length))));
            }
            let name_length = name_length as usize;
            if data_start.saturating_add(name_length) > bytes.len() {
                return Ok((members, Some(format_stop(StopKind::Truncated, "BSD ar long name extends past the end of the file."))));
            }
            name = trim_field(&latin1(&bytes[data_start..data_start + name_length]));
            data_start += name_length;
            data_size = size - name_length as u64;
        } else if name == "//" {
            let end = data_start.saturating_add(size as usize);
            if size > usize::MAX as u64 || end > bytes.len() {
                return Ok((members, Some(format_stop(StopKind::Truncated, "GNU ar string table extends past the end of the file."))));
            }
            string_table = Some(bytes[data_start..end].to_vec());
        } else if is_gnu_ref(&name) {
            let table = match string_table.as_ref() {
                Some(table) => table,
                None => return Ok((members, Some(format_stop(StopKind::Malformed, "GNU ar long name refers to a missing string table.")))),
            };
            let index = name[1..].parse::<usize>().unwrap_or(usize::MAX);
            match gnu_long_name(table, index) {
                Ok(resolved) => name = resolved,
                Err(stop) => return Ok((members, Some(stop))),
            }
        } else if let Some(stripped) = name.strip_suffix('/') {
            name = stripped.to_string();
        }
        let data_end = data_start.saturating_add(data_size as usize);
        if data_size > usize::MAX as u64 || data_end > bytes.len() {
            return Ok((members, Some(format_stop(StopKind::Truncated, format!("ar member {name} declares {data_size} bytes past the end of the file.")))));
        }
        let stored_end = offset + AR_HEADER + size as usize;
        let next = stored_end + (size as usize % 2);
        if size > usize::MAX as u64 || next > bytes.len() {
            return Ok((members, Some(format_stop(StopKind::Truncated, format!("ar member {name} is missing its padding byte at the end of the file.")))));
        }
        if members.len() >= max_members {
            return Ok((members, Some(capacity_stop(
                "max_ar_members",
                max_members as u64,
                format!("ar member count exceeds the selected max_ar_members budget of {max_members}."),
            ))));
        }
        let payload = bytes[data_start..data_end].to_vec();
        members.push(Member {
            role: member_role(&name),
            name,
            size: data_size,
            offset: data_start as u64,
            bytes: payload,
        });
        offset = next;
    }
    Ok((members, None))
}

fn name_allowance(length: u64) -> Stop {
    allowance_stop(
        "ar_member_name_bytes",
        "The ar member name allowance",
        MAX_AR_NAME as u64,
        format!("ar member name of {length} bytes exceeds the {MAX_AR_NAME}-byte name limit."),
    )
}

fn gnu_long_name(table: &[u8], index: usize) -> Result<String, Stop> {
    if index >= table.len() {
        return Err(format_stop(
            StopKind::Malformed,
            format!("GNU ar long name offset {index} is outside the {}-byte string table.", table.len()),
        ));
    }
    let mut end = table[index..].iter().position(|byte| *byte == b'\n').map(|at| index + at).unwrap_or(table.len());
    if end > index && table[end - 1] == b'/' {
        end -= 1;
    }
    if end - index > MAX_AR_NAME {
        return Err(name_allowance((end - index) as u64));
    }
    let name = trim_field(&latin1(&table[index..end]));
    if name.is_empty() {
        return Err(format_stop(
            StopKind::Malformed,
            format!("GNU ar long name offset {index} names an empty string-table entry."),
        ));
    }
    Ok(name)
}

fn is_gnu_ref(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next() == Some('/') && chars.next().is_some_and(|c| c.is_ascii_digit()) && chars.all(|c| c.is_ascii_digit())
}

fn member_role(name: &str) -> &'static str {
    let base = name.strip_suffix('/').unwrap_or(name).to_ascii_lowercase();
    if base == "debian-binary" {
        "debian-binary"
    } else if base == "control.tar" || base.starts_with("control.tar.") {
        "control"
    } else if base == "data.tar" || base.starts_with("data.tar.") {
        "data"
    } else {
        "unknown"
    }
}

fn compression_from_name(name: &str) -> &'static str {
    let base = name.strip_suffix('/').unwrap_or(name).to_ascii_lowercase();
    if base.ends_with(".tar.gz") || base.ends_with(".tar.gzip") {
        "gzip"
    } else if base.ends_with(".tar.zst") || base.ends_with(".tar.zstd") {
        "zstd"
    } else if base.ends_with(".tar.xz") {
        "xz"
    } else if base.ends_with(".tar.bz2") || base.ends_with(".tar.bzip2") {
        "bzip2"
    } else if base.ends_with(".tar.lzma") {
        "lzma"
    } else if base.ends_with(".tar") {
        "none"
    } else {
        "unknown"
    }
}

fn detect_compression(name: &str, bytes: &[u8]) -> &'static str {
    let from_name = compression_from_name(name);
    if from_name != "unknown" && from_name != "none" {
        return from_name;
    }
    if bytes.len() >= 3 && bytes[0] == 0x1f && bytes[1] == 0x8b && bytes[2] == 0x08 {
        return "gzip";
    }
    if bytes.len() >= 4 && bytes.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return "zstd";
    }
    if bytes.len() >= 6 && bytes.starts_with(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]) {
        return "xz";
    }
    if bytes.len() >= 3 && bytes.starts_with(b"BZh") {
        return "bzip2";
    }
    if from_name == "none" { "none" } else { "unknown" }
}

fn expand_archive(name: &str, role: &str, compression: &str, bytes: &[u8], limit: usize) -> Result<Vec<u8>, Stop> {
    let resource = if role == "control" { "max_control_bytes" } else { "max_data_bytes" };
    let oversize = |expanded: bool| {
        capacity_stop(
            resource,
            limit as u64,
            format!("{name} {} the selected {resource} budget of {limit}.", if expanded { "expands past" } else { "exceeds" }),
        )
    };
    if compression == "bzip2" || compression == "lzma" {
        return Err(format_stop(
            StopKind::Unsupported,
            format!("{name} is {compression}-compressed; this reader has no {compression} decoder."),
        ));
    }
    if compression == "xz" {
        return match crate::artifact_formats::xz_bounded(bytes, limit, XZ_DICT_MAX) {
            Ok(value) => Ok(value),
            Err(error) => Err(map_xz(name, limit, resource, &error)),
        };
    }
    if compression == "gzip" {
        return match crate::artifact_formats::gzip_bounded(bytes, limit) {
            Ok(value) => Ok(value),
            Err(error) if error == "too_large" => Err(oversize(true)),
            Err(_) => Err(format_stop(StopKind::Malformed, format!("{name} is not a readable gzip stream."))),
        };
    }
    if compression == "zstd" {
        return match crate::artifact_formats::zstd_bounded(bytes, limit) {
            Ok(value) => Ok(value),
            Err(error) => Err(map_zstd(name, limit, resource, &error)),
        };
    }
    if bytes.len() > limit {
        return Err(oversize(false));
    }
    Ok(bytes.to_vec())
}

fn map_xz(name: &str, limit: usize, resource: &'static str, error: &str) -> Stop {
    if let Some(rest) = error.strip_prefix("xz dictionary ") {
        if let Some((dict, _)) = rest.split_once(" exceeds fixed allowance ") {
            let bytes = dict.parse::<u64>().unwrap_or(0);
            return allowance_stop(
                "xz_dictionary_bytes",
                "The XZ LZMA2 dictionary allowance",
                XZ_DICT_MAX,
                format!("{name} requires an XZ LZMA2 dictionary of {bytes} bytes, above the fixed {} MiB allowance; the stream is not necessarily corrupt.", XZ_DICT_MAX / (1024 * 1024)),
            );
        }
    }
    let lower = error.to_ascii_lowercase();
    if lower.contains("ceiling") || lower.contains("exceeds the budget") || lower.contains("exceeds the decoder budget") || lower.contains("decoded-byte") {
        return capacity_stop(resource, limit as u64, format!("{name} expands past the selected {resource} budget of {limit}."));
    }
    if lower.contains("truncated") || lower.contains("missing") || lower.contains("end marker") {
        return format_stop(StopKind::Truncated, format!("{name} is a truncated xz stream."));
    }
    format_stop(StopKind::Malformed, format!("{name} is not a readable xz stream."))
}

fn map_zstd(name: &str, limit: usize, resource: &'static str, error: &str) -> Stop {
    if error.contains("frame window of") {
        return allowance_stop(
            "zstd_window_bytes",
            "The Zstandard decoder window allowance",
            ZSTD_WINDOW_MAX,
            format!("{name} requires a Zstandard decoder window above the fixed {} MiB allowance; the stream is not necessarily corrupt.", ZSTD_WINDOW_MAX / (1024 * 1024)),
        );
    }
    let lower = error.to_ascii_lowercase();
    if lower.contains("ceiling")
        || lower.contains("exceeds the remaining")
        || lower.contains("exceeds the frame limit")
        || lower.contains("decoded to more than")
        || lower.contains("expands beyond")
    {
        return capacity_stop(resource, limit as u64, format!("{name} expands past the selected {resource} budget of {limit}."));
    }
    format_stop(StopKind::Malformed, format!("{name} is not a readable Zstandard stream."))
}

struct Pax {
    path: Option<String>,
    linkpath: Option<String>,
    size: Option<String>,
    uid: Option<String>,
    gid: Option<String>,
    uname: Option<String>,
    gname: Option<String>,
}

impl Pax {
    fn new() -> Self {
        Self { path: None, linkpath: None, size: None, uid: None, gid: None, uname: None, gname: None }
    }
    fn get(&self, key: &str) -> Option<&str> {
        match key {
            "path" => self.path.as_deref(),
            "linkpath" => self.linkpath.as_deref(),
            "size" => self.size.as_deref(),
            "uid" => self.uid.as_deref(),
            "gid" => self.gid.as_deref(),
            "uname" => self.uname.as_deref(),
            "gname" => self.gname.as_deref(),
            _ => None,
        }
    }
    fn set(&mut self, key: &str, value: String) {
        let slot = match key {
            "path" => &mut self.path,
            "linkpath" => &mut self.linkpath,
            "size" => &mut self.size,
            "uid" => &mut self.uid,
            "gid" => &mut self.gid,
            "uname" => &mut self.uname,
            "gname" => &mut self.gname,
            _ => return,
        };
        *slot = Some(value);
    }
    fn clear_key(&mut self, key: &str) {
        match key {
            "path" => self.path = None,
            "linkpath" => self.linkpath = None,
            "size" => self.size = None,
            "uid" => self.uid = None,
            "gid" => self.gid = None,
            "uname" => self.uname = None,
            "gname" => self.gname = None,
            _ => {}
        }
    }
    fn clear(&mut self) {
        *self = Self::new();
    }
}

fn parse_tar(bytes: &[u8], max_entries: usize, member_name: &str, byte_resource: &'static str, byte_maximum: usize, keep_files: bool) -> TarParse {
    let mut entries = Vec::new();
    let mut files = HashMap::new();
    let mut offset = 0usize;
    let mut longname: Option<String> = None;
    let mut longlink: Option<String> = None;
    let mut longname_bad = false;
    let mut longlink_bad = false;
    let mut undecodable = 0u64;
    let mut pax = Pax::new();
    let mut global = Pax::new();
    let mut extensions = 0u64;
    let mut pax_bad = HashSet::new();
    let mut global_bad = HashSet::new();
    let mut global_uid: Option<u64> = None;
    let mut global_gid: Option<u64> = None;
    let mut global_size: Option<Result<u64, ()>> = None;
    let mut charged = bytes.len() as u64;
    let fail = |entries, files, undecodable, stop| TarParse { entries, files, undecodable, error: Some(stop) };
    while offset + TAR_BLOCK <= bytes.len() {
        let header = &bytes[offset..offset + TAR_BLOCK];
        if header.iter().all(|byte| *byte == 0) {
            return TarParse { entries, files, undecodable, error: None };
        }
        if !tar_checksum(header) {
            return fail(entries, files, undecodable, format_stop(StopKind::Malformed, format!("tar header checksum failed in {member_name} at offset {offset}.")));
        }
        let type_flag = header[156];
        if type_flag == b'S' {
            return fail(entries, files, undecodable, format_stop(StopKind::Unsupported, format!("{member_name} has a GNU sparse entry at offset {offset}; this reader does not expand sparse files.")));
        }
        let extension = matches!(type_flag, b'L' | b'K' | b'x' | b'g');
        let size = if !extension {
            if let Some(text) = pax.size.as_deref() {
                match pax_id(text) {
                    Some(value) => Some(value),
                    None => return fail(entries, files, undecodable, format_stop(StopKind::Malformed, format!("PAX size record is not a decimal byte count in {member_name} at offset {offset}."))),
                }
            } else if let Some(global_value) = global_size.as_ref() {
                match global_value {
                    Err(()) => return fail(entries, files, undecodable, format_stop(StopKind::Malformed, format!("PAX size record is not a decimal byte count in {member_name} at offset {offset}."))),
                    Ok(value) => Some(*value),
                }
            } else {
                tar_u64(&header[124..136])
            }
        } else {
            tar_u64(&header[124..136])
        };
        let Some(size) = size else {
            return fail(entries, files, undecodable, format_stop(StopKind::Malformed, format!("tar size field is unreadable in {member_name} at offset {offset}.")));
        };
        let prefix = if tar_dialect(header) == Some("ustar") { tar_text(&header[345..500]) } else { (String::new(), false) };
        let raw_name = tar_text(&header[..100]);
        let header_name = if prefix.0.is_empty() { raw_name.0.clone() } else { format!("{}/{}", prefix.0, raw_name.0) };
        let raw_path = pax.path.clone().or_else(|| global.path.clone()).or_else(|| longname.clone()).unwrap_or_else(|| header_name.clone());
        let stored = if extension { size } else { stored_bytes(type_flag, &raw_path, size) };
        let data_start = offset + TAR_BLOCK;
        if stored > usize::MAX as u64 || data_start.saturating_add(stored as usize) > bytes.len() {
            return fail(entries, files, undecodable, format_stop(StopKind::Truncated, format!("tar member in {member_name} extends past the end of the archive.")));
        }
        let payload = bytes[data_start..data_start + stored as usize].to_vec();
        if extension {
            extensions += 1;
            if extensions > MAX_EXTENSIONS {
                return fail(entries, files, undecodable, allowance_stop(
                    "tar_extension_headers",
                    "The tar extension header allowance",
                    MAX_EXTENSIONS,
                    format!("{member_name} has more than {MAX_EXTENSIONS} extension headers before an entry at offset {offset}."),
                ));
            }
        }
        if type_flag == b'L' {
            let decoded = tar_text(&payload);
            longname = Some(decoded.0);
            longname_bad = decoded.1;
            offset = data_start + padded_size(size as usize);
            continue;
        }
        if type_flag == b'K' {
            let decoded = tar_text(&payload);
            longlink = Some(decoded.0);
            longlink_bad = decoded.1;
            offset = data_start + padded_size(size as usize);
            continue;
        }
        if type_flag == b'x' || type_flag == b'g' {
            let mut fields = Pax::new();
            let mut bad = HashSet::new();
            let mut sparse = false;
            if let Some(at) = walk_pax(&payload, |key, value| {
                if key.starts_with("GNU.sparse.") {
                    sparse = true;
                }
                if !is_pax_key(key) {
                    return;
                }
                let decoded = tar_value(value);
                if decoded.1 { bad.insert(key.to_string()); } else { bad.remove(key); }
                fields.set(key, decoded.0);
            }) {
                return fail(entries, files, undecodable, format_stop(StopKind::Malformed, format!("PAX extended header in {member_name} at offset {offset} has an unreadable record at byte {at}.")));
            }
            if sparse {
                return fail(entries, files, undecodable, format_stop(StopKind::Unsupported, format!("{member_name} has a GNU sparse entry at offset {offset}; this reader does not expand sparse files.")));
            }
            let is_global = type_flag == b'g';
            for key in ["path", "linkpath", "size", "uid", "gid", "uname", "gname"] {
                let Some(value) = fields.get(key).map(str::to_string) else { continue };
                if is_global && value.is_empty() {
                    global.clear_key(key);
                    global_bad.remove(key);
                    continue;
                }
                if is_global {
                    global.set(key, value);
                    if bad.contains(key) { global_bad.insert(key.to_string()); } else { global_bad.remove(key); }
                } else {
                    pax.set(key, value);
                    if bad.contains(key) { pax_bad.insert(key.to_string()); } else { pax_bad.remove(key); }
                }
            }
            if is_global {
                global_uid = global.uid.as_deref().and_then(pax_id);
                global_gid = global.gid.as_deref().and_then(pax_id);
                global_size = match global.size.as_deref() {
                    None => None,
                    Some(text) => Some(pax_id(text).ok_or(())),
                };
            }
            offset = data_start + padded_size(size as usize);
            continue;
        }
        if entries.len() >= max_entries {
            let resource = if member_name.starts_with("control") { "max_control_entries" } else { "max_data_entries" };
            return fail(entries, files, undecodable, capacity_stop(resource, max_entries as u64, format!("tar entry count in {member_name} exceeds the selected budget of {max_entries}.")));
        }
        for key in ["path", "linkpath", "uname", "gname"] {
            if pax.get(key).is_none() {
                if let Some(inherited) = global.get(key) {
                    charged += utf16_len(inherited) as u64;
                }
            }
        }
        if charged > byte_maximum as u64 {
            return fail(entries, files, undecodable, capacity_stop(
                byte_resource,
                byte_maximum as u64,
                format!("global PAX text repeated into {member_name} entries exceeds the selected {byte_resource} budget of {byte_maximum} at offset {offset}."),
            ));
        }
        let path_source = pax.path.clone().or_else(|| global.path.clone()).or_else(|| longname.clone()).unwrap_or_else(|| header_name.clone());
        let logical = logical_tar_path(&path_source);
        let header_link = tar_text(&header[157..257]);
        let link_text = pax.linkpath.clone().or_else(|| global.linkpath.clone()).or_else(|| longlink.clone()).unwrap_or(header_link.0);
        let link = if link_text.is_empty() { None } else { Some(link_text) };
        let name_bad = if pax.path.is_some() {
            pax_bad.contains("path")
        } else if global.path.is_some() {
            global_bad.contains("path")
        } else if longname.is_none() {
            raw_name.1 || prefix.1
        } else {
            longname_bad
        };
        let link_bad = if pax.linkpath.is_some() {
            pax_bad.contains("linkpath")
        } else if global.linkpath.is_some() {
            global_bad.contains("linkpath")
        } else if longlink.is_none() {
            header_link.1
        } else {
            longlink_bad
        };
        if name_bad || link_bad {
            undecodable += 1;
        }
        let mode_number = tar_u64(&header[100..108]);
        let uid = if pax.uid.is_some() { pax.uid.as_deref().and_then(pax_id) } else { global_uid }.or_else(|| tar_u64(&header[108..116]));
        let gid = if pax.gid.is_some() { pax.gid.as_deref().and_then(pax_id) } else { global_gid }.or_else(|| tar_u64(&header[116..124]));
        let user = nonempty_text(pax.uname.clone().or_else(|| global.uname.clone()).unwrap_or_else(|| trim_field(&latin1(&header[265..297]))));
        let group = nonempty_text(pax.gname.clone().or_else(|| global.gname.clone()).unwrap_or_else(|| trim_field(&latin1(&header[297..329]))));
        let kind = if is_directory(type_flag, &raw_path) { "directory" } else { tar_type(type_flag) };
        let entry_path = if logical.is_empty() { ".".to_string() } else { logical };
        let link_target = if kind == "symlink" || kind == "hardlink" { link } else { None };
        if kind == "file" && keep_files {
            files.insert(entry_path.clone(), payload);
        }
        entries.push(TarEntry {
            path: entry_path,
            kind,
            mode: mode_number.map(|value| format!("{value:04o}")),
            size: stored,
            uid,
            gid,
            user,
            group,
            link_target,
        });
        longname = None;
        longlink = None;
        longname_bad = false;
        longlink_bad = false;
        pax.clear();
        extensions = 0;
        pax_bad.clear();
        offset = data_start + padded_size(stored as usize);
    }
    if offset != bytes.len() {
        let at = offset.min(bytes.len());
        return fail(entries, files, undecodable, format_stop(StopKind::Truncated, format!("{member_name} ends inside a tar block at offset {at}.")));
    }
    TarParse { entries, files, undecodable, error: None }
}

fn stored_bytes(flag: u8, name: &str, size: u64) -> u64 {
    if is_directory(flag, name) || matches!(flag, b'2' | b'3' | b'4' | b'6') { 0 } else { size }
}

fn is_directory(flag: u8, name: &str) -> bool {
    flag == b'5' || (flag == 0 && name.ends_with('/'))
}

fn tar_type(flag: u8) -> &'static str {
    match flag {
        b'0' | 0 | b'7' => "file",
        b'1' => "hardlink",
        b'2' => "symlink",
        b'3' => "character",
        b'4' => "block",
        b'5' => "directory",
        b'6' => "fifo",
        _ => "unknown",
    }
}

fn padded_size(size: usize) -> usize {
    size.div_ceil(TAR_BLOCK).saturating_mul(TAR_BLOCK)
}

fn tar_dialect(block: &[u8]) -> Option<&'static str> {
    if block.len() < 265 { return None; }
    let magic = &block[257..265];
    if magic.starts_with(b"ustar\0") { Some("ustar") } else if magic == b"ustar  \0" { Some("gnu") } else { None }
}

fn tar_checksum(block: &[u8]) -> bool {
    if block.len() < TAR_BLOCK { return false; }
    let Some(declared) = parse_tar_number(&block[148..156]) else { return false };
    let mut unsigned = 0i128;
    let mut signed = 0i128;
    for (index, byte) in block.iter().take(TAR_BLOCK).enumerate() {
        let value = if (148..156).contains(&index) { 0x20 } else { *byte };
        unsigned += value as i128;
        signed += if value >= 0x80 { value as i128 - 256 } else { value as i128 };
    }
    declared == unsigned || declared == signed
}

fn parse_tar_number(field: &[u8]) -> Option<i128> {
    if field.is_empty() { return None; }
    if field[0] & 0x80 != 0 {
        let mut value = i128::from(field[0] & 0x7f);
        for byte in &field[1..] {
            value = (value << 8) | i128::from(*byte);
        }
        let bits = field.len() * 8 - 1;
        if field[0] & 0x40 != 0 {
            value -= 1i128 << bits;
        }
        return Some(value);
    }
    let mut index = 0;
    while index < field.len() && field[index] == b' ' { index += 1; }
    let mut value = 0i128;
    let mut digits = 0;
    while index < field.len() {
        let byte = field[index];
        if (b'0'..=b'7').contains(&byte) {
            value = value * 8 + i128::from(byte - b'0');
            digits += 1;
            index += 1;
            continue;
        }
        if byte == 0 || byte == b' ' { break; }
        return None;
    }
    while index < field.len() {
        if field[index] != 0 && field[index] != b' ' { return None; }
        index += 1;
    }
    Some(if digits == 0 { 0 } else { value })
}

fn tar_u64(field: &[u8]) -> Option<u64> {
    let value = parse_tar_number(field)?;
    if value < 0 || value > MAX_SAFE as i128 { None } else { Some(value as u64) }
}

fn tar_text(bytes: &[u8]) -> (String, bool) {
    let end = bytes.iter().position(|byte| *byte == 0).unwrap_or(bytes.len());
    tar_value(&bytes[..end])
}

fn tar_value(bytes: &[u8]) -> (String, bool) {
    match std::str::from_utf8(bytes) {
        Ok(text) => (text.to_string(), false),
        Err(_) => (String::from_utf8_lossy(bytes).into_owned(), true),
    }
}

fn is_pax_key(key: &str) -> bool {
    matches!(key, "path" | "linkpath" | "size" | "uid" | "gid" | "uname" | "gname")
}

fn walk_pax(bytes: &[u8], mut on_record: impl FnMut(&str, &[u8])) -> Option<usize> {
    let mut offset = 0usize;
    while offset < bytes.len() {
        if bytes[offset] == 0 && bytes[offset..].iter().all(|byte| *byte == 0) {
            break;
        }
        let Some(space_at) = bytes[offset..].iter().position(|byte| *byte == b' ') else {
            return Some(offset);
        };
        if space_at > 20 { return Some(offset); }
        let length_text = latin1(&bytes[offset..offset + space_at]);
        if !length_text.bytes().next().is_some_and(|byte| (b'1'..=b'9').contains(&byte)) || !length_text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Some(offset);
        }
        let Ok(length) = length_text.parse::<usize>() else { return Some(offset); };
        let end = offset.saturating_add(length);
        if end > bytes.len() || end <= offset + space_at + 1 { return Some(offset); }
        if bytes[end - 1] != b'\n' { return Some(offset); }
        let body = &bytes[offset + space_at + 1..end - 1];
        let Some(equals) = body.iter().position(|byte| *byte == b'=') else { return Some(offset); };
        if equals == 0 { return Some(offset); }
        let key = String::from_utf8_lossy(&body[..equals]).into_owned();
        on_record(&key, &body[equals + 1..]);
        offset = end;
    }
    None
}

fn pax_id(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) { return None; }
    let value = text.parse::<u64>().ok()?;
    if value > MAX_SAFE { None } else { Some(value) }
}

fn logical_tar_path(name: &str) -> String {
    let mut rest = name;
    while let Some(stripped) = rest.strip_prefix("./") {
        rest = stripped;
    }
    rest.trim_end_matches('/').to_string()
}

fn parse_control(tar: &TarParse, issues: &mut Vec<Issue>, limitations: &mut Vec<String>) -> Result<(bool, Json, Option<String>), Stop> {
    let bytes = tar.files.get("control");
    let text = bytes.and_then(|bytes| std::str::from_utf8(bytes).ok());
    let fields = text.map(|text| deb822_first(text));
    let text_field = |name: &str| -> Option<String> {
        fields.as_ref().and_then(|map| map.get(name)).and_then(|value| nonempty_text(value.clone()))
    };
    let version_text = text_field("version");
    let mut version = Null;
    if let Some(raw) = version_text {
        let parsed = parse_debian_version(&raw);
        if parsed.1.is_empty() || parsed.3.as_deref() == Some("") {
            issues.push(control_issue("Version", "Version has an empty upstream version or Debian revision."));
        } else {
            version = obj(vec![
                ("raw", s(&parsed.0)),
                ("epoch", parsed.2.map(n).unwrap_or(Null)),
                ("upstream", s(&parsed.1)),
                ("revision", opt_text(parsed.3.as_deref().filter(|item| !item.is_empty()))),
            ]);
        }
    }
    let installed_text = text_field("installed-size");
    let mut installed = Null;
    if let Some(text) = installed_text {
        match parse_decimal(&text) {
            Some(value) => installed = n(value),
            None => issues.push(control_issue("Installed-Size", "Installed-Size is not a non-negative integer.")),
        }
    }
    let essential_text = text_field("essential");
    let mut essential = Null;
    if let Some(text) = essential_text {
        match text.to_ascii_lowercase().as_str() {
            "yes" => essential = Bool(true),
            "no" => essential = Bool(false),
            _ => issues.push(control_issue("Essential", "Essential is not yes or no.")),
        }
    }
    let description = text_field("description");
    let description_summary = description.as_deref().map(|text| {
        let line = text.split('\n').next().unwrap_or("");
        js_trim(line)
    }).filter(|text| !text.is_empty());
    if let Some(map) = fields.as_ref() {
        if relationship_over_budget(map) {
            return Err(allowance_stop(
                "relationship_alternatives",
                "The control relationship alternatives allowance",
                MAX_RELATION_ITEMS,
                format!("control relationship fields declare more than {MAX_RELATION_ITEMS} alternatives or restriction items."),
            ));
        }
    }
    let mut relationships = Vec::new();
    if let Some(map) = fields.as_ref() {
        for (key, display) in RELATION_FIELDS {
            let Some(raw) = map.get(&display.to_ascii_lowercase()) else {
                relationships.push((key, Null));
                continue;
            };
            let (groups, unread, first) = parse_relationship(raw);
            if let Some(first) = first {
                let excerpt = ellipsis(&first, 120);
                issues.push(control_issue(display, format!("{display} has {unread} unreadable alternative(s); the first is {}.", json_string(&excerpt))));
            }
            relationships.push((key, Arr(groups)));
        }
    } else {
        for (key, _) in RELATION_FIELDS {
            relationships.push((key, Null));
        }
    }
    let conffiles = listed_file(tar, "conffiles");
    let md5sums = listed_file(tar, "md5sums");
    let mut scripts = Vec::new();
    for name in SCRIPTS {
        if let Some(bytes) = tar.files.get(name) {
            scripts.push(obj(vec![
                ("name", s(name)),
                ("interpreter", opt_text(interpreter_line(bytes).as_deref())),
                ("bytes", n(bytes.len() as u64)),
            ]));
        }
    }
    if bytes.is_some() && text.is_none() {
        issues.push(control_issue("control", "control is not valid UTF-8."));
    }
    let (homepage, redacted) = redact_homepage(text_field("homepage"));
    if redacted {
        limitations.push("Transport credentials were redacted from the Homepage URL.".into());
    }
    let control = obj(vec![
        ("package", opt_text(text_field("package").as_deref())),
        ("version", version),
        ("architecture", opt_text(text_field("architecture").as_deref())),
        ("maintainer", opt_text(text_field("maintainer").as_deref())),
        ("installed_size", installed),
        ("section", opt_text(text_field("section").as_deref())),
        ("priority", opt_text(text_field("priority").as_deref())),
        ("homepage", opt_text(homepage.as_deref())),
        ("description_summary", opt_text(description_summary.as_deref())),
        ("source", opt_text(text_field("source").as_deref())),
        ("multi_arch", opt_text(text_field("multi-arch").as_deref())),
        ("essential", essential),
        ("relationships", obj(relationships)),
        ("conffiles", obj(vec![("present", Bool(conffiles.0)), ("count", conffiles.1.map(n).unwrap_or(Null))])),
        ("md5sums", obj(vec![("present", Bool(md5sums.0)), ("count", md5sums.1.map(n).unwrap_or(Null))])),
        ("maintainer_scripts", Arr(scripts)),
    ]);
    Ok((text.is_some(), control, md5sums.2))
}

fn relationship_over_budget(map: &HashMap<String, String>) -> bool {
    let mut counted = 0u64;
    for (_, display) in RELATION_FIELDS {
        let Some(raw) = map.get(&display.to_ascii_lowercase()) else { continue };
        counted += count_relationship_items(raw, MAX_RELATION_ITEMS.saturating_sub(counted));
        if counted > MAX_RELATION_ITEMS {
            return true;
        }
    }
    false
}

fn control_issue(field: &str, detail: impl Into<String>) -> Issue {
    Issue { kind: "malformed", member: Some("control.tar".into()), field: Some(field.into()), detail: detail.into() }
}

fn listed_file(tar: &TarParse, name: &str) -> (bool, Option<u64>, Option<String>) {
    let Some(bytes) = tar.files.get(name) else { return (false, None, None); };
    let Some(text) = std::str::from_utf8(bytes).ok() else { return (true, None, None); };
    (true, Some(count_nonempty_lines(text)), Some(text.to_string()))
}

fn count_nonempty_lines(text: &str) -> u64 {
    let mut count = 0u64;
    let mut live = false;
    for ch in text.chars() {
        if ch == '\n' {
            if live { count += 1; }
            live = false;
            continue;
        }
        if live { continue; }
        let code = ch as u32;
        if code <= 0x20 {
            if !matches!(ch, ' ' | '\t' | '\r' | '\u{0b}' | '\u{0c}') {
                live = true;
            }
            continue;
        }
        if code < 0x80 || js_trim(&ch.to_string()).len() > 0 {
            live = true;
        }
    }
    if live { count += 1; }
    count
}

fn interpreter_line(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 2 || bytes[0] != b'#' || bytes[1] != b'!' { return None; }
    let end = bytes.iter().position(|byte| *byte == b'\n').unwrap_or(bytes.len());
    let line = std::str::from_utf8(&bytes[2..end]).ok()?;
    let interpreter = js_trim(line.strip_suffix('\r').unwrap_or(line));
    if interpreter.is_empty() { None } else { Some(interpreter) }
}

fn deb822_first(text: &str) -> HashMap<String, String> {
    let mut current: HashMap<String, String> = HashMap::new();
    let mut order = Vec::new();
    let mut last: Option<String> = None;
    let finish = |current: &mut HashMap<String, String>| {
        for value in current.values_mut() {
            while value.ends_with('\n') {
                value.pop();
            }
        }
    };
    for line in text.split('\n') {
        let after_cr = line.trim_start_matches('\r');
        if after_cr.is_empty() {
            if !current.is_empty() {
                finish(&mut current);
                return current;
            }
            last = None;
            continue;
        }
        if line.starts_with('#') { continue; }
        let continued = after_cr.starts_with([' ', '\t', '\u{0b}', '\u{0c}']) && last.is_some();
        if continued {
            let content = trim_deb822(line);
            let key = last.clone().unwrap_or_default();
            let previous = current.get(&key).cloned().unwrap_or_default();
            let next = if previous.is_empty() && line.starts_with(' ') {
                content
            } else {
                format!("{previous}\n{content}")
            };
            if !current.contains_key(&key) { order.push(key.clone()); }
            current.insert(key, next);
        } else {
            let Some(colon) = line.find(':') else { continue };
            if colon == 0 { continue; }
            let name = trim_deb822(&line[..colon]).to_ascii_lowercase();
            if name.is_empty() { continue; }
            let value = trim_deb822(&line[colon + 1..]);
            if !current.contains_key(&name) { order.push(name.clone()); }
            current.insert(name.clone(), value);
            last = Some(name);
        }
    }
    finish(&mut current);
    let _ = order;
    current
}

fn parse_debian_version(raw: &str) -> (String, String, Option<u64>, Option<String>) {
    let trimmed = js_trim(raw);
    let (epoch_text, rest) = match trimmed.split_once(':') {
        Some((epoch, rest)) => (Some(epoch), rest.to_string()),
        None => (None, trimmed.clone()),
    };
    let epoch = match epoch_text {
        Some(text) if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) => text.parse::<u64>().ok().filter(|value| *value <= MAX_SAFE),
        _ => None,
    };
    match rest.rfind('-') {
        None => (trimmed, rest, epoch, None),
        Some(dash) => {
            let upstream = rest[..dash].to_string();
            let revision = rest[dash + 1..].to_string();
            (trimmed, upstream, epoch, Some(revision))
        }
    }
}

fn count_relationship_items(value: &str, limit: u64) -> u64 {
    if value.is_empty() { return 0; }
    let chars: Vec<char> = value.chars().collect();
    let mut items = 1u64;
    if items > limit { return items; }
    let mut delimiter = 0u32;
    let mut in_token = false;
    for ch in chars {
        let code = ch as u32;
        if delimiter == 0x29 {
            if code == 0x29 {
                delimiter = 0;
            } else if code == 0x2c || code == 0x7c {
                delimiter = 0;
                items += 1;
            }
        } else if delimiter != 0 {
            if code == delimiter {
                delimiter = 0;
                in_token = false;
            } else if code == 0x2c || code == 0x7c {
                delimiter = 0;
                in_token = false;
                items += 1;
            } else if is_rel_space(ch) {
                in_token = false;
            } else if !in_token {
                in_token = true;
                items += 1;
            }
        } else if code == 0x2c || code == 0x7c {
            items += 1;
        } else if code == 0x28 {
            delimiter = 0x29;
        } else if code == 0x5b {
            delimiter = 0x5d;
            in_token = false;
        } else if code == 0x3c {
            delimiter = 0x3e;
            in_token = false;
        }
        if items > limit { return items; }
    }
    items
}

fn is_rel_space(ch: char) -> bool {
    let code = ch as u32;
    code == 0x20 || (0x09..=0x0d).contains(&code) || (code >= 0x80 && ch.is_whitespace())
}

fn parse_relationship(value: &str) -> (Vec<Json>, u64, Option<String>) {
    let mut groups = Vec::new();
    let mut unread = 0u64;
    let mut first = None;
    for group in value.split(',') {
        let trimmed = js_trim(group);
        if trimmed.is_empty() { continue; }
        let mut alternatives = Vec::new();
        for spec in trimmed.split('|') {
            match parse_dependency(spec) {
                Some(dep) => alternatives.push(dep_json(&dep)),
                None => {
                    unread += 1;
                    if first.is_none() { first = Some(js_trim(spec)); }
                }
            }
        }
        if !alternatives.is_empty() {
            groups.push(Arr(alternatives));
        }
    }
    (groups, unread, first)
}

fn parse_dependency(spec: &str) -> Option<Dep> {
    let mut rest = js_trim(spec);
    let (name, qualifier, used) = take_package_name(&rest)?;
    rest = js_trim(&rest[used..]);
    let mut operator = None;
    let mut version = None;
    if let Some(body) = rest.strip_prefix('(') {
        let close = body.find(')')?;
        let inner = js_trim(&body[..close]);
        let op = ["<<", "<=", "=", ">=", ">>"].iter().find(|op| inner.starts_with(*op))?;
        operator = Some((*op).to_string());
        let ver = js_trim(&inner[op.len()..]);
        if ver.is_empty() { return None; }
        version = Some(ver);
        rest = js_trim(&body[close + 1..]);
    }
    let mut negated = false;
    let mut architectures = Vec::new();
    let mut restricted = false;
    if let Some(body) = rest.strip_prefix('[') {
        let close = body.find(']')?;
        let inner = &body[..close];
        let tokens: Vec<&str> = inner.split(|ch: char| is_rel_space(ch)).filter(|token| !token.is_empty()).collect();
        if tokens.is_empty() { return None; }
        negated = tokens.iter().all(|token| token.starts_with('!'));
        let any_bang = tokens.iter().any(|token| token.starts_with('!'));
        if any_bang != negated { return None; }
        architectures = tokens.into_iter().map(|token| token.strip_prefix('!').unwrap_or(token).to_string()).collect();
        if architectures.iter().any(|item| item.is_empty()) { return None; }
        restricted = true;
        rest = js_trim(&body[close + 1..]);
    }
    if !rest.is_empty() { return None; }
    Some(Dep { name, arch_qualifier: qualifier, operator, version, negated, architectures, restricted })
}

fn take_package_name(text: &str) -> Option<(String, Option<String>, usize)> {
    let chars: Vec<char> = text.chars().collect();
    if chars.is_empty() || !is_pkg_start(chars[0]) { return None; }
    let mut index = 1;
    while index < chars.len() && is_pkg_rest(chars[index]) { index += 1; }
    let name: String = chars[..index].iter().collect();
    if index < chars.len() && chars[index] == ':' {
        let mut qual = index + 1;
        if qual < chars.len() && is_arch_start(chars[qual]) {
            qual += 1;
            while qual < chars.len() && is_arch_rest(chars[qual]) { qual += 1; }
            let qualifier: String = chars[index + 1..qual].iter().collect();
            let used = chars[..qual].iter().collect::<String>().len();
            return Some((name, Some(qualifier), used));
        }
    }
    let used = name.len();
    Some((name, None, used))
}

fn is_pkg_start(ch: char) -> bool { ch.is_ascii_alphanumeric() }
fn is_pkg_rest(ch: char) -> bool { ch.is_ascii_alphanumeric() || matches!(ch, '+' | '.' | '-') }
fn is_arch_start(ch: char) -> bool { ch.is_ascii_alphanumeric() }
fn is_arch_rest(ch: char) -> bool { ch.is_ascii_alphanumeric() || ch == '-' }

fn dep_json(dep: &Dep) -> Json {
    obj(vec![
        ("name", s(&dep.name)),
        ("arch_qualifier", opt_text(dep.arch_qualifier.as_deref())),
        ("operator", opt_text(dep.operator.as_deref())),
        ("version", opt_text(dep.version.as_deref())),
        ("arch_restriction", if dep.restricted {
            obj(vec![
                ("negated", Bool(dep.negated)),
                ("architectures", Arr(dep.architectures.iter().map(|item| s(item)).collect())),
            ])
        } else {
            Null
        }),
    ])
}

fn md5_paths(text: &str) -> (Vec<String>, u64) {
    let mut paths = Vec::new();
    let mut unread = 0u64;
    for raw in text.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.is_empty() { continue; }
        let escaped = line.starts_with('\\');
        let body = if escaped { &line[1..] } else { line };
        let Some(path) = md5_line(body) else { unread += 1; continue; };
        let path = if escaped { match unescape_md5(&path) { Some(path) => path, None => { unread += 1; continue; } } } else { path };
        paths.push(logical_tar_path(&path));
    }
    (paths, unread)
}

fn md5_line(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    if bytes.len() < 34 { return None; }
    if !bytes[..32].iter().all(|byte| byte.is_ascii_hexdigit()) { return None; }
    if bytes[32] != b' ' || (bytes[33] != b' ' && bytes[33] != b'*') { return None; }
    Some(line[34..].to_string())
}

fn unescape_md5(name: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = name.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next()? {
            '\\' => out.push('\\'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            _ => return None,
        }
    }
    Some(out)
}

fn redact_homepage(value: Option<String>) -> (Option<String>, bool) {
    let Some(value) = value else { return (None, false); };
    let trimmed_start = js_trim_start(&value);
    let pad = value.len() - trimmed_start.len();
    let Some(authority_at) = scheme_authority_start(&trimmed_start) else { return (Some(value), false); };
    let rest = &trimmed_start[authority_at..];
    let special = is_special_scheme(&trimmed_start[..authority_at]);
    let mut end = 0usize;
    for (index, ch) in rest.char_indices() {
        if "/?#".contains(ch) || (special && ch == '\\') {
            end = index;
            break;
        }
        end = index + ch.len_utf8();
    }
    let authority = &rest[..end];
    if authority.chars().any(|ch| matches!(ch, '\t' | '\n' | '\r')) {
        if authority.contains('@') { return (None, true); }
        return (Some(value), false);
    }
    let Some(at) = authority.rfind('@') else { return (Some(value), false); };
    let cut_end = pad + authority_at + at + 1;
    if cut_end > value.len() { return (None, true); }
    let mut url = String::new();
    url.push_str(&value[..pad + authority_at]);
    url.push_str(&value[cut_end..]);
    (Some(url), true)
}

fn scheme_authority_start(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphabetic() { return None; }
    let mut index = 1;
    while index < bytes.len() && (bytes[index].is_ascii_alphanumeric() || matches!(bytes[index], b'+' | b'.' | b'-')) {
        index += 1;
    }
    if bytes.get(index..index + 3) == Some(b"://") { Some(index + 3) } else { None }
}

fn is_special_scheme(prefix: &str) -> bool {
    let scheme = prefix.trim_end_matches("://").to_ascii_lowercase();
    matches!(scheme.as_str(), "ftp" | "file" | "http" | "https" | "ws" | "wss")
}

fn format_version_of(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let stripped = text.strip_suffix('\n').unwrap_or(text);
    nonempty_text(stripped.to_string())
}

fn entry_json(entry: &TarEntry) -> Json {
    obj(vec![
        ("path", s(&entry.path)),
        ("type", s(entry.kind)),
        ("mode", opt_text(entry.mode.as_deref())),
        ("size", n(entry.size)),
        ("uid", entry.uid.map(n).unwrap_or(Null)),
        ("gid", entry.gid.map(n).unwrap_or(Null)),
        ("user", opt_text(entry.user.as_deref())),
        ("group", opt_text(entry.group.as_deref())),
        ("link_target", opt_text(entry.link_target.as_deref())),
    ])
}

fn issue_json(issue: &Issue) -> Json {
    obj(vec![
        ("kind", s(issue.kind)),
        ("member", opt_text(issue.member.as_deref())),
        ("field", opt_text(issue.field.as_deref())),
        ("detail", s(&issue.detail)),
        ("offset", Null),
    ])
}

fn ellipsis(text: &str, maximum: usize) -> String {
    let units: Vec<u16> = text.encode_utf16().collect();
    if units.len() <= maximum { return text.to_string(); }
    let mut end = maximum;
    if end > 0 && (0xD800..=0xDBFF).contains(&units[end - 1]) { end -= 1; }
    let mut out = String::from_utf16_lossy(&units[..end]);
    out.push('…');
    out
}

fn json_string(text: &str) -> String { s(text).string() }

fn utf16_len(text: &str) -> usize { text.encode_utf16().count() }

fn latin1(bytes: &[u8]) -> String { bytes.iter().map(|byte| char::from(*byte)).collect() }

fn trim_field(value: &str) -> String {
    let cut = value.split('\0').next().unwrap_or("");
    js_trim(cut)
}

fn nonempty_text(value: String) -> Option<String> {
    let trimmed = js_trim(&value);
    if trimmed.is_empty() { None } else { Some(trimmed) }
}

fn js_trim(value: &str) -> String {
    value.trim_matches(is_js_space).to_string()
}

fn js_trim_start(value: &str) -> &str {
    value.trim_start_matches(is_js_space)
}

fn is_js_space(ch: char) -> bool {
    matches!(ch,
        '\u{0009}' | '\u{000A}' | '\u{000B}' | '\u{000C}' | '\u{000D}' | ' '
        | '\u{00A0}' | '\u{1680}' | '\u{2028}' | '\u{2029}' | '\u{202F}' | '\u{205F}'
        | '\u{3000}' | '\u{FEFF}'
    ) || ('\u{2000}'..='\u{200A}').contains(&ch)
}

fn trim_deb822(value: &str) -> String {
    value.trim_matches(|ch| matches!(ch, ' ' | '\t' | '\u{0b}' | '\u{0c}' | '\r')).to_string()
}

fn parse_decimal(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) { return None; }
    let value = text.parse::<u64>().ok()?;
    if value > MAX_SAFE { None } else { Some(value) }
}

fn js_nonneg(text: &str) -> Option<u64> {
    let trimmed = text.trim();
    if trimmed.is_empty() { return Some(0); }
    if let Ok(value) = trimmed.parse::<u64>() {
        if value <= MAX_SAFE { return Some(value); }
    }
    let value = trimmed.parse::<f64>().ok()?;
    if value.is_finite() && value >= 0.0 && value.fract() == 0.0 && value <= MAX_SAFE as f64 {
        Some(value as u64)
    } else {
        None
    }
}

fn opt_text(value: Option<&str>) -> Json {
    match value {
        Some(text) if !text.is_empty() => s(text),
        _ => Null,
    }
}

fn n(value: u64) -> Json { Num(value.to_string()) }

fn evidence(path: &str, digest: &str, parameters: Json, result: Json, limitations: Vec<String>, locations: Vec<Json>) -> Json {
    let identity = obj(vec![
        ("kind", s("file")),
        ("sha256", s(digest)),
        ("format", s("file")),
        ("architecture", Null),
        ("selection", Null),
    ]);
    let provider = obj(vec![
        ("id", s("deb-package")),
        ("name", s("Debian package reader")),
        ("version", s("1")),
    ]);
    let limitations_json = Arr(limitations.into_iter().map(|item| s(&item)).collect());
    let name = Path::new(path).file_name().and_then(|name| name.to_str()).unwrap_or("artifact");
    // The identifier is the canonical digest of the record's own semantic
    // fields. Sealing it here keeps this producer and every verifier of the
    // record on one derivation.
    crate::evidence_bundle::seal_evidence_record(obj(vec![
        ("evidence_format", n(2)),
        ("subject", obj(vec![("identity", identity), ("name", s(name)), ("local_path", s(path))])),
        ("provider", provider),
        ("analysis_profile", Null),
        ("predicate_type", s("rea.analysis")),
        ("operation", s(OP)),
        ("parameters", parameters),
        ("raw_result", Null),
        ("normalized_result", result),
        ("confidence", s("observed")),
        ("authority", s("shipped-artifact")),
        ("environment", Null),
        ("limitations", limitations_json),
        ("relationship_coverage", Null),
        ("locations", Arr(locations)),
        ("evidence_links", Arr(Vec::new())),
        ("caller_input_path", s(path)),
    ]))
}

fn strict_keys(value: &Json, allowed: &[&str]) -> Result<(), String> {
    let Json::Obj(map) = value else { return Err("Expected object".into()); };
    for key in map.keys() {
        if !allowed.iter().any(|known| *known == key) {
            return Err(format!("Unrecognized key: {key}"));
        }
    }
    Ok(())
}

fn required_text(value: &Json, key: &str) -> Result<String, String> {
    let item = value.get(key)?;
    let text = item.text()?;
    if text.is_empty() || text.contains('\0') {
        return Err(format!("Invalid {key}"));
    }
    Ok(text.to_string())
}

fn optional_u64(value: &Json, key: &str, default: u64, min: u64, max: u64) -> Result<u64, String> {
    let Json::Obj(map) = value else { return Err("Expected object".into()); };
    let parsed = match map.get(key) {
        None => default,
        Some(Num(raw)) => raw.parse::<u64>().map_err(|_| format!("Invalid integer for {key}"))?,
        Some(_) => return Err(format!("Expected integer for {key}")),
    };
    if parsed < min || parsed > max {
        return Err(format!("{key} must be between {min} and {max}"));
    }
    Ok(parsed)
}

fn read_bounded(path: &str, max: u64) -> Result<Vec<u8>, String> {
    let file = Path::new(path);
    let before = match fs::metadata(file) {
        Ok(metadata) => metadata,
        Err(error) => return Err(host_io(path, &format!("Could not inspect {path}: {error}"))),
    };
    if !before.is_file() {
        return Err(host_io(path, &format!("Selected path is not a regular file: {path}")));
    }
    if before.len() > max {
        return Err(capacity_envelope(
            path,
            &capacity_stop("max_file_bytes", max, format!("Selected file is {} bytes; max_file_bytes is {max}", before.len())),
            None,
            false,
        ));
    }
    let bytes = match fs::read(file) {
        Ok(bytes) => bytes,
        Err(error) => return Err(host_io(path, &format!("Could not read {path}: {error}"))),
    };
    let after = match fs::metadata(file) {
        Ok(metadata) => metadata,
        Err(error) => return Err(host_io(path, &format!("Could not recheck {path}: {error}"))),
    };
    if bytes.len() as u64 != before.len() || after.len() != before.len() || after.modified().ok() != before.modified().ok() {
        return Err(host_io(path, &format!("Selected file changed while it was being read: {path}")));
    }
    Ok(bytes)
}

fn string_list(value: &Json) -> Vec<String> {
    match value {
        Arr(items) => items.iter().filter_map(|item| item.text().ok().map(str::to_owned)).collect(),
        _ => Vec::new(),
    }
}
