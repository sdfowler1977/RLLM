//! Directory-tree identity and release-tree comparison.
//!
//! The identity follows the documented `rea-directory-tree` layout: a fixed
//! header, then one record per member with the records ordered by the bytes of
//! the member path. Two trees holding the same members hash to the same digest,
//! so a release can be compared without reading either tree twice.
//!
//! Nothing in the tree is executed, extracted or modified. A walk that cannot
//! read every member reports a partial result and no digest, because a digest
//! over the members a walk did reach is not the directory's identity.

use crate::application::incremental_digest::Digest;
use crate::application::target_error::{BudgetControl, TargetError, RETRY_NONE};
use crate::Json;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

/// The name of the documented tree-digest protocol.
pub const ALGORITHM: &str = "rea-directory-tree";
/// The version of the documented encoding.
pub const ENCODING_VERSION: u64 = 1;

const KIND_FILE: u8 = 0x01;
const KIND_DIRECTORY: u8 = 0x02;
const KIND_SYMLINK: u8 = 0x03;
const KIND_FIFO: u8 = 0x04;
const KIND_SOCKET: u8 = 0x05;
const KIND_BLOCK_DEVICE: u8 = 0x06;
const KIND_CHAR_DEVICE: u8 = 0x07;

/// The member budget a walk spends before it refuses.
pub const DEFAULT_MAX_MEMBERS: u64 = 100_000;
/// The byte budget a walk spends before it refuses.
pub const DEFAULT_MAX_BYTES: u64 = 4_294_967_296;
/// The largest member budget a caller may ask for.
pub const MAX_MEMBERS_CEILING: u64 = 10_000_000;
/// The largest byte budget a caller may ask for.
pub const MAX_BYTES_CEILING: u64 = 68_719_476_736;

/// The budget one walk spends.
#[derive(Clone, Copy)]
pub struct Limits {
    pub max_members: u64,
    pub max_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_members: DEFAULT_MAX_MEMBERS, max_bytes: DEFAULT_MAX_BYTES }
    }
}

/// One member of a walked tree.
pub struct Member {
    /// The member path relative to the root, as the host stored the bytes.
    pub path: Vec<u8>,
    /// The kind byte the encoding records.
    pub kind: u8,
    /// The 32 raw bytes of the content digest, for a regular file.
    pub content: Vec<u8>,
    /// The target bytes, for a symbolic link.
    pub link_target: Vec<u8>,
    /// The executable marking, which the identity does not carry but a
    /// comparison does.
    pub executable: bool,
}

/// One walked tree.
pub struct Tree {
    pub root: String,
    pub name: String,
    pub members: Vec<Member>,
    /// The root digest, absent when the walk was partial.
    pub digest: Option<String>,
    pub limitations: Vec<String>,
    pub bytes_read: u64,
}

impl Tree {
    /// The walk reached every member.
    pub fn is_complete(&self) -> bool {
        self.limitations.is_empty()
    }
}

/// Walk the tree under `root` and return its members.
///
/// The walk refuses when a budget is exhausted and reports a partial result
/// when a member cannot be read; it never returns a digest for a partial walk.
/// `side` names the comparison side the walk serves, so a budget refusal names
/// the control that belongs to that side.
pub fn walk(root: &Path, limits: &Limits, side: &str) -> Result<Tree, TargetError> {
    let root_text = root.to_string_lossy().into_owned();
    let metadata = fs::metadata(root).map_err(|error| {
        TargetError::refused(
            "host_io_failed",
            "io",
            format!("The path {root_text} could not be read ({error})."),
            format!("Check that {root_text} exists and is readable, then retry."),
        )
    })?;
    if !metadata.is_dir() {
        return Err(TargetError::change_target(
            "unsupported_target",
            "path",
            format!("The path {root_text} is not a directory."),
            "Compare two directories, or use an Evidence subject for a single file.".to_string(),
        ));
    }
    let mut limitations = Vec::new();
    if fs::symlink_metadata(root)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false)
    {
        limitations.push("the root path is a symbolic link and the walk followed it".to_string());
    }
    let mut members: Vec<Member> = Vec::new();
    let mut bytes_read = 0u64;
    let mut pending: Vec<(PathBuf, Vec<u8>)> = vec![(root.to_path_buf(), Vec::new())];
    while let Some((directory, prefix)) = pending.pop() {
        let entries = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) => {
                limitations.push(format!(
                    "{} could not be listed ({error}).",
                    display_path(&prefix, root)
                ));
                continue;
            }
        };
        let mut children: Vec<(Vec<u8>, fs::DirEntry)> = Vec::new();
        for entry in entries {
            match entry {
                Ok(entry) => children.push((name_bytes(&entry.file_name()), entry)),
                Err(error) => limitations.push(format!(
                    "an entry under {} could not be read ({error}).",
                    display_path(&prefix, root)
                )),
            }
        }
        children.sort_by(|left, right| left.0.cmp(&right.0));
        for (name, entry) in children {
            if members.len() as u64 >= limits.max_members {
                return Err(budget_error(side, "max_members", limits.max_members));
            }
            let mut path = prefix.clone();
            if !path.is_empty() {
                path.push(b'/');
            }
            path.extend_from_slice(&name);
            let text = match std::str::from_utf8(&path) {
                Ok(text) => text.to_string(),
                Err(_) => {
                    limitations.push(format!(
                        "a member under {} has a name that is not valid UTF-8 and was left out.",
                        display_path(&prefix, root)
                    ));
                    continue;
                }
            };
            let metadata = match fs::symlink_metadata(entry.path()) {
                Ok(metadata) => metadata,
                Err(error) => {
                    limitations.push(format!("{text} could not be examined ({error})."));
                    continue;
                }
            };
            let file_type = metadata.file_type();
            if file_type.is_dir() {
                members.push(Member {
                    path: path.clone(),
                    kind: KIND_DIRECTORY,
                    content: Vec::new(),
                    link_target: Vec::new(),
                    executable: false,
                });
                pending.push((entry.path(), path));
                continue;
            }
            if file_type.is_symlink() {
                let target = match fs::read_link(entry.path()) {
                    Ok(target) => name_bytes(target.as_os_str()),
                    Err(error) => {
                        limitations.push(format!(
                            "the target of the symbolic link {text} could not be read ({error})."
                        ));
                        continue;
                    }
                };
                members.push(Member {
                    path,
                    kind: KIND_SYMLINK,
                    content: Vec::new(),
                    link_target: target,
                    executable: false,
                });
                continue;
            }
            if file_type.is_file() {
                let size = metadata.len();
                if bytes_read.saturating_add(size) > limits.max_bytes {
                    return Err(budget_error(side, "max_bytes", limits.max_bytes));
                }
                let content = match hash_file(&entry.path()) {
                    Ok(content) => content,
                    Err(error) => {
                        limitations.push(format!("{text} could not be read ({error})."));
                        continue;
                    }
                };
                bytes_read = bytes_read.saturating_add(size);
                members.push(Member {
                    path,
                    kind: KIND_FILE,
                    content,
                    link_target: Vec::new(),
                    executable: is_executable(&metadata),
                });
                continue;
            }
            match special_kind(&file_type) {
                Some(kind) => members.push(Member {
                    path,
                    kind,
                    content: Vec::new(),
                    link_target: Vec::new(),
                    executable: false,
                }),
                None => limitations.push(format!(
                    "{text} is a special file whose kind this platform does not report and was left out."
                )),
            }
        }
    }
    members.sort_by(|left, right| left.path.cmp(&right.path));
    let digest = if limitations.is_empty() {
        Some(root_digest(&members))
    } else {
        None
    };
    Ok(Tree {
        name: root
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| root_text.clone()),
        root: root_text,
        members,
        digest,
        limitations,
        bytes_read,
    })
}

/// The identity of a complete tree.
pub fn identity(tree: &Tree) -> Option<Json> {
    tree.digest.as_ref().map(|digest| {
        crate::obj(vec![
            ("kind", Json::Str("directory".into())),
            ("algorithm", Json::Str(ALGORITHM.into())),
            ("version", Json::Num(ENCODING_VERSION.to_string())),
            ("sha256", Json::Str(digest.clone())),
        ])
    })
}

/// The root digest of a tree, or the partial shape when the walk was partial.
pub fn root_digest_json(tree: &Tree) -> Json {
    match &tree.digest {
        Some(digest) => crate::obj(vec![
            ("algorithm", Json::Str(ALGORITHM.into())),
            ("version", Json::Num(ENCODING_VERSION.to_string())),
            ("sha256", Json::Str(digest.clone())),
        ]),
        None => crate::obj(vec![
            ("algorithm", Json::Str(ALGORITHM.into())),
            ("version", Json::Num(ENCODING_VERSION.to_string())),
            ("status", Json::Str("partial".into())),
            (
                "limitations",
                Json::Arr(tree.limitations.iter().map(|text| Json::Str(text.clone())).collect()),
            ),
        ]),
    }
}

/// Compare two walked trees and report the members that changed.
pub fn compare(left: &Tree, right: &Tree) -> Json {
    let mut changed: Vec<Json> = Vec::new();
    let mut left_index = 0usize;
    let mut right_index = 0usize;
    while left_index < left.members.len() || right_index < right.members.len() {
        let left_member = left.members.get(left_index);
        let right_member = right.members.get(right_index);
        let order = match (left_member, right_member) {
            (Some(one), Some(other)) => one.path.cmp(&other.path),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        };
        match order {
            std::cmp::Ordering::Less => {
                let member = left_member.expect("a left member is present");
                changed.push(changed_member("removed", Some(member), None));
                left_index += 1;
            }
            std::cmp::Ordering::Greater => {
                let member = right_member.expect("a right member is present");
                changed.push(changed_member("added", None, Some(member)));
                right_index += 1;
            }
            std::cmp::Ordering::Equal => {
                let one = left_member.expect("a left member is present");
                let other = right_member.expect("a right member is present");
                if one.kind != other.kind
                    || one.content != other.content
                    || one.link_target != other.link_target
                    || one.executable != other.executable
                {
                    changed.push(changed_member("modified", Some(one), Some(other)));
                }
                left_index += 1;
                right_index += 1;
            }
        }
    }
    let identical = changed.is_empty() && left.digest.is_some() && right.digest.is_some();
    crate::obj(vec![
        ("kind", Json::Str("directory".into())),
        ("algorithm", Json::Str(ALGORITHM.into())),
        ("version", Json::Num(ENCODING_VERSION.to_string())),
        ("left", tree_json(left)),
        ("right", tree_json(right)),
        ("identical", Json::Bool(identical)),
        ("changed_count", Json::Num(changed.len().to_string())),
        ("changed_members", Json::Arr(changed)),
    ])
}

/// The comparison a pair of path subjects asks for.
///
/// The two trees are read from the filesystem. The result carries no Evidence,
/// because a filesystem walk produces none.
pub fn compare_paths(args: &Json) -> Result<Json, String> {
    let left = side_subject(args, "left").map_err(|error| error.envelope_text())?;
    let right = side_subject(args, "right").map_err(|error| error.envelope_text())?;
    let left_tree = walk(&left.path, &left.limits, "left").map_err(|error| error.envelope_text())?;
    let right_tree = walk(&right.path, &right.limits, "right").map_err(|error| error.envelope_text())?;
    let comparison = compare(&left_tree, &right_tree);
    let mut notes = vec![
        "The comparison read both directory trees from the filesystem and carries no Evidence."
            .to_string(),
    ];
    if !left_tree.is_complete() {
        notes.push(format!(
            "The left tree at {} was walked partially, so no root digest covers it.",
            left_tree.root
        ));
    }
    if !right_tree.is_complete() {
        notes.push(format!(
            "The right tree at {} was walked partially, so no root digest covers it.",
            right_tree.root
        ));
    }
    if left_tree.digest.is_some() && left_tree.digest == right_tree.digest {
        notes.push("The two trees have the same root digest.".to_string());
    }
    let status = if left_tree.is_complete() && right_tree.is_complete() {
        "complete"
    } else {
        "partial"
    };
    Ok(crate::obj(vec![
        ("status", Json::Str(status.to_string())),
        ("left_identity", identity(&left_tree).unwrap_or(Json::Null)),
        ("right_identity", identity(&right_tree).unwrap_or(Json::Null)),
        (
            "bytes_read",
            Json::Num(
                left_tree
                    .bytes_read
                    .saturating_add(right_tree.bytes_read)
                    .to_string(),
            ),
        ),
        ("comparison", comparison),
        (
            "notes",
            Json::Arr(notes.into_iter().map(|note| Json::Str(note)).collect()),
        ),
    ]))
}

/// One path subject of a comparison.
struct Subject {
    path: PathBuf,
    limits: Limits,
}

fn side_subject(args: &Json, name: &str) -> Result<Subject, TargetError> {
    let side = match args.get(name) {
        Ok(side) => side,
        Err(_) => {
            return Err(argument_refusal(
                name,
                format!("Missing {name}"),
                format!(
                    "Send {name} as an object with kind path and a path, and send the other side the same way."
                ),
            ));
        }
    };
    let Json::Obj(fields) = side else {
        return Err(argument_refusal(
            name,
            format!("{name} must be an object"),
            format!(
                "Send {name} as an object with kind path and a path, instead of {}.",
                json_kind(side)
            ),
        ));
    };
    let kind = side
        .get("kind")
        .ok()
        .and_then(|value| value.text().ok())
        .unwrap_or_default();
    if kind != "path" {
        if matches!(kind, "evidence-file" | "retained-evidence") {
            return Err(argument_refusal(
                name,
                format!("{name} holds an Evidence subject"),
                format!(
                    "A directory comparison needs a path subject with kind path on both sides, so set {name}.kind to path and {name}.path to the directory to compare."
                ),
            ));
        }
        return Err(argument_refusal(
            name,
            format!("{name} must carry a path subject with kind path and a path"),
            format!(
                "Set {name}.kind to path and {name}.path to the directory to compare."
            ),
        ));
    }
    for key in fields.keys() {
        if !SUBJECT_KEYS.contains(&key.as_str()) {
            return Err(argument_refusal(
                &format!("{name}.{key}"),
                format!("Unrecognized key: {name}.{key}"),
                format!(
                    "A path subject carries kind, path, max_members and max_bytes, so remove {name}.{key} or move it beside the subject."
                ),
            ));
        }
    }
    let path = side
        .get("path")
        .ok()
        .and_then(|value| value.text().ok())
        .unwrap_or_default()
        .to_string();
    if path.is_empty() {
        return Err(argument_refusal(
            &format!("{name}.path"),
            format!("{name} must carry a path"),
            format!("Set {name}.path to the directory to compare."),
        ));
    }
    let limits = Limits {
        max_members: optional_bound(side, name, "max_members", DEFAULT_MAX_MEMBERS, MAX_MEMBERS_CEILING)?,
        max_bytes: optional_bound(side, name, "max_bytes", DEFAULT_MAX_BYTES, MAX_BYTES_CEILING)?,
    };
    Ok(Subject { path: resolve(&path), limits })
}

/// The keys one path subject carries.
///
/// The published schema for a path subject closes the object, so a key that is
/// not one of these four is a refusal rather than a value the walk drops.
const SUBJECT_KEYS: [&str; 4] = ["kind", "path", "max_members", "max_bytes"];

fn json_kind(value: &Json) -> &'static str {
    match value {
        Json::Null => "null",
        Json::Bool(_) => "a boolean",
        Json::Num(_) => "a number",
        Json::Str(_) => "text",
        Json::Arr(_) => "an array",
        Json::Obj(_) => "an object",
    }
}

fn resolve(path: &str) -> PathBuf {
    let candidate = PathBuf::from(path);
    if candidate.is_absolute() {
        return candidate;
    }
    match std::env::current_dir() {
        Ok(directory) => directory.join(candidate),
        Err(_) => candidate,
    }
}

fn optional_bound(
    side: &Json,
    name: &str,
    key: &str,
    default: u64,
    maximum: u64,
) -> Result<u64, TargetError> {
    let control = format!("{name}.{key}");
    let Some(raw) = side.get(key).ok() else {
        return Ok(default);
    };
    let Json::Num(text) = raw else {
        return Err(argument_refusal(
            &control,
            format!("{control} must be an integer"),
            format!(
                "Set {control} to a whole number between 1 and {maximum}, or leave it out to use {default}."
            ),
        ));
    };
    let value = text.parse::<u64>().map_err(|_| {
        argument_refusal(
            &control,
            format!("{control} must be an integer"),
            format!(
                "Set {control} to a whole number between 1 and {maximum}, or leave it out to use {default}."
            ),
        )
    })?;
    if value < 1 || value > maximum {
        return Err(argument_refusal(
            &control,
            format!("{control} must be between 1 and {maximum}"),
            format!("Set {control} to a whole number between 1 and {maximum}."),
        ));
    }
    Ok(value)
}

/// The one side of a comparison.
fn tree_json(tree: &Tree) -> Json {
    crate::obj(vec![
        ("path", Json::Str(tree.root.clone())),
        ("name", Json::Str(tree.name.clone())),
        ("member_count", Json::Num(tree.members.len().to_string())),
        ("root_digest", root_digest_json(tree)),
        (
            "status",
            Json::Str(if tree.is_complete() { "complete" } else { "partial" }.into()),
        ),
        (
            "limitations",
            Json::Arr(tree.limitations.iter().map(|text| Json::Str(text.clone())).collect()),
        ),
    ])
}

fn changed_member(change: &str, left: Option<&Member>, right: Option<&Member>) -> Json {
    let mut fields = vec![(
        "path",
        Json::Str(
            left.or(right)
                .map(|member| String::from_utf8_lossy(&member.path).into_owned())
                .unwrap_or_default(),
        ),
    ), ("change", Json::Str(change.to_string()))];
    if let Some(member) = left {
        fields.push(("left", member_json(member)));
    }
    if let Some(member) = right {
        fields.push(("right", member_json(member)));
    }
    crate::obj(fields)
}

fn member_json(member: &Member) -> Json {
    let mut fields = vec![("kind", Json::Str(kind_name(member.kind).to_string()))];
    if member.kind == KIND_FILE {
        fields.push(("sha256", Json::Str(hex(&member.content))));
        fields.push(("executable", Json::Bool(member.executable)));
    }
    if member.kind == KIND_SYMLINK {
        fields.push((
            "target",
            Json::Str(String::from_utf8_lossy(&member.link_target).into_owned()),
        ));
    }
    crate::obj(fields)
}

/// The name a kind byte carries in a report.
pub fn kind_name(kind: u8) -> &'static str {
    match kind {
        KIND_FILE => "file",
        KIND_DIRECTORY => "directory",
        KIND_SYMLINK => "symlink",
        KIND_FIFO => "fifo",
        KIND_SOCKET => "socket",
        KIND_BLOCK_DEVICE => "block-device",
        KIND_CHAR_DEVICE => "character-device",
        _ => "unknown",
    }
}

/// The digest of the canonical record list.
fn root_digest(members: &[Member]) -> String {
    let mut digest = Digest::new();
    let header = [
        ALGORITHM.as_bytes(),
        &[0u8][..],
        &(ENCODING_VERSION as u32).to_be_bytes(),
        &(members.len() as u64).to_be_bytes(),
    ]
    .concat();
    let _ = digest.update(&header);
    for member in members {
        let mut record = vec![member.kind];
        put_field(&mut record, &member.path);
        if member.kind == KIND_FILE {
            record.extend_from_slice(&member.content);
        } else if member.kind == KIND_SYMLINK {
            put_field(&mut record, &member.link_target);
        }
        let _ = digest.update(&record);
    }
    digest.finish()
}

fn put_field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn hash_file(path: &Path) -> Result<Vec<u8>, String> {
    let mut file = fs::File::open(path).map_err(|error| error.to_string())?;
    let mut digest = Digest::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).map_err(|error| error.to_string())?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]).map_err(|error| error)?;
    }
    Ok(hex_bytes(&digest.finish()))
}

/// A refusal that names the argument the caller has to correct.
///
/// Every refusal this comparison raises carries the operation and the exact
/// control, so a caller acts on the named field instead of reading a message
/// back out of the remediation.
fn argument_refusal(control: &str, message: String, remediation: String) -> TargetError {
    let mut error = TargetError::refused("invalid_request", "invalid_input", message, remediation);
    error.details = Some(crate::obj(vec![
        (
            "retry_hint",
            Json::Str(RETRY_NONE.to_string()),
        ),
        (
            "operation",
            Json::Str(COMPARE_OPERATION.to_string()),
        ),
        ("control", Json::Str(control.to_string())),
    ]));
    error
}

/// The operation the directory comparison is reached through.
const COMPARE_OPERATION: &str = "compare_artifacts";

fn budget_error(side: &str, control: &str, effective: u64) -> TargetError {
    let (base, unit, minimum, maximum, default_value) = match control {
        "max_members" => (
            "max_members",
            "members",
            1u64,
            MAX_MEMBERS_CEILING,
            DEFAULT_MAX_MEMBERS,
        ),
        _ => (
            "max_bytes",
            "bytes",
            1u64,
            MAX_BYTES_CEILING,
            DEFAULT_MAX_BYTES,
        ),
    };
    let name = if side.is_empty() {
        base.to_string()
    } else {
        format!("{side}.{base}")
    };
    let message = format!(
        "The walk reached its {name} budget of {effective} {unit} and stopped."
    );
    TargetError::budget_exhausted(
        "compare_artifacts",
        BudgetControl {
            kind: "parameter",
            name,
            environment: None,
            effective_value: effective,
            unit: unit.to_string(),
            minimum,
            maximum,
            default_value,
            required_value: None,
            source: "default",
            applies_at: "next_call",
            update_mode: "runtime",
        },
        message,
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn hex_bytes(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut index = 0;
    while index + 1 < bytes.len() {
        let high = (bytes[index] as char).to_digit(16).unwrap_or(0) as u8;
        let low = (bytes[index + 1] as char).to_digit(16).unwrap_or(0) as u8;
        out.push((high << 4) | low);
        index += 2;
    }
    out
}

/// Safety and conformance proofs for the directory identity.
///
/// The encoding has to match the published protocol, a walk that cannot read
/// every member has to report no digest rather than a digest over the members
/// it reached, and a symbolic link has to be recorded rather than followed.
#[cfg(test)]
mod identity_safety_proof {
    use super::{walk, Limits, KIND_SYMLINK};

    fn scratch(name: &str) -> std::path::PathBuf {
        crate::root_hygiene::test_fixture_root(&format!("rea-identity-{name}"))
    }

    #[test]
    fn the_empty_tree_digest_matches_the_published_protocol_value() {
        let root = scratch("empty");
        let tree = walk(&root, &Limits::default(), "").expect("the empty tree was walked");
        assert_eq!(
            tree.digest.as_deref(),
            Some("b28a57a57239d69019456fc9079821c5f31911fc656d15ff77703cb13991b3b6"),
            "the empty tree has to hash to the published value"
        );
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_walk_that_cannot_read_every_member_reports_no_digest() {
        let root = scratch("partial");
        std::fs::write(root.join("readable.txt"), b"content").expect("the fixture file was written");
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let name = std::ffi::OsStr::from_bytes(b"\xff\xfe");
            std::fs::write(root.join(name), b"content").expect("the fixture name was written");
        }
        let tree = walk(&root, &Limits::default(), "").expect("the tree was walked");
        assert!(tree.digest.is_none(), "a partial walk must not carry a digest");
        assert!(
            !tree.limitations.is_empty(),
            "a partial walk must name the member it could not read"
        );
        std::fs::remove_dir_all(&root).ok();
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_is_recorded_with_its_target_and_is_not_followed() {
        let root = scratch("symlink");
        std::fs::write(root.join("target.txt"), b"content").expect("the fixture file was written");
        std::os::unix::fs::symlink("target.txt", root.join("link")).expect("the fixture link was created");
        let tree = walk(&root, &Limits::default(), "").expect("the tree was walked");
        let link = tree
            .members
            .iter()
            .find(|member| member.path == b"link".to_vec())
            .expect("the link was recorded");
        assert_eq!(link.kind, KIND_SYMLINK, "a link has to keep its kind");
        assert_eq!(link.link_target, b"target.txt".to_vec(), "a link has to keep its target");
        assert!(
            !tree.members.iter().any(|member| member.path == b"target.txt/link".to_vec()),
            "a link must not be followed"
        );
        std::fs::remove_dir_all(&root).ok();
    }
}

/// Safety proofs for the arguments a directory comparison accepts.
///
/// A path subject has to refuse a key it does not carry rather than walk
/// without it, and every refusal this comparison raises has to carry the
/// lane's own error envelope, because a caller acts on the named control and
/// not on a sentence.
#[cfg(test)]
mod argument_refusal_proof {
    use super::compare_paths;
    use crate::Json;

    /// The arguments one side of which carries the extra text.
    fn arguments(side: &str) -> String {
        format!(
            r#"{{"left":{side},"right":{{"kind":"path","path":"/etc/dpkg"}}}}"#
        )
    }

    /// The envelope one refused subject raises.
    fn refusal(side: &str) -> Json {
        let text = match compare_paths(
            &crate::parse(&arguments(side)).expect("the arguments are JSON"),
        ) {
            Ok(_) => panic!("the subject was accepted: {side}"),
            Err(text) => text,
        };
        crate::parse(&text).expect("the refusal is JSON")
    }

    /// One field of the error the envelope carries.
    fn error_field(envelope: &Json, key: &str) -> Json {
        let error = envelope
            .get("error")
            .unwrap_or_else(|error| panic!("the refusal carries an error: {error}"));
        error
            .get(key)
            .unwrap_or_else(|error| panic!("the refusal carries {key}: {error}"))
            .clone()
    }

    #[test]
    fn a_key_the_path_subject_does_not_carry_is_refused_by_name() {
        let envelope = refusal(r#"{"kind":"path","path":"/etc/apt","maxMembers":1}"#);
        let message = error_field(&envelope, "message");
        assert_eq!(
            message.text().expect("the message is text"),
            "Unrecognized key: left.maxMembers",
            "the refusal has to name the key the subject does not carry"
        );
        let details = error_field(&envelope, "details");
        let Json::Obj(object) = &details else {
            panic!("the refusal carries details");
        };
        assert_eq!(
            object
                .get("control")
                .expect("the control")
                .text()
                .expect("the control is text"),
            "left.maxMembers",
            "the refusal has to name the control to correct"
        );
    }

    #[test]
    fn every_subject_refusal_carries_the_lane_error_envelope() {
        let refusals = [
            r#"{"kind":"path","path":"/etc/apt","maxMembers":1}"#,
            r#"{"kind":"evidence-file","path":"/etc/apt"}"#,
            r#"{"kind":"archive","path":"/etc/apt"}"#,
            r#"{"kind":"path"}"#,
            r#"{"kind":"path","path":"/etc/apt","max_members":"many"}"#,
            r#"{"kind":"path","path":"/etc/apt","max_bytes":0}"#,
            "null",
        ];
        for side in refusals {
            let envelope = refusal(side);
            let code = error_field(&envelope, "code");
            assert_eq!(
                code.text().expect("the code is text"),
                "invalid_request",
                "the refusal for {side} has to carry the request code"
            );
            let category = error_field(&envelope, "category");
            assert_eq!(
                category.text().expect("the category is text"),
                "invalid_input",
                "the refusal for {side} has to carry the input category"
            );
            let retryable = error_field(&envelope, "retryable");
            assert!(
                matches!(retryable, Json::Bool(false)),
                "the refusal for {side} has to say a retry cannot clear it"
            );
            let remediation = error_field(&envelope, "remediation");
            let Json::Obj(object) = &remediation else {
                panic!("the refusal for {side} carries a remediation");
            };
            let action = object
                .get("action")
                .expect("the remediation names an action")
                .text()
                .expect("the action is text")
                .to_string();
            let message = error_field(&envelope, "message")
                .text()
                .expect("the message is text")
                .to_string();
            assert!(
                action != message,
                "the remediation for {side} has to say what to do, not repeat the message"
            );
            let details = error_field(&envelope, "details");
            let Json::Obj(object) = &details else {
                panic!("the refusal for {side} carries details");
            };
            assert_eq!(
                object
                    .get("retry_hint")
                    .expect("the retry hint")
                    .text()
                    .expect("the retry hint is text"),
                super::RETRY_NONE,
                "the refusal for {side} has to carry a retry hint"
            );
        }
    }

    #[test]
    fn a_path_subject_that_carries_every_published_key_is_compared() {
        let left = crate::root_hygiene::test_fixture_root("rea-argument-proof-left");
        let right = crate::root_hygiene::test_fixture_root("rea-argument-proof-right");
        for root in [&left, &right] {
            std::fs::write(root.join("keep.txt"), b"keep\n").expect("the fixture file was written");
        }
        let side = format!(
            r#"{{"kind":"path","path":"{}","max_members":10,"max_bytes":1024}}"#,
            left.display()
        );
        let other = format!(
            r#"{{"kind":"path","path":"{}"}}"#,
            right.display()
        );
        let arguments = format!(r#"{{"left":{side},"right":{other}}}"#);
        let result = compare_paths(&crate::parse(&arguments).expect("the arguments are JSON"))
            .expect("the two trees were compared");
        let comparison = result
            .get("comparison")
            .expect("the result carries a comparison");
        assert_eq!(
            comparison
                .get("identical")
                .expect("the comparison reports identity")
                .clone(),
            Json::Bool(true),
            "two trees holding the same member have to compare identical"
        );
        std::fs::remove_dir_all(&left).ok();
        std::fs::remove_dir_all(&right).ok();
    }
}

fn display_path(prefix: &[u8], root: &Path) -> String {
    if prefix.is_empty() {
        root.to_string_lossy().into_owned()
    } else {
        format!(
            "{}/{}",
            root.to_string_lossy(),
            String::from_utf8_lossy(prefix)
        )
    }
}

#[cfg(unix)]
fn name_bytes(name: &std::ffi::OsStr) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    name.as_bytes().to_vec()
}

#[cfg(not(unix))]
fn name_bytes(name: &std::ffi::OsStr) -> Vec<u8> {
    name.to_string_lossy().into_owned().into_bytes()
}

#[cfg(unix)]
fn special_kind(file_type: &fs::FileType) -> Option<u8> {
    use std::os::unix::fs::FileTypeExt;
    if file_type.is_fifo() {
        Some(KIND_FIFO)
    } else if file_type.is_socket() {
        Some(KIND_SOCKET)
    } else if file_type.is_block_device() {
        Some(KIND_BLOCK_DEVICE)
    } else if file_type.is_char_device() {
        Some(KIND_CHAR_DEVICE)
    } else {
        None
    }
}

#[cfg(not(unix))]
fn special_kind(_file_type: &fs::FileType) -> Option<u8> {
    None
}

#[cfg(unix)]
fn is_executable(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_executable(_metadata: &fs::Metadata) -> bool {
    false
}
