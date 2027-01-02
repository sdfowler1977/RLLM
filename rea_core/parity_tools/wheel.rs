//! inspect_python_wheel — one Python wheel ZIP inventoried, its .dist-info
//! metadata decoded, and every member compared with the digest this wheel's
//! own RECORD declares.
//!
//! Ported from the upstream TypeScript contract:
//! - src/python/PythonWheelParser.ts — the parse pipeline, limitation wording
//!   and the RECORD verification loop;
//! - src/domain/python/wheel.ts — the file-name grammar, entry roles,
//!   budgets and the output schema;
//! - src/domain/python/wheelMetadataText.ts — header folding, entry-point
//!   sections and the RECORD CSV reader.
//!
//! The ZIP is read with this lane's own central-directory parse: the
//! encrypted flag bit and the nullable size sentinels are part of the
//! contract, and member bodies are inflated with the tree's bounded DEFLATE
//! decoder. Nothing is installed, imported or executed; the analyzed file is
//! never mutated.

use super::{flag, n_u64, obj, s, strings, Out};
use crate::Json;

/// Largest stable artifact one wheel may hold (bytes).
const MAX_FILE_BYTES: i64 = 536_870_912;
/// Default stable artifact bytes to read.
const DEFAULT_MAX_FILE_BYTES: i64 = 256 * 1024 * 1024;
/// Largest number of ZIP entries one wheel may declare.
const MAX_ENTRIES: i64 = 65_536;
/// Default ZIP entry inventory budget.
const DEFAULT_MAX_ENTRIES: i64 = 4_096;
/// Largest expanded metadata bytes decoded per member.
const MAX_METADATA_BYTES: i64 = 16 * 1024 * 1024;
/// Default expanded metadata bytes decoded per member.
const DEFAULT_MAX_METADATA_BYTES: i64 = 4 * 1024 * 1024;
/// Largest total expanded member bytes hashed against RECORD.
const MAX_VERIFIED_BYTES: i64 = 0xffff_ffff;
/// Default total expanded member bytes hashed against RECORD.
const DEFAULT_MAX_VERIFIED_BYTES: i64 = 512 * 1024 * 1024;

const END_OF_CENTRAL_DIRECTORY: u32 = 0x0605_4b50;
const CENTRAL_FILE_HEADER: u32 = 0x0201_4b50;
const LOCAL_FILE_HEADER: u32 = 0x0403_4b50;
const ENCRYPTED_FLAG: u16 = 0x0001;
const UTF8_NAME_FLAG: u16 = 0x0800;

/// The five limitation statements every wheel answer carries, in upstream
/// order (PythonWheelParser.ts BASE_LIMITATIONS).
const BASE_LIMITATIONS: [&str; 5] = [
    "This workflow reads the wheel ZIP and its .dist-info metadata without installing, importing, or executing the package, resolving dependencies, or contacting an index.",
    "Metadata fields, requirements and entry points are recorded as declared; they do not establish runtime behavior or package safety.",
    "Member roles are derived from path names in the ZIP; what an installer places or an interpreter loads is not observed.",
    "A verified member matches the digest this wheel's own RECORD declares; that does not establish who built the wheel or that it matches a file published by an index.",
    "Directory ZIP markers are omitted from contents; only file members are listed.",
];

/// One central-directory member as far as the wheel contract reads it.
struct ZipMember {
    /// The name exactly as stored in the ZIP.
    name: String,
    /// The raw name bytes, for the CP437-fallback limitation.
    raw_name: Vec<u8>,
    /// The general-purpose flag bits.
    flags: u16,
    /// 0 stored, 8 deflated.
    method: u16,
    /// The compressed size; None is the ZIP64 sentinel.
    compressed_size: Option<usize>,
    /// The uncompressed size; None is the ZIP64 sentinel.
    uncompressed_size: Option<usize>,
    /// Offset of the local file header.
    local_offset: usize,
}

impl ZipMember {
    fn encrypted(&self) -> bool {
        self.flags & ENCRYPTED_FLAG != 0
    }

    /// The logical path: unified separators, no leading "./"
    /// (zipLogicalPath.ts).
    fn logical_path(&self) -> String {
        let unified = self.name.replace('\\', "/");
        let mut trimmed = unified.as_str();
        while let Some(rest) = trimmed.strip_prefix("./") {
            trimmed = rest;
        }
        trimmed.to_string()
    }
}

/// One inventoried file member.
struct Inventoried {
    name: String,
    path: String,
    index: usize,
    encrypted: bool,
    uncompressed_size: Option<usize>,
}

/// One decoded .dist-info member.
struct ReadText {
    path: String,
    bytes: usize,
    text: Option<String>,
}

/// One parsed RECORD row.
struct RecordRow {
    path: String,
    algorithm: Option<String>,
    digest: Option<String>,
    size: Option<i64>,
    /// True when the size text is digits too large to be a safe integer
    /// (upstream spells that "out-of-range"; either way it never matches a
    /// declared size).
    size_out_of_range: bool,
}

/// Inspect one wheel: `path` plus the four budgets.
pub fn run(args: &Json) -> Out {
    let path = super::require_text(args, "path")?;
    if !path.starts_with('/') {
        return Err(format!("path must be an absolute path: {path}"));
    }
    let max_file_bytes =
        super::opt_i64(args, "max_file_bytes", DEFAULT_MAX_FILE_BYTES, 16, MAX_FILE_BYTES)?;
    let max_entries =
        super::opt_i64(args, "max_entries", DEFAULT_MAX_ENTRIES, 1, MAX_ENTRIES)? as usize;
    let max_metadata_bytes = super::opt_i64(
        args,
        "max_metadata_bytes",
        DEFAULT_MAX_METADATA_BYTES,
        1,
        MAX_METADATA_BYTES,
    )?;
    let max_verified_bytes = super::opt_i64(
        args,
        "max_verified_bytes",
        DEFAULT_MAX_VERIFIED_BYTES,
        0,
        MAX_VERIFIED_BYTES,
    )?;

    let bytes = crate::plist::read_bytes(&path, max_file_bytes as usize)?;
    let sha256 = crate::plist::sha256(&bytes);
    inspect(&path, sha256, &bytes, max_entries, max_metadata_bytes, max_verified_bytes)
}

/// The whole parse pipeline, over bytes already on hand.
fn inspect(
    path: &str,
    sha256: String,
    bytes: &[u8],
    max_entries: usize,
    max_metadata_bytes: i64,
    max_verified_bytes: i64,
) -> Out {
    let mut limitations: Vec<String> =
        BASE_LIMITATIONS.iter().map(|text| (*text).to_string()).collect();

    // The ZIP signature gate (zipPackageFormat.ts hasZipSignature).
    if bytes.len() < 4 || &bytes[0..2] != b"PK" {
        return Err("Selected file is not a ZIP archive (Python wheel).".into());
    }

    let members = parse_central_directory(bytes)?;
    let declared_entries = members.len();
    if declared_entries > max_entries {
        return Err(format!(
            "Python wheel ZIP declares {declared_entries} entries, above the {max_entries}-entry budget."
        ));
    }

    // Inventory: file members only, directory markers omitted.
    let mut files: Vec<Inventoried> = Vec::new();
    let mut members_by_path: Vec<(String, Vec<usize>)> = Vec::new();
    let mut record_names: Vec<String> = Vec::new();
    let mut contents: Vec<Json> = Vec::new();
    for member in &members {
        if member.name.ends_with('/') {
            continue;
        }
        let name = member.name.clone();
        let logical = member.logical_path();
        if logical.is_empty() {
            continue;
        }
        if member.flags & UTF8_NAME_FLAG == 0 && member.raw_name.iter().any(|byte| *byte >= 0x80) {
            limitations.push(format!(
                "ZIP member {}: ZIP name uses CP437 fallback; source encoding unverified; raw hex: {}.",
                json_quote(&name),
                crate::plist::hex(&member.raw_name)
            ));
        }
        let index = contents.len();
        let role = entry_role(&logical);
        contents.push(obj(vec![
            ("name", s(&name)),
            ("path", s(&logical)),
            (
                "uncompressed_size",
                match member.uncompressed_size {
                    Some(size) => n_u64(size as u64),
                    None => Json::Null,
                },
            ),
            (
                "compressed_size",
                match member.compressed_size {
                    Some(size) => n_u64(size as u64),
                    None => Json::Null,
                },
            ),
            ("role", s(role)),
            ("encrypted", flag(member.encrypted())),
            ("record", s("not-verified")),
        ]));
        record_names.push(name.clone());
        record_names.push(logical.clone());
        match members_by_path
            .iter_mut()
            .find(|(candidate, _)| *candidate == logical)
        {
            Some((_, indexes)) => indexes.push(index),
            None => members_by_path.push((logical.clone(), vec![index])),
        }
        files.push(Inventoried {
            name,
            path: logical,
            index,
            encrypted: member.encrypted(),
            uncompressed_size: member.uncompressed_size,
        });
    }

    // The file name's compatibility tags.
    let filename = parse_wheel_filename(path);
    if filename.is_none() {
        limitations.push(
            "The selected file name is not a wheel file name ({distribution}-{version}(-{build})?-{python}-{abi}-{platform}.whl); name components were not read."
                .into(),
        );
    }

    // The single .dist-info directory, when exactly one is present.
    let mut dist_info_directories: Vec<String> = Vec::new();
    for file in &files {
        let head = match file.path.find('/') {
            Some(slash) => &file.path[..slash],
            None => "",
        };
        if head.ends_with(".dist-info")
            && !dist_info_directories.iter().any(|seen| seen == head)
        {
            dist_info_directories.push(head.to_string());
        }
    }
    let dist_info = if dist_info_directories.len() == 1 {
        Some(dist_info_directories[0].clone())
    } else {
        None
    };
    if dist_info_directories.is_empty() {
        limitations.push(
            "No .dist-info directory is present; wheel metadata was not decoded.".into(),
        );
    } else if dist_info.is_none() {
        limitations.push(format!(
            "More than one .dist-info directory is present ({}); wheel metadata was not decoded.",
            dist_info_directories
                .iter()
                .map(|name| json_quote(name))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    // Read one .dist-info member. A budget failure or a read failure is a
    // hard error (the upstream budget "fails without partial success"); a
    // non-UTF-8 body and a duplicate or encrypted member are limitations.
    let mut examined_metadata_bytes: u64 = 0;
    let mut read_text =
        |name: &str, required: bool, limitations: &mut Vec<String>| -> crate::Result<Option<ReadText>> {
        let Some(dist) = dist_info.as_deref() else {
            return Ok(None);
        };
        let member_path = format!("{dist}/{name}");
        let Some((_, indexes)) = members_by_path
            .iter()
            .find(|(candidate, _)| *candidate == member_path)
        else {
            if required {
                limitations.push(format!("{} is not present.", json_quote(&member_path)));
            }
            return Ok(None);
        };
        if indexes.len() > 1 {
            limitations.push(format!(
                "More than one ZIP member is named {}; it was not decoded.",
                json_quote(&member_path)
            ));
            return Ok(None);
        }
        let member = members
            .iter()
            .find(|candidate| candidate.name == files[indexes[0]].name)
            .ok_or_else(|| format!("Python wheel member {} vanished.", json_quote(&member_path)))?;
        if member.encrypted() {
            limitations.push(format!(
                "{} is encrypted and was not extracted.",
                json_quote(&member_path)
            ));
            return Ok(None);
        }
        let expanded = read_member(bytes, member, max_metadata_bytes as usize)?;
        examined_metadata_bytes += expanded.len() as u64;
        let text = match decode_strict_utf8(&expanded) {
            Ok(text) => Some(text),
            Err(()) => {
                limitations.push(format!(
                    "{} is not valid UTF-8 text; it was not decoded.",
                    json_quote(&member_path)
                ));
                None
            }
        };
        Ok(Some(ReadText {
            path: member_path,
            bytes: expanded.len(),
            text,
        }))
    };

    // METADATA.
    let mut metadata: Option<Json> = None;
    if let Some(read) = read_text("METADATA", true, &mut limitations)? {
        if let Some(text) = read.text {
            let parsed = parse_headers(&text);
            note_unparsed(&mut limitations, &read.path, parsed.unparsed_lines);
            let fields = &parsed.fields;
            let mut repeated: Vec<String> = Vec::new();
            metadata = Some(obj(vec![
                (
                    "source",
                    obj(vec![("path", s(&read.path)), ("bytes", n_u64(read.bytes as u64))]),
                ),
                ("metadata_version", opt_json(single(fields, "metadata-version", &mut repeated))),
                ("name", opt_json(single(fields, "name", &mut repeated))),
                ("version", opt_json(single(fields, "version", &mut repeated))),
                ("summary", opt_json(single(fields, "summary", &mut repeated))),
                (
                    "requires_python",
                    opt_json(single(fields, "requires-python", &mut repeated)),
                ),
                ("license", opt_json(single(fields, "license", &mut repeated))),
                (
                    "license_expression",
                    opt_json(single(fields, "license-expression", &mut repeated)),
                ),
                ("requires_dist", strings(&header_values(fields, "requires-dist"))),
                ("provides_extra", strings(&header_values(fields, "provides-extra"))),
            ]));
            note_repeated(&mut limitations, &read.path, &repeated);
        }
    }

    // WHEEL.
    let mut wheel: Option<Json> = None;
    if let Some(read) = read_text("WHEEL", true, &mut limitations)? {
        if let Some(text) = read.text {
            let parsed = parse_headers(&text);
            note_unparsed(&mut limitations, &read.path, parsed.unparsed_lines);
            let fields = &parsed.fields;
            let mut repeated: Vec<String> = Vec::new();
            let purelib = single(fields, "root-is-purelib", &mut repeated)
                .map(|value| value.to_lowercase());
            let root_is_purelib = match purelib.as_deref() {
                Some("true") => Some(true),
                Some("false") => Some(false),
                _ => None,
            };
            let tags = header_values(fields, "tag");
            wheel = Some(obj(vec![
                (
                    "source",
                    obj(vec![("path", s(&read.path)), ("bytes", n_u64(read.bytes as u64))]),
                ),
                (
                    "wheel_version",
                    opt_json(single(fields, "wheel-version", &mut repeated)),
                ),
                ("generator", opt_json(single(fields, "generator", &mut repeated))),
                (
                    "root_is_purelib",
                    match root_is_purelib {
                        Some(value) => flag(value),
                        None => Json::Null,
                    },
                ),
                ("build", opt_json(single(fields, "build", &mut repeated))),
                ("tags", strings(&tags)),
            ]));
            note_repeated(&mut limitations, &read.path, &repeated);
            if tags.is_empty() {
                limitations.push(
                    "No nonempty Tag field was read from WHEEL. The file name's compatibility tags could not be checked.".into(),
                );
            } else if let Some(parsed_filename) = &filename {
                let named = expand_filename_tags(parsed_filename);
                let named_set: Vec<String> = named.iter().map(|tag| tag.to_lowercase()).collect();
                let declared_set: Vec<String> =
                    tags.iter().map(|tag| tag.to_lowercase()).collect();
                let mismatch = named_set.len() != declared_set.len()
                    || named_set.iter().any(|tag| !declared_set.contains(tag));
                if mismatch {
                    limitations.push(
                        "The compatibility tags in the file name differ from the Tag fields in WHEEL.".into(),
                    );
                }
            }
        }
    }

    // entry_points.txt (an optional member).
    let mut entry_points: Vec<Json> = Vec::new();
    if let Some(read) = read_text("entry_points.txt", false, &mut limitations)? {
        if let Some(text) = read.text {
            let parsed = parse_entry_points(&text);
            note_unparsed(&mut limitations, &read.path, parsed.unparsed_lines);
            entry_points = parsed
                .entries
                .into_iter()
                .map(|(group, name, value)| {
                    obj(vec![
                        ("group", s(&group)),
                        ("name", s(&name)),
                        ("value", s(&value)),
                    ])
                })
                .collect();
        }
    }

    // RECORD signature members.
    let signature_members: Vec<String> = match &dist_info {
        Some(dist) => ["RECORD.jws", "RECORD.p7s"]
            .iter()
            .filter_map(|name| {
                let member_path = format!("{dist}/{name}");
                members_by_path
                    .iter()
                    .any(|(candidate, _)| *candidate == member_path)
                    .then(|| member_path)
            })
            .collect(),
        None => Vec::new(),
    };
    if !signature_members.is_empty() {
        let quoted: Vec<String> = signature_members.iter().map(|name| json_quote(name)).collect();
        limitations.push(format!(
            "RECORD signature member(s) {} are present and were not verified.",
            quoted.join(", ")
        ));
    }

    // RECORD.
    let mut record: Option<Json> = None;
    let mut record_rows: Option<Vec<RecordRow>> = None;
    if let Some(read) = read_text("RECORD", true, &mut limitations)? {
        if let Some(text) = read.text {
            let mut first_rows: Vec<RecordRow> = Vec::new();
            let mut without_member: Vec<String> = Vec::new();
            let mut rows: u64 = 0;
            let mut malformed_rows: u64 = 0;
            let mut repeated_rows: u64 = 0;
            let mut without_member_omitted: u64 = 0;
            for row in record_rows_of(&text) {
                let Some(row) = row else {
                    malformed_rows += 1;
                    continue;
                };
                rows += 1;
                if first_rows.iter().any(|seen| seen.path == row.path) {
                    repeated_rows += 1;
                } else if record_names.iter().any(|name| *name == row.path) {
                    first_rows.push(row);
                } else if without_member.iter().any(|seen| *seen == row.path) {
                    repeated_rows += 1;
                } else if without_member.len() < max_entries {
                    without_member.push(row.path);
                } else {
                    without_member_omitted += 1;
                }
            }
            if malformed_rows > 0 {
                limitations.push(format!(
                    "{malformed_rows} RECORD row(s) do not have a path, an empty or algorithm=digest hash, and a size; they were omitted."
                ));
            }
            if repeated_rows > 0 {
                limitations.push(format!(
                    "{repeated_rows} RECORD row(s) repeat an earlier row's path; each member was compared with the first row for its path."
                ));
            }
            if without_member_omitted > 0 {
                limitations.push(format!(
                    "{without_member_omitted} further RECORD row(s) name no member; rows_without_member lists the first {}, bounded by max_entries.",
                    without_member.len()
                ));
            }
            record_rows = Some(first_rows);
            record = Some(obj(vec![
                (
                    "source",
                    obj(vec![("path", s(&read.path)), ("bytes", n_u64(read.bytes as u64))]),
                ),
                ("rows", n_u64(rows)),
                ("rows_without_member", strings(&without_member)),
                ("rows_without_member_omitted", n_u64(without_member_omitted)),
                ("signature_members", strings(&signature_members)),
            ]));
        }
    } else {
        limitations.push(
            "RECORD was not decoded, so no member was compared with a recorded digest.".into(),
        );
    }

    // Verification against RECORD, inside the verified-bytes budget.
    let mut budget_used: u64 = 0;
    let mut stopped_by_budget: u64 = 0;
    let mut unsized_members: u64 = 0;
    let mut encrypted_not_hashed: u64 = 0;
    let mut record_states: [(&str, u64); 8] = [
        ("verified", 0),
        ("hash_mismatch", 0),
        ("size_mismatch", 0),
        ("no_hash", 0),
        ("unsupported_algorithm", 0),
        ("not_listed", 0),
        ("record_signature", 0),
        ("not_verified", 0),
    ];
    if let Some(rows) = record_rows.as_ref() {
        for file in &files {
            let member = members
                .iter()
                .find(|candidate| candidate.name == file.name)
                .ok_or_else(|| {
                    format!("Python wheel member {} vanished.", json_quote(&file.name))
                })?;
            let row = rows
                .iter()
                .find(|row| row.path == file.name)
                .or_else(|| rows.iter().find(|row| row.path == file.path));
            let state: &'static str = match row {
                None => {
                    if signature_members.iter().any(|name| *name == file.path) {
                        "record_signature"
                    } else {
                        "not_listed"
                    }
                }
                Some(row) => match (&row.algorithm, &row.digest) {
                    (None, _) | (_, None) => "no_hash",
                    (Some(algorithm), Some(digest)) => {
                        if !matches!(algorithm.as_str(), "sha256" | "sha384" | "sha512") {
                            "unsupported_algorithm"
                        } else if file.encrypted {
                            encrypted_not_hashed += 1;
                            "not_verified"
                        } else {
                            'verify: {
                                let Some(declared) = file.uncompressed_size else {
                                    unsized_members += 1;
                                    break 'verify "not_verified";
                                };
                                if let Some(size) = row.size {
                                    if row.size_out_of_range || size != declared as i64 {
                                        "size_mismatch"
                                    } else if max_verified_bytes == 0 {
                                        "not_verified"
                                    } else {
                                        hash_state(
                                            bytes,
                                            member,
                                            declared,
                                            algorithm,
                                            digest,
                                            row,
                                            &mut budget_used,
                                            max_verified_bytes,
                                            &mut stopped_by_budget,
                                        )?
                                    }
                                } else if max_verified_bytes == 0 {
                                    "not_verified"
                                } else {
                                    hash_state(
                                        bytes,
                                        member,
                                        declared,
                                        algorithm,
                                        digest,
                                        row,
                                        &mut budget_used,
                                        max_verified_bytes,
                                        &mut stopped_by_budget,
                                    )?
                                }
                            }
                        }
                    }
                },
            };
            // The state name as the contents[].record enum spells it.
            let wire = match state {
                "verified" => "verified",
                "hash_mismatch" => "hash-mismatch",
                "size_mismatch" => "size-mismatch",
                "no_hash" => "no-hash",
                "unsupported_algorithm" => "unsupported-algorithm",
                "not_listed" => "not-listed",
                "record_signature" => "record-signature",
                _ => "not-verified",
            };
            if let Json::Obj(map) = &mut contents[file.index] {
                if let Some(slot) = map.get_mut("record") {
                    *slot = s(wire);
                }
            }
            if let Some(slot) = record_states.iter_mut().find(|(key, _)| *key == state) {
                slot.1 += 1;
            }
        }
    }

    // Duplicate-path limitation.
    for (member_path, indexes) in &members_by_path {
        if indexes.len() > 1 {
            let referenced = indexes.iter().any(|index| {
                let file = &files[*index];
                record_rows.as_ref().map_or(false, |rows| {
                    rows.iter()
                        .any(|row| row.path == file.name || row.path == *member_path)
                })
            });
            if referenced {
                limitations.push(format!(
                    "More than one ZIP member has the logical path {}; each was compared with the RECORD row for that path.",
                    json_quote(member_path)
                ));
            }
        }
    }

    let skipped = record_rows.is_some() && max_verified_bytes == 0;
    if skipped {
        limitations.push(
            "max_verified_bytes is 0, so no member was hashed against RECORD.".into(),
        );
    }
    if stopped_by_budget > 0 {
        limitations.push(format!(
            "{stopped_by_budget} member(s) were not hashed because the {max_verified_bytes}-byte max_verified_bytes budget was exhausted; raise max_verified_bytes to verify them."
        ));
    }
    if unsized_members > 0 {
        limitations.push(format!(
            "{unsized_members} member(s) declare no usable uncompressed size and were not hashed."
        ));
    }
    if encrypted_not_hashed > 0 {
        limitations.push(format!(
            "{encrypted_not_hashed} encrypted member(s) were not extracted or hashed."
        ));
    }

    let unhashed = skipped || stopped_by_budget > 0 || unsized_members > 0 || encrypted_not_hashed > 0;

    // Top-level packages: distinct first path components outside .dist-info
    // and .data, as stored.
    let mut top_level: Vec<String> = Vec::new();
    for file in &files {
        match file.path.find('/') {
            Some(slash) => {
                let head = &file.path[..slash];
                if head.ends_with(".dist-info") || head.ends_with(".data") {
                    continue;
                }
                if !top_level.iter().any(|seen| seen == head) {
                    top_level.push(head.to_string());
                }
            }
            None => {
                if !top_level.iter().any(|seen| seen == &file.path) {
                    top_level.push(file.path.clone());
                }
            }
        }
    }

    let entry_count = contents.len();
    Ok(obj(vec![
        (
            "artifact",
            obj(vec![
                ("path", s(path)),
                ("sha256", s(&sha256)),
                ("bytes", n_u64(bytes.len() as u64)),
            ]),
        ),
        (
            "filename",
            match &filename {
                Some(parsed) => obj(vec![
                    ("distribution", s(&parsed.distribution)),
                    ("version", s(&parsed.version)),
                    (
                        "build",
                        match &parsed.build {
                            Some(build) => s(build),
                            None => Json::Null,
                        },
                    ),
                    ("python_tags", strings(&parsed.python_tags)),
                    ("abi_tags", strings(&parsed.abi_tags)),
                    ("platform_tags", strings(&parsed.platform_tags)),
                ]),
                None => Json::Null,
            },
        ),
        (
            "dist_info",
            match &dist_info {
                Some(dist) => s(dist),
                None => Json::Null,
            },
        ),
        ("metadata", metadata.unwrap_or(Json::Null)),
        ("wheel", wheel.unwrap_or(Json::Null)),
        ("entry_points", Json::Arr(entry_points)),
        ("record", record.unwrap_or(Json::Null)),
        (
            "record_states",
            obj(
                record_states
                    .iter()
                    .map(|(name, count)| (*name, n_u64(*count)))
                    .collect(),
            ),
        ),
        ("top_level", strings(&top_level)),
        ("contents", Json::Arr(contents)),
        (
            "coverage",
            obj(vec![
                ("status", s(if unhashed { "partial" } else { "complete" })),
                ("entries", n_u64(entry_count as u64)),
                ("examined_metadata_bytes", n_u64(examined_metadata_bytes)),
                ("verified_bytes", n_u64(budget_used)),
            ]),
        ),
        ("limitations", strings(&limitations)),
    ]))
}

/// Read one single-use header value; a repeated field is reported and left
/// unread (pythonWheelHeaderValue).
fn single(fields: &[(String, String)], name: &str, repeated: &mut Vec<String>) -> Option<String> {
    let matches: Vec<&String> = fields
        .iter()
        .filter(|(key, _)| key == name)
        .map(|(_, value)| value)
        .collect();
    if matches.len() > 1 {
        repeated.push(name.to_string());
        return None;
    }
    let value = matches.first()?;
    if value.is_empty() {
        None
    } else {
        Some((*value).clone())
    }
}

/// Hash one member against its RECORD row and answer the resulting state.
fn hash_state(
    bytes: &[u8],
    member: &ZipMember,
    declared: usize,
    algorithm: &str,
    digest: &str,
    row: &RecordRow,
    budget_used: &mut u64,
    max_verified_bytes: i64,
    stopped_by_budget: &mut u64,
) -> crate::Result<&'static str> {
    if *budget_used as i64 + declared as i64 > max_verified_bytes {
        *stopped_by_budget += 1;
        return Ok("not_verified");
    }
    *budget_used += declared as u64;
    let expanded = read_member(bytes, member, declared)?;
    if expanded.len() != declared {
        // The inflater caps output at the declared size, so this fires only
        // for a stored member whose sizes disagree; upstream fails the same
        // way when a member expands beyond its declared size.
        return Ok("hash-mismatch");
    }
    if let Some(size) = row.size {
        if row.size_out_of_range || size != expanded.len() as i64 {
            return Ok("size-mismatch");
        }
    }
    let actual = match algorithm {
        "sha256" => base64url_unpadded(&sha256_raw(&expanded)),
        "sha384" => {
            let hashed = crate::tls_keylog::sha512_var(&expanded, true);
            base64url_unpadded(&hashed[..48])
        }
        _ => base64url_unpadded(&crate::tls_keylog::sha512_var(&expanded, false)),
    };
    Ok(if actual == *digest {
        "verified"
    } else {
        "hash-mismatch"
    })
}

/// Parse the central directory of a wheel ZIP into member records.
fn parse_central_directory(bytes: &[u8]) -> crate::Result<Vec<ZipMember>> {
    if bytes.len() < 22 {
        return Err("Python wheel is too short to hold a central directory.".into());
    }
    let earliest = bytes.len().saturating_sub(22 + 65_535);
    let mut at = bytes.len() - 22;
    let end = loop {
        if read_u32(bytes, at)? == END_OF_CENTRAL_DIRECTORY {
            let comment_length = read_u16(bytes, at + 20)? as usize;
            if at + 22 + comment_length <= bytes.len() {
                break at;
            }
        }
        if at == 0 || at <= earliest {
            return Err("Python wheel holds no end-of-central-directory record.".into());
        }
        at -= 1;
    };
    let total = read_u16(bytes, end + 10)? as usize;
    let directory_offset = read_u32(bytes, end + 16)? as usize;
    if total > MAX_ENTRIES as usize {
        return Err("Python wheel holds more members than the reader bound.".into());
    }
    let mut members = Vec::with_capacity(total);
    let mut cursor = directory_offset;
    for _ in 0..total {
        if read_u32(bytes, cursor)? != CENTRAL_FILE_HEADER {
            return Err("Python wheel central directory is malformed.".into());
        }
        let flags = read_u16(bytes, cursor + 8)?;
        let method = read_u16(bytes, cursor + 10)?;
        let compressed = read_u32(bytes, cursor + 20)?;
        let uncompressed = read_u32(bytes, cursor + 24)?;
        let name_length = read_u16(bytes, cursor + 28)? as usize;
        let extra_length = read_u16(bytes, cursor + 30)? as usize;
        let comment_length = read_u16(bytes, cursor + 32)? as usize;
        let local_offset = read_u32(bytes, cursor + 42)? as usize;
        let name_start = cursor + 46;
        let raw_name = bytes
            .get(name_start..name_start + name_length)
            .ok_or("Python wheel central directory is truncated.")?
            .to_vec();
        let name = String::from_utf8_lossy(&raw_name).into_owned();
        let sentinel = |value: u32| {
            if value == 0xffff_ffff {
                None
            } else {
                Some(value as usize)
            }
        };
        members.push(ZipMember {
            name,
            raw_name,
            flags,
            method,
            compressed_size: sentinel(compressed),
            uncompressed_size: sentinel(uncompressed),
            local_offset,
        });
        cursor = name_start + name_length + extra_length + comment_length;
    }
    Ok(members)
}

/// Expand one member's body inside a byte budget.
fn read_member(bytes: &[u8], member: &ZipMember, budget: usize) -> crate::Result<Vec<u8>> {
    if read_u32(bytes, member.local_offset)? != LOCAL_FILE_HEADER {
        return Err(format!(
            "Python wheel member {} has a malformed local header.",
            json_quote(&member.name)
        ));
    }
    let name_length = read_u16(bytes, member.local_offset + 26)? as usize;
    let extra_length = read_u16(bytes, member.local_offset + 28)? as usize;
    let data_start = member.local_offset + 30 + name_length + extra_length;
    let compressed = member.compressed_size.unwrap_or(0);
    let data_end = data_start
        .checked_add(compressed)
        .ok_or("Python wheel member offset overflow.")?;
    let data = bytes
        .get(data_start..data_end)
        .ok_or_else(|| {
            format!("Python wheel member {} is truncated.", json_quote(&member.name))
        })?;
    match member.method {
        0 => {
            if let Some(declared) = member.uncompressed_size {
                if declared != compressed {
                    return Err(format!(
                        "Python wheel member {} is stored but its sizes disagree.",
                        json_quote(&member.name)
                    ));
                }
            }
            if data.len() > budget {
                return Err(format!(
                    "{} exceeds the {budget}-byte budget.",
                    json_quote(&member.name)
                ));
            }
            Ok(data.to_vec())
        }
        8 => {
            // The declared size is the expansion ceiling; an unsized member
            // is capped by the caller's budget instead.
            let expected = member.uncompressed_size.unwrap_or(budget);
            if expected > budget {
                return Err(format!(
                    "{} exceeds the {budget}-byte budget.",
                    json_quote(&member.name)
                ));
            }
            crate::application::compression::inflate_capped(data, expected, budget, bytes.len())
                .map_err(|error| {
                    format!(
                        "Python wheel member {} could not be inflated: {error}",
                        json_quote(&member.name)
                    )
                })
        }
        other => Err(format!(
            "Python wheel member {} uses compression method {other}, which this reader does not decode.",
            json_quote(&member.name)
        )),
    }
}

/// Strict UTF-8 with the byte-order mark stripped (decodeStrictUtf8 with
/// "strip-signature").
fn decode_strict_utf8(bytes: &[u8]) -> std::result::Result<String, ()> {
    let body = bytes
        .strip_prefix(&[0xef, 0xbb, 0xbf][..])
        .unwrap_or(bytes);
    std::str::from_utf8(body).map(str::to_string).map_err(|_| ())
}

// ---------------------------------------------------------------------------
// The file-name grammar (wheel.ts parsePythonWheelFilename).
// ---------------------------------------------------------------------------

/// One parsed wheel file name.
struct WheelFilename {
    distribution: String,
    version: String,
    build: Option<String>,
    python_tags: Vec<String>,
    abi_tags: Vec<String>,
    platform_tags: Vec<String>,
}

fn parse_wheel_filename(path: &str) -> Option<WheelFilename> {
    let base = match path.rfind('/') {
        Some(cut) => &path[cut + 1..],
        None => path,
    };
    if !base.to_lowercase().ends_with(".whl") {
        return None;
    }
    let stem = &base[..base.len() - 4];
    let parts: Vec<&str> = stem.split('-').collect();
    if parts.len() != 5 && parts.len() != 6 {
        return None;
    }
    if parts.iter().any(|part| part.is_empty()) {
        return None;
    }
    let build = if parts.len() == 6 {
        let candidate = parts[2];
        if !candidate.starts_with(|c: char| c.is_ascii_digit()) {
            return None;
        }
        Some(candidate.to_string())
    } else {
        None
    };
    let tag_set = |compressed: &str| -> Option<Vec<String>> {
        let tags: Vec<String> = compressed.split('.').map(str::to_string).collect();
        if tags.iter().any(|tag| tag.is_empty()) {
            None
        } else {
            Some(tags)
        }
    };
    let last = parts.len();
    let python_tags = tag_set(parts[last - 3])?;
    let abi_tags = tag_set(parts[last - 2])?;
    let platform_tags = tag_set(parts[last - 1])?;
    Some(WheelFilename {
        distribution: parts[0].to_string(),
        version: parts[1].to_string(),
        build,
        python_tags,
        abi_tags,
        platform_tags,
    })
}

/// The cross product of the name's tag groups (expandPythonWheelFilenameTags).
fn expand_filename_tags(filename: &WheelFilename) -> Vec<String> {
    let mut tags = Vec::new();
    for python in &filename.python_tags {
        for abi in &filename.abi_tags {
            for platform in &filename.platform_tags {
                tags.push(format!("{python}-{abi}-{platform}"));
            }
        }
    }
    tags
}

/// True when the lowercased path ends in .so followed by one or more
/// .digit groups (the upstream VERSIONED_SHARED_OBJECT regex).
fn versioned_shared_object(lower: &str) -> bool {
    let Some(index) = lower.rfind(".so") else {
        return false;
    };
    let rest = &lower[index + 3..];
    if rest.is_empty() {
        return false;
    }
    let mut groups = 0;
    let mut parts = rest.split('.');
    if parts.next() != Some("") {
        return false;
    }
    for part in parts {
        if part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
        groups += 1;
    }
    groups >= 1
}

/// The entry role from the logical path (wheel.ts pythonWheelEntryRole).
fn entry_role(path: &str) -> &'static str {
    let head = match path.find('/') {
        Some(slash) => &path[..slash],
        None => "",
    };
    if head.ends_with(".dist-info") {
        return "dist-info";
    }
    let lower = path.to_lowercase();
    let ends_native = [".so", ".pyd", ".dylib", ".dll"]
        .iter()
        .any(|suffix| lower.ends_with(suffix));
    if ends_native || versioned_shared_object(&lower) {
        return "native-extension";
    }
    if lower.ends_with(".py") || lower.ends_with(".pyi") {
        return "python-source";
    }
    if lower.ends_with(".pyc") {
        return "python-bytecode";
    }
    if head.ends_with(".data") {
        return "data";
    }
    "other"
}

// ---------------------------------------------------------------------------
// Header fields (wheelMetadataText.ts parsePythonWheelHeaders).
// ---------------------------------------------------------------------------

/// Parsed header fields plus the count of lines not in the expected form.
struct ParsedHeaders {
    fields: Vec<(String, String)>,
    unparsed_lines: u64,
}

fn parse_headers(text: &str) -> ParsedHeaders {
    let mut folded: Vec<(String, Vec<String>)> = Vec::new();
    let mut unparsed_lines: u64 = 0;
    for line in text.split(['\r', '\n']) {
        if line.is_empty() {
            break;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            match folded.last_mut() {
                Some((_, lines)) => lines.push(line.trim().to_string()),
                None => unparsed_lines += 1,
            }
            continue;
        }
        let colon = match line.find(':') {
            Some(colon) => colon,
            None => {
                unparsed_lines += 1;
                continue;
            }
        };
        let name = &line[..colon];
        // A field name is printable ASCII without spaces (RFC 822 3.1.2).
        let name_ok = !name.is_empty()
            && name.chars().all(|c| {
                (0x21..=0x39).contains(&(c as u32)) || (0x3b..=0x7e).contains(&(c as u32))
            });
        if !name_ok {
            unparsed_lines += 1;
            continue;
        }
        folded.push((
            name.to_lowercase(),
            vec![line[colon + 1..].trim().to_string()],
        ));
    }
    let fields = folded
        .into_iter()
        .map(|(name, lines)| (name, lines.join("\n").trim().to_string()))
        .collect();
    ParsedHeaders {
        fields,
        unparsed_lines,
    }
}

/// Read every value of a repeated header field, skipping empties
/// (pythonWheelHeaderValues).
fn header_values(fields: &[(String, String)], name: &str) -> Vec<String> {
    fields
        .iter()
        .filter(|(key, _)| key == name)
        .map(|(_, value)| value.clone())
        .filter(|value| !value.is_empty())
        .collect()
}

// ---------------------------------------------------------------------------
// entry_points.txt (wheelMetadataText.ts parsePythonWheelEntryPoints).
// ---------------------------------------------------------------------------

/// Parsed entry points: (group, name, value) triples.
struct ParsedEntryPoints {
    entries: Vec<(String, String, String)>,
    unparsed_lines: u64,
}

fn parse_entry_points(text: &str) -> ParsedEntryPoints {
    let mut entries: Vec<(String, String, String)> = Vec::new();
    let mut unparsed_lines: u64 = 0;
    let mut group: Option<String> = None;
    for raw in text.split(['\r', '\n']) {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            let name = if line.ends_with(']') {
                line[1..line.len() - 1].trim().to_string()
            } else {
                String::new()
            };
            group = if name.is_empty() { None } else { Some(name) };
            if group.is_none() {
                unparsed_lines += 1;
            }
            continue;
        }
        let equals = match line.find('=') {
            Some(equals) => equals,
            None => {
                unparsed_lines += 1;
                continue;
            }
        };
        let Some(group) = group.clone() else {
            unparsed_lines += 1;
            continue;
        };
        let name = line[..equals].trim().to_string();
        if name.is_empty() {
            unparsed_lines += 1;
            continue;
        }
        entries.push((group, name, line[equals + 1..].trim().to_string()));
    }
    ParsedEntryPoints {
        entries,
        unparsed_lines,
    }
}

// ---------------------------------------------------------------------------
// RECORD rows (wheelMetadataText.ts csvRows + pythonWheelRecordRows).
// ---------------------------------------------------------------------------

/// One RECORD row; None marks a malformed row.
fn record_rows_of(text: &str) -> Vec<Option<RecordRow>> {
    let mut rows = Vec::new();
    for (fields, count) in csv_rows(text) {
        let path = fields.first();
        let hash = fields.get(1);
        let size = fields.get(2);
        let equals = hash.and_then(|hash| hash.find('=')).unwrap_or(usize::MAX);
        let malformed = count != 3
            || path.map(|member_path| member_path.is_empty()).unwrap_or(true)
            || hash.is_none()
            || size.is_none()
            || (hash.map(|hash| !hash.is_empty()).unwrap_or(false)
                && (equals == 0 || equals == usize::MAX));
        if malformed {
            rows.push(None);
            continue;
        }
        let hash = hash.unwrap();
        let (algorithm, digest) = if hash.is_empty() {
            (None, None)
        } else {
            let trimmed = hash[equals + 1..].trim_end_matches('=').to_string();
            if trimmed.is_empty() {
                rows.push(None);
                continue;
            }
            (Some(hash[..equals].to_lowercase()), Some(trimmed))
        };
        let size_text = size.unwrap();
        let (size, size_out_of_range) = if !size_text.is_empty()
            && size_text.chars().all(|c| c.is_ascii_digit())
        {
            match size_text.parse::<i64>() {
                Ok(value) => (Some(value), false),
                Err(_) => (None, true),
            }
        } else {
            (None, false)
        };
        rows.push(Some(RecordRow {
            path: path.unwrap().to_string(),
            algorithm,
            digest,
            size,
            size_out_of_range,
        }));
    }
    rows
}

/// The minimal CSV reader (wheelMetadataText.ts csvRows): at most three
/// fields per row, quoted fields with "" escapes.
fn csv_rows(text: &str) -> Vec<(Vec<String>, usize)> {
    let mut rows: Vec<(Vec<String>, usize)> = Vec::new();
    let chars: Vec<char> = text.chars().collect();
    let mut fields: Vec<String> = Vec::new();
    let mut count = 0usize;
    let mut field = String::new();
    let mut quoted = false;
    let mut field_started = false;
    let mut row_started = false;
    let mut index = 0usize;
    while index < chars.len() {
        let char = chars[index];
        if quoted {
            if char != '"' {
                field.push(char);
            } else if chars.get(index + 1) == Some(&'"') {
                field.push('"');
                index += 1;
            } else {
                quoted = false;
            }
            index += 1;
            continue;
        }
        if char == '\n' || char == '\r' {
            if char == '\r' && chars.get(index + 1) == Some(&'\n') {
                index += 1;
            }
            if row_started {
                if count < 3 {
                    fields.push(field.clone());
                }
                count += 1;
                field.clear();
                field_started = false;
                rows.push((fields.clone(), count));
            }
            fields.clear();
            count = 0;
            row_started = false;
            index += 1;
            continue;
        }
        row_started = true;
        if char == ',' {
            if count < 3 {
                fields.push(field.clone());
            }
            count += 1;
            field.clear();
            field_started = false;
        } else if char == '"' && !field_started {
            quoted = true;
            field_started = true;
        } else {
            field.push(char);
            field_started = true;
        }
        index += 1;
    }
    if row_started {
        if count < 3 {
            fields.push(field.clone());
        }
        count += 1;
        rows.push((fields, count));
    }
    rows
}

// ---------------------------------------------------------------------------
// Digest encoding.
// ---------------------------------------------------------------------------

/// urlsafe-base64 without padding (the RECORD digest spelling).
fn base64url_unpadded(bytes: &[u8]) -> String {
    crate::plist::encode_base64(bytes)
        .chars()
        .map(|character| match character {
            '+' => '-',
            '/' => '_',
            other => other,
        })
        .filter(|character| *character != '=')
        .collect()
}

/// The SHA-256 digest as raw bytes.
fn sha256_raw(bytes: &[u8]) -> [u8; 32] {
    let hex = crate::plist::sha256(bytes);
    let mut out = [0u8; 32];
    for (index, slot) in out.iter_mut().enumerate() {
        let pair = &hex[index * 2..index * 2 + 2];
        *slot = u8::from_str_radix(pair, 16).unwrap_or(0);
    }
    out
}

/// Quote a path the way the limitation wording quotes it (JSON.stringify).
fn json_quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other if (other as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", other as u32)),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// Turn an optional single-use value into a JSON value or null.
fn opt_json(value: Option<String>) -> Json {
    match value {
        Some(value) => s(&value),
        None => Json::Null,
    }
}

/// Note unparsed lines as a limitation.
fn note_unparsed(limitations: &mut Vec<String>, path: &str, count: u64) {
    if count > 0 {
        limitations.push(format!(
            "{count} line(s) of {} are not in the expected form and were omitted.",
            json_quote(path)
        ));
    }
}

/// Note repeated single-use fields as a limitation.
fn note_repeated(limitations: &mut Vec<String>, path: &str, names: &[String]) {
    if !names.is_empty() {
        limitations.push(format!(
            "{} declares single-use field(s) {} more than once; each was left unread.",
            json_quote(path),
            names.join(", ")
        ));
    }
}

fn read_u16(bytes: &[u8], at: usize) -> crate::Result<u16> {
    let slice = bytes
        .get(at..at + 2)
        .ok_or("Python wheel is truncated.")?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], at: usize) -> crate::Result<u32> {
    let slice = bytes
        .get(at..at + 4)
        .ok_or("Python wheel is truncated.")?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}