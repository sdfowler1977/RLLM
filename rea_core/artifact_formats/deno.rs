//! Bounded inventory of Deno compile sections embedded in native carriers.

use crate::Json;
use crate::Json::{Arr, Bool, Null, Num, Obj, Str};
use std::collections::{BTreeMap, HashMap, HashSet};

const MAGIC: &[u8; 8] = b"d3n0l4nd";
const SECTION_METADATA_MAX: usize = 8 * 1024 * 1024;
const VFS_HEADER_MAX: usize = 32 * 1024 * 1024;
const TABLE_LIMIT: usize = 100_000;
const REMOTE_BODY_MAX: usize = 256 * 1024 * 1024;
const VFS_DEPTH_MAX: usize = 256;

pub(super) struct Member {
    pub path: String,
    pub bytes: Vec<u8>,
    pub kind: &'static str,
    pub metadata: Json,
}

pub(super) struct Read {
    pub metadata: Json,
    pub members: Vec<Member>,
    pub limitations: Vec<String>,
    pub coverage: &'static str,
}

struct Parser<'a> { bytes: &'a [u8], at: usize }

impl<'a> Parser<'a> {
    fn ws(&mut self) { while self.bytes.get(self.at).is_some_and(|b| matches!(b, b' ' | b'\n' | b'\r' | b'\t')) { self.at += 1; } }
    fn consume(&mut self, value: u8) -> bool { self.ws(); if self.bytes.get(self.at) == Some(&value) { self.at += 1; true } else { false } }
    fn hex4(&mut self) -> Result<u16, String> {
        let end = self.at.checked_add(4).filter(|end| *end <= self.bytes.len()).ok_or("Deno JSON Unicode escape is truncated")?;
        let text = std::str::from_utf8(&self.bytes[self.at..end]).map_err(|_| "Deno JSON Unicode escape is not UTF-8")?;
        self.at = end;
        u16::from_str_radix(text, 16).map_err(|_| "Deno JSON Unicode escape is malformed".into())
    }
    fn string(&mut self) -> Result<String, String> {
        if !self.consume(b'"') { return Err("Deno JSON expected a string".into()); }
        let mut out = String::new();
        loop {
            let b = *self.bytes.get(self.at).ok_or("Deno JSON string is unterminated")?;
            self.at += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = *self.bytes.get(self.at).ok_or("Deno JSON escape is truncated")?;
                    self.at += 1;
                    match e {
                        b'"' => out.push('"'), b'\\' => out.push('\\'), b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'), b'f' => out.push('\u{000c}'), b'n' => out.push('\n'),
                        b'r' => out.push('\r'), b't' => out.push('\t'),
                        b'u' => {
                            let high = self.hex4()?;
                            let scalar = if (0xd800..=0xdbff).contains(&high) {
                                if self.bytes.get(self.at..self.at.saturating_add(2)) != Some(b"\\u") { return Err("Deno JSON high surrogate has no low surrogate".into()); }
                                self.at += 2;
                                let low = self.hex4()?;
                                if !(0xdc00..=0xdfff).contains(&low) { return Err("Deno JSON low surrogate is invalid".into()); }
                                0x10000 + ((u32::from(high) - 0xd800) << 10) + (u32::from(low) - 0xdc00)
                            } else { u32::from(high) };
                            out.push(char::from_u32(scalar).ok_or("Deno JSON Unicode scalar is invalid")?);
                        }
                        _ => return Err("Deno JSON escape is invalid".into()),
                    }
                }
                0..=31 => return Err("Deno JSON string contains an unescaped control byte".into()),
                _ if b < 0x80 => out.push(b as char),
                _ => {
                    let start = self.at - 1;
                    let width = if b & 0xe0 == 0xc0 { 2 } else if b & 0xf0 == 0xe0 { 3 } else if b & 0xf8 == 0xf0 { 4 } else { return Err("Deno JSON string contains invalid UTF-8".into()); };
                    let end = start.checked_add(width).filter(|end| *end <= self.bytes.len()).ok_or("Deno JSON UTF-8 sequence is truncated")?;
                    let value = std::str::from_utf8(&self.bytes[start..end]).map_err(|_| "Deno JSON string contains invalid UTF-8")?;
                    out.push_str(value);
                    self.at = end;
                }
            }
            if out.len() > 8 * 1024 * 1024 { return Err("Deno JSON string exceeds the 8 MiB representation ceiling".into()); }
        }
    }
    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > 128 { return Err("Deno JSON nesting exceeds the 128-level reader ceiling".into()); }
        self.ws();
        match self.bytes.get(self.at).copied() {
            Some(b'"') => Ok(Str(self.string()?)),
            Some(b'{') => {
                self.at += 1;
                let mut fields = BTreeMap::new();
                if self.consume(b'}') { return Ok(Obj(fields.into())); }
                loop {
                    let key = self.string()?;
                    if !self.consume(b':') { return Err("Deno JSON object is missing a colon".into()); }
                    let value = self.value(depth + 1)?;
                    if fields.insert(key, value).is_some() { return Err("Deno JSON has a duplicate object key".into()); }
                    if self.consume(b'}') { break; }
                    if !self.consume(b',') { return Err("Deno JSON object is missing a comma".into()); }
                }
                Ok(Obj(fields.into()))
            }
            Some(b'[') => {
                self.at += 1;
                let mut values = Vec::new();
                if self.consume(b']') { return Ok(Arr(values)); }
                loop {
                    values.push(self.value(depth + 1)?);
                    if values.len() > TABLE_LIMIT { return Err("Deno JSON array exceeds the 100,000-entry reader ceiling".into()); }
                    if self.consume(b']') { break; }
                    if !self.consume(b',') { return Err("Deno JSON array is missing a comma".into()); }
                }
                Ok(Arr(values))
            }
            Some(b't') if self.literal(b"true") => Ok(Bool(true)),
            Some(b'f') if self.literal(b"false") => Ok(Bool(false)),
            Some(b'n') if self.literal(b"null") => Ok(Null),
            Some(b'-' | b'0'..=b'9') => {
                let start = self.at;
                if self.bytes[self.at] == b'-' { self.at += 1; }
                if self.bytes.get(self.at) == Some(&b'0') { self.at += 1; }
                else if self.bytes.get(self.at).is_some_and(|b| (b'1'..=b'9').contains(b)) { while self.bytes.get(self.at).is_some_and(u8::is_ascii_digit) { self.at += 1; } }
                else { return Err("Deno JSON number is malformed".into()); }
                if self.bytes.get(self.at) == Some(&b'.') { self.at += 1; let before = self.at; while self.bytes.get(self.at).is_some_and(u8::is_ascii_digit) { self.at += 1; } if before == self.at { return Err("Deno JSON fraction is malformed".into()); } }
                if self.bytes.get(self.at).is_some_and(|b| matches!(b, b'e' | b'E')) { self.at += 1; if self.bytes.get(self.at).is_some_and(|b| matches!(b, b'+' | b'-')) { self.at += 1; } let before = self.at; while self.bytes.get(self.at).is_some_and(u8::is_ascii_digit) { self.at += 1; } if before == self.at { return Err("Deno JSON exponent is malformed".into()); } }
                Ok(Num(std::str::from_utf8(&self.bytes[start..self.at]).map_err(|_| "Deno JSON number is not UTF-8")?.to_owned()))
            }
            _ => Err("Deno JSON value is malformed".into()),
        }
    }
    fn literal(&mut self, expected: &[u8]) -> bool { if self.bytes.get(self.at..self.at.saturating_add(expected.len())) == Some(expected) { self.at += expected.len(); true } else { false } }
}

fn parse_json(bytes: &[u8], ceiling: usize) -> Result<Json, String> {
    if bytes.len() > ceiling { return Err("Deno JSON exceeds its fixed byte ceiling".into()); }
    let mut parser = Parser { bytes, at: 0 };
    let value = parser.value(0)?;
    parser.ws();
    if parser.at != bytes.len() { return Err("Deno JSON has trailing data".into()); }
    Ok(value)
}

fn field<'a>(value: &'a Json, key: &str) -> Option<&'a Json> { if let Obj(fields) = value { fields.get(key) } else { None } }
fn text(value: Option<&Json>) -> Option<&str> { if let Some(Str(value)) = value { Some(value) } else { None } }
fn bool_value(value: Option<&Json>) -> Option<bool> { if let Some(Bool(value)) = value { Some(*value) } else { None } }
fn usize_value(value: Option<&Json>) -> Option<usize> { if let Some(Num(value)) = value { value.parse().ok() } else { None } }
fn object(fields: Vec<(&str, Json)>) -> Json { Obj(fields.into_iter().map(|(key, value)| (key.to_owned(), value)).collect()) }
fn num(value: impl ToString) -> Json { Num(value.to_string()) }
fn str_value(value: impl Into<String>) -> Json { Str(value.into()) }

struct Cursor<'a> { bytes: &'a [u8], at: usize }
impl<'a> Cursor<'a> {
    fn take(&mut self, size: usize) -> Result<&'a [u8], String> {
        let end = self.at.checked_add(size).filter(|end| *end <= self.bytes.len()).ok_or("Deno section range is truncated")?;
        let result = &self.bytes[self.at..end]; self.at = end; Ok(result)
    }
    fn u8(&mut self) -> Result<u8, String> { Ok(self.take(1)?[0]) }
    fn u32(&mut self) -> Result<usize, String> { Ok(u32::from_le_bytes(self.take(4)?.try_into().map_err(|_| "Deno u32 is truncated")?) as usize) }
    fn u64(&mut self, ceiling: usize) -> Result<usize, String> {
        let value = u64::from_le_bytes(self.take(8)?.try_into().map_err(|_| "Deno u64 is truncated")?);
        let size = usize::try_from(value).map_err(|_| "Deno section length exceeds the host range")?;
        if size > ceiling { return Err(format!("Deno section region {size} exceeds its {ceiling}-byte reader ceiling")); }
        Ok(size)
    }
    fn skip(&mut self, size: usize) -> Result<usize, String> { let start = self.at; self.take(size)?; Ok(start) }
}

fn path_part(raw: &str) -> bool { !raw.is_empty() && raw != "." && raw != ".." && !raw.contains('/') && !raw.contains('\\') && !raw.contains('\0') && raw.as_bytes().len() <= 255 }
fn safe_path(raw: &str) -> bool { !raw.is_empty() && !raw.starts_with('/') && !raw.contains('\\') && !raw.contains('\0') && raw.split('/').all(path_part) && raw.len() <= 512 }
fn source_child(parent: Option<&str>, name: &str) -> Option<String> { if !path_part(name) { return None; } Some(parent.map(|p| format!("{p}/{name}")).unwrap_or_else(|| name.to_owned())) }
fn span_from_json(value: Option<&Json>, data_len: usize) -> Option<(usize, usize)> {
    let Arr(parts) = value? else { return None; };
    if parts.len() != 2 { return None; }
    let offset = usize_value(parts.first())?; let length = usize_value(parts.get(1))?;
    if offset.checked_add(length).is_none_or(|end| end > data_len) { return None; }
    Some((offset, length))
}

fn vfs_members(value: &Json, data: &[u8], data_file_offset: usize, entrypoint: &str, members: &mut Vec<Member>, claimed: &mut HashSet<String>, depth: usize, source: Option<&str>, parent: Option<&str>, next_index: &mut usize) -> Result<bool, String> {
    if depth > VFS_DEPTH_MAX { return Ok(false); }
    let Arr(entries) = value else { return Ok(false); };
    for entry in entries {
        let Obj(tag) = entry else { return Ok(false); };
        if tag.len() != 1 { return Ok(false); }
        let Some((kind, body)) = tag.iter().next() else { return Ok(false); };
        let Some(name) = text(field(body, "n")) else { return Ok(false); };
        let index = *next_index; *next_index += 1;
        if *next_index > TABLE_LIMIT { return Err("Deno virtual filesystem exceeds the 100,000-entry reader ceiling".into()); }
        let source_path = source_child(source, name);
        let natural = if path_part(name) { parent.map(|p| format!("{p}/{name}")).unwrap_or_else(|| name.to_owned()) } else { String::new() };
        let parent_path = if safe_path(&natural) { Some(natural.clone()) } else { None };
        match kind.as_str() {
            "Dir" => {
                let Some(children) = field(body, "e") else { return Ok(false); };
                if !vfs_members(children, data, data_file_offset, entrypoint, members, claimed, depth + 1, source_path.as_deref(), parent_path.as_deref(), next_index)? { return Ok(false); }
            }
            "Symlink" => {
                let Some(Arr(dest)) = field(body, "p") else { return Ok(false); };
                if dest.iter().any(|value| text(Some(value)).is_none()) { return Ok(false); }
                let path = if parent_path.is_some() { natural } else { format!("deno-vfs/{index}") };
                let target = Json::Arr(dest.clone());
                let metadata = object(vec![("kind", str_value("deno-standalone-entry")), ("role", str_value("vfs-symlink")), ("index", num(index)),
                    ("source_path", source_path.clone().map(str_value).unwrap_or(Null)), ("entry_point", Bool(source_path.as_deref() == Some(entrypoint))),
                    ("executable", Bool(false)), ("is_valid_utf8", Null), ("symlink_dest_parts", target), ("media_type", Null), ("media_type_name", Null)]);
                let key = path.to_ascii_lowercase();
                if !claimed.insert(key) { return Err(format!("Deno virtual filesystem path collides: {path}")); }
                members.push(Member { path, bytes: Vec::new(), kind: "symlink", metadata });
            }
            "File" => {
                let Some(original) = span_from_json(field(body, "o"), data.len()) else { return Ok(false); };
                let utf8 = bool_value(field(body, "u"));
                let executable = bool_value(field(body, "x"));
                if field(body, "u").is_some() && utf8.is_none() || field(body, "x").is_some() && executable.is_none() { return Ok(false); }
                let natural = if parent_path.is_some() { natural } else { format!("deno-vfs/{index}") };
                let regions = [("vfs-file", Some(original), ""), ("vfs-transpiled", span_from_json(field(body, "m"), data.len()), ".deno-transpiled"),
                    ("vfs-cjs-export-analysis", span_from_json(field(body, "c"), data.len()), ".deno-cjs-analysis"),
                    ("vfs-source-map", span_from_json(field(body, "s"), data.len()), ".deno-sourcemap")];
                for (role, range, suffix) in regions {
                    if role != "vfs-file" && field(body, match role { "vfs-transpiled" => "m", "vfs-cjs-export-analysis" => "c", _ => "s" }).is_none_or(|value| matches!(value, Null)) { continue; }
                    let Some((offset, length)) = range else { return Ok(false); };
                    let path = format!("{natural}{suffix}");
                    if !claimed.insert(path.to_ascii_lowercase()) { return Err(format!("Deno virtual filesystem path collides: {path}")); }
                    let start = data_file_offset.checked_add(offset).ok_or("Deno file data offset overflows")?;
                    let bytes = data.get(offset..offset + length).ok_or("Deno VFS file range is truncated")?.to_vec();
                    let metadata = object(vec![("kind", str_value("deno-standalone-entry")), ("role", str_value(role)), ("index", num(index)),
                        ("source_path", source_path.clone().map(str_value).unwrap_or(Null)), ("entry_point", Bool(source_path.as_deref() == Some(entrypoint))),
                        ("executable", Bool(role == "vfs-file" && executable.unwrap_or(false))), ("is_valid_utf8", utf8.map(Bool).unwrap_or(Null)),
                        ("symlink_dest_parts", Null), ("media_type", Null), ("media_type_name", Null)]);
                    members.push(Member { path, bytes, kind: "file", metadata });
                    let _ = start;
                }
            }
            _ => return Ok(false),
        }
    }
    Ok(true)
}

fn parse_section(file: &[u8], start: usize, end: usize, carrier: &str, native_region: &str) -> Result<Read, String> {
    if end > file.len() || end < start + 16 || file.get(start..start + 8) != Some(MAGIC.as_slice()) || file.get(end - 8..end) != Some(MAGIC.as_slice()) { return Err("Deno compile section markers do not match".into()); }
    let mut cur = Cursor { bytes: &file[start + 8..end], at: 0 };
    let metadata_len = cur.u64(SECTION_METADATA_MAX)?;
    let metadata_raw = cur.take(metadata_len)?;
    let metadata = parse_json(metadata_raw, SECTION_METADATA_MAX)?;
    let entrypoint = text(field(&metadata, "entrypoint_key")).ok_or("Deno metadata entrypoint_key is missing or not a string")?.to_owned();
    let string_array = |value: Option<&Json>, name: &str| -> Result<Json, String> {
        match value {
            None => Ok(Null),
            Some(Arr(values)) if values.iter().all(|item| matches!(item, Str(_))) => Ok(Json::Arr(values.clone())),
            _ => Err(format!("Deno metadata {name} is not an array of strings")),
        }
    };
    let json_object = |value: Option<&Json>, name: &str| -> Result<Json, String> {
        match value { None | Some(Null) => Ok(Null), Some(Obj(_)) => Ok(value.cloned().unwrap_or(Null)), _ => Err(format!("Deno metadata {name} is not an object")) }
    };
    let argv = string_array(field(&metadata, "argv"), "argv")?;
    let v8_flags = string_array(field(&metadata, "v8_flags"), "v8_flags")?;
    let permissions = json_object(field(&metadata, "permissions"), "permissions")?;
    let unstable = json_object(field(&metadata, "unstable_config"), "unstable_config")?;
    let app_name = field(&metadata, "app_name").cloned().unwrap_or(Null);
    let self_extracting = field(&metadata, "self_extracting").cloned().unwrap_or(Null);
    let ca_data = match field(&metadata, "ca_data") {
        None | Some(Null) => Null,
        Some(Arr(values)) if values.iter().all(|value| matches!(value, Num(raw) if raw.parse::<u16>().is_ok_and(|number| number <= 255))) => Json::Arr(values.clone()),
        _ => return Err("Deno metadata ca_data is not a byte array".into()),
    };
    let ca_data_length = match &ca_data { Arr(values) => Some(values.len()), _ => None };
    let env_obj = field(&metadata, "env_vars_from_env_file");
    let env_vars = match env_obj {
        Some(Obj(values)) => Some(Arr(values.iter().map(|(name, value)| {
            let text = value.text().map_err(|_| "Deno env_vars_from_env_file values are not all strings")?;
            Ok(object(vec![("name", str_value(name)), ("value", str_value(text)), ("value_byte_length", num(text.len()))]))
        }).collect::<Result<Vec<_>, String>>()?)),
        Some(_) => return Err("Deno env_vars_from_env_file is not an object".into()),
        None => None,
    };
    let env_count = env_vars.as_ref().and_then(|value| value.array().ok()).map(|values| values.len());
    let case_sensitivity = match text(field(&metadata, "vfs_case_sensitivity")) { Some("s") => str_value("sensitive"), Some("i") => str_value("insensitive"), None => Null, _ => return Err("Deno VFS case sensitivity is unsupported".into()) };
    let npm_snapshot_length = cur.u64(REMOTE_BODY_MAX)?;
    cur.skip(npm_snapshot_length)?;
    let spec_start = cur.at;
    let specifier_count = cur.u32()?;
    if specifier_count > TABLE_LIMIT { return Err("Deno specifier count exceeds the 100,000-entry reader ceiling".into()); }
    let mut specifiers = HashMap::new();
    let mut invalid_specifier = false;
    let mut spec_text_bytes = 0usize;
    for _ in 0..specifier_count {
        let length = cur.u32()?;
        spec_text_bytes = spec_text_bytes.checked_add(length).ok_or("Deno specifier byte total overflows")?;
        if spec_text_bytes > 8 * 1024 * 1024 { return Err("Deno specifier text exceeds the 8 MiB reader ceiling".into()); }
        let raw = cur.take(length)?;
        let id = cur.u32()?;
        let text = std::str::from_utf8(raw).ok().map(str::to_owned);
        invalid_specifier |= text.is_none();
        if specifiers.insert(id, text).is_some() { return Err(format!("Deno specifier id {id} is duplicated")); }
    }
    let specifier_bytes = cur.at - spec_start;
    let redirect_start = cur.at;
    let redirect_count = cur.u32()?;
    if redirect_count > TABLE_LIMIT { return Err("Deno redirect count exceeds the 100,000-entry reader ceiling".into()); }
    let mut redirects_seen = HashSet::new();
    let mut redirect_listing = "listed";
    for _ in 0..redirect_count {
        let from = cur.u32()?; let to = cur.u32()?;
        if !redirects_seen.insert(from) { return Err(format!("Deno redirect specifier id {from} is duplicated")); }
        if specifiers.get(&from).and_then(Option::as_ref).is_none() || specifiers.get(&to).and_then(Option::as_ref).is_none() { redirect_listing = "unsupported"; }
    }
    let redirect_bytes = cur.at - redirect_start;
    let remote_start = cur.at;
    let remote_count = cur.u32()?;
    if remote_count > TABLE_LIMIT { return Err("Deno remote module count exceeds the 100,000-entry reader ceiling".into()); }
    let mut remote = Vec::new();
    let mut remote_seen = HashSet::new();
    let mut remote_listing = if invalid_specifier { "unsupported" } else { "listed" };
    let mut remote_body_total = 0usize;
    for index in 0..remote_count {
        let specifier_id = cur.u32()?;
        if !remote_seen.insert(specifier_id) { return Err(format!("Deno remote specifier id {specifier_id} is duplicated")); }
        let media_type = cur.u8()?;
        let data_len = cur.u32()?;
        remote_body_total = remote_body_total.checked_add(data_len).filter(|n| *n <= REMOTE_BODY_MAX).ok_or("Deno remote module bodies exceed the 256 MiB reader ceiling")?;
        let data_offset = cur.skip(data_len)?;
        let flags = cur.u8()?;
        if flags & !0x0f != 0 { return Err(format!("Deno remote module flags 0x{flags:x} are unsupported")); }
        let mut ranges = vec![("remote-module", data_offset, data_len, "")];
        for (bit, role, suffix) in [(1u8, "remote-transpiled", ".deno-transpiled"), (2, "remote-source-map", ".deno-sourcemap"), (4, "remote-cjs-export-analysis", ".deno-cjs-analysis")] {
            if flags & bit != 0 { let length = cur.u32()?; remote_body_total = remote_body_total.checked_add(length).filter(|n| *n <= REMOTE_BODY_MAX).ok_or("Deno remote module bodies exceed the 256 MiB reader ceiling")?; let offset = cur.skip(length)?; ranges.push((role, offset, length, suffix)); }
        }
        let specifier = specifiers.get(&specifier_id).cloned().flatten();
        if specifier.is_none() { remote_listing = "unsupported"; }
        remote.push((index, specifier, media_type, flags, ranges));
    }
    let remote_bytes = cur.at - remote_start;
    let vfs_header_len = cur.u64(VFS_HEADER_MAX)?;
    let vfs_raw = cur.take(vfs_header_len)?;
    let vfs_json = parse_json(vfs_raw, VFS_HEADER_MAX)?;
    let vfs_file_length = cur.u64(REMOTE_BODY_MAX)?;
    let vfs_file_offset = cur.at;
    cur.skip(vfs_file_length)?;
    if cur.bytes.get(cur.at..cur.at + 8) != Some(MAGIC.as_slice()) || cur.at + 8 != cur.bytes.len() { return Err("Deno closing marker is missing or trailing section data remains".into()); }
    let absolute_vfs_offset = start.checked_add(8).and_then(|n| n.checked_add(vfs_file_offset)).ok_or("Deno VFS file offset overflows")?;
    let section_length = end - start;
    let embedding = match carrier { "pe" => "pe-resource", "elf" => "elf-note", _ => "mach-o-section" };
    let mut members = Vec::new();
    let mut claimed = HashSet::new();
    let mut next_index = 0;
    let vfs_listed = vfs_members(&vfs_json, &file[start + 8 + vfs_file_offset..start + 8 + vfs_file_offset + vfs_file_length], absolute_vfs_offset, &entrypoint, &mut members, &mut claimed, 1, None, None, &mut next_index)?;
    if !vfs_listed { members.clear(); claimed.clear(); }
    for (index, specifier, media_type, flags, ranges) in remote {
        if specifier.is_none() { continue; }
        let source = specifier.unwrap_or_default();
        let url_path = source.split(['?', '#']).next().unwrap_or(&source).trim_start_matches('/');
        let base = if safe_path(url_path) { url_path.to_owned() } else { format!("deno-remote/{index}") };
        for (role, offset, length, suffix) in ranges {
            let path = format!("{base}{suffix}");
            if !claimed.insert(path.to_ascii_lowercase()) { return Err(format!("Deno entry path collides: {path}")); }
            let start_at = start.checked_add(8).and_then(|n| n.checked_add(offset)).ok_or("Deno remote module offset overflows")?;
            let bytes = file.get(start_at..start_at + length).ok_or("Deno remote module range is truncated")?.to_vec();
            let metadata = object(vec![("kind", str_value("deno-standalone-entry")), ("role", str_value(role)), ("index", num(index)),
                ("source_path", str_value(source.clone())), ("entry_point", Bool(source == entrypoint && role == "remote-module")),
                ("executable", Bool(false)), ("is_valid_utf8", Bool(flags & 8 != 0)), ("symlink_dest_parts", Null),
                ("media_type", num(media_type)), ("media_type_name", ["JavaScript", "Jsx", "Mjs", "Cjs", "TypeScript", "Mts", "Cts", "Dts", "Dmts", "Dcts", "Tsx", "Json", "Jsonc", "Json5", "Markdown", "Wasm", "Css", "Html", "SourceMap", "Sql", "Unknown"].get(media_type as usize).map(|v| str_value(*v)).unwrap_or(Null))]);
            members.push(Member { path, bytes, kind: "file", metadata });
        }
    }
    let vfs_listing = if vfs_listed { "listed" } else { "unsupported" };
    let env_var_count = env_count.map(num).unwrap_or(Null);
    let env_vars_json = env_vars.unwrap_or(Null);
    let root = object(vec![
        ("kind", str_value("deno-standalone")), ("carrier", str_value(carrier)), ("embedding", str_value(embedding)),
        ("section_offset", num(start)), ("section_length", num(section_length)), ("native_region", str_value(native_region)), ("entrypoint_key", str_value(entrypoint)),
        ("argv", argv), ("v8_flags", v8_flags), ("permissions", permissions), ("unstable_config", unstable),
        ("app_name", app_name), ("self_extracting", self_extracting), ("npm_snapshot_byte_length", num(npm_snapshot_length)),
        ("env_var_count", env_var_count), ("env_vars", env_vars_json), ("ca_data", ca_data), ("ca_data_byte_length", ca_data_length.map(num).unwrap_or(Null)),
        ("specifier_count", num(specifier_count)), ("specifier_byte_length", num(specifier_bytes)),
        ("specifier_listing", str_value(if invalid_specifier { "unsupported" } else { "listed" })),
        ("redirect_count", num(redirect_count)), ("redirect_byte_length", num(redirect_bytes)), ("redirect_listing", str_value(redirect_listing)),
        ("remote_module_count", num(remote_count)), ("remote_module_byte_length", num(remote_bytes)), ("remote_module_listing", str_value(remote_listing)),
        ("vfs_header_byte_length", num(vfs_header_len)), ("vfs_file_data_byte_length", num(vfs_file_length)),
        ("vfs_listing", str_value(vfs_listing)), ("vfs_case_sensitivity", case_sensitivity),
    ]);
    let limitations = vec![
        "Deno compile inventory reports the embedded virtual filesystem, remote modules, and recorded options. Environment-file values and CA certificate bytes are retained in local evidence with their counts and byte lengths. The npm snapshot is not decoded, and the executable is not run.".into(),
        if !vfs_listed { "The Deno compile virtual filesystem could not be listed, so its files are not inventoried.".into() } else { String::new() },
    ].into_iter().filter(|value| !value.is_empty()).collect();
    Ok(Read { metadata: root, members, limitations, coverage: if vfs_listed && remote_listing == "listed" { "complete" } else { "unknown" } })
}

pub(super) fn has_section_marker(bytes: &[u8]) -> bool {
    super::inventory::is_native_image(bytes) && super::inventory::native_data_ranges(bytes).into_iter().any(|(start, end, _)| {
        bytes.get(start..end).is_some_and(|region| region.windows(8).filter(|window| *window == MAGIC).take(2).count() == 2)
    })
}

pub(super) fn read(bytes: &[u8]) -> Result<Option<Read>, String> {
    if !has_section_marker(bytes) { return Ok(None); }
    let carrier = if bytes.starts_with(b"MZ") { "pe" } else if bytes.starts_with(b"\x7fELF") { "elf" }
        else if matches!(bytes.get(..4), Some([0xcf, 0xfa, 0xed, 0xfe]) | Some([0xfe, 0xed, 0xfa, 0xcf]) | Some([0xce, 0xfa, 0xed, 0xfe]) | Some([0xfe, 0xed, 0xfa, 0xce])) { "mach-o" }
        else { return Ok(None) };
    let mut last_error = None;
    for (region_start, region_end, label) in super::inventory::native_data_ranges(bytes) {
        let mut search = region_start;
        while search.checked_add(8).is_some_and(|end| end <= region_end) {
            let Some(relative) = bytes[search..region_end].windows(8).position(|window| window == MAGIC) else { break };
            let start = search + relative;
            search = start.saturating_add(1);
            let Some(close_relative) = bytes.get(start + 8..region_end).and_then(|tail| tail.windows(8).position(|window| window == MAGIC)) else { continue };
            let end = start + 8 + close_relative + 8;
            match parse_section(bytes, start, end, carrier, &label) {
                Ok(parsed) => return Ok(Some(parsed)),
                Err(error) => last_error = Some(error),
            }
        }
    }
    Err(last_error.unwrap_or_else(|| "Deno compile section marker was found but no bounded section layout could be decoded".into()))
}
