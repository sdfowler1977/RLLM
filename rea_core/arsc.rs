//! Binary resource table reader.
//! `count` is the number of defined configuration entries. The same resource
//! id in a second configuration counts again. Pool strings are stored once
//! and referenced by index. An unqualified lookup uses configuration
//! qualifiers against an empty request. Complex entries stay mappings.
//! An undefined null is not a scalar. An explicit empty null is an empty
//! scalar. Dimensions, fractions, colors, and attribute identifiers are
//! decoded. A value header is at least 8 bytes; a larger declared size is
//! accepted when those bytes lie inside the type chunk. Its reserved byte
//! is zero. Complex map entries start on a 4-byte boundary within the type
//! chunk. Sparse entry ids are strictly increasing.
//! String-pool text is literal, including when it begins with `@0x`.
//! A type chunk is accepted only after a type spec for the same type id.
//! Library chunks keep build-time package ids. After every package is known,
//! a build id whose library name matches a package is rewritten to that
//! package's runtime id; otherwise the build id stands. Dynamic references
//! are resolved through that mapping before use. A dynamic reference with no
//! mapping is partial and is not reported as a decoded scalar.

use crate::axml;
use crate::Json;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

pub const TOOLS: &[&str] = &[];

// The resource-table capability is owned by the apk lane (decode_android_resources
// in apk::TOOLS, dispatched by lane(apk::TOOLS, apk::call) in production_lanes()).
// arsc is the resource-table library the apk lane consumes; this module's own
// registration is vestigial (TOOLS is empty), so call() converges onto the real owner.
pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    crate::apk::call(tool, args)
}

const TABLE: u16 = 0x0002;
const PACKAGE: u16 = 0x0200;
const TYPE: u16 = 0x0201;
const TYPE_SPEC: u16 = 0x0202;
const LIBRARY: u16 = 0x0203;
const OVERLAYABLE: u16 = 0x0204;
const OVERLAYABLE_POLICY: u16 = 0x0205;
const STAGED_ALIAS: u16 = 0x0206;
const SYS_PACKAGE: u8 = 0x01;
const APP_PACKAGE: u8 = 0x7f;
const LIB_NAME_UNITS: usize = 128;
const LIB_ENTRY_BYTES: usize = 4 + LIB_NAME_UNITS * 2;
const OVERLAY_NAME_UNITS: usize = 256;
const OVERLAY_HEADER: usize = 8 + OVERLAY_NAME_UNITS * 4;
const MAX_REFERENCE_DEPTH: usize = 20;
const SPARSE: u8 = 0x01;
const OFFSET16: u8 = 0x02;
const FLAG_COMPLEX: u16 = 0x0001;
const FLAG_COMPACT: u16 = 0x0008;
/// Bytes in a type chunk before the configuration's leading size field.
const TYPE_PREFIX: usize = 20;
/// Package header bytes through the type-id offset field.
const PACKAGE_WITH_TYPE_OFFSET: usize = 288;
const MAX_TYPE_ENTRIES: usize = 65_535;
const MAX_CONFIGURATION_ENTRIES: usize = 1_000_000;
const MAX_POOL_STRINGS: usize = 1_000_000;
const MAX_POOL_TEXT: usize = 256 * 1024 * 1024;
const POOL_UTF8: u32 = 1 << 8;
const DENSITY_MEDIUM: i32 = 160;
/// Any-density qualifier. Density 255 is an ordinary bucket. No-density is 0xffff.
const DENSITY_ANY: u16 = 0xfffe;
const DENSITY_NONE: u16 = 0xffff;
const VALUE_SIZE: u16 = 8;
const TYPE_NULL: u8 = 0x00;
const TYPE_REFERENCE: u8 = 0x01;
const TYPE_ATTRIBUTE: u8 = 0x02;
const TYPE_STRING: u8 = 0x03;
const TYPE_FLOAT: u8 = 0x04;
const TYPE_DIMENSION: u8 = 0x05;
const TYPE_FRACTION: u8 = 0x06;
const TYPE_DYNAMIC_REFERENCE: u8 = 0x07;
const TYPE_DYNAMIC_ATTRIBUTE: u8 = 0x08;
const TYPE_INT_DEC: u8 = 0x10;
const TYPE_INT_HEX: u8 = 0x11;
const TYPE_INT_BOOLEAN: u8 = 0x12;
const TYPE_FIRST_INT: u8 = 0x10;
const TYPE_INT_COLOR_ARGB8: u8 = 0x1c;
const TYPE_INT_COLOR_RGB8: u8 = 0x1d;
const TYPE_INT_COLOR_ARGB4: u8 = 0x1e;
const TYPE_INT_COLOR_RGB4: u8 = 0x1f;
const TYPE_LAST_INT: u8 = 0x1f;
const DATA_NULL_UNDEFINED: u32 = 0;
const DATA_NULL_EMPTY: u32 = 1;
const COMPLEX_UNIT_SHIFT: u32 = 0;
const COMPLEX_UNIT_MASK: u32 = 0xf;
const COMPLEX_RADIX_SHIFT: u32 = 4;
const COMPLEX_RADIX_MASK: u32 = 0x3;
const COMPLEX_MANTISSA_SHIFT: u32 = 8;
const COMPLEX_MANTISSA_MASK: u32 = 0x00ff_ffff;

#[derive(Clone, Debug)]
enum Item {
    Literal(String),
    Pool(u32),
    /// The entry exists, but it is not a decoded scalar.
    Absent,
    /// Reference bytes kept until the package's library map is complete.
    RawRef { data_type: u8, data: u32 },
    /// Lookup failed. The text is the partial reason, not a decoded scalar.
    Unresolved(String),
}

#[derive(Clone, Debug)]
enum Stored {
    Item(Item),
    Map {
        parent: u32,
        parent_ready: bool,
        items: Vec<(u32, Item)>,
        partial: Option<String>,
    },
}

#[derive(Clone, Debug)]
struct SharedLibrary {
    build_package_id: u8,
    name: String,
}

#[derive(Clone, Debug)]
struct OverlayPolicy {
    flags: u32,
    resources: Vec<u32>,
}

#[derive(Clone, Debug)]
struct Overlayable {
    name: String,
    actor: String,
    policies: Vec<OverlayPolicy>,
}

struct RefState {
    assigned: u8,
    app_as_lib: bool,
    lookup: [u8; 256],
    aliases: Vec<(u32, u32)>,
}

impl RefState {
    fn new(package_id: u8) -> Self {
        let mut lookup = [0u8; 256];
        lookup[SYS_PACKAGE as usize] = SYS_PACKAGE;
        lookup[APP_PACKAGE as usize] = APP_PACKAGE;
        Self { assigned: package_id, app_as_lib: false, lookup, aliases: Vec::new() }
    }
}

struct ParsedPackage {
    id: u8,
    name: Option<String>,
    refs: RefState,
    libraries: Vec<SharedLibrary>,
}

#[derive(Clone, Debug)]
struct Configuration {
    config: Arc<[u8]>,
    value: Stored,
}

#[derive(Clone, Debug)]
pub struct Table {
    pub count: usize,
    pool: Vec<String>,
    by_id: BTreeMap<u32, Vec<Configuration>>,
    names: BTreeMap<u32, String>,
    libraries: BTreeMap<u8, Vec<SharedLibrary>>,
    overlayables: Vec<Overlayable>,
}

impl Table {
    pub fn id_count(&self) -> usize {
        self.by_id.len()
    }

    pub fn resource_ids(&self) -> impl Iterator<Item = u32> + '_ {
        self.by_id.keys().copied()
    }

    pub fn resource_name(&self, id: u32) -> Option<&str> {
        self.names.get(&id).map(String::as_str)
    }

    pub fn configurations(&self, id: u32) -> usize {
        self.by_id.get(&id).map(|entries| entries.len()).unwrap_or(0)
    }

    pub fn configuration<'a>(&'a self, id: u32, index: usize) -> Option<&'a [u8]> {
        self.by_id.get(&id)?.get(index).map(|entry| entry.config.as_ref())
    }

    pub fn configured_value(&self, id: u32, index: usize) -> Option<&str> {
        let entry = self.by_id.get(&id)?.get(index)?;
        self.scalar(&entry.value)
    }

    pub fn configured_resolved_value(&self, id: u32, index: usize) -> Option<String> {
        let entry = self.by_id.get(&id)?.get(index)?;
        owned_scalar(self, &entry.value)
    }

    /// Scalar selected for an unqualified reference.
    /// Configurations are compared by qualifier, not by the byte length of the
    /// configuration structure. A mapping is not a scalar.
    pub fn value(&self, id: u32) -> Option<&str> {
        self.value_for(id, &[])
    }

    /// Scalar selected for `request`. An unqualified request keeps the
    /// least-specific entry when nothing matches. A qualified request does not:
    /// a non-matching entry stays absent.
    fn value_for(&self, id: u32, request: &[u8]) -> Option<&str> {
        let entries = self.by_id.get(&id)?;
        self.scalar(&preferred(entries, request)?.value)
    }

    fn stored_for(&self, id: u32) -> Option<&Stored> {
        let entries = self.by_id.get(&id)?;
        Some(&preferred(entries, &[])?.value)
    }

    pub fn map_len(&self, id: u32, index: usize) -> Option<usize> {
        match &self.by_id.get(&id)?.get(index)?.value {
            Stored::Map { items, .. } => Some(items.len()),
            Stored::Item(_) => None,
        }
    }

    pub fn map_parent(&self, id: u32, index: usize) -> Option<u32> {
        match &self.by_id.get(&id)?.get(index)?.value {
            Stored::Map { parent, .. } => Some(*parent),
            Stored::Item(_) => None,
        }
    }

    pub fn map_item_name(&self, id: u32, index: usize, item: usize) -> Option<u32> {
        match &self.by_id.get(&id)?.get(index)?.value {
            Stored::Map { items, .. } => items.get(item).map(|(name, _)| *name),
            Stored::Item(_) => None,
        }
    }

    pub fn map_item_value(&self, id: u32, index: usize, item: usize) -> Option<&str> {
        match &self.by_id.get(&id)?.get(index)?.value {
            Stored::Map { items, .. } => self.item_text(&items.get(item)?.1),
            Stored::Item(_) => None,
        }
    }

    pub fn map_item_resolved_value(&self, id: u32, index: usize, item: usize) -> Option<String> {
        match &self.by_id.get(&id)?.get(index)?.value {
            Stored::Map { items, .. } => owned_item(self, &items.get(item)?.1, 0),
            Stored::Item(_) => None,
        }
    }

    /// Build-time package id and package name recorded by a library chunk.
    pub fn shared_library_count(&self, package_id: u8) -> usize {
        self.libraries.get(&package_id).map(|entries| entries.len()).unwrap_or(0)
    }

    pub fn shared_library(&self, package_id: u8, index: usize) -> Option<(u8, &str)> {
        let entry = self.libraries.get(&package_id)?.get(index)?;
        Some((entry.build_package_id, entry.name.as_str()))
    }

    pub fn overlayable_count(&self) -> usize {
        self.overlayables.len()
    }

    pub fn overlayable_name(&self, index: usize) -> Option<&str> {
        self.overlayables.get(index).map(|entry| entry.name.as_str())
    }

    pub fn overlayable_actor(&self, index: usize) -> Option<&str> {
        self.overlayables.get(index).map(|entry| entry.actor.as_str())
    }

    pub fn overlayable_policy_count(&self, index: usize) -> Option<usize> {
        self.overlayables.get(index).map(|entry| entry.policies.len())
    }

    pub fn overlayable_policy_flags(&self, index: usize, policy: usize) -> Option<u32> {
        self.overlayables.get(index)?.policies.get(policy).map(|entry| entry.flags)
    }

    pub fn overlayable_policy_resources(&self, index: usize, policy: usize) -> Option<&[u32]> {
        self.overlayables.get(index)?.policies.get(policy).map(|entry| entry.resources.as_slice())
    }

    /// Why the selected scalar was not decoded. Absent when the value is complete.
    pub fn partial_reason(&self, id: u32) -> Option<&str> {
        partial_text(self.stored_for(id)?)
    }

    pub fn configured_partial_reason(&self, id: u32, index: usize) -> Option<&str> {
        partial_text(&self.by_id.get(&id)?.get(index)?.value)
    }

    /// Bytes of text owned by this table. Pool text is counted once, not once per entry.
    pub fn retained_text_bytes(&self) -> usize {
        let pool = self.pool.iter().map(String::len).sum::<usize>();
        let literals = self.by_id.values().flatten().map(|entry| match &entry.value {
            Stored::Item(item) => item_len(item),
            Stored::Map { items, .. } => items.iter().map(|(_, item)| item_len(item)).sum(),
        }).sum::<usize>();
        pool + literals
    }

    fn scalar<'a>(&'a self, value: &'a Stored) -> Option<&'a str> {
        match value {
            Stored::Item(item) => self.item_text(item),
            Stored::Map { .. } => None,
        }
    }

    fn item_text<'a>(&'a self, item: &'a Item) -> Option<&'a str> {
        match item {
            Item::Literal(text) => Some(text.as_str()),
            Item::Pool(index) => self.pool.get(*index as usize).map(String::as_str),
            Item::Absent | Item::RawRef { .. } | Item::Unresolved(_) => None,
        }
    }
}

fn partial_text(value: &Stored) -> Option<&str> {
    match value {
        Stored::Item(Item::Unresolved(reason)) => Some(reason.as_str()),
        Stored::Map { partial, items, .. } => partial.as_deref().or_else(|| {
            items.iter().find_map(|(_, item)| match item {
                Item::Unresolved(reason) => Some(reason.as_str()),
                _ => None,
            })
        }),
        _ => None,
    }
}

fn item_len(item: &Item) -> usize {
    match item {
        Item::Literal(text) => text.len(),
        Item::Pool(_) | Item::Absent | Item::RawRef { .. } | Item::Unresolved(_) => 0,
    }
}

fn preferred<'a>(entries: &'a [Configuration], request_bytes: &[u8]) -> Option<&'a Configuration> {
    if entries.is_empty() {
        return None;
    }
    let request = Qualifiers::read(request_bytes);
    let mut best: Option<usize> = None;
    for (index, entry) in entries.iter().enumerate() {
        let config = Qualifiers::read(&entry.config);
        if !config.matches(&request) {
            continue;
        }
        match best {
            None => best = Some(index),
            Some(prev) => {
                let previous = Qualifiers::read(&entries[prev].config);
                if config.is_better_than(&previous, &request) {
                    best = Some(index);
                }
            }
        }
    }
    let index = match best {
        Some(index) => index,
        None if request.is_unqualified() => least_specific(entries),
        None => return None,
    };
    entries.get(index)
}

fn least_specific(entries: &[Configuration]) -> usize {
    let mut best = 0usize;
    for index in 1..entries.len() {
        let current = Qualifiers::read(&entries[best].config);
        let candidate = Qualifiers::read(&entries[index].config);
        if current.is_more_specific_than(&candidate) {
            best = index;
        }
    }
    best
}

fn pool_field(base: usize, offset: usize) -> Result<usize, String> {
    base.checked_add(offset).ok_or_else(|| "string pool offset overflows".into())
}

fn observe_pool_deadline() -> Result<(), String> {
    crate::plist::check_deadline()
}

/// Walk a resource-table string pool, stopping when the operation deadline has elapsed.
/// A pool that outlives the deadline is not returned as decoded text.
fn read_resource_pool(file: &[u8], start: usize) -> Result<(Vec<String>, usize), String> {
    observe_pool_deadline()?;
    if start.checked_add(28).ok_or("string pool header overflows")? > file.len() {
        return Err("string pool header is truncated".into());
    }
    let kind = u16_at(file, start)?;
    if kind != axml::STRING_POOL_TYPE {
        return Err(format!("expected a string pool chunk, found type 0x{kind:04x}"));
    }
    let header = u16_at(file, pool_field(start, 2)?)? as usize;
    let size = u32_at(file, pool_field(start, 4)?)? as usize;
    let end = start.checked_add(size).ok_or("string pool size overflows")?;
    if header < 28 || size < header || end > file.len() {
        return Err("string pool chunk is truncated or shorter than its header".into());
    }
    let count = u32_at(file, pool_field(start, 8)?)? as usize;
    let style_count = u32_at(file, pool_field(start, 12)?)? as usize;
    let flags = u32_at(file, pool_field(start, 16)?)?;
    let strings_at = u32_at(file, pool_field(start, 20)?)? as usize;
    let styles_at = u32_at(file, pool_field(start, 24)?)? as usize;
    if count > MAX_POOL_STRINGS {
        return Err("string pool exceeds 1000000 strings".into());
    }
    if style_count > MAX_POOL_STRINGS {
        return Err("string pool exceeds 1000000 styles".into());
    }
    let table = start.checked_add(header).ok_or("string pool table overflows")?;
    let string_bytes = count.checked_mul(4).ok_or("string pool offset table overflows")?;
    let style_bytes = style_count.checked_mul(4).ok_or("string pool style offset table overflows")?;
    let table_bytes = string_bytes.checked_add(style_bytes).ok_or("string pool offset table overflows")?;
    let tables_end = header.checked_add(table_bytes).ok_or("string pool offset table overflows")?;
    if table.checked_add(table_bytes).ok_or("string pool offset table overflows")? > end {
        return Err("string pool offset table is outside the chunk".into());
    }
    let base = start.checked_add(strings_at).ok_or("string data offset overflows")?;
    if count > 0 && strings_at < tables_end {
        return Err("string data overlaps the string pool offset table".into());
    }
    if count > 0 && base > end {
        return Err("string data offset is outside the pool chunk".into());
    }
    let string_end = pool_string_data_end(start, end, strings_at, styles_at, style_count, tables_end)?;
    if style_count > 0 {
        let style_table = table.checked_add(string_bytes).ok_or("string pool style offset table overflows")?;
        validate_pool_styles(file, style_table, style_count, string_end, end, count)?;
    }
    let utf8 = flags & POOL_UTF8 != 0;
    let span = if base <= string_end { string_end - base } else { 0 };
    let limit = span.saturating_mul(2).min(MAX_POOL_TEXT);
    let mut strings: Vec<String> = Vec::new();
    let mut shared: BTreeMap<usize, usize> = BTreeMap::new();
    let mut total = 0usize;
    for index in 0..count {
        observe_pool_deadline()?;
        let slot = table
            .checked_add(index.checked_mul(4).ok_or("string pool offset table overflows")?)
            .ok_or("string pool offset table overflows")?;
        let rel = u32_at(file, slot)? as usize;
        if let Some(first) = shared.get(&rel).copied() {
            let text = strings[first].clone();
            total = total.checked_add(text.len()).ok_or("string pool decoded bytes overflow")?;
            if total > limit {
                return Err("string pool decoded text exceeds the bytes stored in the chunk".into());
            }
            strings.push(text);
            observe_pool_deadline()?;
            continue;
        }
        let at = base.checked_add(rel).ok_or("string offset overflows")?;
        if at >= string_end {
            return Err(format!("string {index} offset is outside the pool string data"));
        }
        let text = if utf8 {
            read_pool_utf8(file, at, string_end)?
        } else {
            read_pool_utf16(file, at, string_end)?
        };
        total = total.checked_add(text.len()).ok_or("string pool decoded bytes overflow")?;
        if total > limit {
            return Err("string pool decoded text exceeds the bytes stored in the chunk".into());
        }
        shared.insert(rel, strings.len());
        strings.push(text);
        observe_pool_deadline()?;
    }
    observe_pool_deadline()?;
    Ok((strings, end))
}

fn package_string_pool(file: &[u8], package_start: usize, package_end: usize, field: usize) -> Result<Vec<String>, String> {
    let relative = u32_at(file, package_start.checked_add(field).ok_or("resource package string pool offset overflows")?)? as usize;
    if relative == 0 {
        return Ok(Vec::new());
    }
    let pool_start = package_start.checked_add(relative).ok_or("resource package string pool offset overflows")?;
    if pool_start >= package_end {
        return Err("resource package string pool offset is outside the package".into());
    }
    let (strings, pool_end) = read_resource_pool(file, pool_start)?;
    if pool_end > package_end {
        return Err("resource package string pool extends outside the package".into());
    }
    Ok(strings)
}

fn pool_string_data_end(
    start: usize,
    chunk_end: usize,
    strings_at: usize,
    styles_at: usize,
    style_count: usize,
    tables_end: usize,
) -> Result<usize, String> {
    if styles_at == 0 {
        if style_count > 0 {
            return Err("style data offset is missing".into());
        }
        return Ok(chunk_end);
    }
    if styles_at < tables_end {
        return Err("style data overlaps the string pool offset table".into());
    }
    let styles_abs = start.checked_add(styles_at).ok_or("style data offset overflows")?;
    if styles_abs > chunk_end || styles_at < strings_at {
        return Err("style data offset is outside the string pool".into());
    }
    if style_count > 0 && styles_at <= strings_at {
        return Err("style data starts inside the string data".into());
    }
    Ok(styles_abs)
}

fn validate_pool_styles(
    file: &[u8],
    style_table: usize,
    style_count: usize,
    styles_abs: usize,
    chunk_end: usize,
    string_count: usize,
) -> Result<(), String> {
    if styles_abs > chunk_end {
        return Err("style data offset is outside the string pool".into());
    }
    let region_len = chunk_end - styles_abs;
    for index in 0..style_count {
        observe_pool_deadline()?;
        let slot = style_table
            .checked_add(index.checked_mul(4).ok_or("style offset overflows")?)
            .ok_or("style offset overflows")?;
        let rel = u32_at(file, slot)?;
        if rel == 0xffff_ffff {
            continue;
        }
        let rel = rel as usize;
        if rel > region_len {
            return Err("style offset is outside the style data".into());
        }
        let mut cursor = styles_abs.checked_add(rel).ok_or("style offset overflows")?;
        let mut steps = 0usize;
        let max_steps = region_len / 4 + 1;
        loop {
            observe_pool_deadline()?;
            steps = steps.checked_add(1).ok_or("style span is truncated")?;
            if steps > max_steps {
                return Err("style span is truncated".into());
            }
            let name_end = cursor.checked_add(4).ok_or("style span is truncated")?;
            if name_end > chunk_end {
                return Err("style span is truncated".into());
            }
            let name = u32_at(file, cursor)?;
            if name == 0xffff_ffff {
                break;
            }
            let span_end = cursor.checked_add(12).ok_or("style span is truncated")?;
            if span_end > chunk_end {
                return Err("style span is truncated".into());
            }
            if name as usize >= string_count {
                return Err("style span name is outside the string pool".into());
            }
            cursor = span_end;
        }
    }
    Ok(())
}

fn read_pool_utf8(file: &[u8], mut at: usize, end: usize) -> Result<String, String> {
    observe_pool_deadline()?;
    let (chars, next) = pool_utf_length(file, at, end)?;
    at = next;
    let (bytes, next) = pool_utf_length(file, at, end)?;
    at = next;
    let stop = at.checked_add(bytes).ok_or("UTF-8 string overflows")?;
    if stop >= end {
        return Err("UTF-8 string extends outside the pool".into());
    }
    let raw = &file[at..stop];
    if file.get(stop) != Some(&0) {
        return Err("UTF-8 string is not NUL terminated".into());
    }
    let text = decode_pool_utf8(raw)?;
    if text.encode_utf16().count() != chars {
        return Err("UTF-8 string length does not match its decoded UTF-16 length".into());
    }
    Ok(text)
}

fn read_pool_utf16(file: &[u8], mut at: usize, end: usize) -> Result<String, String> {
    observe_pool_deadline()?;
    let (units, next) = pool_utf16_length(file, at, end)?;
    at = next;
    let bytes = units.checked_mul(2).ok_or("UTF-16 string overflows")?;
    let stop = at.checked_add(bytes).ok_or("UTF-16 string overflows")?;
    if stop.checked_add(2).ok_or("UTF-16 string overflows")? > end {
        return Err("UTF-16 string extends outside the pool".into());
    }
    let mut words = Vec::with_capacity(units);
    let mut cursor = at;
    for index in 0..units {
        if index % 4096 == 0 {
            observe_pool_deadline()?;
        }
        let next = cursor.checked_add(2).ok_or("UTF-16 string overflows")?;
        let bytes = file.get(cursor..next).ok_or("UTF-16 string extends outside the pool")?;
        let bytes: [u8; 2] = bytes.try_into().map_err(|_| "UTF-16 string is truncated")?;
        words.push(u16::from_le_bytes(bytes));
        cursor = next;
    }
    let term_end = cursor.checked_add(2).ok_or("UTF-16 string overflows")?;
    let term = file.get(cursor..term_end).ok_or("UTF-16 string extends outside the pool")?;
    let term: [u8; 2] = term.try_into().map_err(|_| "UTF-16 string is truncated")?;
    if u16::from_le_bytes(term) != 0 {
        return Err("UTF-16 string is not NUL terminated".into());
    }
    match String::from_utf16(&words) {
        Ok(text) => Ok(text),
        Err(_) => axml::decode_utf16(&words),
    }
}

fn pool_utf_length(file: &[u8], at: usize, end: usize) -> Result<(usize, usize), String> {
    if at >= end {
        return Err("string length is truncated".into());
    }
    let first = file[at];
    if first & 0x80 == 0 {
        let next = at.checked_add(1).ok_or("string length is truncated")?;
        return Ok((first as usize, next));
    }
    let second_at = at.checked_add(1).ok_or("string length is truncated")?;
    if second_at >= end {
        return Err("string length is truncated".into());
    }
    let second = file[second_at];
    let next = second_at.checked_add(1).ok_or("string length is truncated")?;
    Ok((((first as usize & 0x7f) << 8) | second as usize, next))
}

fn pool_utf16_length(file: &[u8], at: usize, end: usize) -> Result<(usize, usize), String> {
    let first_end = at.checked_add(2).ok_or("UTF-16 string length is truncated")?;
    if first_end > end {
        return Err("UTF-16 string length is truncated".into());
    }
    let first_bytes: [u8; 2] = file[at..first_end].try_into().map_err(|_| "UTF-16 string length is truncated")?;
    let first = u16::from_le_bytes(first_bytes);
    if first & 0x8000 == 0 {
        return Ok((first as usize, first_end));
    }
    let second_end = at.checked_add(4).ok_or("UTF-16 string length is truncated")?;
    if second_end > end {
        return Err("UTF-16 string length is truncated".into());
    }
    let second_bytes: [u8; 2] = file[first_end..second_end].try_into().map_err(|_| "UTF-16 string length is truncated")?;
    let second = u16::from_le_bytes(second_bytes);
    Ok(((((first as usize) & 0x7fff) << 16) | second as usize, second_end))
}

fn decode_pool_utf8(raw: &[u8]) -> Result<String, String> {
    let mut out = String::new();
    let mut index = 0usize;
    let mut steps = 0usize;
    while index < raw.len() {
        steps = steps.saturating_add(1);
        if steps % 4096 == 0 {
            observe_pool_deadline()?;
        }
        if raw[index] == 0xc0 && index.checked_add(1).is_some_and(|next| next < raw.len()) && raw[index + 1] == 0x80 {
            out.push('\0');
            index += 2;
            continue;
        }
        let rest = &raw[index..];
        match std::str::from_utf8(rest) {
            Ok(text) => {
                out.push_str(text);
                break;
            }
            Err(error) => {
                let valid = error.valid_up_to();
                if valid > 0 {
                    out.push_str(std::str::from_utf8(&rest[..valid]).unwrap());
                    index += valid;
                    if index < raw.len() && raw[index] == 0xc0 && index.checked_add(1).is_some_and(|next| next < raw.len()) && raw[index + 1] == 0x80 {
                        continue;
                    }
                }
                observe_pool_deadline()?;
                return axml::decode_mutf8(raw);
            }
        }
    }
    Ok(out)
}

pub fn parse(file: &[u8]) -> Result<Table, String> {
    if file.len() < 12 {
        return Err("resource table header is truncated".into());
    }
    let kind = u16_at(file, 0)?;
    if kind != TABLE {
        return Err(format!("resource table magic 0x{kind:04x} is not a table"));
    }
    let header = u16_at(file, 2)? as usize;
    let size = u32_at(file, 4)? as usize;
    if header < 12 || size < header || size > file.len() {
        return Err("resource table size does not match the buffer".into());
    }
    let packages = u32_at(file, 8)? as usize;
    if packages > 256 {
        return Err("resource table declares more than 256 packages".into());
    }
    let mut at = header;
    let mut strings: Vec<String> = Vec::new();
    let mut have_strings = false;
    let mut values: BTreeMap<u32, Vec<Configuration>> = BTreeMap::new();
    let mut names: BTreeMap<u32, String> = BTreeMap::new();
    let mut libraries: BTreeMap<u8, Vec<SharedLibrary>> = BTreeMap::new();
    let mut overlayables = Vec::new();
    let mut count = 0usize;
    let mut seen_packages = 0usize;
    let mut parsed_packages = Vec::new();
    while at.checked_add(8).map(|stop| stop <= size).unwrap_or(false) {
        crate::plist::check_deadline()?;
        let chunk = u16_at(file, at)?;
        let chunk_size = u32_at(file, at.checked_add(4).ok_or("resource chunk size overflows")?)? as usize;
        let next = at.checked_add(chunk_size).ok_or("resource chunk size overflows")?;
        if chunk_size < 8 || next > size {
            return Err(format!("resource chunk at {at} is truncated"));
        }
        if chunk == axml::STRING_POOL_TYPE && !have_strings {
            let (pool, end) = read_resource_pool(file, at)?;
            if end != next {
                return Err("resource string pool size disagrees with its chunk".into());
            }
            strings = pool;
            have_strings = true;
        } else if chunk == PACKAGE {
            parsed_packages.push(parse_package(file, at, next, &strings, &mut values, &mut names, &mut count, &mut overlayables)?);
            seen_packages += 1;
        }
        at = next;
    }
    if at != size {
        return Err("resource table chunks do not consume the declared size".into());
    }
    if seen_packages != packages {
        return Err(format!(
            "resource table declared {packages} packages and contained {seen_packages}"
        ));
    }
    bind_shared_libraries(&mut parsed_packages);
    for mut package in parsed_packages {
        freeze_package(package.id, &package.refs, &mut values)?;
        if !package.libraries.is_empty() {
            libraries.entry(package.id).or_default().append(&mut package.libraries);
        }
    }
    Ok(Table { count, pool: strings, by_id: values, names, libraries, overlayables })
}

pub fn resolve(table: &Table, reference: &str) -> Option<String> {
    let hex = reference.strip_prefix("@0x").or_else(|| reference.strip_prefix("@0X"))?;
    let id = u32::from_str_radix(hex, 16).ok()?;
    let stored = table.stored_for(id)?;
    owned_scalar(table, stored)
}

fn owned_scalar(table: &Table, value: &Stored) -> Option<String> {
    match value {
        Stored::Item(item) => owned_item(table, item, 0),
        Stored::Map { .. } => None,
    }
}

fn owned_item(table: &Table, item: &Item, depth: usize) -> Option<String> {
    match item {
        Item::Literal(text) if resource_reference_literal(text) => follow_reference(table, text, depth),
        Item::Literal(text) => Some(text.clone()),
        Item::Pool(index) => table.pool.get(*index as usize).cloned(),
        Item::Absent | Item::RawRef { .. } | Item::Unresolved(_) => None,
    }
}

fn follow_reference(table: &Table, text: &str, depth: usize) -> Option<String> {
    if depth >= MAX_REFERENCE_DEPTH {
        return None;
    }
    let hex = text.strip_prefix("@0x")?;
    let id = u32::from_str_radix(hex, 16).ok()?;
    match table.stored_for(id)? {
        Stored::Item(item) => owned_item(table, item, depth + 1),
        Stored::Map { .. } => None,
    }
}

/// A reference-typed value is stored as `@0x` and eight hex digits.
/// Pool text uses the same characters without becoming a reference.
fn resource_reference_literal(text: &str) -> bool {
    let Some(hex) = text.strip_prefix("@0x") else {
        return false;
    };
    hex.len() == 8 && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn parse_package(
    file: &[u8],
    start: usize,
    end: usize,
    strings: &[String],
    values: &mut BTreeMap<u32, Vec<Configuration>>,
    names: &mut BTreeMap<u32, String>,
    count: &mut usize,
    overlayables: &mut Vec<Overlayable>,
) -> Result<ParsedPackage, String> {
    let header = u16_at(file, start.checked_add(2).ok_or("resource package header is truncated")?)? as usize;
    let header_end = start.checked_add(header).ok_or("resource package header overflows")?;
    if header < 284 || header_end > end {
        return Err("resource package header is truncated".into());
    }
    let package_id = u32_at(file, start.checked_add(8).ok_or("resource package header is truncated")?)?;
    if package_id > 255 {
        return Err(format!("resource package id {package_id} does not fit one byte"));
    }
    let name_at = start.checked_add(12).ok_or("resource package header is truncated")?;
    let name = utf16_text(file, name_at, LIB_NAME_UNITS).ok().filter(|text| !text.is_empty());
    let type_pool = package_string_pool(file, start, end, 268)?;
    let key_pool = package_string_pool(file, start, end, 276)?;
    let type_id_offset = if header >= PACKAGE_WITH_TYPE_OFFSET {
        let offset = u32_at(file, start.checked_add(284).ok_or("resource package header is truncated")?)?;
        if offset > 255 {
            return Err(format!("resource package type id offset {offset} exceeds 255"));
        }
        offset
    } else {
        0
    };
    let package_byte = package_id as u8;
    let mut spec_seen = [false; 256];
    let mut spec_limits = [0usize; 256];
    let mut refs = RefState::new(package_byte);
    let mut package_libraries = Vec::new();
    let mut library_names: HashMap<String, usize> = HashMap::new();
    let mut package_overlayables = Vec::new();
    let mut overlay_names: HashSet<String> = HashSet::new();
    let mut at = header_end;
    while at.checked_add(8).map(|stop| stop <= end).unwrap_or(false) {
        crate::plist::check_deadline()?;
        let chunk = u16_at(file, at)?;
        let chunk_size = u32_at(file, at.checked_add(4).ok_or("resource chunk size overflows")?)? as usize;
        let next = at.checked_add(chunk_size).ok_or("resource package chunk overflows")?;
        if chunk_size < 8 || next > end {
            return Err("resource package chunk is truncated".into());
        }
        if chunk == TYPE_SPEC {
            let (id, entry_count) = parse_type_spec(file, at, next, type_id_offset)?;
            spec_seen[id as usize] = true;
            spec_limits[id as usize] = entry_count;
        } else if chunk == TYPE {
            let id = type_chunk_id(file, at, next)?;
            if id == 0 || !spec_seen[id as usize] {
                return Err(format!("resource type {id} has no preceding type spec"));
            }
            parse_type(
                file,
                at,
                next,
                package_id,
                type_id_offset,
                spec_limits[id as usize],
                strings,
                &type_pool,
                &key_pool,
                values,
                names,
                count,
            )?;
        } else if chunk == LIBRARY {
            parse_library(file, at, next, &mut package_libraries, &mut library_names, &mut refs.lookup)?;
        } else if chunk == OVERLAYABLE {
            let overlayable = parse_overlayable(file, at, next, &mut overlay_names)?;
            package_overlayables.push(overlayable);
        } else if chunk == STAGED_ALIAS && package_byte == SYS_PACKAGE {
            parse_staged_alias(file, at, next, &mut refs.aliases)?;
        }
        at = next;
    }
    if at != end {
        return Err("resource package chunks do not consume the package".into());
    }
    refs.aliases.sort_by_key(|pair| pair.0);
    overlayables.extend(package_overlayables);
    Ok(ParsedPackage { id: package_byte, name, refs, libraries: package_libraries })
}

fn type_chunk_id(file: &[u8], start: usize, end: usize) -> Result<u8, String> {
    let at = start.checked_add(8).ok_or("resource type chunk is truncated")?;
    if at >= end {
        return Err("resource type chunk is truncated".into());
    }
    file.get(at).copied().ok_or_else(|| "resource type chunk is truncated".into())
}

fn parse_type_spec(file: &[u8], start: usize, end: usize, type_id_offset: u32) -> Result<(u8, usize), String> {
    let span = end.checked_sub(start).ok_or("resource type spec is truncated")?;
    if span < 16 {
        return Err("resource type spec is truncated".into());
    }
    let header = u16_at(file, start.checked_add(2).ok_or("resource type spec is truncated")?)? as usize;
    if header < 16 || header > span {
        return Err("resource type spec header is truncated".into());
    }
    let id = *file.get(start.checked_add(8).ok_or("resource type spec is truncated")?).ok_or("resource type spec is truncated")?;
    if id == 0 {
        return Err("resource type spec id 0 is invalid".into());
    }
    let reserved = *file.get(start.checked_add(9).ok_or("resource type spec is truncated")?).ok_or("resource type spec is truncated")?;
    if reserved != 0 {
        return Err(format!("resource type spec reserved byte {reserved:#x} is not 0"));
    }
    let adjusted = u32::from(id) + type_id_offset;
    if adjusted > 255 {
        return Err(format!("resource type spec id {id} with offset {type_id_offset} exceeds 255"));
    }
    let entry_count = u32_at(file, start.checked_add(12).ok_or("resource type spec is truncated")?)? as usize;
    if entry_count > MAX_TYPE_ENTRIES {
        return Err("resource type spec exceeds 65535 entries".into());
    }
    let flags_bytes = entry_count.checked_mul(4).ok_or("resource type spec entry table overflows")?;
    let data = span - header;
    if flags_bytes > data {
        return Err("resource type spec is too small to hold its entries".into());
    }
    Ok((id, entry_count))
}

fn parse_library(
    file: &[u8],
    start: usize,
    end: usize,
    libraries: &mut Vec<SharedLibrary>,
    library_names: &mut HashMap<String, usize>,
    lookup: &mut [u8; 256],
) -> Result<(), String> {
    let span = end.checked_sub(start).ok_or("resource library chunk is truncated")?;
    if span < 12 {
        return Err("resource library chunk is truncated".into());
    }
    let header = u16_at(file, start.checked_add(2).ok_or("resource library chunk is truncated")?)? as usize;
    if header < 12 || header > span {
        return Err("resource library header is truncated".into());
    }
    let count = u32_at(file, start.checked_add(8).ok_or("resource library chunk is truncated")?)? as usize;
    let data = span - header;
    if count > data / LIB_ENTRY_BYTES {
        return Err("resource library chunk is too small to hold its entries".into());
    }
    libraries.reserve(count);
    library_names.reserve(count);
    let mut at = start + header;
    for _ in 0..count {
        crate::plist::check_deadline()?;
        let package_id = u32_at(file, at)?;
        if package_id > 255 {
            return Err(format!("resource library package id {package_id} exceeds 255"));
        }
        let name = utf16_text(file, at.checked_add(4).ok_or("resource library name is truncated")?, LIB_NAME_UNITS)?;
        let id = package_id as u8;
        // The build id stands until a loaded package name claims it.
        if lookup[id as usize] == 0 {
            lookup[id as usize] = id;
        }
        if let Some(&index) = library_names.get(&name) {
            libraries[index].build_package_id = id;
        } else {
            library_names.insert(name.clone(), libraries.len());
            libraries.push(SharedLibrary { build_package_id: id, name });
        }
        at = at.checked_add(LIB_ENTRY_BYTES).ok_or("resource library entry overflows")?;
    }
    Ok(())
}

fn parse_overlayable(
    file: &[u8],
    start: usize,
    end: usize,
    seen: &mut HashSet<String>,
) -> Result<Overlayable, String> {
    let span = end.checked_sub(start).ok_or("resource overlayable chunk is truncated")?;
    if span < OVERLAY_HEADER {
        return Err("resource overlayable chunk is truncated".into());
    }
    let header = u16_at(file, start.checked_add(2).ok_or("resource overlayable chunk is truncated")?)? as usize;
    if header < OVERLAY_HEADER || header > span {
        return Err("resource overlayable header is truncated".into());
    }
    let name = utf16_text(file, start.checked_add(8).ok_or("resource overlayable name is truncated")?, OVERLAY_NAME_UNITS)?;
    let actor = utf16_text(
        file,
        start.checked_add(8 + OVERLAY_NAME_UNITS * 2).ok_or("resource overlayable actor is truncated")?,
        OVERLAY_NAME_UNITS,
    )?;
    if !seen.insert(name.clone()) {
        return Err(format!("resource overlayable name '{name}' is repeated"));
    }
    let mut policies = Vec::new();
    let mut at = start + header;
    while at.checked_add(8).map(|stop| stop <= end).unwrap_or(false) {
        crate::plist::check_deadline()?;
        let kind = u16_at(file, at)?;
        let size = u32_at(file, at.checked_add(4).ok_or("resource overlayable child overflows")?)? as usize;
        let next = at.checked_add(size).ok_or("resource overlayable child overflows")?;
        if size < 8 || next > end {
            return Err("resource overlayable child is truncated".into());
        }
        if kind == OVERLAYABLE_POLICY {
            policies.push(parse_overlay_policy(file, at, next)?);
        }
        at = next;
    }
    if at != end {
        return Err("resource overlayable children do not consume the chunk".into());
    }
    Ok(Overlayable { name, actor, policies })
}

fn parse_overlay_policy(file: &[u8], start: usize, end: usize) -> Result<OverlayPolicy, String> {
    let span = end.checked_sub(start).ok_or("resource overlayable policy is truncated")?;
    if span < 16 {
        return Err("resource overlayable policy is truncated".into());
    }
    let header = u16_at(file, start.checked_add(2).ok_or("resource overlayable policy is truncated")?)? as usize;
    if header < 16 || header > span {
        return Err("resource overlayable policy header is truncated".into());
    }
    let flags = u32_at(file, start.checked_add(8).ok_or("resource overlayable policy is truncated")?)?;
    let count = u32_at(file, start.checked_add(12).ok_or("resource overlayable policy is truncated")?)? as usize;
    let bytes = count.checked_mul(4).ok_or("resource overlayable policy entry table overflows")?;
    if bytes > span - header {
        return Err("resource overlayable policy is too small to hold its entries".into());
    }
    let mut resources = Vec::with_capacity(count);
    let mut at = start + header;
    for _ in 0..count {
        crate::plist::check_deadline()?;
        resources.push(u32_at(file, at)?);
        at = at.checked_add(4).ok_or("resource overlayable policy entry overflows")?;
    }
    Ok(OverlayPolicy { flags, resources })
}

fn parse_staged_alias(file: &[u8], start: usize, end: usize, aliases: &mut Vec<(u32, u32)>) -> Result<(), String> {
    let span = end.checked_sub(start).ok_or("resource staged alias chunk is truncated")?;
    if span < 12 {
        return Err("resource staged alias chunk is truncated".into());
    }
    let header = u16_at(file, start.checked_add(2).ok_or("resource staged alias chunk is truncated")?)? as usize;
    if header < 12 || header > span {
        return Err("resource staged alias header is truncated".into());
    }
    let count = u32_at(file, start.checked_add(8).ok_or("resource staged alias chunk is truncated")?)? as usize;
    if count > (span - header) / 8 {
        return Err("resource staged alias chunk is too small to hold its entries".into());
    }
    let mut staged = BTreeSet::new();
    let mut finalized = BTreeSet::new();
    for pair in aliases.iter() {
        staged.insert(pair.0);
        finalized.insert(pair.1);
    }
    let mut at = start + header;
    for _ in 0..count {
        crate::plist::check_deadline()?;
        let from = u32_at(file, at)?;
        let to = u32_at(file, at.checked_add(4).ok_or("resource staged alias entry is truncated")?)?;
        if !staged.insert(from) {
            return Err(format!("resource staged alias {from:#010x} is repeated"));
        }
        if !finalized.insert(to) {
            return Err(format!("resource staged alias final id {to:#010x} is repeated"));
        }
        aliases.push((from, to));
        at = at.checked_add(8).ok_or("resource staged alias entry overflows")?;
    }
    Ok(())
}

fn utf16_text(file: &[u8], at: usize, units: usize) -> Result<String, String> {
    crate::plist::check_deadline()?;
    let bytes = units.checked_mul(2).ok_or("resource name length overflows")?;
    let end = at.checked_add(bytes).ok_or("resource name is truncated")?;
    let raw = file.get(at..end).ok_or("resource name is truncated")?;
    let mut words = Vec::with_capacity(units);
    for index in 0..units {
        let unit = u16::from_le_bytes([raw[index * 2], raw[index * 2 + 1]]);
        if unit == 0 {
            break;
        }
        words.push(unit);
    }
    match String::from_utf16(&words) {
        Ok(text) => Ok(text),
        Err(_) => axml::decode_utf16(&words),
    }
}

fn bind_shared_libraries(packages: &mut [ParsedPackage]) {
    let mut runtime_ids: HashMap<String, u8> = HashMap::new();
    for package in packages.iter() {
        if let Some(name) = &package.name {
            runtime_ids.entry(name.clone()).or_insert(package.id);
        }
    }
    for package in packages.iter_mut() {
        let lookup = &mut package.refs.lookup;
        for entry in &package.libraries {
            if let Some(&runtime) = runtime_ids.get(&entry.name) {
                lookup[entry.build_package_id as usize] = runtime;
            }
        }
    }
}

fn freeze_package(package_id: u8, refs: &RefState, values: &mut BTreeMap<u32, Vec<Configuration>>) -> Result<(), String> {
    for (id, configs) in values.iter_mut() {
        if (*id >> 24) as u8 != package_id {
            continue;
        }
        for config in configs.iter_mut() {
            crate::plist::check_deadline()?;
            freeze_stored(refs, &mut config.value)?;
        }
    }
    Ok(())
}

fn freeze_stored(refs: &RefState, stored: &mut Stored) -> Result<(), String> {
    match stored {
        Stored::Item(item) => *item = freeze_item(refs, item)?,
        Stored::Map { parent, parent_ready, items, partial } => {
            if !*parent_ready {
                match lookup_dynamic(refs, *parent) {
                    Ok(id) => *parent = id,
                    Err(reason) => {
                        if partial.is_none() {
                            *partial = Some(reason);
                        }
                    }
                }
                *parent_ready = true;
            }
            for (name, item) in items.iter_mut() {
                crate::plist::check_deadline()?;
                if *name != 0 && !is_internal_id(*name) {
                    match lookup_dynamic(refs, *name) {
                        Ok(id) => *name = id,
                        Err(reason) => {
                            if partial.is_none() {
                                *partial = Some(reason);
                            }
                        }
                    }
                }
                *item = freeze_item(refs, item)?;
            }
        }
    }
    Ok(())
}

fn freeze_item(refs: &RefState, item: &Item) -> Result<Item, String> {
    match item {
        Item::RawRef { data_type, data } => Ok(resolve_reference(refs, *data_type, *data)),
        other => Ok(other.clone()),
    }
}

fn is_internal_id(id: u32) -> bool {
    (id & 0xffff_0000) != 0 && (id & 0x00ff_0000) == 0
}

fn requires_lookup(data_type: u8, data: u32, app_as_lib: bool) -> bool {
    let package_id = (data >> 24) as u8;
    if data_type == TYPE_REFERENCE || data_type == TYPE_ATTRIBUTE {
        return app_as_lib || package_id == 0;
    }
    data_type == TYPE_DYNAMIC_REFERENCE || data_type == TYPE_DYNAMIC_ATTRIBUTE
}

fn resolve_reference(refs: &RefState, data_type: u8, data: u32) -> Item {
    if !requires_lookup(data_type, data, refs.app_as_lib) {
        return display_reference(data_type, data);
    }
    match lookup_dynamic(refs, data) {
        Ok(id) => display_reference(data_type, id),
        Err(reason) => Item::Unresolved(reason),
    }
}

fn display_reference(data_type: u8, id: u32) -> Item {
    let prefix = if data_type == TYPE_ATTRIBUTE || data_type == TYPE_DYNAMIC_ATTRIBUTE { "?" } else { "@" };
    Item::Literal(format!("{prefix}0x{id:08x}"))
}

fn lookup_dynamic(refs: &RefState, res: u32) -> Result<u32, String> {
    if res == 0 {
        return Ok(0);
    }
    let package_id = (res >> 24) as u8;
    if package_id == 0 || (package_id == APP_PACKAGE && refs.app_as_lib) {
        return Ok((res & 0x00ff_ffff) | (u32::from(refs.assigned) << 24));
    }
    let mut resolved = res;
    if package_id == SYS_PACKAGE && !refs.aliases.is_empty() {
        if let Ok(index) = refs.aliases.binary_search_by_key(&res, |pair| pair.0) {
            resolved = refs.aliases[index].1;
        }
    }
    if package_id == SYS_PACKAGE || (package_id == APP_PACKAGE && !refs.app_as_lib) {
        return Ok(resolved);
    }
    let translated = refs.lookup[package_id as usize];
    if translated == 0 {
        return Err(format!(
            "partial: dynamic reference {res:#010x} has no shared-library mapping for build-time package {package_id:#04x}"
        ));
    }
    Ok((resolved & 0x00ff_ffff) | (u32::from(translated) << 24))
}

/// Zero keeps every index addressable. A positive count addresses indexes below it.
fn entry_within_spec(spec_entry_count: usize, index: usize) -> bool {
    spec_entry_count == 0 || index < spec_entry_count
}

fn parse_type(
    file: &[u8],
    start: usize,
    end: usize,
    package_id: u32,
    type_id_offset: u32,
    spec_entry_count: usize,
    strings: &[String],
    type_names: &[String],
    key_names: &[String],
    values: &mut BTreeMap<u32, Vec<Configuration>>,
    names: &mut BTreeMap<u32, String>,
    count: &mut usize,
) -> Result<(), String> {
    let span = end.checked_sub(start).ok_or("resource type chunk is truncated")?;
    if span < TYPE_PREFIX + 4 {
        return Err("resource type chunk is truncated".into());
    }
    let header = u16_at(file, start.checked_add(2).ok_or("resource type chunk is truncated")?)? as usize;
    if header < TYPE_PREFIX + 4 || header > span {
        return Err("resource type header does not include the configuration size".into());
    }
    let type_id = *file.get(start.checked_add(8).ok_or("resource type chunk is truncated")?).ok_or("resource type chunk is truncated")? as u32;
    if type_id == 0 {
        return Err("resource type id 0 is invalid".into());
    }
    let flags = *file.get(start.checked_add(9).ok_or("resource type chunk is truncated")?).ok_or("resource type chunk is truncated")?;
    let reserved = u16_at(file, start.checked_add(10).ok_or("resource type chunk is truncated")?)?;
    if reserved != 0 {
        return Err(format!("resource type reserved field {reserved:#x} is not 0"));
    }
    if (flags & !(SPARSE | OFFSET16)) != 0 {
        return Err(format!("resource type flags {flags:#x} include an unknown bit"));
    }
    let entry_count = u32_at(file, start.checked_add(12).ok_or("resource type chunk is truncated")?)? as usize;
    let entries_start = u32_at(file, start.checked_add(16).ok_or("resource type chunk is truncated")?)? as usize;
    if entry_count > MAX_TYPE_ENTRIES {
        return Err("resource type exceeds 65535 entries".into());
    }
    if entries_start > span {
        return Err("resource type entries are outside the chunk".into());
    }
    let config_size = u32_at(file, start.checked_add(20).ok_or("resource type chunk is truncated")?)?;
    if config_size < 4 {
        return Err("resource type configuration size is smaller than 4".into());
    }
    let config_room = header - TYPE_PREFIX;
    let config_at = start.checked_add(20).ok_or("resource type configuration overflows")?;
    let config_end = config_at.checked_add(config_size as usize).ok_or("resource type configuration overflows")?;
    if config_size as usize > config_room || config_end > end {
        return Err("resource type configuration extends past the type header".into());
    }
    let config: Arc<[u8]> = Arc::from(file[config_at..config_end].to_vec());
    let sparse = flags & SPARSE != 0;
    let offset16 = flags & OFFSET16 != 0;
    if sparse && offset16 {
        return Err("resource type sets both sparse and 16-bit offset flags".into());
    }
    let adjusted = type_id + type_id_offset;
    let type_name = type_names.get((type_id - 1) as usize).map(String::as_str);
    if adjusted > 255 {
        return Err(format!(
            "resource type id {type_id} with offset {type_id_offset} exceeds 255"
        ));
    }
    let stride = if offset16 { 2usize } else { 4usize };
    let table_bytes = entry_count.checked_mul(stride).ok_or("resource offset table overflows")?;
    let table_end = header.checked_add(table_bytes).ok_or("resource offset table overflows")?;
    if entries_start < table_end {
        return Err("resource type entry offsets overlap entry data".into());
    }
    if entries_start % 4 != 0 {
        return Err("resource type entries start at an unaligned address".into());
    }
    if offset16 {
        let table = start.checked_add(header).ok_or("resource offset table overflows")?;
        let bytes = entry_count.checked_mul(2).ok_or("16-bit resource offset table overflows")?;
        if table.checked_add(bytes).ok_or("16-bit resource offset table overflows")? > end {
            return Err("16-bit resource offset table is outside the type chunk".into());
        }
        for index in 0..entry_count {
            crate::plist::check_deadline()?;
            let at = table
                .checked_add(index.checked_mul(2).ok_or("16-bit resource offset overflows")?)
                .ok_or("16-bit resource offset overflows")?;
            let word = u16_at(file, at)?;
            if word == 0xffff {
                continue;
            }
            if !entry_within_spec(spec_entry_count, index) {
                continue;
            }
            let offset = (word as usize).checked_mul(4).ok_or("16-bit resource offset overflows")?;
            read_entry(file, start, end, entries_start, offset, package_id, adjusted, index, &config, strings, type_name, key_names, values, names, count)?;
        }
    } else if sparse {
        let table = start.checked_add(header).ok_or("resource offset table overflows")?;
        let bytes = entry_count.checked_mul(4).ok_or("sparse resource index overflows")?;
        if table.checked_add(bytes).ok_or("sparse resource index overflows")? > end {
            return Err("sparse resource index is outside the type chunk".into());
        }
        let mut previous_index: Option<u16> = None;
        for index in 0..entry_count {
            crate::plist::check_deadline()?;
            let at = table
                .checked_add(index.checked_mul(4).ok_or("sparse resource index overflows")?)
                .ok_or("sparse resource index overflows")?;
            let word = u32_at(file, at)?;
            let entry_index = (word & 0xffff) as u16;
            if previous_index.is_some_and(|previous| entry_index <= previous) {
                return Err("sparse resource entry ids are not strictly increasing".into());
            }
            previous_index = Some(entry_index);
            if !entry_within_spec(spec_entry_count, entry_index as usize) {
                continue;
            }
            let offset = ((word >> 16) as usize).checked_mul(4).ok_or("sparse entry offset overflows")?;
            read_entry(file, start, end, entries_start, offset, package_id, adjusted, entry_index as usize, &config, strings, type_name, key_names, values, names, count)?;
        }
    } else {
        let table = start.checked_add(header).ok_or("resource offset table overflows")?;
        let bytes = entry_count.checked_mul(4).ok_or("resource offset table overflows")?;
        if table.checked_add(bytes).ok_or("resource offset table overflows")? > end {
            return Err("resource offset table is outside the type chunk".into());
        }
        for index in 0..entry_count {
            crate::plist::check_deadline()?;
            let at = table
                .checked_add(index.checked_mul(4).ok_or("resource offset table overflows")?)
                .ok_or("resource offset table overflows")?;
            let offset = u32_at(file, at)?;
            if offset == u32::MAX {
                continue;
            }
            if !entry_within_spec(spec_entry_count, index) {
                continue;
            }
            read_entry(file, start, end, entries_start, offset as usize, package_id, adjusted, index, &config, strings, type_name, key_names, values, names, count)?;
        }
    }
    Ok(())
}

fn read_entry(
    file: &[u8],
    start: usize,
    end: usize,
    entries_start: usize,
    offset: usize,
    package_id: u32,
    type_id: u32,
    entry_index: usize,
    config: &Arc<[u8]>,
    strings: &[String],
    type_name: Option<&str>,
    key_names: &[String],
    values: &mut BTreeMap<u32, Vec<Configuration>>,
    names: &mut BTreeMap<u32, String>,
    count: &mut usize,
) -> Result<(), String> {
    if entry_index > 0xffff {
        return Err("resource entry index does not fit 16 bits".into());
    }
    if offset % 4 != 0 {
        return Err("resource entry offset is not 4-byte aligned".into());
    }
    let entry = start
        .checked_add(entries_start)
        .and_then(|base| base.checked_add(offset))
        .ok_or("resource entry offset overflows")?;
    if entry.checked_add(8).map(|stop| stop > end).unwrap_or(true) {
        return Err("resource entry is truncated".into());
    }
    let flags = u16_at(file, entry.checked_add(2).ok_or("resource entry is truncated")?)?;
    let key_index = u32_at(file, entry.checked_add(4).ok_or("resource entry is truncated")?)? as usize;
    let display = if flags & FLAG_COMPACT != 0 {
        if flags & FLAG_COMPLEX != 0 {
            return Err("compact resource entry cannot also be a map".into());
        }
        let data_type = (flags >> 8) as u8;
        let data = u32_at(file, entry.checked_add(4).ok_or("resource entry is truncated")?)?;
        Stored::Item(item_stored(data_type, data, strings))
    } else {
        let entry_size = u16_at(file, entry)? as usize;
        let entry_end = entry.checked_add(entry_size).ok_or("resource entry header overflows")?;
        if entry_size < 8 || entry_end > end {
            return Err("resource entry header is truncated".into());
        }
        // A header of at least 16 bytes is map-shaped. The following bytes must
        // start on a 4-byte boundary inside the type chunk. The complex flag
        // still chooses map decoding or a scalar at that same boundary.
        if entry_size >= 16 {
            let within = entry_end.checked_sub(start).ok_or("resource map entries are outside the type chunk")?;
            if within % 4 != 0 {
                return Err("resource map entries start at an unaligned offset".into());
            }
        }
        if flags & FLAG_COMPLEX != 0 {
            if entry_size < 16 || entry.checked_add(16).map(|stop| stop > end).unwrap_or(true) {
                return Err("complex resource entry is truncated".into());
            }
            let parent = u32_at(file, entry.checked_add(8).ok_or("complex resource entry is truncated")?)?;
            let map_count = u32_at(file, entry.checked_add(12).ok_or("complex resource entry is truncated")?)? as usize;
            let maps = entry_end;
            let span = map_count.checked_mul(12).ok_or("complex resource map table overflows")?;
            if maps.checked_add(span).ok_or("complex resource map table overflows")? > end {
                return Err("complex resource map table is truncated".into());
            }
            let mut items = Vec::with_capacity(map_count);
            for index in 0..map_count {
                crate::plist::check_deadline()?;
                let at = maps
                    .checked_add(index.checked_mul(12).ok_or("complex resource map table overflows")?)
                    .ok_or("complex resource map table overflows")?;
                let name = u32_at(file, at)?;
                if at.checked_add(12).ok_or("complex resource map value is truncated")? > end {
                    return Err("complex resource map value is truncated".into());
                }
                let value_at = at.checked_add(4).ok_or("complex resource map value is truncated")?;
                items.push((name, value_item(file, value_at, end, strings)?));
            }
            Stored::Map { parent, parent_ready: false, items, partial: None }
        } else {
            Stored::Item(value_item(file, entry_end, end, strings)?)
        }
    };
    if *count >= MAX_CONFIGURATION_ENTRIES {
        return Err("resource table exceeds 1000000 defined configuration entries".into());
    }
    *count += 1;
    let id = (package_id << 24) | (type_id << 16) | entry_index as u32;
    if let (Some(type_name), Some(key_name)) = (type_name, key_names.get(key_index)) {
        names.entry(id).or_insert_with(|| format!("{type_name}/{key_name}"));
    }
    values.entry(id).or_default().push(Configuration {
        config: Arc::clone(config),
        value: display,
    });
    Ok(())
}

fn value_item(file: &[u8], at: usize, limit: usize, strings: &[String]) -> Result<Item, String> {
    let base = at.checked_add(VALUE_SIZE as usize).ok_or("resource value is truncated")?;
    if base > limit || base > file.len() {
        return Err("resource value is truncated".into());
    }
    let size = u16_at(file, at)? as usize;
    let reserved = *file.get(at.checked_add(2).ok_or("resource value is truncated")?).ok_or("resource value is truncated")?;
    if size < VALUE_SIZE as usize {
        return Err(format!("resource value size {size} is smaller than 8"));
    }
    let declared = at.checked_add(size).ok_or("resource value size overflows")?;
    if declared > limit || declared > file.len() {
        return Err(format!("resource value size {size} extends past the chunk"));
    }
    if reserved != 0 {
        return Ok(Item::Unresolved(format!("resource value reserved byte {reserved:#x} is not 0")));
    }
    let data_type = *file.get(at.checked_add(3).ok_or("resource value is truncated")?).ok_or("resource value is truncated")?;
    let data = u32_at(file, at.checked_add(4).ok_or("resource value is truncated")?)?;
    Ok(item_stored(data_type, data, strings))
}

fn item_stored(data_type: u8, data: u32, strings: &[String]) -> Item {
    match data_type {
        TYPE_NULL => match data {
            DATA_NULL_UNDEFINED => Item::Absent,
            DATA_NULL_EMPTY => Item::Literal(String::new()),
            _ => Item::Unresolved(format!("null resource value {data} is neither undefined nor empty")),
        },
        TYPE_REFERENCE | TYPE_DYNAMIC_REFERENCE | TYPE_ATTRIBUTE | TYPE_DYNAMIC_ATTRIBUTE => {
            Item::RawRef { data_type, data }
        }
        TYPE_STRING => {
            if strings.get(data as usize).is_none() {
                return Item::Unresolved(format!("resource string index {data} is outside the pool"));
            }
            Item::Pool(data)
        }
        TYPE_FLOAT => Item::Literal(format!("{}", f32::from_bits(data))),
        TYPE_DIMENSION => match format_dimension(data) {
            Some(text) => Item::Literal(text),
            None => Item::Unresolved(format!("dimension value {data:#x} cannot be represented")),
        },
        TYPE_FRACTION => match format_fraction(data) {
            Some(text) => Item::Literal(text),
            None => Item::Unresolved(format!("fraction value {data:#x} cannot be represented")),
        },
        TYPE_INT_DEC => Item::Literal((data as i32).to_string()),
        TYPE_INT_HEX => Item::Literal(format!("0x{data:x}")),
        TYPE_INT_BOOLEAN => Item::Literal(if data == 0 { "false" } else { "true" }.into()),
        TYPE_INT_COLOR_ARGB8 => Item::Literal(format!("#{data:08x}")),
        TYPE_INT_COLOR_RGB8 => Item::Literal(format!("#{:06x}", data & 0x00ff_ffff)),
        TYPE_INT_COLOR_ARGB4 => Item::Literal(format!("#{:04x}", data & 0xffff)),
        TYPE_INT_COLOR_RGB4 => Item::Literal(format!("#{:03x}", data & 0x0fff)),
        data_type if (TYPE_FIRST_INT..=TYPE_LAST_INT).contains(&data_type) => {
            Item::Literal((data as i32).to_string())
        }
        _ => Item::Unresolved(format!("unsupported resource data type {data_type:#04x} (data {data:#010x})")),
    }
}

fn complex_parts(data: u32) -> (i64, u64, u32) {
    let raw = i64::from((data >> COMPLEX_MANTISSA_SHIFT) & COMPLEX_MANTISSA_MASK);
    let sign = 1i64 << 23;
    let mantissa = if raw & sign != 0 { raw - (sign << 1) } else { raw };
    let radix = ((data >> COMPLEX_RADIX_SHIFT) & COMPLEX_RADIX_MASK) as usize;
    let denom = [1u64, 128, 32_768, 8_388_608][radix];
    let unit = (data >> COMPLEX_UNIT_SHIFT) & COMPLEX_UNIT_MASK;
    (mantissa, denom, unit)
}

fn format_ratio(mantissa: i64, denom: u64) -> Option<String> {
    if denom == 0 {
        return None;
    }
    if mantissa == 0 {
        return Some("0".into());
    }
    let negative = mantissa < 0;
    let mag = mantissa.unsigned_abs();
    let whole = mag / denom;
    let mut frac = mag % denom;
    let mut text = if negative { format!("-{whole}") } else { whole.to_string() };
    if frac == 0 {
        return Some(text);
    }
    text.push('.');
    for _ in 0..24 {
        frac = frac.saturating_mul(10);
        let digit = frac / denom;
        if digit > 9 {
            return None;
        }
        text.push(char::from(b'0' + digit as u8));
        frac %= denom;
        if frac == 0 {
            break;
        }
    }
    Some(text)
}

fn format_dimension(data: u32) -> Option<String> {
    let (mantissa, denom, unit) = complex_parts(data);
    let suffix = match unit {
        0 => "px",
        1 => "dp",
        2 => "sp",
        3 => "pt",
        4 => "in",
        5 => "mm",
        _ => return None,
    };
    Some(format!("{}{suffix}", format_ratio(mantissa, denom)?))
}

fn format_fraction(data: u32) -> Option<String> {
    let (mantissa, denom, unit) = complex_parts(data);
    let suffix = match unit {
        0 => "%",
        1 => "%p",
        _ => return None,
    };
    // The stored magnitude is the fraction of the whole. Source text uses percent.
    let scaled = mantissa.checked_mul(100)?;
    Some(format!("{}{suffix}", format_ratio(scaled, denom)?))
}

fn u16_at(file: &[u8], at: usize) -> Result<u16, String> {
    let end = at.checked_add(2).ok_or("truncated resource field")?;
    let bytes = file.get(at..end).ok_or("truncated resource field")?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32_at(file: &[u8], at: usize) -> Result<u32, String> {
    let end = at.checked_add(4).ok_or("truncated resource field")?;
    let bytes = file.get(at..end).ok_or("truncated resource field")?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

const MASK_LAYOUTDIR: u8 = 0xc0;
const MASK_SCREENSIZE: u8 = 0x0f;
const MASK_SCREENLONG: u8 = 0x30;
const MASK_SCREENROUND: u8 = 0x03;
const MASK_HDR: u8 = 0x0c;
const MASK_WIDE_COLOR_GAMUT: u8 = 0x03;
const MASK_UI_MODE_TYPE: u8 = 0x0f;
const MASK_UI_MODE_NIGHT: u8 = 0x30;
const MASK_KEYSHIDDEN: u8 = 0x03;
const MASK_NAVHIDDEN: u8 = 0x0c;
const SCREENSIZE_NORMAL: u8 = 2;
const KEYSHIDDEN_NO: u8 = 1;
const KEYSHIDDEN_SOFT: u8 = 3;
const FILIPINO: [u8; 2] = [0xad, 0x05];

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Qualifiers {
    mcc: u16,
    mnc: u16,
    language: [u8; 2],
    country: [u8; 2],
    orientation: u8,
    touchscreen: u8,
    density: u16,
    keyboard: u8,
    navigation: u8,
    input_flags: u8,
    grammatical_inflection: u8,
    screen_width: u16,
    screen_height: u16,
    sdk_version: u16,
    minor_version: u16,
    screen_layout: u8,
    ui_mode: u8,
    smallest_width_dp: u16,
    screen_width_dp: u16,
    screen_height_dp: u16,
    locale_script: [u8; 4],
    locale_variant: [u8; 8],
    screen_layout2: u8,
    color_mode: u8,
    locale_script_was_computed: u8,
    locale_numbering: [u8; 8],
}

impl Qualifiers {
    fn read(bytes: &[u8]) -> Self {
        let mut locale_variant = [0u8; 8];
        let mut locale_numbering = [0u8; 8];
        for (index, slot) in locale_variant.iter_mut().enumerate() {
            *slot = byte_at(bytes, 40 + index);
        }
        for (index, slot) in locale_numbering.iter_mut().enumerate() {
            *slot = byte_at(bytes, 53 + index);
        }
        Self {
            mcc: word_at(bytes, 4),
            mnc: word_at(bytes, 6),
            language: [byte_at(bytes, 8), byte_at(bytes, 9)],
            country: [byte_at(bytes, 10), byte_at(bytes, 11)],
            orientation: byte_at(bytes, 12),
            touchscreen: byte_at(bytes, 13),
            density: word_at(bytes, 14),
            keyboard: byte_at(bytes, 16),
            navigation: byte_at(bytes, 17),
            input_flags: byte_at(bytes, 18),
            grammatical_inflection: byte_at(bytes, 19),
            screen_width: word_at(bytes, 20),
            screen_height: word_at(bytes, 22),
            sdk_version: word_at(bytes, 24),
            minor_version: word_at(bytes, 26),
            screen_layout: byte_at(bytes, 28),
            ui_mode: byte_at(bytes, 29),
            smallest_width_dp: word_at(bytes, 30),
            screen_width_dp: word_at(bytes, 32),
            screen_height_dp: word_at(bytes, 34),
            locale_script: [byte_at(bytes, 36), byte_at(bytes, 37), byte_at(bytes, 38), byte_at(bytes, 39)],
            locale_variant,
            screen_layout2: byte_at(bytes, 48),
            color_mode: byte_at(bytes, 49),
            locale_script_was_computed: byte_at(bytes, 52),
            locale_numbering,
        }
    }

    fn is_unqualified(self) -> bool {
        self == Self::default()
    }

    fn imsi(self) -> u32 {
        u32::from(self.mcc) | (u32::from(self.mnc) << 16)
    }
    fn locale(self) -> u32 {
        u32::from(self.language[0])
            | (u32::from(self.language[1]) << 8)
            | (u32::from(self.country[0]) << 16)
            | (u32::from(self.country[1]) << 24)
    }
    fn screen_type(self) -> u32 {
        u32::from(self.orientation) | (u32::from(self.touchscreen) << 8) | (u32::from(self.density) << 16)
    }
    fn input(self) -> u32 {
        u32::from(self.keyboard)
            | (u32::from(self.navigation) << 8)
            | (u32::from(self.input_flags) << 16)
            | (u32::from(self.grammatical_inflection) << 24)
    }
    fn screen_size(self) -> u32 {
        u32::from(self.screen_width) | (u32::from(self.screen_height) << 16)
    }
    fn version(self) -> u32 {
        u32::from(self.sdk_version) | (u32::from(self.minor_version) << 16)
    }
    fn screen_config(self) -> u32 {
        u32::from(self.screen_layout) | (u32::from(self.ui_mode) << 8) | (u32::from(self.smallest_width_dp) << 16)
    }
    fn screen_config2(self) -> u32 {
        u32::from(self.screen_layout2) | (u32::from(self.color_mode) << 8)
    }
    fn screen_size_dp(self) -> u32 {
        u32::from(self.screen_width_dp) | (u32::from(self.screen_height_dp) << 16)
    }

    fn matches(self, settings: &Qualifiers) -> bool {
        if self.imsi() != 0 {
            if self.mcc != 0 && self.mcc != settings.mcc {
                return false;
            }
            if self.mnc != 0 && self.mnc != settings.mnc {
                return false;
            }
        }
        if self.locale() != 0 {
            if !langs_equivalent(self.language, settings.language) {
                return false;
            }
            // An empty request script keeps the country check. A stored script
            // must agree with the request. An empty script that was already
            // recorded as computed is not a country wildcard.
            let countries_must_match = settings.locale_script[0] == 0
                || (self.locale_script[0] == 0 && self.locale_script_was_computed == 0);
            if countries_must_match {
                if self.country[0] != 0 && self.country != settings.country {
                    return false;
                }
            } else if self.locale_script != settings.locale_script {
                return false;
            }
        }
        if self.grammatical_inflection != 0 && self.grammatical_inflection != settings.grammatical_inflection {
            return false;
        }
        if self.screen_config() != 0 {
            let layout_dir = self.screen_layout & MASK_LAYOUTDIR;
            if layout_dir != 0 && layout_dir != settings.screen_layout & MASK_LAYOUTDIR {
                return false;
            }
            let screen_size = self.screen_layout & MASK_SCREENSIZE;
            if screen_size != 0 && screen_size > settings.screen_layout & MASK_SCREENSIZE {
                return false;
            }
            let screen_long = self.screen_layout & MASK_SCREENLONG;
            if screen_long != 0 && screen_long != settings.screen_layout & MASK_SCREENLONG {
                return false;
            }
            let ui_type = self.ui_mode & MASK_UI_MODE_TYPE;
            if ui_type != 0 && ui_type != settings.ui_mode & MASK_UI_MODE_TYPE {
                return false;
            }
            let night = self.ui_mode & MASK_UI_MODE_NIGHT;
            if night != 0 && night != settings.ui_mode & MASK_UI_MODE_NIGHT {
                return false;
            }
            if self.smallest_width_dp != 0 && self.smallest_width_dp > settings.smallest_width_dp {
                return false;
            }
        }
        if self.screen_config2() != 0 {
            let round = self.screen_layout2 & MASK_SCREENROUND;
            if round != 0 && round != settings.screen_layout2 & MASK_SCREENROUND {
                return false;
            }
            let hdr = self.color_mode & MASK_HDR;
            if hdr != 0 && hdr != settings.color_mode & MASK_HDR {
                return false;
            }
            let gamut = self.color_mode & MASK_WIDE_COLOR_GAMUT;
            if gamut != 0 && gamut != settings.color_mode & MASK_WIDE_COLOR_GAMUT {
                return false;
            }
        }
        if self.screen_size_dp() != 0 {
            if self.screen_width_dp != 0 && self.screen_width_dp > settings.screen_width_dp {
                return false;
            }
            if self.screen_height_dp != 0 && self.screen_height_dp > settings.screen_height_dp {
                return false;
            }
        }
        if self.screen_type() != 0 {
            if self.orientation != 0 && self.orientation != settings.orientation {
                return false;
            }
            if self.touchscreen != 0 && self.touchscreen != settings.touchscreen {
                return false;
            }
        }
        if self.input() != 0 {
            let keys = self.input_flags & MASK_KEYSHIDDEN;
            let set_keys = settings.input_flags & MASK_KEYSHIDDEN;
            if keys != 0 && keys != set_keys && (keys != KEYSHIDDEN_NO || set_keys != KEYSHIDDEN_SOFT) {
                return false;
            }
            let nav = self.input_flags & MASK_NAVHIDDEN;
            if nav != 0 && nav != settings.input_flags & MASK_NAVHIDDEN {
                return false;
            }
            if self.keyboard != 0 && self.keyboard != settings.keyboard {
                return false;
            }
            if self.navigation != 0 && self.navigation != settings.navigation {
                return false;
            }
        }
        if self.screen_size() != 0 {
            if self.screen_width != 0 && self.screen_width > settings.screen_width {
                return false;
            }
            if self.screen_height != 0 && self.screen_height > settings.screen_height {
                return false;
            }
        }
        if self.version() != 0 {
            if self.sdk_version != 0 && self.sdk_version > settings.sdk_version {
                return false;
            }
            if self.minor_version != 0 && self.minor_version != settings.minor_version {
                return false;
            }
        }
        true
    }

    fn is_better_than(self, other: &Qualifiers, requested: &Qualifiers) -> bool {
        if self.imsi() != 0 || other.imsi() != 0 {
            if self.mcc != other.mcc && requested.mcc != 0 {
                return self.mcc != 0;
            }
            if self.mnc != other.mnc && requested.mnc != 0 {
                return self.mnc != 0;
            }
        }
        if requested.locale() != 0
            && (self.locale() != 0 || other.locale() != 0)
            && self.locale_better_than(other, requested)
        {
            return true;
        }
        if self.grammatical_inflection != 0 || other.grammatical_inflection != 0 {
            if self.grammatical_inflection != other.grammatical_inflection && requested.grammatical_inflection != 0 {
                return self.grammatical_inflection != 0;
            }
        }
        if self.screen_layout != 0 || other.screen_layout != 0 {
            if (self.screen_layout ^ other.screen_layout) & MASK_LAYOUTDIR != 0
                && requested.screen_layout & MASK_LAYOUTDIR != 0
            {
                return (self.screen_layout & MASK_LAYOUTDIR) > (other.screen_layout & MASK_LAYOUTDIR);
            }
        }
        if self.smallest_width_dp != 0 || other.smallest_width_dp != 0 {
            if self.smallest_width_dp != other.smallest_width_dp {
                return self.smallest_width_dp > other.smallest_width_dp;
            }
        }
        if self.screen_size_dp() != 0 || other.screen_size_dp() != 0 {
            let mut mine = 0i32;
            let mut theirs = 0i32;
            if requested.screen_width_dp != 0 {
                mine += i32::from(requested.screen_width_dp) - i32::from(self.screen_width_dp);
                theirs += i32::from(requested.screen_width_dp) - i32::from(other.screen_width_dp);
            }
            if requested.screen_height_dp != 0 {
                mine += i32::from(requested.screen_height_dp) - i32::from(self.screen_height_dp);
                theirs += i32::from(requested.screen_height_dp) - i32::from(other.screen_height_dp);
            }
            if mine != theirs {
                return mine < theirs;
            }
        }
        if self.screen_layout != 0 || other.screen_layout != 0 {
            if (self.screen_layout ^ other.screen_layout) & MASK_SCREENSIZE != 0
                && requested.screen_layout & MASK_SCREENSIZE != 0
            {
                let my_size = self.screen_layout & MASK_SCREENSIZE;
                let other_size = other.screen_layout & MASK_SCREENSIZE;
                let mut fixed_mine = my_size;
                let mut fixed_other = other_size;
                if requested.screen_layout & MASK_SCREENSIZE >= SCREENSIZE_NORMAL {
                    if fixed_mine == 0 {
                        fixed_mine = SCREENSIZE_NORMAL;
                    }
                    if fixed_other == 0 {
                        fixed_other = SCREENSIZE_NORMAL;
                    }
                }
                if fixed_mine == fixed_other {
                    return my_size != 0;
                }
                return fixed_mine > fixed_other;
            }
            if (self.screen_layout ^ other.screen_layout) & MASK_SCREENLONG != 0
                && requested.screen_layout & MASK_SCREENLONG != 0
            {
                return self.screen_layout & MASK_SCREENLONG != 0;
            }
        }
        if self.screen_layout2 != 0 || other.screen_layout2 != 0 {
            if (self.screen_layout2 ^ other.screen_layout2) & MASK_SCREENROUND != 0
                && requested.screen_layout2 & MASK_SCREENROUND != 0
            {
                return self.screen_layout2 & MASK_SCREENROUND != 0;
            }
        }
        if self.color_mode != 0 || other.color_mode != 0 {
            if (self.color_mode ^ other.color_mode) & MASK_WIDE_COLOR_GAMUT != 0
                && requested.color_mode & MASK_WIDE_COLOR_GAMUT != 0
            {
                return self.color_mode & MASK_WIDE_COLOR_GAMUT != 0;
            }
            if (self.color_mode ^ other.color_mode) & MASK_HDR != 0 && requested.color_mode & MASK_HDR != 0 {
                return self.color_mode & MASK_HDR != 0;
            }
        }
        if self.orientation != other.orientation && requested.orientation != 0 {
            return self.orientation != 0;
        }
        if self.ui_mode != 0 || other.ui_mode != 0 {
            if (self.ui_mode ^ other.ui_mode) & MASK_UI_MODE_TYPE != 0
                && requested.ui_mode & MASK_UI_MODE_TYPE != 0
            {
                return self.ui_mode & MASK_UI_MODE_TYPE != 0;
            }
            if (self.ui_mode ^ other.ui_mode) & MASK_UI_MODE_NIGHT != 0
                && requested.ui_mode & MASK_UI_MODE_NIGHT != 0
            {
                return self.ui_mode & MASK_UI_MODE_NIGHT != 0;
            }
        }
        if self.screen_type() != 0 || other.screen_type() != 0 {
            if density_bucket(self.density) != density_bucket(other.density) {
                return density_better(self.density, other.density, requested.density);
            }
            if self.touchscreen != other.touchscreen && requested.touchscreen != 0 {
                return self.touchscreen != 0;
            }
        }
        if self.input() != 0 || other.input() != 0 {
            let keys = self.input_flags & MASK_KEYSHIDDEN;
            let other_keys = other.input_flags & MASK_KEYSHIDDEN;
            if keys != other_keys {
                let requested_keys = requested.input_flags & MASK_KEYSHIDDEN;
                if requested_keys != 0 {
                    if keys == 0 {
                        return false;
                    }
                    if other_keys == 0 {
                        return true;
                    }
                    if requested_keys == keys {
                        return true;
                    }
                    if requested_keys == other_keys {
                        return false;
                    }
                }
            }
            let nav = self.input_flags & MASK_NAVHIDDEN;
            let other_nav = other.input_flags & MASK_NAVHIDDEN;
            if nav != other_nav {
                let requested_nav = requested.input_flags & MASK_NAVHIDDEN;
                if requested_nav != 0 {
                    if nav == 0 {
                        return false;
                    }
                    if other_nav == 0 {
                        return true;
                    }
                }
            }
            if self.keyboard != other.keyboard && requested.keyboard != 0 {
                return self.keyboard != 0;
            }
            if self.navigation != other.navigation && requested.navigation != 0 {
                return self.navigation != 0;
            }
        }
        if self.screen_size() != 0 || other.screen_size() != 0 {
            let mut mine = 0i32;
            let mut theirs = 0i32;
            if requested.screen_width != 0 {
                mine += i32::from(requested.screen_width) - i32::from(self.screen_width);
                theirs += i32::from(requested.screen_width) - i32::from(other.screen_width);
            }
            if requested.screen_height != 0 {
                mine += i32::from(requested.screen_height) - i32::from(self.screen_height);
                theirs += i32::from(requested.screen_height) - i32::from(other.screen_height);
            }
            if mine != theirs {
                return mine < theirs;
            }
        }
        if self.version() != 0 || other.version() != 0 {
            if self.sdk_version != other.sdk_version && requested.sdk_version != 0 {
                return self.sdk_version > other.sdk_version;
            }
            if self.minor_version != other.minor_version && requested.minor_version != 0 {
                return self.minor_version != 0;
            }
        }
        false
    }

    fn locale_better_than(self, other: &Qualifiers, requested: &Qualifiers) -> bool {
        if requested.locale() == 0 || (self.locale() == 0 && other.locale() == 0) {
            return false;
        }
        if !langs_equivalent(self.language, other.language) {
            if requested.language == *b"en" && requested.country == *b"US" {
                if self.language[0] != 0 {
                    return self.country[0] == 0 || self.country == *b"US";
                }
                return !(other.country[0] == 0 || other.country == *b"US");
            }
            return self.language[0] != 0;
        }
        let self_exact = requested.country[0] != 0 && self.country == requested.country;
        let other_exact = requested.country[0] != 0 && other.country == requested.country;
        if self_exact != other_exact {
            return self_exact;
        }
        if (self.country[0] == 0) != (other.country[0] == 0) {
            return self.country[0] == 0;
        }
        let self_variant = self.locale_variant == requested.locale_variant;
        let other_variant = other.locale_variant == requested.locale_variant;
        if self_variant != other_variant {
            return self_variant;
        }
        let self_numbering = self.locale_numbering == requested.locale_numbering;
        let other_numbering = other.locale_numbering == requested.locale_numbering;
        if self_numbering != other_numbering {
            return self_numbering;
        }
        self.language == requested.language && other.language != requested.language
    }

    fn is_more_specific_than(self, other: &Qualifiers) -> bool {
        if self.imsi() != 0 || other.imsi() != 0 {
            if self.mcc != other.mcc {
                if self.mcc == 0 {
                    return false;
                }
                if other.mcc == 0 {
                    return true;
                }
            }
            if self.mnc != other.mnc {
                if self.mnc == 0 {
                    return false;
                }
                if other.mnc == 0 {
                    return true;
                }
            }
        }
        if self.locale() != 0 || other.locale() != 0 {
            let diff = self.locale_more_specific(other);
            if diff < 0 {
                return false;
            }
            if diff > 0 {
                return true;
            }
        }
        if self.grammatical_inflection != 0 || other.grammatical_inflection != 0 {
            if self.grammatical_inflection != other.grammatical_inflection {
                if self.grammatical_inflection == 0 {
                    return false;
                }
                if other.grammatical_inflection == 0 {
                    return true;
                }
            }
        }
        if self.screen_layout != 0 || other.screen_layout != 0 {
            if (self.screen_layout ^ other.screen_layout) & MASK_LAYOUTDIR != 0 {
                if self.screen_layout & MASK_LAYOUTDIR == 0 {
                    return false;
                }
                if other.screen_layout & MASK_LAYOUTDIR == 0 {
                    return true;
                }
            }
        }
        if self.smallest_width_dp != 0 || other.smallest_width_dp != 0 {
            if self.smallest_width_dp != other.smallest_width_dp {
                if self.smallest_width_dp == 0 {
                    return false;
                }
                if other.smallest_width_dp == 0 {
                    return true;
                }
            }
        }
        if self.screen_size_dp() != 0 || other.screen_size_dp() != 0 {
            if self.screen_width_dp != other.screen_width_dp {
                if self.screen_width_dp == 0 {
                    return false;
                }
                if other.screen_width_dp == 0 {
                    return true;
                }
            }
            if self.screen_height_dp != other.screen_height_dp {
                if self.screen_height_dp == 0 {
                    return false;
                }
                if other.screen_height_dp == 0 {
                    return true;
                }
            }
        }
        if self.screen_layout != 0 || other.screen_layout != 0 {
            if (self.screen_layout ^ other.screen_layout) & MASK_SCREENSIZE != 0 {
                if self.screen_layout & MASK_SCREENSIZE == 0 {
                    return false;
                }
                if other.screen_layout & MASK_SCREENSIZE == 0 {
                    return true;
                }
            }
            if (self.screen_layout ^ other.screen_layout) & MASK_SCREENLONG != 0 {
                if self.screen_layout & MASK_SCREENLONG == 0 {
                    return false;
                }
                if other.screen_layout & MASK_SCREENLONG == 0 {
                    return true;
                }
            }
        }
        if self.screen_layout2 != 0 || other.screen_layout2 != 0 {
            if (self.screen_layout2 ^ other.screen_layout2) & MASK_SCREENROUND != 0 {
                if self.screen_layout2 & MASK_SCREENROUND == 0 {
                    return false;
                }
                if other.screen_layout2 & MASK_SCREENROUND == 0 {
                    return true;
                }
            }
        }
        if self.color_mode != 0 || other.color_mode != 0 {
            if (self.color_mode ^ other.color_mode) & MASK_HDR != 0 {
                if self.color_mode & MASK_HDR == 0 {
                    return false;
                }
                if other.color_mode & MASK_HDR == 0 {
                    return true;
                }
            }
            if (self.color_mode ^ other.color_mode) & MASK_WIDE_COLOR_GAMUT != 0 {
                if self.color_mode & MASK_WIDE_COLOR_GAMUT == 0 {
                    return false;
                }
                if other.color_mode & MASK_WIDE_COLOR_GAMUT == 0 {
                    return true;
                }
            }
        }
        if self.orientation != other.orientation {
            if self.orientation == 0 {
                return false;
            }
            if other.orientation == 0 {
                return true;
            }
        }
        if self.ui_mode != 0 || other.ui_mode != 0 {
            if (self.ui_mode ^ other.ui_mode) & MASK_UI_MODE_TYPE != 0 {
                if self.ui_mode & MASK_UI_MODE_TYPE == 0 {
                    return false;
                }
                if other.ui_mode & MASK_UI_MODE_TYPE == 0 {
                    return true;
                }
            }
            if (self.ui_mode ^ other.ui_mode) & MASK_UI_MODE_NIGHT != 0 {
                if self.ui_mode & MASK_UI_MODE_NIGHT == 0 {
                    return false;
                }
                if other.ui_mode & MASK_UI_MODE_NIGHT == 0 {
                    return true;
                }
            }
        }
        if self.touchscreen != other.touchscreen {
            if self.touchscreen == 0 {
                return false;
            }
            if other.touchscreen == 0 {
                return true;
            }
        }
        if self.input() != 0 || other.input() != 0 {
            if (self.input_flags ^ other.input_flags) & MASK_KEYSHIDDEN != 0 {
                if self.input_flags & MASK_KEYSHIDDEN == 0 {
                    return false;
                }
                if other.input_flags & MASK_KEYSHIDDEN == 0 {
                    return true;
                }
            }
            if (self.input_flags ^ other.input_flags) & MASK_NAVHIDDEN != 0 {
                if self.input_flags & MASK_NAVHIDDEN == 0 {
                    return false;
                }
                if other.input_flags & MASK_NAVHIDDEN == 0 {
                    return true;
                }
            }
            if self.keyboard != other.keyboard {
                if self.keyboard == 0 {
                    return false;
                }
                if other.keyboard == 0 {
                    return true;
                }
            }
            if self.navigation != other.navigation {
                if self.navigation == 0 {
                    return false;
                }
                if other.navigation == 0 {
                    return true;
                }
            }
        }
        if self.screen_size() != 0 || other.screen_size() != 0 {
            if self.screen_width != other.screen_width {
                if self.screen_width == 0 {
                    return false;
                }
                if other.screen_width == 0 {
                    return true;
                }
            }
            if self.screen_height != other.screen_height {
                if self.screen_height == 0 {
                    return false;
                }
                if other.screen_height == 0 {
                    return true;
                }
            }
        }
        if self.version() != 0 || other.version() != 0 {
            if self.sdk_version != other.sdk_version {
                if self.sdk_version == 0 {
                    return false;
                }
                if other.sdk_version == 0 {
                    return true;
                }
            }
            if self.minor_version != other.minor_version {
                if self.minor_version == 0 {
                    return false;
                }
                if other.minor_version == 0 {
                    return true;
                }
            }
        }
        false
    }

    fn locale_more_specific(self, other: &Qualifiers) -> i32 {
        if self.locale() != 0 || other.locale() != 0 {
            if self.language[0] != other.language[0] {
                if self.language[0] == 0 {
                    return -1;
                }
                if other.language[0] == 0 {
                    return 1;
                }
            }
            if self.country[0] != other.country[0] {
                if self.country[0] == 0 {
                    return -1;
                }
                if other.country[0] == 0 {
                    return 1;
                }
            }
        }
        self.locale_importance() - other.locale_importance()
    }

    fn locale_importance(self) -> i32 {
        let variant = if self.locale_variant[0] != 0 { 4 } else { 0 };
        let script = if self.locale_script[0] != 0 && self.locale_script_was_computed == 0 { 2 } else { 0 };
        let numbering = if self.locale_numbering[0] != 0 { 1 } else { 0 };
        variant + script + numbering
    }
}

fn langs_equivalent(left: [u8; 2], right: [u8; 2]) -> bool {
    left == right || (left == *b"tl" && right == FILIPINO) || (left == FILIPINO && right == *b"tl")
}

fn density_bucket(density: u16) -> i32 {
    if density == 0 { DENSITY_MEDIUM } else { i32::from(density) }
}

fn density_better(density: u16, other: u16, requested: u16) -> bool {
    let this_density = density_bucket(density);
    let other_density = density_bucket(other);
    if this_density == other_density {
        return false;
    }
    if this_density == i32::from(DENSITY_ANY) {
        return true;
    }
    if other_density == i32::from(DENSITY_ANY) {
        return false;
    }
    if this_density == i32::from(DENSITY_NONE) && other_density == i32::from(DENSITY_NONE) {
        return false;
    }
    let requested_density = if requested == 0 || requested == DENSITY_ANY {
        DENSITY_MEDIUM
    } else {
        i32::from(requested)
    };
    let (high, low, i_am_bigger) = if this_density >= other_density {
        (this_density, other_density, true)
    } else {
        (other_density, this_density, false)
    };
    if high == requested_density {
        i_am_bigger
    } else if low >= requested_density {
        !i_am_bigger
    } else {
        i_am_bigger
    }
}

fn byte_at(bytes: &[u8], at: usize) -> u8 {
    bytes.get(at).copied().unwrap_or(0)
}

fn word_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([byte_at(bytes, at), byte_at(bytes, at.saturating_add(1))])
}

/// The locale one resource configuration selects.
pub enum ConfigLocale {
    /// The configuration carries no locale qualifier, so its values belong to
    /// the default value table.
    Default,
    /// The configuration selects one locale, written the way the platform
    /// names it: a language, an optional script, an optional region and an
    /// optional variant, such as `de`, `pt-BR`, `es-419` or `sr-Latn`.
    Selected(String),
    /// The configuration carries locale bytes this build cannot name.
    Unnamed,
}

/// One part of a locale qualifier.
enum LocalePart {
    Absent,
    Unnamed,
    Named(String),
}

/// The locale qualifier of one raw resource configuration.
pub fn config_locale(config: &[u8]) -> ConfigLocale {
    let qualifiers = Qualifiers::read(config);
    let language = locale_language(qualifiers.language);
    let script = locale_script(qualifiers.locale_script);
    let region = locale_region(qualifiers.country);
    let variant = locale_variant(qualifiers.locale_variant);
    if matches!(language, LocalePart::Unnamed)
        || matches!(script, LocalePart::Unnamed)
        || matches!(region, LocalePart::Unnamed)
        || matches!(variant, LocalePart::Unnamed)
    {
        return ConfigLocale::Unnamed;
    }
    let parts = [language, script, region, variant];
    if parts.iter().all(|part| matches!(part, LocalePart::Absent)) {
        return ConfigLocale::Default;
    }
    if matches!(parts[0], LocalePart::Absent) {
        return ConfigLocale::Unnamed;
    }
    let mut tag = String::new();
    for part in parts {
        if let LocalePart::Named(text) = part {
            if !tag.is_empty() {
                tag.push('-');
            }
            tag.push_str(&text);
        }
    }
    ConfigLocale::Selected(tag)
}

/// True when the configuration differs from the default only by locale
/// qualifiers, so its values belong to one locale's value table rather than
/// to a screen, density, night or platform version table.
pub fn config_is_locale_only(config: &[u8]) -> bool {
    let qualifiers = Qualifiers::read(config);
    qualifiers.mcc == 0
        && qualifiers.mnc == 0
        && qualifiers.orientation == 0
        && qualifiers.touchscreen == 0
        && qualifiers.density == 0
        && qualifiers.keyboard == 0
        && qualifiers.navigation == 0
        && qualifiers.input_flags == 0
        && qualifiers.grammatical_inflection == 0
        && qualifiers.screen_width == 0
        && qualifiers.screen_height == 0
        && qualifiers.sdk_version == 0
        && qualifiers.minor_version == 0
        && qualifiers.screen_layout == 0
        && qualifiers.ui_mode == 0
        && qualifiers.smallest_width_dp == 0
        && qualifiers.screen_width_dp == 0
        && qualifiers.screen_height_dp == 0
        && qualifiers.screen_layout2 == 0
        && qualifiers.color_mode == 0
        && qualifiers.locale_numbering == [0u8; 8]
}

/// The language a configuration selects, read from the two bytes the
/// resource table stores it in. A packed pair carries three letters in the
/// fifteen bits the flag byte leaves free.
fn locale_language(pair: [u8; 2]) -> LocalePart {
    if pair == [0, 0] {
        return LocalePart::Absent;
    }
    if pair[0] & 0x80 != 0 {
        return match unpack_three(pair, b'a') {
            Some(text) => LocalePart::Named(text),
            None => LocalePart::Unnamed,
        };
    }
    if pair[0].is_ascii_alphabetic() && pair[1].is_ascii_alphabetic() {
        return LocalePart::Named(
            [pair[0].to_ascii_lowercase(), pair[1].to_ascii_lowercase()]
                .iter()
                .map(|byte| *byte as char)
                .collect(),
        );
    }
    LocalePart::Unnamed
}

/// The region a configuration selects. A packed pair carries three digits in
/// the fifteen bits the flag byte leaves free.
fn locale_region(pair: [u8; 2]) -> LocalePart {
    if pair == [0, 0] {
        return LocalePart::Absent;
    }
    if pair[0] & 0x80 != 0 {
        return match unpack_three(pair, b'0') {
            Some(text) => LocalePart::Named(text),
            None => LocalePart::Unnamed,
        };
    }
    if pair[0].is_ascii_alphabetic() && pair[1].is_ascii_alphabetic() {
        return LocalePart::Named(
            [pair[0].to_ascii_uppercase(), pair[1].to_ascii_uppercase()]
                .iter()
                .map(|byte| *byte as char)
                .collect(),
        );
    }
    LocalePart::Unnamed
}

/// The script a configuration selects, stored as four ASCII characters.
fn locale_script(script: [u8; 4]) -> LocalePart {
    if script == [0, 0, 0, 0] {
        return LocalePart::Absent;
    }
    if !script.iter().all(|byte| byte.is_ascii_alphabetic()) {
        return LocalePart::Unnamed;
    }
    let mut text: String = script.iter().map(|byte| *byte as char).collect();
    let mut chars = text.chars();
    if let Some(first) = chars.next() {
        let mut titled = first.to_ascii_uppercase().to_string();
        titled.push_str(&chars.as_str().to_ascii_lowercase());
        text = titled;
    }
    LocalePart::Named(text)
}

/// The variant a configuration selects, stored as up to eight ASCII
/// characters that end at the first zero byte.
fn locale_variant(variant: [u8; 8]) -> LocalePart {
    if variant.iter().all(|byte| *byte == 0) {
        return LocalePart::Absent;
    }
    let mut text = String::new();
    for byte in variant {
        if byte == 0 {
            break;
        }
        if !byte.is_ascii_graphic() && byte != b' ' {
            return LocalePart::Unnamed;
        }
        text.push(byte as char);
    }
    if text.is_empty() {
        LocalePart::Unnamed
    } else {
        LocalePart::Named(text)
    }
}

/// Unpack the three characters a resource configuration stores in two bytes:
/// the flag byte keeps the high bit and the first two bits of the first
/// character, the second byte keeps the next five bits of the second
/// character and the low five bits of the first.
fn unpack_three(pair: [u8; 2], base: u8) -> Option<String> {
    let chars = [
        base.wrapping_add(pair[1] & 0x1f),
        base.wrapping_add((pair[1] >> 5) | ((pair[0] & 0x03) << 3)),
        base.wrapping_add((pair[0] & 0x7c) >> 2),
    ];
    if chars
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric())
    {
        Some(chars.iter().map(|byte| *byte as char).collect())
    } else {
        None
    }
}
