//! In-process readers for layout metadata carried by native images.
//!
//! DWARF records are decoded from the image's own debug sections. CodeView
//! type records embedded in COFF images are accepted as well. The reader does
//! not invoke a host utility or infer fields from raw data bytes.

use crate::Json;
use crate::Json::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

pub(super) struct Layout {
    pub value: Json,
    pub raw: Json,
    pub limitations: Vec<String>,
    pub coverage: Json,
}

#[derive(Clone, Debug)]
enum Value {
    Unsigned(u64),
    Signed(i64),
    String(String),
    Reference(u64),
    Bytes(Vec<u8>),
    Flag(bool),
    Index(u64),
    None,
}

#[derive(Clone)]
struct Die {
    offset: u64,
    tag: u64,
    parent: Option<u64>,
    attrs: BTreeMap<u64, Value>,
    string_base: u64,
    offset_size: usize,
}

#[derive(Clone)]
struct Unit {
    start: u64,
    end: usize,
    abbrev_offset: u64,
    offset_size: usize,
    address_size: usize,
}

struct Dwarf {
    little: bool,
    info: Vec<u8>,
    abbrev: Vec<u8>,
    strings: Vec<u8>,
    line_strings: Vec<u8>,
    string_offsets: Vec<u8>,
    dies: BTreeMap<u64, Die>,
    units: Vec<Unit>,
    limitations: Vec<String>,
}

#[derive(Clone)]
struct AbbrevAttr {
    name: u64,
    form: u64,
    implicit: Option<i64>,
}

#[derive(Clone)]
struct Abbrev {
    tag: u64,
    children: bool,
    attrs: Vec<AbbrevAttr>,
}

pub(super) fn inspect(
    path: &str,
    digest: &str,
    architecture: &str,
    requested_type: Option<&str>,
    requested_address: Option<&str>,
) -> Result<Option<Layout>, String> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) => return Ok(Some(unavailable(None, requested_type, requested_address, vec![format!("The image's debug metadata could not be read: {error}")]))),
    };
    let image_sections = match debug_sections(&bytes, architecture, path) {
        Ok(sections) => sections,
        Err(error) => return Ok(Some(unavailable(None, requested_type, requested_address, vec![error]))),
    };
    if let Some(pdb) = image_sections.get(".pdb") {
        if let Some(layout) = codeview_layout(pdb, digest, requested_type, requested_address)? { return Ok(Some(layout)); }
    }
    if let Some(type_stream) = image_sections.get(".debug$T") {
        if let Some(layout) = codeview_object_layout(type_stream, digest, requested_type)? { return Ok(Some(layout)); }
    }
    let Some(info) = image_sections.get(".debug_info").cloned().or_else(|| image_sections.get("__debug_info").cloned()) else {
        return Ok(None);
    };
    let abbrev = image_sections.get(".debug_abbrev").cloned().or_else(|| image_sections.get("__debug_abbrev").cloned()).unwrap_or_default();
    if abbrev.is_empty() {
        return Ok(Some(unavailable(None, requested_type, requested_address, vec!["The image has DWARF information but no readable abbreviation table.".into()])));
    }
    let mut dwarf = Dwarf {
        little: image_sections.get("__big_endian").is_none(),
        info,
        abbrev,
        strings: image_sections.get(".debug_str").cloned().or_else(|| image_sections.get("__debug_str").cloned()).unwrap_or_default(),
        line_strings: image_sections.get(".debug_line_str").cloned().or_else(|| image_sections.get("__debug_line_str").cloned()).unwrap_or_default(),
        string_offsets: image_sections.get(".debug_str_offsets").cloned().or_else(|| image_sections.get("__debug_str_offs").cloned()).unwrap_or_default(),
        dies: BTreeMap::new(),
        units: Vec::new(),
        limitations: Vec::new(),
    };
    if let Err(error) = dwarf.parse() {
        return Ok(Some(unavailable(None, requested_type, requested_address, vec![format!("The image's DWARF layout records could not be fully decoded: {error}")])));
    }
    let Some(selected) = dwarf.select(requested_type, requested_address)? else {
        if let Some(name) = requested_type {
            return Ok(Some(unavailable(None, Some(name), requested_address, vec![format!("No DWARF type layout matches {name:?}.")])));
        }
        return Ok(Some(unavailable(None, requested_type, requested_address, vec!["The image contains DWARF data but no type-bearing variable is located at the selected address.".into()])));
    };
    let Some(type_die) = dwarf.dies.get(&selected.0).cloned() else {
        return Ok(Some(unavailable(None, requested_type, requested_address, vec!["The selected variable has a DWARF type reference that is not present in this image.".into()])));
    };
    let type_offset = type_die.offset;
    let value = dwarf.layout(&type_die, digest, selected.1.as_deref(), requested_address)?;
    let mut limitations = dwarf.limitations;
    let incomplete = limitations.iter().any(|item| item.contains("unsupported") || item.contains("not recovered") || item.contains("could not be resolved"));
    limitations.sort();
    limitations.dedup();
    let status = if incomplete { "partial" } else { "complete" };
    let reason = if incomplete { "Some layout attributes were not represented by supported DWARF forms." } else { "" };
    Ok(Some(Layout {
        raw: object(vec![
            ("source", Str("DWARF debug sections embedded in the image".into())),
            ("debug_info_offset", Str(format!("0x{type_offset:x}"))),
            ("byte_order", Str(if dwarf.little { "little-endian" } else { "big-endian" }.into())),
        ]),
        value,
        limitations: limitations.clone(),
        coverage: if incomplete { object(vec![("status", Str(status.into())), ("limitations", strings(limitations))]) } else { object(vec![("status", Str(status.into())), ("reason", Str(reason.into()))]) },
    }))
}

fn unavailable(id: Option<String>, requested_type: Option<&str>, address: Option<&str>, limitations: Vec<String>) -> Layout {
    let value = object(vec![
        ("status", Str("unavailable".into())),
        ("reason", Str(limitations.first().cloned().unwrap_or_else(|| "No type layout was recovered from the image.".into()))),
        ("id", id.map(Str).unwrap_or(Null)),
        ("name", requested_type.map(|item| Str(item.into())).unwrap_or(Null)),
        ("kind", Str("unavailable".into())), ("source", Str("analysis-database".into())), ("source_archive", Null),
        ("address", address.map(|item| Str(item.into())).unwrap_or(Null)), ("size_bytes", Null), ("alignment_bytes", Null),
        ("packing_enabled", Null), ("referenced_type", Null), ("array_count", Null), ("array_stride_bytes", Null),
        ("fields", Arr(Vec::new())), ("members", Arr(Vec::new())), ("total_fields", number(0)), ("truncated", Bool(false)),
        ("limitations", strings(limitations.clone())),
    ]);
    Layout { value, raw: object(vec![("source", Str("image-debug-sections".into()))]), limitations, coverage: object(vec![("status", Str("unknown".into())), ("reason", Str("No supported type-layout observation was recovered.".into()))]) }
}

impl Dwarf {
    fn parse(&mut self) -> Result<(), String> {
        let mut cursor = 0usize;
        while cursor + 4 <= self.info.len() {
            let unit_start = cursor;
            let initial = u32_at(&self.info, cursor, self.little).ok_or("truncated DWARF unit length")?;
            cursor += 4;
            if initial == 0 { continue; }
            let (length, offset_size) = if initial == u32::MAX {
                let length = u64_at(&self.info, cursor, self.little).ok_or("truncated 64-bit DWARF unit length")?;
                cursor += 8;
                (usize::try_from(length).map_err(|_| "DWARF unit is too large")?, 8usize)
            } else { (initial as usize, 4usize) };
            let unit_end = cursor.checked_add(length).filter(|end| *end <= self.info.len()).ok_or("DWARF unit exceeds .debug_info")?;
            let version = u16_at(&self.info, cursor, self.little).ok_or("truncated DWARF version")?;
            cursor += 2;
            if !(2..=5).contains(&version) { return Err(format!("unsupported DWARF version {version}")); }
            let (abbrev_offset, address_size) = if version >= 5 {
                let unit_type = *self.info.get(cursor).ok_or("truncated DWARF unit type")?;
                let address_size = *self.info.get(cursor + 1).ok_or("truncated DWARF address size")? as usize;
                cursor += 2;
                let abbrev_offset = read_uint_at(&self.info, cursor, offset_size, self.little).ok_or("truncated DWARF abbreviation offset")?;
                cursor += offset_size;
                if unit_type > 6 { return Err(format!("unsupported DWARF unit type {unit_type}")); }
                (abbrev_offset, address_size)
            } else {
                let abbrev_offset = read_uint_at(&self.info, cursor, offset_size, self.little).ok_or("truncated DWARF abbreviation offset")?;
                cursor += offset_size;
                let address_size = *self.info.get(cursor).ok_or("truncated DWARF address size")? as usize;
                cursor += 1;
                (abbrev_offset, address_size)
            };
            if !matches!(address_size, 1 | 2 | 4 | 8) { return Err(format!("invalid DWARF address size {address_size}")); }
            let header_end = cursor;
            let abbreviations = self.read_abbreviations(abbrev_offset as usize)?;
            let mut stack = Vec::<u64>::new();
            let mut unit_die_offsets = Vec::<u64>::new();
            while cursor < unit_end {
                let die_offset = cursor as u64;
                let code = read_uleb(&self.info, &mut cursor).ok_or("invalid DIE abbreviation code")?;
                if code == 0 { stack.pop(); continue; }
                let abbreviation = abbreviations.get(&code).ok_or_else(|| format!("DIE refers to missing abbreviation {code}"))?.clone();
                let mut attrs = BTreeMap::new();
                for spec in &abbreviation.attrs {
                    let value = self.read_form(&mut cursor, unit_end, spec.form, spec.implicit, offset_size, address_size, version, unit_start as u64)?;
                    attrs.insert(spec.name, value);
                }
                let parent = stack.last().copied();
                self.dies.insert(die_offset, Die { offset: die_offset, tag: abbreviation.tag, parent, attrs, string_base: 0, offset_size });
                unit_die_offsets.push(die_offset);
                if abbreviation.children { stack.push(die_offset); }
            }
            if cursor != unit_end { return Err("DWARF DIE records do not end at the unit boundary".into()); }
            let string_base = unit_die_offsets.first().and_then(|offset| self.dies.get(offset)).and_then(|die| unsigned_attr(die, 0x72)).unwrap_or(0);
            for offset in unit_die_offsets {
                if let Some(die) = self.dies.get_mut(&offset) { die.string_base = string_base; }
            }
            self.units.push(Unit { start: unit_start as u64, end: unit_end, abbrev_offset, offset_size, address_size });
            cursor = unit_end.max(header_end);
        }
        Ok(())
    }

    fn read_abbreviations(&self, offset: usize) -> Result<BTreeMap<u64, Abbrev>, String> {
        let mut cursor = offset;
        let mut result = BTreeMap::new();
        loop {
            let code = read_uleb(&self.abbrev, &mut cursor).ok_or("invalid abbreviation code")?;
            if code == 0 { break; }
            let tag = read_uleb(&self.abbrev, &mut cursor).ok_or("invalid abbreviation tag")?;
            let children = match self.abbrev.get(cursor) { Some(0) => false, Some(1) => true, _ => return Err("invalid abbreviation child marker".into()) };
            cursor += 1;
            let mut attrs = Vec::new();
            loop {
                let name = read_uleb(&self.abbrev, &mut cursor).ok_or("invalid abbreviation attribute")?;
                let form = read_uleb(&self.abbrev, &mut cursor).ok_or("invalid abbreviation form")?;
                if name == 0 && form == 0 { break; }
                let implicit = if form == 0x21 { Some(read_sleb(&self.abbrev, &mut cursor).ok_or("invalid implicit-constant form")?) } else { None };
                attrs.push(AbbrevAttr { name, form, implicit });
            }
            result.insert(code, Abbrev { tag, children, attrs });
        }
        Ok(result)
    }

    fn read_form(&self, cursor: &mut usize, end: usize, mut form: u64, implicit: Option<i64>, offset_size: usize, address_size: usize, version: u16, unit_start: u64) -> Result<Value, String> {
        if form == 0x16 { form = read_uleb(&self.info, cursor).ok_or("invalid indirect DWARF form")?; }
        if form == 0x21 { return Ok(Value::Signed(implicit.ok_or("missing implicit DWARF constant")?)); }
        let value = match form {
            0x01 => Value::Unsigned(read_uint(&self.info, cursor, address_size, self.little).ok_or("truncated address form")?),
            0x03 => Value::Bytes(take_block(&self.info, cursor, end, u16_at(&self.info, *cursor, self.little).ok_or("truncated block2")? as usize, 2)?),
            0x04 => Value::Bytes(take_block(&self.info, cursor, end, u32_at(&self.info, *cursor, self.little).ok_or("truncated block4")? as usize, 4)?),
            0x05 => Value::Unsigned(read_uint(&self.info, cursor, 2, self.little).ok_or("truncated data2")?),
            0x06 => Value::Unsigned(read_uint(&self.info, cursor, 4, self.little).ok_or("truncated data4")?),
            0x07 => Value::Unsigned(read_uint(&self.info, cursor, 8, self.little).ok_or("truncated data8")?),
            0x08 => Value::String(read_cstring(&self.info, cursor, end).ok_or("invalid inline string")?),
            0x09 => { let len = read_uleb(&self.info, cursor).ok_or("invalid block length")? as usize; Value::Bytes(take_block(&self.info, cursor, end, len, 0)?) },
            0x0a => { let len = *self.info.get(*cursor).ok_or("truncated block1")? as usize; Value::Bytes(take_block(&self.info, cursor, end, len, 1)?) },
            0x0b => Value::Unsigned(read_uint(&self.info, cursor, 1, self.little).ok_or("truncated data1")?),
            0x0c => Value::Flag(read_uint(&self.info, cursor, 1, self.little).ok_or("truncated flag")? != 0),
            0x0d => Value::Signed(read_sleb(&self.info, cursor).ok_or("invalid signed LEB form")?),
            0x0e => { let offset = read_uint(&self.info, cursor, offset_size, self.little).ok_or("truncated string offset")?; Value::String(read_string_at(&self.strings, offset as usize).unwrap_or_default()) },
            0x0f => Value::Unsigned(read_uleb(&self.info, cursor).ok_or("invalid unsigned LEB form")?),
            0x10 => { let width = if version <= 2 { address_size } else { offset_size }; Value::Reference(read_uint(&self.info, cursor, width, self.little).ok_or("truncated reference address")?) },
            0x11..=0x14 => {
                let width = match form { 0x11 => 1, 0x12 => 2, 0x13 => 4, _ => 8 };
                let relative = read_uint(&self.info, cursor, width, self.little).ok_or("truncated CU-relative reference")?;
                Value::Reference(unit_start.checked_add(relative).ok_or("DWARF reference overflows")?)
            }
            0x15 => { let relative = read_uleb(&self.info, cursor).ok_or("invalid CU-relative reference")?; Value::Reference(unit_start.checked_add(relative).ok_or("DWARF reference overflows")?) }
            0x17 => Value::Unsigned(read_uint(&self.info, cursor, offset_size, self.little).ok_or("truncated section offset")?),
            0x18 => { let len = read_uleb(&self.info, cursor).ok_or("invalid expression length")? as usize; Value::Bytes(take_block(&self.info, cursor, end, len, 0)?) },
            0x19 => Value::Flag(true),
            0x1a => Value::Index(read_uleb(&self.info, cursor).ok_or("invalid string index")?),
            0x1b => Value::Index(read_uleb(&self.info, cursor).ok_or("invalid address index")?),
            0x1c => Value::Reference(read_uint(&self.info, cursor, 4, self.little).ok_or("truncated supplementary reference")?),
            0x1d => { let offset = read_uint(&self.info, cursor, offset_size, self.little).ok_or("truncated supplementary string offset")?; Value::String(read_string_at(&self.strings, offset as usize).unwrap_or_default()) },
            0x1e => Value::Bytes(take_block(&self.info, cursor, end, 16, 0)?),
            0x1f => { let offset = read_uint(&self.info, cursor, offset_size, self.little).ok_or("truncated line string offset")?; Value::String(read_string_at(&self.line_strings, offset as usize).unwrap_or_default()) },
            0x20 => Value::Unsigned(read_uint(&self.info, cursor, 8, self.little).ok_or("truncated type signature")?),
            0x22..=0x23 => Value::Index(read_uleb(&self.info, cursor).ok_or("invalid DWARF list index")?),
            0x24 => Value::Reference(read_uint(&self.info, cursor, 8, self.little).ok_or("truncated supplementary reference")?),
            0x25..=0x28 => { let width = (form - 0x24) as usize; Value::Index(read_uint(&self.info, cursor, width, self.little).ok_or("truncated indexed string")?) },
            0x29..=0x2c => { let width = (form - 0x28) as usize; Value::Index(read_uint(&self.info, cursor, width, self.little).ok_or("truncated indexed address")?) },
            0x1f01 | 0x1f02 => Value::Index(read_uleb(&self.info, cursor).ok_or("invalid GNU indexed form")?),
            0x1f20 => Value::Reference(read_uint(&self.info, cursor, offset_size, self.little).ok_or("truncated GNU supplementary reference")?),
            0x1f21 => { let offset = read_uint(&self.info, cursor, offset_size, self.little).ok_or("truncated GNU supplementary string offset")?; Value::String(read_string_at(&self.strings, offset as usize).unwrap_or_default()) },
            _ => return Err(format!("unsupported DWARF form 0x{form:x}")),
        };
        if *cursor > end { return Err("DWARF form exceeds its compilation unit".into()); }
        Ok(value)
    }

    fn attr<'a>(&'a self, die: &'a Die, code: u64) -> Option<&'a Value> {
        let value = die.attrs.get(&code)?;
        if let Value::Index(index) = value {
            if code == 0x03 && !self.string_offsets.is_empty() {
                let offset = die.string_base.checked_add(index.checked_mul(die.offset_size as u64)?)?;
                let string_offset = read_uint_at(&self.string_offsets, usize::try_from(offset).ok()?, die.offset_size, self.little)?;
                // Indexed strings are kept in the DIE as indices; name lookup resolves them separately.
                let _ = string_offset;
            }
        }
        Some(value)
    }

    fn string(&self, die: &Die, code: u64) -> Option<String> {
        match self.attr(die, code)? {
            Value::String(value) if !value.is_empty() => Some(value.clone()),
            Value::Index(index) if code == 0x03 && !self.string_offsets.is_empty() => {
                let offset = die.string_base.checked_add(index.checked_mul(die.offset_size as u64)?)?;
                let string_offset = read_uint_at(&self.string_offsets, usize::try_from(offset).ok()?, die.offset_size, self.little)?;
                read_string_at(&self.strings, usize::try_from(string_offset).ok()?)
            }
            _ => None,
        }
    }

    fn select(&self, requested_type: Option<&str>, requested_address: Option<&str>) -> Result<Option<(u64, Option<String>)>, String> {
        if let Some(name) = requested_type {
            let normalized = name.strip_prefix("struct ").or_else(|| name.strip_prefix("class ")).or_else(|| name.strip_prefix("union ")).or_else(|| name.strip_prefix("enum ")).unwrap_or(name);
            let matches = self.dies.values().filter(|die| is_type_tag(die.tag)).filter_map(|die| self.string(die, 0x03).map(|found| (die, found))).filter(|(die, found)| {
                let qualified = self.qualified_name(die.offset);
                found == normalized || qualified == normalized || qualified.ends_with(&format!("::{normalized}"))
            }).collect::<Vec<_>>();
            if matches.len() > 1 {
                let names = matches.iter().map(|(die, _)| self.qualified_name(die.offset)).collect::<BTreeSet<_>>();
                if names.len() > 1 { return Err(format!("Type name {name:?} matches multiple DWARF declarations")); }
            }
            return Ok(matches.first().map(|(die, _)| (die.offset, None)));
        }
        let address = parse_address(requested_address.ok_or("type selection has no address")?)?;
        for die in self.dies.values().filter(|die| die.tag == 0x34) {
            if self.location_address(die).is_some_and(|found| found == address) {
                if let Some(reference) = reference_attr(die, 0x49) { return Ok(Some((reference, self.string(die, 0x03)))); }
            }
        }
        Ok(None)
    }

    fn qualified_name(&self, offset: u64) -> String {
        let mut pieces = Vec::new();
        let mut current = self.dies.get(&offset);
        while let Some(die) = current {
            if let Some(name) = self.string(die, 0x03) { pieces.push(name); }
            current = die.parent.and_then(|parent| self.dies.get(&parent));
        }
        pieces.reverse();
        pieces.join("::")
    }

    fn location_address(&self, die: &Die) -> Option<u64> {
        match self.attr(die, 0x02)? {
            Value::Unsigned(value) => Some(*value),
            Value::Bytes(expression) => evaluate_address(expression, self.unit_for(die.offset)?.address_size, self.little),
            _ => None,
        }
    }

    fn effective_type(&self, offset: u64) -> Option<u64> {
        let mut current = offset;
        let mut seen = BTreeSet::new();
        for _ in 0..32 {
            if !seen.insert(current) { return None; }
            let die = self.dies.get(&current)?;
            if matches!(die.tag, 0x16 | 0x26 | 0x35 | 0x37 | 0x47 | 0x42) {
                current = reference_attr(die, 0x49)?;
                continue;
            }
            return Some(current);
        }
        None
    }

    fn type_size(&self, offset: u64, depth: usize) -> Option<u64> {
        if depth > 32 { return None; }
        let die = self.dies.get(&offset)?;
        if let Some(size) = unsigned_attr(die, 0x0b) { return Some(size); }
        match die.tag {
            0x0f | 0x10 | 0x42 => Some(self.unit_for(die.offset).map(|unit| unit.address_size as u64).unwrap_or(8)),
            0x16 | 0x26 | 0x35 | 0x37 | 0x47 => reference_attr(die, 0x49).and_then(|target| self.type_size(target, depth + 1)),
            0x01 => {
                let element = reference_attr(die, 0x49).and_then(|target| self.type_size(target, depth + 1))?;
                let count = self.children(die.offset).into_iter().find(|child| child.tag == 0x21).and_then(|child| self.array_count(child));
                count.and_then(|count| element.checked_mul(count))
            }
            _ => None,
        }
    }

    fn array_count(&self, die: &Die) -> Option<u64> {
        if let Some(count) = unsigned_attr(die, 0x37) { return Some(count); }
        let upper = signed_or_unsigned_attr(die, 0x2f)?;
        let lower = signed_or_unsigned_attr(die, 0x22).unwrap_or(0);
        u64::try_from(upper.checked_sub(lower)?.checked_add(1)?).ok()
    }

    fn layout(&mut self, die: &Die, digest: &str, variable_name: Option<&str>, address: Option<&str>) -> Result<Json, String> {
        let name = self.string(die, 0x03).unwrap_or_else(|| self.qualified_name(die.offset));
        let type_name = if name.is_empty() { variable_name.map(str::to_owned) } else { Some(name.clone()) };
        let kind = match die.tag { 0x02 | 0x13 | 0x38 => "struct", 0x17 => "union", 0x04 => "enum", 0x0f | 0x10 | 0x42 => "pointer", 0x01 => "array", 0x16 => "typedef", 0x24 | 0x26 | 0x35 | 0x37 | 0x47 => "scalar", _ => "unsupported" };
        let selected_type = self.effective_type(die.offset).unwrap_or(die.offset);
        let selected_die = self.dies.get(&selected_type).unwrap_or(die);
        let effective_kind = if kind == "typedef" { match selected_die.tag { 0x02 | 0x13 | 0x38 => "struct", 0x17 => "union", 0x04 => "enum", 0x0f | 0x10 | 0x42 => "pointer", 0x01 => "array", _ => "scalar" } } else { kind };
        let mut fields = Vec::new();
        let mut members = Vec::new();
        if matches!(selected_die.tag, 0x02 | 0x13 | 0x17 | 0x38) {
            for child in self.children(selected_die.offset) {
                if !matches!(child.tag, 0x0d | 0x1c) { continue; }
                let field_type = reference_attr(child, 0x49);
                let offset_bytes = if let Some(bits) = unsigned_attr(child, 0x6b) { bits / 8 }
                    else { self.member_offset(child).or_else(|| (selected_die.tag == 0x17).then_some(0)).unwrap_or(u64::MAX) };
                let bit_size = unsigned_attr(child, 0x0d).or_else(|| unsigned_attr(child, 0x6b).and_then(|_| unsigned_attr(child, 0x0d)));
                let member_size = field_type.and_then(|target| self.type_size(target, 0));
                let byte_offset = if offset_bytes == u64::MAX { 0 } else { offset_bytes };
                let bit_offset = if let Some(data_offset) = unsigned_attr(child, 0x6b) {
                    Some(data_offset % 8)
                } else if let (Some(width), Some(offset)) = (bit_size, unsigned_attr(child, 0x0c)) {
                    let storage_bits = member_size.unwrap_or(width as u64 * 8);
                    if self.little { storage_bits.checked_sub(offset).and_then(|value| value.checked_sub(width as u64)) } else { Some(offset) }
                } else { None };
                let field_name = self.string(child, 0x03);
                let mut row = vec![
                    ("ordinal", number(fields.len())), ("name", field_name.clone().map(Str).unwrap_or(Null)),
                    ("offset_bytes", Num(byte_offset.to_string())), ("size_bytes", member_size.map(|size| Num(size.to_string())).unwrap_or(Null)),
                    ("type_id", Str(field_type.map(|target| self.type_id(target)).unwrap_or_else(|| "dwarf:unresolved-type".into()))),
                    ("bit_size", bit_size.map(|size| Num(size.to_string())).unwrap_or(Null)),
                    ("bit_offset", bit_offset.map(|offset| Num(offset.to_string())).unwrap_or(Null)),
                    ("status", Str(if offset_bytes == u64::MAX { "unsupported" } else { "observed" }.into())),
                    ("flexible_tail", Str("unknown".into())),
                ];
                if let Some(declared) = bit_size {
                    row.push(("bit_field", object(vec![
                        ("base_type_id", Str(field_type.map(|target| self.type_id(target)).unwrap_or_else(|| "dwarf:unresolved-type".into()))),
                        ("declared_bit_size", Num(declared.to_string())), ("component_type_lookup", Str("not-found".into())), ("base_type_lookup", Str("not-found".into())),
                    ])));
                }
                fields.push(object(row));
            }
        } else if selected_die.tag == 0x04 {
            for child in self.children(selected_die.offset).into_iter().filter(|child| child.tag == 0x28) {
                if let Some(member_name) = self.string(child, 0x03) {
                    let value = match self.attr(child, 0x1c) { Some(Value::String(text)) => text.clone(), Some(Value::Signed(number)) => number.to_string(), Some(Value::Unsigned(number)) => number.to_string(), _ => "unknown".into() };
                    members.push(object(vec![("name", Str(member_name)), ("value", Str(value))]));
                }
            }
        }
        let referenced = reference_attr(die, 0x49).or_else(|| reference_attr(selected_die, 0x49));
        let array_count = if selected_die.tag == 0x01 { self.children(selected_die.offset).into_iter().find(|child| child.tag == 0x21).and_then(|child| self.array_count(child)) } else { None };
        let stride = unsigned_attr(selected_die, 0x51).or_else(|| referenced.and_then(|target| self.type_size(target, 0)));
        let size = self.type_size(die.offset, 0);
        let alignment = unsigned_attr(die, 0x88).or_else(|| unsigned_attr(selected_die, 0x88));
        let id = format!("dwarf_{}", super::sha256_hex(format!("{digest}:{}", die.offset).as_bytes()));
        let mut limitations = Vec::new();
        if kind == "unsupported" { limitations.push(format!("The DWARF type at 0x{:x} uses a type class not represented in the native layout schema.", die.offset)); }
        if fields.iter().any(|field| matches!(field.get("status"), Ok(Str(value)) if value == "unsupported")) { limitations.push("One or more member offsets use unsupported DWARF location expressions.".into()); }
        self.limitations.extend(limitations);
        Ok(object(vec![
            ("status", Str("available".into())), ("reason", Null), ("id", Str(id)), ("name", type_name.map(Str).unwrap_or(Null)),
            ("kind", Str(effective_kind.into())), ("source", Str("analysis-database".into())), ("source_archive", Null),
            ("address", address.map(|value| Str(value.into())).unwrap_or(Null)), ("size_bytes", size.map(|value| Num(value.to_string())).unwrap_or(Null)),
            ("alignment_bytes", alignment.map(|value| Num(value.max(1).to_string())).unwrap_or(Null)), ("packing_enabled", Null),
            ("referenced_type", referenced.map(|target| Str(self.type_id(target))).unwrap_or(Null)),
            ("array_count", array_count.map(|value| Num(value.to_string())).unwrap_or(Null)), ("array_stride_bytes", stride.map(|value| Num(value.to_string())).unwrap_or(Null)),
            ("fields", Arr(fields.clone())), ("members", Arr(members)), ("total_fields", number(fields.len())), ("truncated", Bool(false)),
            ("limitations", strings(self.limitations.clone())),
        ]))
    }

    fn children(&self, parent: u64) -> Vec<&Die> {
        self.dies.values().filter(|die| die.parent == Some(parent)).collect()
    }

    fn member_offset(&self, die: &Die) -> Option<u64> {
        match self.attr(die, 0x38)? {
            Value::Unsigned(value) => Some(*value),
            Value::Signed(value) if *value >= 0 => Some(*value as u64),
        Value::Bytes(bytes) => evaluate_location(bytes, self.little),
            _ => None,
        }
    }

    fn unit_for(&self, offset: u64) -> Option<&Unit> { self.units.iter().find(|unit| offset >= unit.start && (offset as usize) < unit.end) }
    fn type_id(&self, offset: u64) -> String { format!("dwarf:{offset:x}") }
}

fn debug_sections(bytes: &[u8], architecture: &str, path: &str) -> Result<BTreeMap<String, Vec<u8>>, String> {
    if bytes.starts_with(b"\x7fELF") { return elf_debug_sections(bytes); }
    if is_macho(bytes) { return macho_debug_sections(bytes, architecture); }
    if bytes.starts_with(b"MZ") { return pe_debug_sections(bytes, path); }
    Ok(BTreeMap::new())
}

fn elf_debug_sections(bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let class = *bytes.get(4).ok_or("truncated ELF identification")?;
    let little = match bytes.get(5) { Some(1) => true, Some(2) => false, _ => return Err("invalid ELF byte order".into()) };
    let (shoff_at, shentsize_at, shnum_at, shstr_at, header_size) = match class { 1 => (32, 46, 48, 50, 52), 2 => (40, 58, 60, 62, 64), _ => return Err("unsupported ELF class".into()) };
    if bytes.len() < header_size { return Err("truncated ELF header".into()); }
    let shoff = read_uint_at(bytes, shoff_at, if class == 2 { 8 } else { 4 }, little).ok_or("truncated ELF section offset")?;
    let entsize = u16_at(bytes, shentsize_at, little).ok_or("truncated ELF section entry size")? as usize;
    let count16 = u16_at(bytes, shnum_at, little).ok_or("truncated ELF section count")? as usize;
    let names16 = u16_at(bytes, shstr_at, little).ok_or("truncated ELF section-name index")? as usize;
    if entsize == 0 || shoff == 0 { return Ok(BTreeMap::new()); }
    let first = elf_section(bytes, shoff as usize, class, entsize, little).ok_or("truncated ELF section zero")?;
    let count = if count16 == 0 { first.size as usize } else { count16 };
    let names_index = if names16 == 0xffff { first.link as usize } else { names16 };
    if count > bytes.len() / entsize + 1 || names_index >= count { return Err("invalid ELF section table counts".into()); }
    let mut sections = Vec::with_capacity(count);
    for index in 0..count {
        let offset = usize::try_from(shoff).ok().and_then(|base| base.checked_add(index.checked_mul(entsize)?)).ok_or("ELF section offset overflow")?;
        sections.push(elf_section(bytes, offset, class, entsize, little).ok_or("truncated ELF section header")?);
    }
    let names = section_bytes(bytes, &sections[names_index]).ok_or("ELF section-name table is out of range")?;
    let mut output = BTreeMap::new();
    for section in sections {
        let name = read_string_at(names, section.name as usize).unwrap_or_default();
        if !(name.starts_with(".debug_") || name.starts_with(".zdebug_")) { continue; }
        if section.kind == 8 { continue; }
        let Some(data) = section_bytes(bytes, &section) else { continue };
        let canonical = name.strip_prefix(".z").unwrap_or(&name).to_owned();
        if section.flags & 0x800 != 0 {
            // Compressed DWARF is reported precisely; no external decompressor is called.
            output.insert(format!("{canonical}__compressed"), data.to_vec());
            continue;
        }
        output.insert(canonical, data.to_vec());
    }
    if !little { output.insert("__big_endian".into(), Vec::new()); }
    if output.keys().any(|key| key.ends_with("__compressed")) { return Err("The image's DWARF sections are compressed and cannot be read by the current in-process decoder.".into()); }
    Ok(output)
}

#[derive(Clone)]
struct ElfSection { name: u32, kind: u32, flags: u64, offset: u64, size: u64, link: u32 }
fn elf_section(bytes: &[u8], at: usize, class: u8, entsize: usize, little: bool) -> Option<ElfSection> {
    let min = if class == 2 { 64 } else { 40 };
    if entsize < min || at.checked_add(min)? > bytes.len() { return None; }
    Some(if class == 2 { ElfSection { name: u32_at(bytes, at, little)?, kind: u32_at(bytes, at+4, little)?, flags: u64_at(bytes, at+8, little)?, offset: u64_at(bytes, at+24, little)?, size: u64_at(bytes, at+32, little)?, link: u32_at(bytes, at+40, little)? } }
    else { ElfSection { name: u32_at(bytes, at, little)?, kind: u32_at(bytes, at+4, little)?, flags: u32_at(bytes, at+8, little)? as u64, offset: u32_at(bytes, at+16, little)? as u64, size: u32_at(bytes, at+20, little)? as u64, link: u32_at(bytes, at+24, little)? } })
}

fn section_bytes<'a>(bytes: &'a [u8], section: &ElfSection) -> Option<&'a [u8]> {
    let start = usize::try_from(section.offset).ok()?;
    let end = start.checked_add(usize::try_from(section.size).ok()?)?;
    bytes.get(start..end)
}

fn pe_debug_sections(bytes: &[u8], image_path: &str) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let pe = u32_at(bytes, 0x3c, true).ok_or("truncated PE header offset")? as usize;
    if bytes.get(pe..pe + 4) != Some(b"PE\0\0") { return Err("invalid PE signature".into()); }
    let count = u16_at(bytes, pe + 6, true).ok_or("truncated PE section count")? as usize;
    let optional_size = u16_at(bytes, pe + 20, true).ok_or("truncated PE optional-header size")? as usize;
    let optional = pe.checked_add(24).ok_or("PE header overflow")?;
    let magic = u16_at(bytes, optional, true).ok_or("truncated PE optional header")?;
    let (directories, count_at) = if magic == 0x20b { (optional + 112, optional + 108) } else if magic == 0x10b { (optional + 96, optional + 92) } else { return Err("unsupported PE optional-header format".into()) };
    let section_table = optional.checked_add(optional_size).ok_or("PE section table overflow")?;
    let mut output = BTreeMap::new();
    let mut mappings = Vec::<(u32,u32,u32,u32)>::new();
    for index in 0..count {
        let at = section_table.checked_add(index.checked_mul(40).ok_or("PE section offset overflow")?).ok_or("PE section offset overflow")?;
        let row = bytes.get(at..at + 40).ok_or("truncated PE section header")?;
        let end = row.iter().position(|byte| *byte == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&row[..end]).into_owned();
        mappings.push((u32_at(row,12,true).unwrap_or(0),u32_at(row,8,true).unwrap_or(0),u32_at(row,16,true).unwrap_or(0),u32_at(row,20,true).unwrap_or(0)));
        if name == ".debug$T" {
            let size = u32_at(row, 16, true).unwrap_or(0) as usize;
            let offset = u32_at(row, 20, true).unwrap_or(0) as usize;
            if let Some(data) = bytes.get(offset..offset.saturating_add(size)) { output.insert(".debug$T".into(), data.to_vec()); }
        }
    }
    let number_directories = u32_at(bytes,count_at,true).unwrap_or(0) as usize;
    if number_directories > 6 && directories.checked_add(7*8).is_some_and(|end| end <= optional+optional_size) {
        let debug_rva = u32_at(bytes,directories+6*8,true).unwrap_or(0);
        let debug_size = u32_at(bytes,directories+6*8+4,true).unwrap_or(0) as usize;
        let map_rva = |rva:u32| -> Option<usize> { mappings.iter().find_map(|(va,virtual_size,raw_size,raw_offset)| { let span=(*virtual_size).max(*raw_size); let delta=rva.checked_sub(*va)?; (delta<span && delta<*raw_size).then_some(raw_offset.checked_add(delta)? as usize) }) };
        if debug_rva != 0 && debug_size >= 28 {
            if let Some(debug_at)=map_rva(debug_rva) {
                let entries=debug_size/28;
                for index in 0..entries {
                    let at=debug_at.checked_add(index.checked_mul(28).ok_or("PE debug directory overflow")?).ok_or("PE debug directory overflow")?;
                    let row=bytes.get(at..at+28).ok_or("truncated PE debug directory")?;
                    if u32_at(row,12,true)!=Some(2) {continue;}
                    let size=u32_at(row,16,true).unwrap_or(0) as usize;
                    let offset=u32_at(row,24,true).unwrap_or(0) as usize;
                    let Some(record)=bytes.get(offset..offset.saturating_add(size)) else {continue;};
                    if record.get(0..4)!=Some(b"RSDS") || record.len()<25 {continue;}
                    let guid=record.get(4..20).unwrap_or_default().to_vec();
                    let age=u32_at(record,20,true).unwrap_or(0);
                    let path_bytes=record.get(24..).unwrap_or_default();
                    let path_end=path_bytes.iter().position(|byte|*byte==0).unwrap_or(path_bytes.len());
                    let pdb_path=String::from_utf8_lossy(&path_bytes[..path_end]).into_owned();
                    let normalized_pdb_path=pdb_path.replace('\\',"/");
                    let file_name=normalized_pdb_path.rsplit('/').next().unwrap_or("").to_owned();
                    if file_name.is_empty() || file_name=="." || file_name==".." {continue;}
                    let Some(parent)=Path::new(image_path).parent() else {continue;};
                    let candidate=parent.join(file_name);
                    let Ok(pdb)=fs::read(candidate) else {continue;};
                    if pdb_identity_matches(&pdb,&guid,age) { output.insert(".pdb".into(),pdb); break; }
                }
            }
        }
    }
    let _ = section_table;
    Ok(output)
}

fn pdb_identity_matches(bytes:&[u8],expected_guid:&[u8],expected_age:u32)->bool {
    let info=match msf_stream_at(bytes,1){Ok(Some(info))=>info,_=>return false};
    info.len()>=28 && u32_at(&info,8,true)==Some(expected_age) && info.get(12..28)==Some(expected_guid)
}

#[derive(Clone)]
struct CvType {
    index:u32,
    kind:&'static str,
    name:Option<String>,
    size:Option<u64>,
    referenced:Option<u32>,
    field_list:Option<u32>,
    bit_size:Option<u64>,
    bit_offset:Option<u64>,
    raw:Vec<u8>,
}
#[derive(Clone)]
struct CvField { name:Option<String>, type_index:u32, offset:Option<u64>, value:Option<String> }
struct CodeView { types:BTreeMap<u32,CvType> }

fn codeview_layout(pdb:&[u8],digest:&str,requested_type:Option<&str>,requested_address:Option<&str>)->Result<Option<Layout>,String>{
    let tpi=match msf_stream_at(pdb,2){Ok(Some(tpi))=>tpi,Ok(None)=>return Ok(None),Err(error)=>return Ok(Some(unavailable(None,requested_type,requested_address,vec![format!("The referenced CodeView database could not be decoded: {error}")])))};
    let db=match CodeView::parse_tpi(&tpi){Ok(db)=>db,Err(error)=>return Ok(Some(unavailable(None,requested_type,requested_address,vec![format!("The CodeView type stream could not be decoded: {error}")])))};
    if let Some(name)=requested_type {
        let wanted=name.strip_prefix("struct ").or_else(||name.strip_prefix("class ")).or_else(||name.strip_prefix("union ")).or_else(||name.strip_prefix("enum ")).unwrap_or(name);
        let matches=db.types.values().filter(|ty|matches!(ty.kind,"struct"|"union"|"enum"|"pointer"|"array"|"typedef"|"scalar"))
            .filter(|ty|ty.name.as_deref().is_some_and(|found|found==wanted||found.ends_with(&format!("::{wanted}")))).collect::<Vec<_>>();
        if matches.len()>1 {
            let names=matches.iter().filter_map(|ty|ty.name.clone()).collect::<BTreeSet<_>>();
            if names.len()>1{return Err(format!("Type name {name:?} matches multiple CodeView declarations"));}
        }
        if let Some(ty)=matches.iter().max_by_key(|ty|(ty.field_list.unwrap_or(0)!=0,ty.size.unwrap_or(0)>0,ty.size.unwrap_or(0),ty.index)){return Ok(Some(db.layout(ty,digest,None)?));}
        return Ok(Some(unavailable(None,Some(name),requested_address,vec![format!("No CodeView type layout matches {name:?}.")])));
    }
    if requested_address.is_some(){
        return Ok(Some(unavailable(None,None,requested_address,vec!["The CodeView type database is present, but no typed global-data symbol was mapped to the selected address.".into()])));
    }
    Ok(None)
}

fn codeview_object_layout(stream:&[u8],digest:&str,requested_type:Option<&str>)->Result<Option<Layout>,String>{
    let data=if stream.len()>=4 && u32_at(stream,0,true)==Some(4){&stream[4..]}else{stream};
    let db=match CodeView::parse_records(data,0x1000){Ok(db)=>db,Err(error)=>return Ok(Some(unavailable(None,requested_type,None,vec![format!("The embedded CodeView type stream could not be decoded: {error}")])))};
    let Some(name)=requested_type else{return Ok(None);};
    let wanted=name.strip_prefix("struct ").or_else(||name.strip_prefix("class ")).or_else(||name.strip_prefix("union ")).or_else(||name.strip_prefix("enum ")).unwrap_or(name);
    let found=db.types.values().filter(|ty|matches!(ty.kind,"struct"|"union"|"enum"|"pointer"|"array"|"typedef"|"scalar"))
        .filter(|ty|ty.name.as_deref().is_some_and(|candidate|candidate==wanted||candidate.ends_with(&format!("::{wanted}"))))
        .max_by_key(|ty|(ty.field_list.unwrap_or(0)!=0,ty.size.unwrap_or(0)>0,ty.size.unwrap_or(0),ty.index));
    match found {Some(ty)=>Ok(Some(db.layout(ty,digest,None)?)),None=>Ok(Some(unavailable(None,Some(name),None,vec![format!("No embedded CodeView type layout matches {name:?}.")])))}
}

fn msf_stream_at(bytes:&[u8],wanted:usize)->Result<Option<Vec<u8>>,String>{
    if !bytes.starts_with(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"){return Err("unsupported PDB container signature".into());}
    let block_size=u32_at(bytes,32,true).ok_or("truncated MSF superblock")? as usize;
    let block_count=u32_at(bytes,40,true).ok_or("truncated MSF block count")? as usize;
    let directory_size=u32_at(bytes,44,true).ok_or("truncated MSF directory size")? as usize;
    let map_block=u32_at(bytes,52,true).ok_or("truncated MSF block-map address")? as usize;
    if block_size<512 || block_size>1024*1024{return Err("invalid MSF block size".into());}
    if block_count.checked_mul(block_size).is_none_or(|size|size>bytes.len()) {return Err("MSF block map exceeds the database".into());}
    let directory_blocks=directory_size.div_ceil(block_size);
    let map_at=map_block.checked_mul(block_size).ok_or("MSF block-map offset overflow")?;
    let mut directory=Vec::with_capacity(directory_blocks*block_size);
    for index in 0..directory_blocks {
        let block=u32_at(bytes,map_at+index*4,true).ok_or("truncated MSF directory block map")? as usize;
        if block>=block_count{return Err("MSF directory references an invalid block".into());}
        directory.extend_from_slice(bytes.get(block*block_size..(block+1)*block_size).ok_or("truncated MSF directory block")?);
    }
    directory.truncate(directory_size);
    let stream_count=u32_at(&directory,0,true).ok_or("truncated MSF stream count")? as usize;
    if stream_count>directory.len()/4{return Err("invalid MSF stream count".into());}
    if wanted>=stream_count{return Ok(None);}
    let sizes_end=4usize.checked_add(stream_count.checked_mul(4).ok_or("MSF stream table overflow")?).ok_or("MSF stream table overflow")?;
    if sizes_end>directory.len(){return Err("truncated MSF stream-size table".into());}
    let size=u32_at(&directory,4+wanted*4,true).ok_or("truncated MSF stream size")?;
    if size==u32::MAX{return Ok(None);}
    let mut block_cursor=sizes_end;
    for index in 0..wanted {
        let prior=u32_at(&directory,4+index*4,true).ok_or("truncated MSF stream size")?;
        if prior!=u32::MAX {block_cursor=block_cursor.checked_add((prior as usize).div_ceil(block_size).checked_mul(4).ok_or("MSF stream block-list overflow")?).ok_or("MSF stream block-list overflow")?;}
    }
    let length=size as usize;let blocks=length.div_ceil(block_size);let mut output=Vec::with_capacity(length);
    for _ in 0..blocks {
        let block=u32_at(&directory,block_cursor,true).ok_or("truncated MSF stream block list")? as usize;block_cursor+=4;
        if block>=block_count{return Err("MSF stream references an invalid block".into());}
        output.extend_from_slice(bytes.get(block*block_size..(block+1)*block_size).ok_or("truncated MSF stream block")?);
    }
    output.truncate(length);Ok(Some(output))
}

impl CodeView {
    fn parse_tpi(stream:&[u8])->Result<Self,String>{
        if stream.len()<20{return Err("TPI header is truncated".into());}
        let header_size=u32_at(stream,4,true).ok_or("truncated TPI header size")? as usize;
        let type_begin=u32_at(stream,8,true).ok_or("truncated TPI type-index start")?;
        let record_bytes=u32_at(stream,16,true).ok_or("truncated TPI record-byte count")? as usize;
        let end=header_size.checked_add(record_bytes).filter(|end|*end<=stream.len()).ok_or("TPI records exceed their stream")?;
        Self::parse_records(&stream[header_size..end],type_begin)
    }
    fn parse_records(records:&[u8],type_begin:u32)->Result<Self,String>{
        let mut cursor=0usize;let mut index=type_begin;let mut types=BTreeMap::new();
        while cursor<records.len(){
            let length=u16_at(records,cursor,true).ok_or("truncated CodeView type record length")? as usize;
            let end=cursor.checked_add(2+length).filter(|end|*end<=records.len()).ok_or("CodeView type record exceeds stream")?;
            if length<2{return Err("invalid CodeView type record size".into());}
            let kind=u16_at(records,cursor+2,true).ok_or("truncated CodeView type record kind")?;
            let payload=&records[cursor+4..end];
            let ty=parse_cv_type(index,kind,payload)?;
            types.insert(index,ty);index=index.checked_add(1).ok_or("CodeView type index overflow")?;cursor=end;
        }
        Ok(Self{types})
    }
    fn resolve_type(&self,index:u32)->u32{
        let Some(ty)=self.types.get(&index) else{return index;};
        if ty.kind!="forward"{return index;}
        let Some(name)=ty.name.as_ref() else{return index;};
        self.types.values().filter(|candidate|candidate.kind!="forward"&&candidate.kind!="field-list"&&candidate.name.as_ref()==Some(name))
            .max_by_key(|candidate|(candidate.field_list.unwrap_or(0)!=0,candidate.size.unwrap_or(0)>0,candidate.size.unwrap_or(0),candidate.index))
            .map(|candidate|candidate.index).unwrap_or(index)
    }
    fn size(&self,index:u32,depth:usize)->Option<u64>{
        if depth>32{return None;}if index<0x1000{return cv_primitive_size(index);}
        let index=self.resolve_type(index);let ty=self.types.get(&index)?;
        ty.size.filter(|size|*size>0).or_else(||ty.referenced.and_then(|target|self.size(target,depth+1)))
    }
    fn field_list(&self,index:u32,depth:usize,seen:&mut BTreeSet<u32>)->Vec<CvField>{
        if depth>32||!seen.insert(index){return Vec::new();}
        let Some(ty)=self.types.get(&index) else{return Vec::new();};
        if ty.kind!="field-list"{return Vec::new();}
        let mut output=Vec::new();let mut cursor=0usize;
        while cursor<ty.raw.len(){
            if ty.raw[cursor]>=0xf0 {let padding=(ty.raw[cursor]&0x0f) as usize;cursor=cursor.saturating_add(padding.max(1)).min(ty.raw.len());continue;}
            if cursor+2>ty.raw.len(){break;}
            let Some(leaf)=u16_at(&ty.raw,cursor,true) else{break;};cursor+=2;
            match leaf {
                0x150d|0x1400=>{
                    let Some(_attrs)=u16_at(&ty.raw,cursor,true) else{break;};cursor+=2;
                    let Some(type_index)=u32_at(&ty.raw,cursor,true) else{break;};cursor+=4;
                    let offset=cv_numeric(&ty.raw,&mut cursor).map(|item|item.0);
                    let Some(name)=cv_cstring(&ty.raw,&mut cursor) else{break;};
                    output.push(CvField{name:Some(name),type_index,offset,value:None});
                }
                0x150e=>{
                    if cursor+6>ty.raw.len(){break;}cursor+=2;let type_index=u32_at(&ty.raw,cursor,true).unwrap_or(0);cursor+=4;
                    let Some(name)=cv_cstring(&ty.raw,&mut cursor) else{break;};output.push(CvField{name:Some(name),type_index,offset:None,value:None});
                }
                0x1502=>{
                    if cursor+2>ty.raw.len(){break;}cursor+=2;
                    let Some((_,value))=cv_numeric(&ty.raw,&mut cursor) else{break;};
                    let Some(name)=cv_cstring(&ty.raw,&mut cursor) else{break;};output.push(CvField{name:Some(name),type_index:0,offset:None,value:Some(value)});
                }
                0x1404=>{
                    let Some(next)=u32_at(&ty.raw,cursor,true) else{break;};cursor+=4;
                    output.extend(self.field_list(next,depth+1,seen));
                }
                0x1401=>{ if cursor+6>ty.raw.len(){break;}cursor+=6;let _=cv_numeric(&ty.raw,&mut cursor);let _=cv_cstring(&ty.raw,&mut cursor); }
                0x1510=>{ if cursor+6>ty.raw.len(){break;}cursor+=2;let type_index=u32_at(&ty.raw,cursor,true).unwrap_or(0);cursor+=4;let name=cv_cstring(&ty.raw,&mut cursor);output.push(CvField{name,type_index,offset:None,value:None}); }
                _=>break,
            }
        }
        output
    }
    fn layout(&self,ty:&CvType,digest:&str,address:Option<&str>)->Result<Layout,String>{
        let mut fields=Vec::new();let mut members=Vec::new();let mut limitations=Vec::new();
        if ty.kind=="struct"||ty.kind=="union"{
            if let Some(field_list)=ty.field_list{
                let mut seen=BTreeSet::new();
                for field in self.field_list(field_list,0,&mut seen){
                    if let Some(value)=field.value{members.push(object(vec![("name",Str(field.name.unwrap_or_default())),("value",Str(value))]));continue;}
                    let resolved_field=self.resolve_type(field.type_index);
                    let referenced=self.types.get(&resolved_field);
                    let bit_size=referenced.and_then(|item|item.bit_size);
                    let bit_offset=referenced.and_then(|item|item.bit_offset);
                    let base=self.resolve_type(referenced.filter(|item|item.kind=="bitfield").and_then(|item|item.referenced).unwrap_or(resolved_field));
                    let field_size=self.size(base,0);
                    let offset=field.offset.unwrap_or(if ty.kind=="union"{0}else{u64::MAX});
                    let mut row=vec![
                        ("ordinal",number(fields.len())),("name",field.name.clone().map(Str).unwrap_or(Null)),
                        ("offset_bytes",Num(if offset==u64::MAX{0}else{offset}.to_string())),("size_bytes",field_size.map(|size|Num(size.to_string())).unwrap_or(Null)),
                        ("type_id",Str(format!("cv:{base:x}"))),("bit_size",bit_size.map(|value|Num(value.to_string())).unwrap_or(Null)),
                        ("bit_offset",bit_offset.map(|value|Num(value.to_string())).unwrap_or(Null)),
                        ("status",Str(if offset==u64::MAX{"unsupported"}else{"observed"}.into())),("flexible_tail",Str("unknown".into())),
                    ];
                    if let Some(declared)=bit_size{row.push(("bit_field",object(vec![("base_type_id",Str(format!("cv:{base:x}"))),("declared_bit_size",Num(declared.to_string())),("component_type_lookup",Str("not-found".into())),("base_type_lookup",Str("not-found".into()))])));}
                    fields.push(object(row));
                }
            }
        }else if ty.kind=="enum"{
            if let Some(field_list)=ty.field_list{let mut seen=BTreeSet::new();for member in self.field_list(field_list,0,&mut seen){if let (Some(name),Some(value))=(member.name,member.value){members.push(object(vec![("name",Str(name)),("value",Str(value))]));}}}
        }
        if ty.kind=="field-list"{limitations.push("The selected CodeView type index is an internal field-list record.".into());}
        if matches!(ty.kind,"struct"|"union") && ty.size.unwrap_or(0)>0 && fields.is_empty(){limitations.push("The aggregate size was recovered, but no member records were returned from its CodeView field list.".into());}
        if fields.iter().any(|field|matches!(field.get("status"),Ok(Str(value)) if value=="unsupported")){limitations.push("One or more CodeView field offsets could not be represented.".into());}
        let array_count=if ty.kind=="array"{ty.referenced.and_then(|target|self.size(target,0)).and_then(|stride|ty.size.and_then(|size|(stride>0).then_some(size/stride)))}else{None};
        let stride=if ty.kind=="array"{ty.referenced.and_then(|target|self.size(target,0))}else{None};
        let kind=match ty.kind{"field-list"=>"unsupported",value=>value};
        let id=format!("cv_{}",super::sha256_hex(format!("{digest}:{}",ty.index).as_bytes()));
        let effective_size=ty.size.or_else(||ty.referenced.and_then(|target|self.size(target,0)));
        let value=object(vec![
            ("status",Str("available".into())),("reason",Null),("id",Str(id)),("name",ty.name.clone().map(Str).unwrap_or(Null)),
            ("kind",Str(kind.into())),("source",Str("analysis-database".into())),("source_archive",Null),("address",address.map(|item|Str(item.into())).unwrap_or(Null)),
            ("size_bytes",effective_size.map(|size|Num(size.to_string())).unwrap_or(Null)),("alignment_bytes",Null),("packing_enabled",Null),
            ("referenced_type",ty.referenced.map(|reference|Str(format!("cv:{reference:x}"))).unwrap_or(Null)),
            ("array_count",array_count.map(|count|Num(count.to_string())).unwrap_or(Null)),("array_stride_bytes",stride.map(|stride|Num(stride.to_string())).unwrap_or(Null)),
            ("fields",Arr(fields.clone())),("members",Arr(members)),("total_fields",number(fields.len())),("truncated",Bool(false)),("limitations",strings(limitations.clone())),
        ]);
        let field_record=ty.field_list.and_then(|index|self.types.get(&index));
        Ok(Layout{value,raw:object(vec![("source",Str("CodeView type records from the image's matching PDB".into())),("type_index",Str(format!("0x{:x}",ty.index))),("field_list_index",ty.field_list.map(|index|Str(format!("0x{index:x}"))).unwrap_or(Null)),("field_list_kind",field_record.map(|item|Str(item.kind.into())).unwrap_or(Null)),("field_list_record_bytes",field_record.map(|item|Num(item.raw.len().to_string())).unwrap_or(Null))]),limitations:limitations.clone(),coverage:if limitations.is_empty(){object(vec![("status",Str("complete".into()))])}else{object(vec![("status",Str("partial".into())),("limitations",strings(limitations))])}})
    }
}

fn parse_cv_type(index:u32,leaf:u16,payload:&[u8])->Result<CvType,String>{
    let make=|kind,name,size,referenced,field_list,bit_size,bit_offset,raw|CvType{index,kind,name,size,referenced,field_list,bit_size,bit_offset,raw};
    let mut cursor:usize;
    let ty=match leaf{
        0x1001=>{let target=u32_at(payload,0,true).ok_or("truncated LF_MODIFIER")?;make("typedef",None,None,Some(target),None,None,None,Vec::new())},
        0x1002=>{let target=u32_at(payload,0,true).ok_or("truncated LF_POINTER")?;let attr=u32_at(payload,4,true).ok_or("truncated LF_POINTER attributes")?;let size=((attr>>13)&0x3f) as u64;make("pointer",None,(size>0).then_some(size),Some(target),None,None,None,Vec::new())},
        0x1203=>make("field-list",None,None,None,None,None,None,payload.to_vec()),
        0x1205=>{let target=u32_at(payload,0,true).ok_or("truncated LF_BITFIELD")?;let bits=*payload.get(4).ok_or("truncated LF_BITFIELD size")? as u64;let offset=*payload.get(5).ok_or("truncated LF_BITFIELD offset")? as u64;make("bitfield",None,None,Some(target),None,Some(bits),Some(offset),Vec::new())},
        0x1503=>{let target=u32_at(payload,0,true).ok_or("truncated LF_ARRAY")?;cursor=8;let size=cv_numeric(payload,&mut cursor).map(|item|item.0);let name=cv_cstring(payload,&mut cursor);make("array",name,size,Some(target),None,None,None,Vec::new())},
        0x1504|0x1505=>{
            let property=u16_at(payload,2,true).ok_or("truncated LF_CLASS properties")?;
            let field_list=u32_at(payload,4,true).ok_or("truncated LF_CLASS field-list index")?;
            cursor=16;let (size,_)=cv_numeric(payload,&mut cursor).ok_or("truncated LF_CLASS size")?;let name=cv_cstring(payload,&mut cursor);
            make(if property&0x80!=0{"forward"}else{"struct"},name,Some(size),None,Some(field_list),None,None,Vec::new())
        }
        0x1506=>{
            let property=u16_at(payload,2,true).ok_or("truncated LF_UNION properties")?;let field_list=u32_at(payload,4,true).ok_or("truncated LF_UNION field-list index")?;cursor=8;let (size,_)=cv_numeric(payload,&mut cursor).ok_or("truncated LF_UNION size")?;let name=cv_cstring(payload,&mut cursor);
            make(if property&0x80!=0{"forward"}else{"union"},name,Some(size),None,Some(field_list),None,None,Vec::new())
        }
        0x1507=>{
            let property=u16_at(payload,2,true).ok_or("truncated LF_ENUM properties")?;let underlying=u32_at(payload,4,true).ok_or("truncated LF_ENUM underlying type")?;let field_list=u32_at(payload,8,true).ok_or("truncated LF_ENUM field-list index")?;cursor=12;let name=cv_cstring(payload,&mut cursor);
            make(if property&0x80!=0{"forward"}else{"enum"},name,None,Some(underlying),Some(field_list),None,None,Vec::new())
        }
        0x150a=>{let target=u32_at(payload,0,true).ok_or("truncated LF_ALIAS")?;cursor=4;let name=cv_cstring(payload,&mut cursor);make("typedef",name,None,Some(target),None,None,None,Vec::new())},
        0x150b=>{let target=u32_at(payload,0,true).ok_or("truncated LF_FUNC_ID")?;cursor=8;let name=cv_cstring(payload,&mut cursor);make("typedef",name,None,Some(target),None,None,None,Vec::new())},
        _=>make("unsupported",None,None,None,None,None,None,Vec::new()),
    };
    Ok(ty)
}

fn cv_primitive_size(index:u32)->Option<u64>{
    if index&0x0f00!=0{return None;}
    let code=(index&0xff) as u8;
    Some(match code{
        0x10|0x20|0x30|0x68|0x69=>1,
        0x11|0x21|0x31|0x72|0x73=>2,
        0x12|0x14|0x22|0x32|0x40|0x74|0x75=>4,
        0x13|0x23|0x33|0x41|0x42|0x76|0x77=>8,
        0x15|0x24|0x43|0x78|0x79=>16,
        0x16=>10,
        0x17=>16,
        0x18|0x19=>4,
        0x1a|0x1b=>8,
        0x1c|0x1d=>16,
        0x70=>1,
        0x71=>2,
        0x80=>4,
        0x81=>8,
        _=>return None
    })
}
fn cv_numeric(bytes:&[u8],cursor:&mut usize)->Option<(u64,String)>{
    let leaf=u16_at(bytes,*cursor,true)?;*cursor+=2;
    let (value,text,width,signed)=match leaf{
        value if value<0x8000=>(value as u64,value.to_string(),0,false),
        0x8000=>{let v=*bytes.get(*cursor)? as i8;*cursor+=1;(v as i64 as u64,v.to_string(),1,true)},
        0x8001=>{let v=u16_at(bytes,*cursor,true)? as i16;*cursor+=2;(v as i64 as u64,v.to_string(),2,true)},
        0x8002=>{let v=u16_at(bytes,*cursor,true)?;*cursor+=2;(v as u64,v.to_string(),2,false)},
        0x8003=>{let v=u32_at(bytes,*cursor,true)? as i32;*cursor+=4;(v as i64 as u64,v.to_string(),4,true)},
        0x8004=>{let v=u32_at(bytes,*cursor,true)?;*cursor+=4;(v as u64,v.to_string(),4,false)},
        0x8009=>{let v=u64_at(bytes,*cursor,true)? as i64;*cursor+=8;(v as u64,v.to_string(),8,true)},
        0x800a=>{let v=u64_at(bytes,*cursor,true)?;*cursor+=8;(v,v.to_string(),8,false)},
        _=>return None,
    };
    let _=(width,signed);Some((value,text))
}
fn cv_cstring(bytes:&[u8],cursor:&mut usize)->Option<String>{let rest=bytes.get(*cursor..)?;let end=rest.iter().position(|byte|*byte==0)?;let value=String::from_utf8_lossy(&rest[..end]).into_owned();*cursor=cursor.checked_add(end+1)?;Some(value)}

fn is_macho(bytes: &[u8]) -> bool { macho_header(bytes).is_some() || fat_macho(bytes).is_some() }
fn macho_header(bytes: &[u8]) -> Option<(bool, bool, usize, u32)> {
    let magic = bytes.get(0..4)?;
    let (little, wide) = match magic { [0xce,0xfa,0xed,0xfe] => (true,false), [0xcf,0xfa,0xed,0xfe] => (true,true), [0xfe,0xed,0xfa,0xce] => (false,false), [0xfe,0xed,0xfa,0xcf] => (false,true), _ => return None };
    Some((little, wide, if wide { 32 } else { 28 }, u32_at(bytes, 4, little)?))
}
fn fat_macho(bytes: &[u8]) -> Option<(bool, usize)> {
    match bytes.get(0..4)? { [0xca,0xfe,0xba,0xbe] => Some((false,20)), [0xca,0xfe,0xba,0xbf] => Some((false,32)), [0xbe,0xba,0xfe,0xca] => Some((true,20)), [0xbf,0xba,0xfe,0xca] => Some((true,32)), _ => None }
}

fn macho_debug_sections(bytes: &[u8], architecture: &str) -> Result<BTreeMap<String, Vec<u8>>, String> {
    if let Some((little, stride)) = fat_macho(bytes) {
        let count = u32_at(bytes, 4, little).ok_or("truncated Mach-O fat header")? as usize;
        let wanted = cpu_for_arch(architecture);
        let mut candidate = None;
        for index in 0..count {
            let at = 8usize.checked_add(index.checked_mul(stride).ok_or("Mach-O fat entry overflow")?).ok_or("Mach-O fat entry overflow")?;
            let cpu = u32_at(bytes, at, little).ok_or("truncated Mach-O fat entry")?;
            let offset = if stride == 20 { u32_at(bytes, at+8, little).ok_or("truncated Mach-O fat slice offset")? as usize } else { u64_at(bytes, at+8, little).ok_or("truncated Mach-O fat slice offset")? as usize };
            let size = if stride == 20 { u32_at(bytes, at+12, little).ok_or("truncated Mach-O fat slice size")? as usize } else { u64_at(bytes, at+16, little).ok_or("truncated Mach-O fat slice size")? as usize };
            let slice = bytes.get(offset..offset.checked_add(size).ok_or("Mach-O slice overflow")?).ok_or("Mach-O slice is out of range")?;
            if cpu == wanted { candidate = Some(slice); break; }
            candidate.get_or_insert(slice);
        }
        return macho_debug_sections(candidate.ok_or("Mach-O universal file has no slices")?, architecture);
    }
    let (little, wide, header_size, _) = macho_header(bytes).ok_or("invalid Mach-O header")?;
    let ncmds = u32_at(bytes, 16, little).ok_or("truncated Mach-O load-command count")? as usize;
    let mut cursor = header_size;
    let mut output = BTreeMap::new();
    for _ in 0..ncmds {
        let command = u32_at(bytes, cursor, little).ok_or("truncated Mach-O load command")?;
        let size = u32_at(bytes, cursor+4, little).ok_or("truncated Mach-O command size")? as usize;
        if size < 8 || cursor.checked_add(size).is_none_or(|end| end > bytes.len()) { return Err("invalid Mach-O load-command size".into()); }
        let is_segment = if wide { command == 0x19 } else { command == 0x1 };
        if is_segment {
            let segment_name = bytes.get(cursor+8..cursor+24).map(|raw| c_string_fixed(raw)).unwrap_or_default();
            let nsects = u32_at(bytes, cursor + if wide { 64 } else { 48 }, little).unwrap_or(0) as usize;
            let section_size = if wide { 80 } else { 68 };
            let mut section_at = cursor + if wide { 72 } else { 56 };
            for _ in 0..nsects {
                let row = bytes.get(section_at..section_at+section_size).ok_or("truncated Mach-O section record")?;
                let section_name = c_string_fixed(&row[..16]);
                let seg_name = c_string_fixed(&row[16..32]);
                let section_offset = if wide { u32_at(row, 48, little).ok_or("truncated Mach-O section offset")? as usize } else { u32_at(row, 40, little).ok_or("truncated Mach-O section offset")? as usize };
                let section_len = if wide { u64_at(row, 40, little).ok_or("truncated Mach-O section size")? as usize } else { u32_at(row, 36, little).ok_or("truncated Mach-O section size")? as usize };
                if seg_name == "__DWARF" || segment_name == "__DWARF" {
                    if section_name.starts_with("__debug_") {
                        if let Some(data) = bytes.get(section_offset..section_offset.saturating_add(section_len)) { output.insert(section_name, data.to_vec()); }
                    }
                }
                section_at += section_size;
            }
        }
        cursor += size;
    }
    if !little { output.insert("__big_endian".into(), Vec::new()); }
    Ok(output)
}

fn cpu_for_arch(architecture: &str) -> u32 {
    let arch = architecture.to_ascii_lowercase();
    if arch.contains("arm64") || arch.contains("aarch64") { 0x0100000c }
    else if arch.contains("x86_64") || arch.contains("amd64") { 0x01000007 }
    else if arch.contains("arm") { 12 }
    else { 7 }
}

fn is_type_tag(tag: u64) -> bool { matches!(tag, 0x01 | 0x02 | 0x04 | 0x0f | 0x10 | 0x13 | 0x15 | 0x16 | 0x17 | 0x24 | 0x26 | 0x35 | 0x37 | 0x38 | 0x42 | 0x47) }
fn unsigned_attr(die: &Die, code: u64) -> Option<u64> { match die.attrs.get(&code)? { Value::Unsigned(value) | Value::Index(value) => Some(*value), Value::Signed(value) if *value >= 0 => Some(*value as u64), _ => None } }
fn signed_or_unsigned_attr(die: &Die, code: u64) -> Option<i64> { match die.attrs.get(&code)? { Value::Unsigned(value) => i64::try_from(*value).ok(), Value::Signed(value) => Some(*value), _ => None } }
fn reference_attr(die: &Die, code: u64) -> Option<u64> { match die.attrs.get(&code)? { Value::Reference(value) => Some(*value), _ => None } }
fn parse_address(value: &str) -> Result<u64, String> { let (_, raw) = value.rsplit_once(':').unwrap_or(("", value)); let hex = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")).ok_or_else(|| format!("Invalid native address {value:?}"))?; u64::from_str_radix(hex,16).map_err(|_| format!("Invalid native address {value:?}")) }
fn evaluate_address(bytes: &[u8], address_size: usize, little: bool) -> Option<u64> {
    if bytes.first() == Some(&0x03) { read_uint_at(bytes, 1, address_size, little) }
    else { evaluate_location(bytes, little) }
}
fn evaluate_location(bytes: &[u8], little: bool) -> Option<u64> {
    let mut cursor=0usize; let mut stack=Vec::<u64>::new();
    while cursor<bytes.len() { let op=bytes[cursor]; cursor+=1; match op {
        0x30..=0x4f => stack.push((op-0x30) as u64),
        0x10 => stack.push(read_uleb(bytes,&mut cursor)?),
        0x11 => stack.push(read_sleb(bytes,&mut cursor)? as u64),
        0x08 => { stack.push(*bytes.get(cursor)? as u64); cursor+=1; },
        0x09 => { let value=*bytes.get(cursor)? as i8; cursor+=1; stack.push(value as i64 as u64); },
        0x0a | 0x0b => { let value=read_uint(bytes,&mut cursor,2,little)?; stack.push(if op==0x0b {value as i16 as i64 as u64} else {value}); },
        0x0c | 0x0d => { let value=read_uint(bytes,&mut cursor,4,little)?; stack.push(if op==0x0d {value as i32 as i64 as u64} else {value}); },
        0x0e | 0x0f => { let value=read_uint(bytes,&mut cursor,8,little)?; stack.push(if op==0x0f {value as i64 as u64} else {value}); },
        0x23 => { let add=read_uleb(bytes,&mut cursor)?; let last=stack.last_mut()?; *last=last.checked_add(add)?; },
        0x22 => { let right=stack.pop()?; let left=stack.pop()?; stack.push(left.checked_add(right)?); },
        0x9f => {},
        _ => return None,
    }}
    if stack.len()==1 { stack.pop() } else { None }
}

fn take_block(bytes: &[u8], cursor: &mut usize, end: usize, len: usize, prefix: usize) -> Result<Vec<u8>, String> {
    if prefix > 0 { *cursor = cursor.checked_add(prefix).ok_or("DWARF cursor overflow")?; }
    let stop = cursor.checked_add(len).ok_or("DWARF block length overflow")?;
    if stop > end { return Err("truncated DWARF block".into()); }
    let result=bytes.get(*cursor..stop).ok_or("truncated DWARF block")?.to_vec(); *cursor=stop; Ok(result)
}
fn read_cstring(bytes: &[u8], cursor: &mut usize, end: usize) -> Option<String> { let rest=bytes.get(*cursor..end)?; let len=rest.iter().position(|byte|*byte==0)?; let text=String::from_utf8_lossy(&rest[..len]).into_owned(); *cursor=cursor.checked_add(len+1)?; Some(text) }
fn read_string_at(bytes: &[u8], offset: usize) -> Option<String> { let rest=bytes.get(offset..)?; let len=rest.iter().position(|byte|*byte==0)?; Some(String::from_utf8_lossy(&rest[..len]).into_owned()) }
fn read_uleb(bytes: &[u8], cursor: &mut usize) -> Option<u64> { let mut value=0u64; let mut shift=0; loop { let byte=*bytes.get(*cursor)?; *cursor+=1; value|=u64::from(byte&0x7f).checked_shl(shift)?; if byte&0x80==0 { return Some(value); } shift+=7; if shift>=64 { return None; } } }
fn read_sleb(bytes: &[u8], cursor: &mut usize) -> Option<i64> { let mut value=0i64; let mut shift=0; let mut byte; loop { byte=*bytes.get(*cursor)?; *cursor+=1; value|=i64::from(byte&0x7f).checked_shl(shift)?; shift+=7; if byte&0x80==0 { break; } if shift>=64 { return None; } } if shift<64 && byte&0x40!=0 { value|=(!0i64)<<shift; } Some(value) }
fn read_uint(bytes: &[u8], cursor: &mut usize, width: usize, little: bool) -> Option<u64> { let start=*cursor; let value=read_uint_at(bytes,start,width,little)?; *cursor=cursor.checked_add(width)?; Some(value) }
fn read_uint_at(bytes: &[u8], at: usize, width: usize, little: bool) -> Option<u64> { let raw=bytes.get(at..at.checked_add(width)?)?; let mut buf=[0u8;8]; if little {buf[..width].copy_from_slice(raw);Some(u64::from_le_bytes(buf))} else {buf[8-width..].copy_from_slice(raw);Some(u64::from_be_bytes(buf))} }
fn u16_at(bytes: &[u8], at: usize, little: bool) -> Option<u16> { read_uint_at(bytes,at,2,little).map(|value|value as u16) }
fn u32_at(bytes: &[u8], at: usize, little: bool) -> Option<u32> { read_uint_at(bytes,at,4,little).map(|value|value as u32) }
fn u64_at(bytes: &[u8], at: usize, little: bool) -> Option<u64> { read_uint_at(bytes,at,8,little) }
fn c_string_fixed(bytes: &[u8]) -> String { let end=bytes.iter().position(|byte|*byte==0).unwrap_or(bytes.len()); String::from_utf8_lossy(&bytes[..end]).into_owned() }
fn object(fields: Vec<(&str, Json)>) -> Json { Obj(fields.into_iter().map(|(key,value)|(key.to_owned(),value)).collect()) }
fn number(value: usize) -> Json { Num(value.to_string()) }
fn strings(values: Vec<String>) -> Json { Arr(values.into_iter().map(Str).collect()) }
