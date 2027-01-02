//! Bounded NTFS $MFT FILE-record and resident-attribute inventory.

use crate::Json;
use crate::Json::Obj;
use std::collections::{BTreeMap, HashMap, HashSet};

fn le16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

fn le64(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

fn number(value: impl ToString) -> Json { Json::Num(value.to_string()) }
fn string(value: impl Into<String>) -> Json { Json::Str(value.into()) }
fn obj(fields: Vec<(&str, Json)>) -> Json {
    Json::Obj(fields.into_iter().map(|(key, value)| (key.to_owned(), value)).collect())
}

fn record_fixups(record: &mut [u8]) -> (usize, usize, Option<usize>, bool) {
    let Some(array_at) = le16(record, 4).map(usize::from) else { return (0, 0, None, true); };
    let Some(array_count) = le16(record, 6).map(usize::from) else { return (0, 0, None, true); };
    let sectors = record.len() / 512;
    if array_count < 2 || array_count > sectors + 1 || array_at % 2 != 0
        || array_at < 48 || array_at.checked_add(array_count * 2).is_none_or(|end| end > record.len()) {
        return (0, sectors, None, true);
    }
    let Some(sequence) = le16(record, array_at) else { return (0, sectors, None, true); };
    let mut verified = 0usize;
    for sector in 1..array_count {
        let trailer = sector * 512 - 2;
        let Some(observed) = le16(record, trailer) else { return (verified, sectors, None, true); };
        if observed != sequence { return (verified, sectors, Some(sector - 1), false); }
        let Some(replacement) = le16(record, array_at + sector * 2) else { return (verified, sectors, None, true); };
        record[trailer..trailer + 2].copy_from_slice(&replacement.to_le_bytes());
        verified += 1;
    }
    (verified, sectors, None, false)
}

fn read_file_names(record: &[u8], bytes_in_use: usize, first_attribute: usize) -> (Vec<Json>, bool, bool) {
    let mut result = Vec::new();
    let mut cursor = first_attribute;
    let mut complete = false;
    let mut attribute_list = false;
    while cursor.checked_add(16).is_some_and(|end| end <= bytes_in_use && end <= record.len()) {
        let Some(kind) = le32(record, cursor) else { break };
        if kind == u32::MAX { complete = true; break; }
        if kind == 0x20 { attribute_list = true; }
        let Some(length) = le32(record, cursor + 4).map(|value| value as usize) else { break };
        if length < 16 || cursor.checked_add(length).is_none_or(|end| end > bytes_in_use || end > record.len()) { break; }
        let nonresident = record[cursor + 8] != 0;
        if kind == 0x30 && !nonresident {
            let Some(value_length) = le32(record, cursor + 16).map(|value| value as usize) else { cursor += length; continue };
            let Some(value_offset) = le16(record, cursor + 20).map(usize::from) else { cursor += length; continue };
            let start = cursor.saturating_add(value_offset);
            let end = start.saturating_add(value_length);
            let Some(value) = record.get(start..end) else { cursor += length; continue };
            if value.len() < 66 { cursor += length; continue; }
            let name_units = value[64] as usize;
            let name_end = 66usize.saturating_add(name_units.saturating_mul(2));
            if name_end > value.len() { cursor += length; continue; }
            let name = String::from_utf16_lossy(&value[66..name_end].chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect::<Vec<_>>());
            let parent = le64(value, 0).unwrap_or(0);
            result.push(obj(vec![
                ("fileOffset", number(start)),
                ("parent", obj(vec![
                    ("recordNumber", number(parent & 0x0000_ffff_ffff_ffff)),
                    ("sequenceNumber", number(parent >> 48)),
                ])),
                ("namespace", number(value[65])),
                ("name", string(name)),
                ("createdFileTime", string(le64(value, 8).unwrap_or(0).to_string())),
                ("modifiedFileTime", string(le64(value, 16).unwrap_or(0).to_string())),
                ("mftChangedFileTime", string(le64(value, 24).unwrap_or(0).to_string())),
                ("accessedFileTime", string(le64(value, 32).unwrap_or(0).to_string())),
                ("allocatedBytes", string(le64(value, 40).unwrap_or(0).to_string())),
                ("dataBytes", string(le64(value, 48).unwrap_or(0).to_string())),
                ("fileAttributes", number(le32(value, 56).unwrap_or(0))),
                ("reparseOrEa", number(le32(value, 60).unwrap_or(0))),
            ]));
        }
        cursor += length;
        if result.len() >= 512 { break; }
    }
    (result, complete && !attribute_list, attribute_list)
}

#[derive(Clone)]
struct DataRun { vcn: u64, clusters: u64, lcn_delta: Option<i64> }

#[derive(Clone)]
struct NonresidentAttribute { low_vcn: u64, high_vcn: u64, real_size: u64, initialized_size: u64, runs: Vec<DataRun> }

#[derive(Clone)]
struct Attribute { kind: u32, name: String, id: u16, flags: u16, resident: Option<Vec<u8>>, nonresident: Option<NonresidentAttribute> }

#[derive(Clone)]
struct FileName { parent_record: usize, parent_sequence: u16, namespace: u8, name: String }

#[derive(Clone)]
struct AttributeListEntry { kind: u32, name: String, low_vcn: u64, record: usize, sequence: u16, id: u16 }

#[derive(Clone)]
struct RecordInfo { slot: usize, sequence: u16, in_use: bool, directory: bool, base_reference: u64, attributes: Vec<Attribute>, names: Vec<FileName> }

fn utf16_name(bytes: &[u8]) -> String {
    String::from_utf16_lossy(&bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect::<Vec<_>>())
}

fn decode_runs(bytes: &[u8], low_vcn: u64, hard_limit: usize) -> Option<(Vec<DataRun>, u64)> {
    let mut cursor = 0usize;
    let mut vcn = low_vcn;
    let mut runs = Vec::new();
    while let Some(header) = bytes.get(cursor).copied() {
        cursor += 1;
        if header == 0 { return Some((runs, vcn)); }
        let length_width = (header & 0x0f) as usize;
        let offset_width = (header >> 4) as usize;
        if length_width == 0 || length_width > 8 || offset_width > 8 { return None; }
        let length_end = cursor.checked_add(length_width)?;
        let length_raw = bytes.get(cursor..length_end)?;
        let mut clusters = 0u64;
        for (shift, byte) in length_raw.iter().enumerate() { clusters |= u64::from(*byte) << (shift * 8); }
        if clusters == 0 { return None; }
        cursor = length_end;
        let lcn_delta = if offset_width == 0 { None } else {
            let end = cursor.checked_add(offset_width)?;
            let raw = bytes.get(cursor..end)?;
            let mut value = 0i64;
            for (shift, byte) in raw.iter().enumerate() { value |= i64::from(*byte) << (shift * 8); }
            if raw.last().is_some_and(|byte| byte & 0x80 != 0) && offset_width < 8 { value |= -1i64 << (offset_width * 8); }
            cursor = end;
            Some(value)
        };
        vcn = vcn.checked_add(clusters as u64)?;
        if runs.len() >= hard_limit { return None; }
        runs.push(DataRun { vcn: vcn.checked_sub(clusters)?, clusters, lcn_delta });
    }
    None
}

fn record_attributes(record: &[u8], bytes_in_use: usize, first_attribute: usize) -> Option<Vec<Attribute>> {
    let mut result = Vec::new();
    let mut cursor = first_attribute;
    while cursor.checked_add(16).is_some_and(|end| end <= bytes_in_use && end <= record.len()) {
        let kind = le32(record, cursor)?;
        if kind == u32::MAX { return Some(result); }
        let length = le32(record, cursor + 4)? as usize;
        let end = cursor.checked_add(length)?;
        if length < 16 || end > bytes_in_use || end > record.len() { return None; }
        let nonresident = *record.get(cursor + 8)? != 0;
        let name_length = *record.get(cursor + 9)? as usize;
        let name_offset = le16(record, cursor + 10)? as usize;
        let flags = le16(record, cursor + 12)?;
        let id = le16(record, cursor + 14)?;
        let name_end = name_offset.checked_add(name_length.checked_mul(2)?)?;
        if name_end > length { return None; }
        let name = if name_length == 0 { String::new() } else { utf16_name(record.get(cursor + name_offset..cursor + name_end)?) };
        let (resident, nonresident_value) = if !nonresident {
            if length < 24 { return None; }
            let value_length = le32(record, cursor + 16)? as usize;
            let value_offset = le16(record, cursor + 20)? as usize;
            if value_offset < 24 { return None; }
            let value_at = cursor.checked_add(value_offset)?;
            let value_end = value_at.checked_add(value_length)?;
            if value_end > end { return None; }
            (Some(record.get(value_at..value_end)?.to_vec()), None)
        } else {
            if length < 64 { return None; }
            let low_vcn = le64(record, cursor + 16)?;
            let high_vcn = le64(record, cursor + 24)?;
            let run_offset = le16(record, cursor + 32)? as usize;
            if run_offset < 64 { return None; }
            let run_at = cursor.checked_add(run_offset)?;
            let run_bytes = record.get(run_at..end)?;
            let (runs, next_vcn) = decode_runs(run_bytes, low_vcn, 1_000_000)?;
            if runs.is_empty() || high_vcn < low_vcn || next_vcn.checked_sub(1) != Some(high_vcn) { return None; }
            (None, Some(NonresidentAttribute {
                low_vcn,
                high_vcn,
                real_size: le64(record, cursor + 48)?,
                initialized_size: le64(record, cursor + 56)?,
                runs,
            }))
        };
        result.push(Attribute { kind, name, id, flags, resident, nonresident: nonresident_value });
        cursor = end;
        if result.len() > 65_536 { return None; }
    }
    None
}

fn file_name_value(value: &[u8]) -> Option<FileName> {
    if value.len() < 66 { return None; }
    let raw_parent = le64(value, 0)?;
    let name_length = value[64] as usize;
    let end = 66usize.checked_add(name_length.checked_mul(2)?)?;
    Some(FileName {
        parent_record: (raw_parent & 0x0000_ffff_ffff_ffff) as usize,
        parent_sequence: (raw_parent >> 48) as u16,
        namespace: value[65],
        name: utf16_name(value.get(66..end)?),
    })
}

fn parse_attribute_list(value: &[u8]) -> Option<Vec<AttributeListEntry>> {
    let mut entries = Vec::new();
    let mut cursor = 0usize;
    while cursor.checked_add(26).is_some_and(|end| end <= value.len()) {
        let kind = le32(value, cursor)?;
        let length = le16(value, cursor + 4)? as usize;
        if length < 26 || cursor.checked_add(length).is_none_or(|end| end > value.len()) { return None; }
        let name_length = value[cursor + 6] as usize;
        let name_offset = value[cursor + 7] as usize;
        let name_end = name_offset.checked_add(name_length.checked_mul(2)?)?;
        if name_end > length { return None; }
        let name = if name_length == 0 { String::new() } else { utf16_name(value.get(cursor + name_offset..cursor + name_end)?) };
        let raw_reference = le64(value, cursor + 16)?;
        entries.push(AttributeListEntry {
            kind, name, low_vcn: le64(value, cursor + 8)?,
            record: (raw_reference & 0x0000_ffff_ffff_ffff) as usize,
            sequence: (raw_reference >> 48) as u16,
            id: le16(value, cursor + 24)?,
        });
        cursor += length;
        if entries.len() > 1_000_000 { return None; }
    }
    (cursor == value.len()).then_some(entries)
}

struct VolumeSource<'a> { bytes: &'a [u8], cluster_size: usize }

pub(super) fn looks_like_ntfs_volume(bytes: &[u8]) -> bool { bytes.get(3..11) == Some(b"NTFS    ") }

fn read_attribute_contents(attributes: &[Attribute], volume: Option<&VolumeSource<'_>>, limit: usize, allow_partial: bool) -> Result<Vec<u8>, String> {
    if let Some(resident) = attributes.iter().find_map(|attribute| attribute.resident.as_ref()) {
        if resident.len() > limit { return Err("NTFS resident attribute exceeds the reader byte ceiling".into()); }
        return Ok(resident.clone());
    }
    let volume = volume.ok_or("NTFS nonresident attribute refers to cluster data that is not present in this MFT stream")?;
    if attributes.iter().any(|attribute| attribute.flags & (0x0001 | 0x4000) != 0) {
        return Err("NTFS compressed or encrypted nonresident attributes are not materialized by this reader".into());
    }
    let mut extents = attributes.iter().filter_map(|attribute| attribute.nonresident.as_ref()).collect::<Vec<_>>();
    extents.sort_by_key(|attribute| attribute.low_vcn);
    let Some(first) = extents.first() else { return Err("NTFS data attribute has no resident value or nonresident runs".into()); };
    let real_size = first.real_size;
    let initialized_size = first.initialized_size;
    let size = usize::try_from(real_size).map_err(|_| "NTFS nonresident attribute size exceeds the host range")?;
    if size > limit { return Err(format!("NTFS nonresident attribute size {size} exceeds the {limit}-byte retention ceiling")); }
    let mut output = vec![0u8; size];
    let mut next_vcn = 0u64;
    for extent in &extents {
        if extent.low_vcn < next_vcn {
            return Err("NTFS nonresident attribute extents overlap in VCN space".into());
        }
        if extent.low_vcn != next_vcn && !allow_partial {
            return Err("NTFS nonresident attribute has a gap between VCN extents".into());
        }
        next_vcn = extent.low_vcn;
        let mut previous_lcn = 0i64;
        for run in &extent.runs {
            if run.vcn < next_vcn { return Err("NTFS data run overlaps an earlier VCN range".into()); }
            if run.vcn != next_vcn && !allow_partial { return Err("NTFS data run leaves an unmapped VCN range".into()); }
            next_vcn = run.vcn.checked_add(run.clusters).ok_or("NTFS virtual cluster range overflows")?;
            let start = usize::try_from(run.vcn).ok().and_then(|value| value.checked_mul(volume.cluster_size)).ok_or("NTFS virtual cluster offset overflows")?;
            if start >= size { continue; }
            let run_length = usize::try_from(run.clusters).ok().and_then(|value| value.checked_mul(volume.cluster_size)).ok_or("NTFS cluster run length overflows")?;
            let length = run_length.min(size - start);
            if let Some(delta) = run.lcn_delta {
                previous_lcn = previous_lcn.checked_add(delta).filter(|value| *value >= 0).ok_or("NTFS logical cluster number overflows")?;
                let physical = usize::try_from(previous_lcn).ok().and_then(|value| value.checked_mul(volume.cluster_size)).ok_or("NTFS physical cluster offset overflows")?;
                let end = physical.checked_add(length).ok_or("NTFS physical cluster range overflows")?;
                let source = volume.bytes.get(physical..end).ok_or("NTFS nonresident cluster run lies outside the supplied volume image")?;
                output[start..start + length].copy_from_slice(source);
            }
        }
    }
    if !allow_partial && next_vcn.checked_mul(volume.cluster_size as u64).is_none_or(|covered| covered < real_size) {
        return Err("NTFS nonresident attribute runlists do not cover the declared stream size".into());
    }
    let initialized = usize::try_from(initialized_size).unwrap_or(usize::MAX).min(size);
    output[initialized..].fill(0);
    Ok(output)
}

fn parse_record_info(source: &[u8], offset: usize, record_bytes: usize, slot: usize) -> Option<RecordInfo> {
    let end = offset.checked_add(record_bytes)?;
    let mut record = source.get(offset..end)?.to_vec();
    if !record.starts_with(b"FILE") { return None; }
    let (verified, covered, mismatch, malformed) = record_fixups(&mut record);
    if malformed || mismatch.is_some() || covered == 0 || verified != covered { return None; }
    let flags = le16(&record, 22)?;
    let first_attribute = le16(&record, 20)? as usize;
    let bytes_in_use = (le32(&record, 24)? as usize).min(record_bytes);
    if first_attribute < 48 || first_attribute > bytes_in_use { return None; }
    let attributes = record_attributes(&record, bytes_in_use, first_attribute)?;
    let names = attributes.iter().filter(|attribute| attribute.kind == 0x30).filter_map(|attribute| attribute.resident.as_deref().and_then(file_name_value)).collect();
    Some(RecordInfo {
        slot, sequence: le16(&record, 16)?, in_use: flags & 1 != 0, directory: flags & 2 != 0,
        base_reference: le64(&record, 32)?, attributes, names,
    })
}

fn mft_stream_from_volume(bytes: &[u8]) -> Result<Option<(Vec<u8>, usize)>, String> {
    if !looks_like_ntfs_volume(bytes) { return Ok(None); }
    let sector_size = le16(bytes, 11).ok_or("NTFS boot sector is truncated before bytes-per-sector")? as usize;
    let sectors_per_cluster = *bytes.get(13).ok_or("NTFS boot sector is truncated before sectors-per-cluster")? as usize;
    if !matches!(sector_size, 512 | 1024 | 2048 | 4096) || !sectors_per_cluster.is_power_of_two() {
        return Err("NTFS boot sector declares unsupported sector or cluster geometry".into());
    }
    let cluster_size = sector_size.checked_mul(sectors_per_cluster).filter(|size| (512..=2 * 1024 * 1024).contains(size)).ok_or("NTFS boot sector declares an unsupported cluster size")?;
    let mft_lcn = usize::try_from(le64(bytes, 48).ok_or("NTFS boot sector is truncated before $MFT LCN")?).map_err(|_| "NTFS $MFT LCN exceeds the host range")?;
    let mft_offset = mft_lcn.checked_mul(cluster_size).ok_or("NTFS $MFT offset overflows")?;
    let record_code = *bytes.get(64).ok_or("NTFS boot sector is truncated before its record-size code")? as i8;
    let record_bytes = if record_code > 0 { (record_code as usize).checked_mul(cluster_size) } else { 1usize.checked_shl(record_code.unsigned_abs() as u32) }
        .filter(|size| (256..=65_536).contains(size) && size.is_power_of_two()).ok_or("NTFS boot sector declares an unsupported MFT record size")?;
    let record_end = mft_offset.checked_add(record_bytes).filter(|end| *end <= bytes.len()).ok_or("NTFS first $MFT record lies outside the volume image")?;
    let mut first_record = bytes[mft_offset..record_end].to_vec();
    if !first_record.starts_with(b"FILE") { return Err("NTFS boot sector points to a location without a FILE record".into()); }
    let (verified, covered, mismatch, malformed) = record_fixups(&mut first_record);
    if malformed || mismatch.is_some() || covered == 0 || verified != covered { return Err("NTFS $MFT record 0 has incomplete update-sequence fixups".into()); }
    let first_attribute = le16(&first_record, 20).ok_or("NTFS $MFT record 0 has no first-attribute offset")? as usize;
    let bytes_in_use = (le32(&first_record, 24).ok_or("NTFS $MFT record 0 has no bytes-in-use field")? as usize).min(record_bytes);
    let attributes = record_attributes(&first_record, bytes_in_use, first_attribute).ok_or("NTFS $MFT record 0 attributes are malformed")?;
    let data = attributes.iter().filter(|attribute| attribute.kind == 0x80 && attribute.name.is_empty()).cloned().collect::<Vec<_>>();
    if data.is_empty() { return Err("NTFS $MFT record 0 has no unnamed $DATA stream".into()); }
    let volume = VolumeSource { bytes, cluster_size };
    let stream = read_attribute_contents(&data, Some(&volume), 512 * 1024 * 1024, true)
        .map_err(|error| format!("Could not materialize NTFS $MFT stream from the volume: {error}"))?;
    if stream.len() < record_bytes || !stream.starts_with(b"FILE") { return Err("NTFS $MFT data stream does not contain a complete first record".into()); }
    Ok(Some((stream, cluster_size)))
}

fn list_entries(record: &RecordInfo, volume: Option<&VolumeSource<'_>>) -> (Vec<AttributeListEntry>, bool) {
    let attrs = record.attributes.iter().filter(|attribute| attribute.kind == 0x20).cloned().collect::<Vec<_>>();
    if attrs.is_empty() { return (Vec::new(), true); }
    let bytes = match read_attribute_contents(&attrs, volume, 16 * 1024 * 1024, false) {
        Ok(value) => value,
        Err(_) => return (Vec::new(), false),
    };
    match parse_attribute_list(&bytes) { Some(entries) => (entries, true), None => (Vec::new(), false) }
}

fn resolved_attributes(records: &[Option<RecordInfo>], volume: Option<&VolumeSource<'_>>) -> (Vec<Vec<Attribute>>, usize, usize) {
    let mut result = records.iter().map(|record| record.as_ref().map(|record| record.attributes.clone()).unwrap_or_default()).collect::<Vec<_>>();
    let mut entries_total = 0usize;
    let mut unresolved = 0usize;
    for record in records.iter().flatten() {
        if !record.in_use || record.base_reference != 0 { continue; }
        let (entries, list_complete) = list_entries(record, volume);
        entries_total += entries.len();
        if !list_complete { unresolved += 1; }
        let mut seen = HashSet::<(usize, u16, u32, u64)>::new();
        for entry in entries {
            if entry.record == record.slot { continue; }
            let Some(extension) = records.get(entry.record).and_then(Option::as_ref) else { unresolved += 1; continue };
            if extension.sequence != entry.sequence || extension.base_reference & 0x0000_ffff_ffff_ffff != record.slot as u64
                || (extension.base_reference >> 48) as u16 != record.sequence {
                unresolved += 1;
                continue;
            }
        let key = (entry.record, entry.id, entry.kind, entry.low_vcn);
            if !seen.insert(key) { continue; }
            let matched = extension.attributes.iter().find(|attribute| {
                attribute.kind == entry.kind && attribute.name == entry.name && attribute.id == entry.id
                    && attribute.nonresident.as_ref().map(|value| value.low_vcn).unwrap_or(0) == entry.low_vcn
            });
            if let Some(attribute) = matched { result[record.slot].push(attribute.clone()); }
            else { unresolved += 1; }
        }
    }
    (result, entries_total, unresolved)
}

fn safe_ntfs_component(name: &str) -> String {
    let mut output = String::new();
    for ch in name.chars() {
        if matches!(ch, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*' | '%') || ch.is_control() {
            for byte in ch.to_string().bytes() { output.push_str(&format!("%{byte:02X}")); }
        } else { output.push(ch); }
    }
    if output.is_empty() || output == "." || output == ".." { output = output.chars().map(|ch| format!("%{:02X}", ch as u32)).collect(); }
    output
}

fn namespace_rank(namespace: u8) -> u8 {
    match namespace { 1 => 0, 3 => 1, 0 => 2, 2 => 3, _ => 4 }
}

fn resolve_name_path(name: &FileName, records: &[Option<RecordInfo>], cache: &mut HashMap<usize, Vec<String>>, visiting: &mut HashSet<usize>, depth: usize) -> Option<String> {
    if depth > 1024 { return None; }
    let component = safe_ntfs_component(&name.name);
    if name.parent_record == 5 { return Some(component); }
    let parent = records.get(name.parent_record)?.as_ref()?;
    if parent.sequence != name.parent_sequence { return None; }
    let prefixes = resolve_record_paths(name.parent_record, records, cache, visiting, depth + 1);
    let prefix = prefixes.first()?;
    Some(if prefix.is_empty() { component } else { format!("{prefix}/{component}") })
}

fn resolve_record_paths(slot: usize, records: &[Option<RecordInfo>], cache: &mut HashMap<usize, Vec<String>>, visiting: &mut HashSet<usize>, depth: usize) -> Vec<String> {
    if slot == 5 { return vec![String::new()]; }
    if let Some(paths) = cache.get(&slot) { return paths.clone(); }
    if depth > 1024 || !visiting.insert(slot) { return Vec::new(); }
    let mut paths = Vec::new();
    if let Some(record) = records.get(slot).and_then(Option::as_ref) {
        let mut names = record.names.iter().collect::<Vec<_>>();
        names.sort_by_key(|name| namespace_rank(name.namespace));
        for name in names {
            if let Some(path) = resolve_name_path(name, records, cache, visiting, depth + 1) {
                if !paths.contains(&path) { paths.push(path); }
                if paths.len() >= 256 { break; }
            }
        }
    }
    visiting.remove(&slot);
    cache.insert(slot, paths.clone());
    paths
}

fn data_stream_groups(attributes: &[Attribute]) -> Vec<(String, Vec<Attribute>)> {
    let mut groups = BTreeMap::<String, Vec<Attribute>>::new();
    for attribute in attributes.iter().filter(|attribute| attribute.kind == 0x80) {
        groups.entry(attribute.name.clone()).or_default().push(attribute.clone());
    }
    groups.into_iter().collect()
}

fn record_metadata(source: &[u8], offset: usize, record_bytes: usize, slot: usize) -> Option<(Json, bool, bool, bool, bool, bool, usize, bool, bool, bool)> {
    let end = offset.checked_add(record_bytes)?;
    let source_record = source.get(offset..end)?;
    if !source_record.starts_with(b"FILE") { return None; }
    let mut record = source_record.to_vec();
    let (verified_sectors, covered_sectors, mismatch, malformed_fixups) = record_fixups(&mut record);
    let fixups_complete = !malformed_fixups && mismatch.is_none() && covered_sectors > 0 && verified_sectors == covered_sectors;
    let flags = le16(&record, 22).unwrap_or(0);
    let in_use = flags & 1 != 0;
    let directory = flags & 2 != 0;
    let first_attribute = le16(&record, 20).map(usize::from).unwrap_or(record_bytes);
    let bytes_in_use = le32(&record, 24).map(|value| value as usize).unwrap_or(0).min(record_bytes);
    let sequence = le16(&record, 16).unwrap_or(0);
    let declared_number = le32(&record, 44);
    let (file_names, attributes_complete, has_attribute_list) = if fixups_complete && first_attribute >= 48 && first_attribute <= bytes_in_use {
        read_file_names(&record, bytes_in_use, first_attribute)
    } else { (Vec::new(), false, false) };
    let file_name_count = file_names.len();
    let mut flag_names = Vec::new();
    if flags & 1 != 0 { flag_names.push(string("in-use")); }
    if flags & 2 != 0 { flag_names.push(string("directory")); }
    let raw_base_reference = le64(&record, 32).unwrap_or(0);
    let next_attribute_id = le16(&record, 40).unwrap_or(0);
    let used = le32(&record, 24).unwrap_or(0) as usize;
    let hard_links = le16(&record, 18).unwrap_or(0);
    let fixup_array_offset = le16(&record, 4).unwrap_or(0);
    let fixup_entries = le16(&record, 6).unwrap_or(0);
    let value = obj(vec![
        ("index", number(slot)),
        ("fileOffset", number(offset)),
        ("sequenceNumber", number(sequence)),
        ("hardLinkCount", number(hard_links)),
        ("flags", obj(vec![("raw", number(flags)), ("names", Json::Arr(flag_names)), ("unknownMask", number(flags & !3))])),
        ("inUse", Json::Bool(in_use)),
        ("directory", Json::Bool(directory)),
        ("usedBytes", number(used)),
        ("totalBytes", number(record_bytes)),
        ("extentValid", Json::Bool(used >= first_attribute && used <= record_bytes)),
        ("baseRecordReference", if raw_base_reference == 0 { Json::Null } else {
            obj(vec![("recordNumber", number(raw_base_reference & 0x0000_ffff_ffff_ffff)), ("sequenceNumber", number(raw_base_reference >> 48))])
        }),
        ("declaredRecordNumber", declared_number.map(number).unwrap_or(Json::Null)),
        ("recordNumberMatchesSlot", declared_number.map(|value| Json::Bool(value as usize == slot)).unwrap_or(Json::Null)),
        ("logFileSequenceNumber", string(le64(&record, 8).unwrap_or(0).to_string())),
        ("firstAttributeOffset", number(first_attribute)),
        ("nextAttributeId", number(next_attribute_id)),
        ("fileNames", Json::Arr(file_names)),
        ("fileNameCoverage", string(if fixups_complete && attributes_complete && !has_attribute_list { "complete" } else { "incomplete" })),
        ("fixups", obj(vec![
            ("sequenceNumber", number(le16(&record, fixup_array_offset as usize).unwrap_or(0))),
            ("entries", number(fixup_entries)),
            ("verifiedSectors", number(verified_sectors)),
            ("coveredSectors", number(covered_sectors)),
            ("mismatchSector", mismatch.map(number).unwrap_or(Json::Null)),
            ("malformed", Json::Bool(malformed_fixups)),
        ])),
    ]);
    Some((
        value,
        in_use,
        directory,
        fixups_complete,
        mismatch.is_some(),
        declared_number.is_some_and(|value| value as usize != slot),
        file_name_count,
        raw_base_reference != 0,
        has_attribute_list,
        !attributes_complete,
    ))
}

fn read_mft_base(bytes: &[u8]) -> Result<(Json, Vec<String>), String> {
    if bytes.len() < 48 || !bytes.starts_with(b"FILE") {
        return Err("$MFT stream does not begin with a complete FILE record header".into());
    }
    let declared_record = le32(bytes, 28).unwrap_or(0) as usize;
    let record_bytes = if (256..=65_536).contains(&declared_record) && declared_record.is_power_of_two() {
        declared_record
    } else { 1024 };
    let slots = bytes.len() / record_bytes;
    let tail = bytes.len() % record_bytes;
    let mut record_count = 0usize;
    let mut in_use_count = 0usize;
    let mut directory_count = 0usize;
    let mut fixup_mismatch_count = 0usize;
    let mut fixup_unverified_count = 0usize;
    let mut number_mismatch_count = 0usize;
    let mut invalid_slots = 0usize;
    let mut file_name_count = 0usize;
    let mut extension_count = 0usize;
    let mut file_name_incomplete_count = 0usize;
    let mut attribute_incomplete_count = 0usize;
    let mut records = Vec::with_capacity(slots.min(32));
    let mut next_record_header_index = None;
    for slot in 0..slots {
        let offset = slot.checked_mul(record_bytes).ok_or("$MFT slot offset overflows")?;
        if bytes.get(offset..offset.saturating_add(4)) != Some(b"FILE") {
            invalid_slots += 1;
            continue;
        }
        let (metadata, in_use, directory, fixups_complete, fixup_mismatch, number_mismatch, names, extension, has_list, attributes_incomplete) =
            record_metadata(bytes, offset, record_bytes, slot).ok_or("$MFT FILE record is truncated")?;
        record_count += 1;
        in_use_count += usize::from(in_use);
        directory_count += usize::from(directory);
        number_mismatch_count += usize::from(number_mismatch);
        fixup_mismatch_count += usize::from(fixup_mismatch);
        fixup_unverified_count += usize::from(!fixups_complete);
        file_name_count += names;
        extension_count += usize::from(extension);
        file_name_incomplete_count += usize::from(!fixups_complete || has_list || attributes_incomplete);
        attribute_incomplete_count += usize::from(attributes_incomplete);
        if records.len() < 32 { records.push(metadata); }
        else if next_record_header_index.is_none() { next_record_header_index = Some(slot); }
    }
    let mut limitations = Vec::new();
    if declared_record != record_bytes { limitations.push(format!("Record 0 declares an unsupported record size of {declared_record} bytes; records were traversed at the {record_bytes}-byte default.")); }
    if invalid_slots > 0 { limitations.push(format!("{invalid_slots} record slot(s) do not begin with a FILE signature.")); }
    if tail > 0 { limitations.push(format!("{tail} trailing byte(s) do not fill a {record_bytes}-byte record and were not parsed.")); }
    if fixup_mismatch_count > 0 { limitations.push(format!("{fixup_mismatch_count} FILE record(s) have a sector trailer that does not match the update sequence number; their attributes are not trusted.")); }
    if fixup_unverified_count > 0 { limitations.push(format!("{fixup_unverified_count} FILE record(s) have incomplete or malformed update-sequence fixups.")); }
    if number_mismatch_count > 0 { limitations.push(format!("{number_mismatch_count} FILE record(s) declare a record number that differs from their stream slot.")); }
    if record_count > records.len() { limitations.push(format!("Only the first {} parsed FILE records are retained as detailed headers.", records.len())); }
    limitations.push("The companion resolver reconstructs parent paths, attribute-list references, and available $DATA streams; transaction-journal history is not included.".into());
    let retained_record_count = records.len();
    let metadata = obj(vec![
        ("kind", string("ntfs-mft")),
        ("record_bytes", number(record_bytes)),
        ("record_count", number(record_count)),
        ("in_use_record_count", number(in_use_count)),
        ("directory_record_count", number(directory_count)),
        ("extension_record_count", number(extension_count)),
        ("fixup_mismatch_count", number(fixup_mismatch_count)),
        ("fixup_unverified_record_count", number(fixup_unverified_count)),
        ("truncated_tail_bytes", number(tail)),
        ("record_headers", Json::Arr(records)),
        ("omitted_record_headers", number(record_count.saturating_sub(retained_record_count))),
        ("record_header_start_index", number(0)),
        ("next_record_header_index", next_record_header_index.map(number).unwrap_or(Json::Null)),
        ("file_name_count", number(file_name_count)),
        ("file_name_incomplete_record_count", number(file_name_incomplete_count)),
        ("attribute_incomplete_record_count", number(attribute_incomplete_count)),
    ]);
    Ok((metadata, limitations))
}

pub(super) struct Read {
    pub metadata: Json,
    pub limitations: Vec<String>,
    pub members: Vec<(String, Vec<u8>, Json)>,
}

fn data_stream_metadata(slot: usize, sequence: u16, paths: &[String], name: &str, attributes: &[Attribute], content_state: &str) -> Json {
    let mut runs_json = Vec::new();
    let mut run_count = 0usize;
    let mut sizes = (None, None, None);
    let mut compressed_or_encrypted = false;
    let resident = attributes.iter().find_map(|attribute| attribute.resident.as_ref());
    for attribute in attributes {
        compressed_or_encrypted |= attribute.flags & (0x0001 | 0x4000) != 0;
        if let Some(value) = &attribute.nonresident {
            sizes = (Some(value.real_size), Some(value.initialized_size), sizes.2.or(Some(value.high_vcn)));
            for run in &value.runs {
                run_count += 1;
                runs_json.push(obj(vec![
                    ("starting_vcn", number(run.vcn)), ("cluster_count", number(run.clusters)),
                    ("lcn_delta", run.lcn_delta.map(number).unwrap_or(Json::Null)),
                    ("sparse", Json::Bool(run.lcn_delta.is_none())),
                ]));
            }
        }
    }
    let size = resident.map(|value| value.len() as u64).or(sizes.0);
    obj(vec![
        ("kind", string("ntfs-data-stream")), ("record_number", number(slot)), ("sequence_number", number(sequence)),
        ("paths", Json::Arr(paths.iter().cloned().map(string).collect())),
        ("name", string(name)), ("resident", Json::Bool(resident.is_some())),
        ("size", size.map(number).unwrap_or(Json::Null)),
        ("initialized_size", sizes.1.map(number).unwrap_or_else(|| resident.map(|value| number(value.len())).unwrap_or(Json::Null))),
        ("run_count", number(run_count)), ("runs", Json::Arr(runs_json)),
        ("compressed_or_encrypted", Json::Bool(compressed_or_encrypted)),
        ("content_state", string(content_state)),
    ])
}

fn stream_logical_paths(paths: &[String], stream_name: &str, slot: usize) -> Vec<String> {
    let base_paths = if paths.is_empty() { vec![format!("unresolved-records/{slot}")] } else { paths.to_vec() };
    base_paths.into_iter().map(|path| if stream_name.is_empty() { path } else { format!("{path}/$DATA/{}", safe_ntfs_component(stream_name)) }).collect()
}

pub(super) fn read_mft_container(bytes: &[u8]) -> Result<Read, String> {
    const MAX_RECORDS: usize = 1_000_000;
    const MAX_STREAM_BYTES: usize = 64 * 1024 * 1024;
    const MAX_TOTAL_BYTES: usize = 512 * 1024 * 1024;
    const MAX_MEMBERS: usize = 100_000;
    let volume_stream = mft_stream_from_volume(bytes)?;
    let stream_storage = volume_stream.as_ref().map(|entry| entry.0.as_slice());
    let stream = stream_storage.unwrap_or(bytes);
    let volume = volume_stream.as_ref().map(|(_, cluster_size)| VolumeSource { bytes, cluster_size: *cluster_size });
    let (mut metadata, mut limitations) = read_mft_base(stream)?;
    let record_bytes = match &metadata {
        Json::Obj(fields) => match fields.get("record_bytes") { Some(Json::Num(value)) => value.parse::<usize>().ok(), _ => None },
        _ => None,
    }.ok_or("NTFS base metadata has no record size")?;
    let slots = stream.len() / record_bytes;
    if slots > MAX_RECORDS { return Err(format!("NTFS MFT record count {slots} exceeds the {MAX_RECORDS}-record reconstruction ceiling")); }
    let mut records = Vec::with_capacity(slots);
    for slot in 0..slots {
        let offset = slot.checked_mul(record_bytes).ok_or("NTFS record offset overflows")?;
        records.push(parse_record_info(stream, offset, record_bytes, slot));
    }
    let (resolved_attrs, attribute_list_entry_count, attribute_list_unresolved) = resolved_attributes(&records, volume.as_ref());
    let mut path_records = records.clone();
    for (slot, record) in path_records.iter_mut().enumerate() {
        if let Some(record) = record {
            record.names = resolved_attrs.get(slot).into_iter().flatten().filter(|attribute| attribute.kind == 0x30)
                .filter_map(|attribute| attribute.resident.as_deref().and_then(file_name_value)).collect();
        }
    }
    let mut path_cache = HashMap::<usize, Vec<String>>::new();
    let mut paths_by_record = HashMap::<usize, Vec<String>>::new();
    let mut path_entries = Vec::<Json>::new();
    let mut omitted_path_records = 0usize;
    let mut unresolved_path_count = 0usize;
    for record in path_records.iter().flatten().filter(|record| record.in_use && record.base_reference == 0) {
        let mut resolved = Vec::new();
        let mut names = record.names.iter().collect::<Vec<_>>();
        names.sort_by_key(|name| namespace_rank(name.namespace));
        for name in names {
            let mut visiting = HashSet::new();
            if let Some(path) = resolve_name_path(name, &path_records, &mut path_cache, &mut visiting, 0) {
                if !resolved.contains(&path) { resolved.push(path); }
            } else { unresolved_path_count += 1; }
        }
        if resolved.is_empty() && record.slot == 5 { resolved.push(String::new()); }
        paths_by_record.insert(record.slot, resolved.clone());
        if !resolved.is_empty() && path_entries.len() < MAX_MEMBERS {
            path_entries.push(obj(vec![
                ("record_number", number(record.slot)), ("sequence_number", number(record.sequence)),
                ("directory", Json::Bool(record.directory)),
                ("paths", Json::Arr(resolved.into_iter().map(string).collect())),
            ]));
        } else if !resolved.is_empty() {
            omitted_path_records += 1;
        }
    }
    let mut members = Vec::new();
    let mut data_streams = Vec::new();
    let mut claimed_paths = HashMap::<String, usize>::new();
    let mut expanded = 0usize;
    let mut total_stream_count = 0usize;
    let mut omitted_stream_metadata_count = 0usize;
    let mut unavailable_nonresident = 0usize;
    let mut unresolved_stream_count = 0usize;
    let mut total_member_limit_hit = false;
    for record in path_records.iter().flatten().filter(|record| record.in_use && record.base_reference == 0) {
        let paths = paths_by_record.get(&record.slot).map(Vec::as_slice).unwrap_or(&[]);
        let groups = data_stream_groups(resolved_attrs.get(record.slot).map(Vec::as_slice).unwrap_or(&[]));
        for (stream_name, attributes) in groups {
            total_stream_count += 1;
            let content = read_attribute_contents(&attributes, volume.as_ref(), MAX_STREAM_BYTES, false);
            let content_state = match &content {
                Ok(_) => "materialized",
                Err(error) if error.contains("not present in this MFT stream") => "cluster-data-not-present",
                Err(error) if error.contains("compressed or encrypted") => "compressed-or-encrypted",
                Err(error) if error.contains("reader byte ceiling") || error.contains("retention ceiling") => "retention-ceiling",
                Err(_) => "unresolved-runlist",
            };
            let metadata = data_stream_metadata(record.slot, record.sequence, paths, &stream_name, &attributes, content_state);
            if data_streams.len() < MAX_MEMBERS { data_streams.push(metadata.clone()); }
            else { omitted_stream_metadata_count += 1; }
            if content.is_err() { unresolved_stream_count += 1; }
            if matches!(content_state, "cluster-data-not-present") { unavailable_nonresident += 1; }
            let Ok(content) = content else { continue };
            let logical_paths = stream_logical_paths(paths, &stream_name, record.slot);
            for mut path in logical_paths {
                if members.len() >= MAX_MEMBERS {
                    unresolved_stream_count += 1;
                    total_member_limit_hit = true;
                    break;
                }
                if expanded.checked_add(content.len()).is_none_or(|value| value > MAX_TOTAL_BYTES) {
                    unresolved_stream_count += 1;
                    total_member_limit_hit = true;
                    break;
                }
                let key = path.to_ascii_lowercase();
                if let Some(previous) = claimed_paths.get(&key) {
                    if *previous == record.slot { continue; }
                    path = format!("{path}~$mft{}", record.slot);
                }
                claimed_paths.insert(path.to_ascii_lowercase(), record.slot);
                members.push((path, content.clone(), metadata.clone()));
                expanded += content.len();
            }
        }
    }
    if attribute_list_unresolved > 0 { limitations.push(format!("{attribute_list_unresolved} base MFT record(s) have attribute-list entries that could not be resolved by record number, sequence, type, name, and attribute ID.")); }
    if unresolved_path_count > 0 { limitations.push(format!("{unresolved_path_count} NTFS file-name path(s) have missing, stale, or cyclic parent references.")); }
    if unavailable_nonresident > 0 { limitations.push(format!("{unavailable_nonresident} nonresident $DATA stream(s) refer to volume clusters absent from the selected MFT stream; select a raw NTFS volume image to materialize them.")); }
    if unresolved_stream_count > unavailable_nonresident { limitations.push(format!("{} NTFS $DATA stream(s) were not materialized because their runlists, compression/encryption state, or size exceeded the bounded reader.", unresolved_stream_count - unavailable_nonresident)); }
    if omitted_path_records > 0 { limitations.push(format!("{omitted_path_records} resolved NTFS file record(s) exceed the {MAX_MEMBERS}-record path listing limit.")); }
    if omitted_stream_metadata_count > 0 { limitations.push(format!("{omitted_stream_metadata_count} NTFS data-stream metadata row(s) exceed the {MAX_MEMBERS}-stream listing limit.")); }
    if total_member_limit_hit { limitations.push(format!("NTFS data-stream members reached the {MAX_MEMBERS}-member or 512 MiB aggregate materialization ceiling.")); }
    let path_coverage = if unresolved_path_count == 0 && attribute_list_unresolved == 0 { "complete" } else { "incomplete" };
    if let Json::Obj(fields) = &mut metadata {
        fields.insert("resolved_paths".into(), Json::Arr(path_entries));
        fields.insert("omitted_resolved_path_records".into(), number(omitted_path_records));
        fields.insert("path_count".into(), number(paths_by_record.values().map(Vec::len).sum::<usize>()));
        fields.insert("unresolved_path_count".into(), number(unresolved_path_count));
        fields.insert("path_coverage".into(), string(path_coverage));
        fields.insert("attribute_list_entry_count".into(), number(attribute_list_entry_count));
        fields.insert("attribute_list_unresolved_record_count".into(), number(attribute_list_unresolved));
        fields.insert("data_streams".into(), Json::Arr(data_streams.clone()));
        fields.insert("data_stream_count".into(), number(total_stream_count));
        fields.insert("omitted_data_stream_metadata".into(), number(omitted_stream_metadata_count));
        fields.insert("data_stream_unmaterialized_count".into(), number(unresolved_stream_count));
        fields.insert("nonresident_content_source".into(), string(if volume.is_some() { "volume-image" } else { "mft-stream-only" }));
        if let Some(Json::Arr(headers)) = fields.get_mut("record_headers") {
            for header in headers {
                let Json::Obj(header_fields) = header else { continue };
                let Some(Json::Num(slot_raw)) = header_fields.get("index") else { continue };
                let Ok(slot) = slot_raw.parse::<usize>() else { continue };
                let Some(record) = path_records.get(slot).and_then(Option::as_ref) else { continue };
                let paths = paths_by_record.get(&slot).cloned().unwrap_or_default();
                header_fields.insert("resolved_paths".into(), Json::Arr(paths.iter().cloned().map(string).collect()));
                header_fields.insert("path_coverage".into(), string(if paths.is_empty() && record.in_use { "incomplete" } else { "complete" }));
                let names = record.names.iter().filter_map(|name| {
                    let mut visiting = HashSet::new();
                    resolve_name_path(name, &path_records, &mut path_cache, &mut visiting, 0).map(|path| obj(vec![
                        ("parent_record_number", number(name.parent_record)), ("parent_sequence_number", number(name.parent_sequence)),
                        ("namespace", number(name.namespace)), ("name", string(&name.name)), ("path", string(path)),
                    ]))
                }).collect::<Vec<_>>();
                header_fields.insert("resolved_file_names".into(), Json::Arr(names));
                let stream_facts = data_streams.iter().filter(|stream| matches!(stream, Obj(stream_fields) if stream_fields.get("record_number") == Some(&number(slot)))).cloned().collect();
                header_fields.insert("data_streams".into(), Json::Arr(stream_facts));
            }
        }
    }
    Ok(Read { metadata, limitations, members })
}

pub(super) fn read_mft(bytes: &[u8]) -> Result<(Json, Vec<String>), String> {
    let parsed = read_mft_container(bytes)?;
    Ok((parsed.metadata, parsed.limitations))
}
