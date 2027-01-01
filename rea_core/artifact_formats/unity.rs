//! Conservative Unity SerializedFile object-table reader.

use crate::Json;

struct Reader<'a> {
    bytes: &'a [u8],
    little: bool,
}

impl Reader<'_> {
    fn slice(&self, at: usize, length: usize, limit: usize) -> Option<&[u8]> {
        let end = at.checked_add(length)?;
        (end <= limit).then(|| self.bytes.get(at..end)).flatten()
    }

    fn u8(&self, at: usize, limit: usize) -> Option<u8> { Some(*self.slice(at, 1, limit)?.first()?) }

    fn u16(&self, at: usize, limit: usize) -> Option<u16> {
        let bytes: [u8; 2] = self.slice(at, 2, limit)?.try_into().ok()?;
        Some(if self.little { u16::from_le_bytes(bytes) } else { u16::from_be_bytes(bytes) })
    }

    fn u32(&self, at: usize, limit: usize) -> Option<u32> {
        let bytes: [u8; 4] = self.slice(at, 4, limit)?.try_into().ok()?;
        Some(if self.little { u32::from_le_bytes(bytes) } else { u32::from_be_bytes(bytes) })
    }

    fn u64(&self, at: usize, limit: usize) -> Option<u64> {
        let bytes: [u8; 8] = self.slice(at, 8, limit)?.try_into().ok()?;
        Some(if self.little { u64::from_le_bytes(bytes) } else { u64::from_be_bytes(bytes) })
    }

    fn be32(&self, at: usize, limit: usize) -> Option<u32> {
        Some(u32::from_be_bytes(self.slice(at, 4, limit)?.try_into().ok()?))
    }

    fn be64(&self, at: usize, limit: usize) -> Option<u64> {
        Some(u64::from_be_bytes(self.slice(at, 8, limit)?.try_into().ok()?))
    }
}

fn cstring(bytes: &[u8], cursor: &mut usize, limit: usize) -> Option<String> {
    if *cursor >= limit { return None; }
    let end = bytes.get(*cursor..limit)?.iter().position(|byte| *byte == 0)? + *cursor;
    let value = std::str::from_utf8(bytes.get(*cursor..end)?).ok()?.to_owned();
    *cursor = end.checked_add(1)?;
    Some(value)
}

fn skip_type_tree(reader: &Reader<'_>, cursor: &mut usize, limit: usize, version: u32) -> Option<()> {
    let nodes = usize::try_from(reader.u32(*cursor, limit)?).ok()?;
    let string_bytes = usize::try_from(reader.u32(cursor.checked_add(4)?, limit)?).ok()?;
    *cursor = cursor.checked_add(8)?;
    if nodes > 1_000_000 || string_bytes > 16 * 1024 * 1024 { return None; }
    let stride = if version >= 19 { 32usize } else { 24usize };
    let node_bytes = nodes.checked_mul(stride)?;
    *cursor = cursor.checked_add(node_bytes)?.checked_add(string_bytes)?;
    (*cursor <= limit).then_some(())
}

fn skip_serialized_type(reader: &Reader<'_>, cursor: &mut usize, limit: usize, version: u32, tree: bool, reference_type: bool) -> Option<()> {
    let class_id = reader.u32(*cursor, limit)? as i32;
    *cursor = cursor.checked_add(4)?;
    if version >= 16 { *cursor = cursor.checked_add(1)?; }
    let script_index = if version >= 17 {
        let value = reader.u16(*cursor, limit)? as i16;
        *cursor = cursor.checked_add(2)?;
        value
    } else { -1 };
    if version >= 13 && class_id == 114 && (reference_type || script_index >= 0) {
        *cursor = cursor.checked_add(16)?;
    }
    if version >= 13 && class_id < 0 { *cursor = cursor.checked_add(16)?; }
    if tree { skip_type_tree(reader, cursor, limit, version)?; }
    if reference_type {
        let _class_name = cstring(reader.bytes, cursor, limit)?;
        let _namespace = cstring(reader.bytes, cursor, limit)?;
        let _assembly = cstring(reader.bytes, cursor, limit)?;
    }
    (*cursor <= limit).then_some(())
}

fn parse_serialized_file(bytes: &[u8]) -> Option<Json> {
    if bytes.len() < 20 { return None; }
    let header = Reader { bytes, little: false };
    let declared_metadata = header.be32(0, bytes.len())? as usize;
    let declared_file = header.be32(4, bytes.len())? as usize;
    let version = header.be32(8, bytes.len())?;
    let declared_data = header.be32(12, bytes.len())? as usize;
    if !(5..=30).contains(&version) || declared_file > bytes.len() || declared_file < 20 { return None; }
    let mut cursor = 16usize;
    let (little, mut metadata_size, mut file_size, mut data_offset) = if version >= 9 {
        let endian = header.u8(16, bytes.len())?;
        if endian > 1 || bytes.get(17..20)? != [0, 0, 0] { return None; }
        cursor = 20;
        (endian == 0, declared_metadata, declared_file, declared_data)
    } else {
        (true, declared_metadata, declared_file, declared_data)
    };
    if version >= 22 {
        file_size = usize::try_from(header.be64(cursor, bytes.len())?).ok()?;
        data_offset = usize::try_from(header.be64(cursor.checked_add(8)?, bytes.len())?).ok()?;
        metadata_size = usize::try_from(header.be64(cursor.checked_add(16)?, bytes.len())?).ok()?;
        cursor = cursor.checked_add(24)?;
    }
    if file_size > bytes.len() || data_offset > file_size || metadata_size > file_size { return None; }
    let reader = Reader { bytes, little };
    let metadata_limit = data_offset;
    let engine_version = if version >= 7 { Some(cstring(bytes, &mut cursor, metadata_limit)?) } else { None };
    let platform = if version >= 8 {
        let value = reader.u32(cursor, metadata_limit)? as i32;
        cursor = cursor.checked_add(4)?;
        Some(value)
    } else { None };
    let tree_enabled = if version >= 13 {
        let value = reader.u8(cursor, metadata_limit)?;
        if value > 1 { return None; }
        cursor = cursor.checked_add(1)?;
        value != 0
    } else { false };
    let type_count = usize::try_from(reader.u32(cursor, metadata_limit)?).ok()?;
    cursor = cursor.checked_add(4)?;
    if type_count > 65_536 { return None; }
    for _ in 0..type_count { skip_serialized_type(&reader, &mut cursor, metadata_limit, version, tree_enabled, false)?; }
    if version >= 21 {
        let reference_types = usize::try_from(reader.u32(cursor, metadata_limit)?).ok()?;
        cursor = cursor.checked_add(4)?;
        if reference_types > 65_536 { return None; }
        for _ in 0..reference_types { skip_serialized_type(&reader, &mut cursor, metadata_limit, version, tree_enabled, true)?; }
    }
    if version >= 20 {
        let _user_information = cstring(bytes, &mut cursor, metadata_limit)?;
    }
    let object_count = usize::try_from(reader.u32(cursor, metadata_limit)?).ok()?;
    cursor = cursor.checked_add(4)?;
    if object_count > 1_000_000 { return None; }
    if version >= 14 { cursor = cursor.checked_add((4 - (cursor & 3)) & 3)?; }
    let retained = object_count.min(10_000);
    let mut objects = Vec::with_capacity(retained);
    let mut object_ranges = Vec::with_capacity(object_count.min(100_000));
    for index in 0..object_count {
        let path_id = if version >= 14 {
            let value = reader.u64(cursor, metadata_limit)? as i64;
            cursor = cursor.checked_add(8)?;
            value
        } else {
            let value = reader.u32(cursor, metadata_limit)? as i32 as i64;
            cursor = cursor.checked_add(4)?;
            value
        };
        let byte_start = if version >= 22 {
            let value = usize::try_from(reader.u64(cursor, metadata_limit)?).ok()?;
            cursor = cursor.checked_add(8)?;
            value
        } else {
            let value = reader.u32(cursor, metadata_limit)? as usize;
            cursor = cursor.checked_add(4)?;
            value
        };
        let size = reader.u32(cursor, metadata_limit)? as usize;
        cursor = cursor.checked_add(4)?;
        let type_id = reader.u32(cursor, metadata_limit)? as i32;
        cursor = cursor.checked_add(4)?;
        if version < 16 { cursor = cursor.checked_add(2)?; }
        if version < 11 { cursor = cursor.checked_add(2)?; }
        if (11..17).contains(&version) { cursor = cursor.checked_add(2)?; }
        if matches!(version, 15 | 16) { cursor = cursor.checked_add(1)?; }
        let absolute = data_offset.checked_add(byte_start)?;
        let end = absolute.checked_add(size)?;
        if end > file_size || cursor > metadata_limit { return None; }
        if size > 0 { object_ranges.push((absolute, end)); }
        if index < retained {
            objects.push(crate::Json::Obj(std::collections::BTreeMap::from([
                ("path_id".into(), crate::Json::Num(path_id.to_string())),
                ("offset".into(), crate::Json::Num(absolute.to_string())),
                ("size".into(), crate::Json::Num(size.to_string())),
                ("type_id".into(), crate::Json::Num(type_id.to_string())),
            ]).into()));
        }
    }
    object_ranges.sort_unstable();
    if object_ranges.windows(2).any(|pair| pair[1].0 < pair[0].1) { return None; }
    let _declared_header_file_size = declared_file;
    let mut fields = vec![
        ("kind", Json::Str("unity-serialized-file".into())),
        ("version", Json::Num(version.to_string())),
        ("metadata_size", Json::Num(metadata_size.to_string())),
        ("file_size", Json::Num(file_size.to_string())),
        ("data_offset", Json::Num(data_offset.to_string())),
        ("byte_order", Json::Str(if little { "little" } else { "big" }.into())),
        ("engine_version", engine_version.map(Json::Str).unwrap_or(Json::Null)),
        ("target_platform", platform.map(|value| Json::Num(value.to_string())).unwrap_or(Json::Null)),
        ("type_tree_enabled", Json::Bool(tree_enabled)),
        ("object_count", Json::Num(object_count.to_string())),
        ("objects", Json::Arr(objects)),
        ("omitted_objects", Json::Num(object_count.saturating_sub(retained).to_string())),
    ];
    if object_count > retained {
        fields.push(("limitations", Json::Arr(vec![Json::Str(format!("Only the first {retained} of {object_count} serialized objects are listed."))])));
    }
    Some(Json::Obj(fields.into_iter().map(|(name, value)| (name.to_owned(), value)).collect()))
}

pub(super) fn serialized_file_metadata(bytes: &[u8]) -> Option<Json> {
    parse_serialized_file(bytes)
}

pub(super) fn serialized_file_objects(bytes: &[u8]) -> Option<Vec<(String, Vec<u8>, Json)>> {
    let metadata = parse_serialized_file(bytes)?;
    let Json::Obj(fields) = metadata else { return None };
    let Json::Arr(objects) = fields.get("objects")? else { return None };
    let mut members = Vec::with_capacity(objects.len());
    for object in objects {
        let Json::Obj(fields) = object else { return None };
        let number = |name: &str| -> Option<usize> {
            match fields.get(name)? { Json::Num(value) => value.parse().ok(), _ => None }
        };
        let path_id = match fields.get("path_id")? { Json::Num(value) => value.clone(), _ => return None };
        let offset = number("offset")?;
        let size = number("size")?;
        let type_id = match fields.get("type_id")? { Json::Num(value) => value.clone(), _ => return None };
        let end = offset.checked_add(size)?;
        let payload = bytes.get(offset..end)?.to_vec();
        let path = format!("objects/{path_id}.bin");
        let member_metadata = Json::Obj(std::collections::BTreeMap::from([
            ("kind".into(), Json::Str("unity-serialized-object".into())),
            ("path_id".into(), Json::Num(path_id)),
            ("type_id".into(), Json::Num(type_id)),
            ("serialized_file_offset".into(), Json::Num(offset.to_string())),
            ("size".into(), Json::Num(size.to_string())),
            ("sha256".into(), Json::Str(super::sha256(&payload))),
        ]).into());
        members.push((path, payload, member_metadata));
    }
    Some(members)
}
