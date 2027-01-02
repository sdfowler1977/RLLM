//! Bounded reader for the marshal table used by PyInstaller PYZ archives.

use std::fmt;

#[derive(Debug)]
struct MarshalError(String);

impl fmt::Display for MarshalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.0) }
}

#[derive(Clone)]
enum Value {
    None,
    Bool(bool),
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Sequence(Vec<Value>),
    Mapping(Vec<(Value, Value)>),
}

impl Value {
    fn text(&self) -> Option<&str> {
        match self { Self::Text(value) => Some(value), _ => None }
    }

    fn integer(&self) -> Option<i64> {
        match self { Self::Int(value) => Some(*value), Self::Bool(value) => Some(i64::from(*value)), _ => None }
    }

    fn sequence(&self) -> Option<&[Value]> {
        match self { Self::Sequence(values) => Some(values), _ => None }
    }
}

struct MarshalReader<'a> {
    bytes: &'a [u8],
    cursor: usize,
    references: Vec<Value>,
    values: usize,
}

impl<'a> MarshalReader<'a> {
    fn new(bytes: &'a [u8]) -> Self { Self { bytes, cursor: 0, references: Vec::new(), values: 0 } }

    fn take(&mut self, length: usize) -> Result<&'a [u8], MarshalError> {
        let end = self.cursor.checked_add(length).ok_or_else(|| MarshalError("marshal cursor overflow".into()))?;
        let value = self.bytes.get(self.cursor..end).ok_or_else(|| MarshalError("truncated PYZ marshal table".into()))?;
        self.cursor = end;
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8, MarshalError> {
        Ok(*self.take(1)?.first().ok_or_else(|| MarshalError("truncated marshal byte".into()))?)
    }

    fn i32(&mut self) -> Result<i32, MarshalError> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into().map_err(|_| MarshalError("truncated marshal integer".into()))?))
    }

    fn i64(&mut self) -> Result<i64, MarshalError> {
        Ok(i64::from_le_bytes(self.take(8)?.try_into().map_err(|_| MarshalError("truncated marshal integer".into()))?))
    }

    fn bytes_with_len(&mut self, length: usize) -> Result<Vec<u8>, MarshalError> {
        if length > 32 * 1024 * 1024 { return Err(MarshalError("PYZ marshal string exceeds the 32 MiB parser ceiling".into())); }
        Ok(self.take(length)?.to_vec())
    }

    fn read(&mut self, depth: usize) -> Result<Value, MarshalError> {
        if depth > 128 { return Err(MarshalError("PYZ marshal nesting exceeds 128 levels".into())); }
        self.values = self.values.checked_add(1).ok_or_else(|| MarshalError("PYZ marshal value count overflow".into()))?;
        if self.values > 1_000_000 { return Err(MarshalError("PYZ marshal table exceeds the 1,000,000-value reader limit".into())); }
        let raw = self.u8()?;
        if raw == b'r' {
            let reference = self.i32()?;
            return self.references.get(usize::try_from(reference).map_err(|_| MarshalError("negative marshal reference".into()))?)
                .cloned().ok_or_else(|| MarshalError("PYZ marshal reference is out of range".into()));
        }
        let reference_slot = (raw & 0x80 != 0).then(|| {
            let index = self.references.len();
            self.references.push(Value::None);
            index
        });
        let tag = raw & 0x7f;
        let value = match tag {
            b'N' | b'.' => Value::None,
            b'F' => Value::Bool(false),
            b'T' => Value::Bool(true),
            b'i' => Value::Int(self.i32()? as i64),
            b'I' => Value::Int(self.i64()?),
            b'l' => {
                let digits = self.i32()?;
                let count = usize::try_from(digits.unsigned_abs()).map_err(|_| MarshalError("PYZ long integer is too large".into()))?;
                if count > 8 { return Err(MarshalError("PYZ table integer exceeds the 120-bit parser ceiling".into())); }
                let mut value = 0i128;
                for index in 0..count {
                    let digit = u16::from_le_bytes(self.take(2)?.try_into().map_err(|_| MarshalError("truncated PYZ long integer".into()))?);
                    value |= i128::from(digit & 0x7fff) << (index * 15);
                }
                let signed = if digits < 0 { -value } else { value };
                Value::Int(i64::try_from(signed).map_err(|_| MarshalError("PYZ table integer exceeds signed 64-bit range".into()))?)
            }
            b's' | b't' | b'u' | b'a' | b'A' => {
                let length = usize::try_from(self.i32()?).map_err(|_| MarshalError("negative PYZ marshal string length".into()))?;
                { let bytes = self.bytes_with_len(length)?; self.string_value(bytes) }
            }
            b'z' | b'Z' => {
                let length = self.u8()? as usize;
                { let bytes = self.bytes_with_len(length)?; self.string_value(bytes) }
            }
            b'(' | b'[' | b'<' | b'>' => {
                let count = usize::try_from(self.i32()?).map_err(|_| MarshalError("negative PYZ marshal sequence length".into()))?;
                self.sequence(count, depth)?
            }
            b')' => { let count = self.u8()? as usize; self.sequence(count, depth)? }
            b'{' => {
                let mut fields = Vec::new();
                while self.bytes.get(self.cursor).copied() != Some(b'0') {
                    let key = self.read(depth + 1)?;
                    let value = self.read(depth + 1)?;
                    fields.push((key, value));
                    if fields.len() > 500_000 { return Err(MarshalError("PYZ mapping exceeds the 500,000-entry reader limit".into())); }
                }
                self.cursor += 1;
                Value::Mapping(fields)
            }
            _ => return Err(MarshalError(format!("unsupported PYZ marshal type 0x{tag:02x}"))),
        };
        if let Some(index) = reference_slot { self.references[index] = value.clone(); }
        Ok(value)
    }

    fn sequence(&mut self, count: usize, depth: usize) -> Result<Value, MarshalError> {
        if count > 500_000 { return Err(MarshalError("PYZ sequence exceeds the 500,000-entry reader limit".into())); }
        let mut values = Vec::with_capacity(count);
        for _ in 0..count { values.push(self.read(depth + 1)?); }
        Ok(Value::Sequence(values))
    }

    fn string_value(&self, bytes: Vec<u8>) -> Value {
        match String::from_utf8(bytes.clone()) { Ok(value) => Value::Text(value), Err(_) => Value::Bytes(bytes) }
    }
}

fn pyz_toc_entries(value: &Value) -> Result<Vec<(String, Vec<Value>)>, String> {
    let pairs: Vec<(Value, Value)> = match value {
        Value::Mapping(fields) => fields.clone(),
        Value::Sequence(items) => {
            let mut pairs = Vec::with_capacity(items.len());
            for item in items {
                let row = item.sequence().ok_or("PYZ TOC row is not a pair")?;
                if row.len() != 2 { return Err("PYZ TOC row is not a pair".into()); }
                pairs.push((row[0].clone(), row[1].clone()));
            }
            pairs
        }
        _ => return Err("PYZ TOC root is neither a mapping nor a row sequence".into()),
    };
    let mut entries = Vec::with_capacity(pairs.len());
    for (name, record) in pairs {
        let name = name.text().ok_or("PYZ module name is not a string")?;
        if name.is_empty() || name.contains('\0') { return Err("PYZ module name is empty or contains NUL".into()); }
        let values = record.sequence().ok_or_else(|| format!("PYZ record for {name} is not a tuple"))?;
        if values.len() < 3 { return Err(format!("PYZ record for {name} has fewer than three fields")); }
        entries.push((name.to_owned(), values.to_vec()));
    }
    Ok(entries)
}

pub(super) fn read_pyz(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    if bytes.len() < 12 || !bytes.starts_with(b"PYZ\0") { return Err("PyInstaller PYZ header is truncated or malformed".into()); }
    let toc_offset = u32::from_be_bytes(bytes[8..12].try_into().map_err(|_| "Truncated PYZ TOC offset")?) as usize;
    if toc_offset < 12 || toc_offset >= bytes.len() { return Err("PyInstaller PYZ TOC offset is outside the archive".into()); }
    let toc_bytes = super::compression::inflate_zlib(&bytes[toc_offset..], None, 32 * 1024 * 1024)
        .map_err(|error| format!("Could not decode PyInstaller PYZ table: {error}"))?;
    let mut parser = MarshalReader::new(&toc_bytes);
    let table = parser.read(0).map_err(|error| format!("Could not parse PyInstaller PYZ table: {error}"))?;
    let rows = pyz_toc_entries(&table)?;
    let mut modules = Vec::with_capacity(rows.len());
    let mut names = std::collections::HashSet::new();
    let mut total = 0usize;
    for (name, row) in rows {
        if !names.insert(name.clone()) { return Err(format!("PyInstaller PYZ repeats module {name}")); }
        let kind = row[0].integer().ok_or_else(|| format!("PYZ record type for {name} is not an integer"))?;
        let position = usize::try_from(row[1].integer().ok_or_else(|| format!("PYZ offset for {name} is not an integer"))?)
            .map_err(|_| format!("PYZ offset for {name} is negative"))?;
        let length = usize::try_from(row[2].integer().ok_or_else(|| format!("PYZ compressed length for {name} is not an integer"))?)
            .map_err(|_| format!("PYZ compressed length for {name} is negative"))?;
        let end = position.checked_add(length).ok_or_else(|| format!("PYZ member range overflows for {name}"))?;
        let stored = bytes.get(position..end).filter(|_| position >= 12 && end <= toc_offset)
            .or_else(|| position.checked_add(12).and_then(|start| start.checked_add(length).filter(|end| *end <= toc_offset).and_then(|end| bytes.get(start..end))))
            .ok_or_else(|| format!("PYZ member range exceeds its data area: {name}"))?;
        let decoded = super::compression::inflate_zlib(stored, None, 64 * 1024 * 1024)
            .map_err(|error| format!("Could not decode PyInstaller PYZ member {name}: {error}"))?;
        total = total.checked_add(decoded.len()).filter(|value| *value <= 512 * 1024 * 1024)
            .ok_or("PyInstaller PYZ decoded members exceed the 512 MiB reader ceiling")?;
        let components = name.split('.').collect::<Vec<_>>();
        if components.iter().any(|part| part.is_empty() || *part == "." || *part == ".." || part.contains('/') || part.contains('\\')) {
            return Err(format!("PyInstaller PYZ module path is unsafe: {name}"));
        }
        let mut path = components.join("/");
        if kind == 1 { path.push_str("/__init__.pyc"); } else { path.push_str(".pyc"); }
        modules.push((path, decoded));
    }
    Ok(modules)
}
