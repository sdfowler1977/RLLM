//! A self-contained ECMA-335 metadata table scanner for the C8-1 lane.
//!
//! The tree's `cil::image::Image` resolves tokens and decodes method bodies
//! but keeps its table-row decoding private. The two managed tools of this
//! lane (inventory_managed_features and recover_protobuf_descriptors) need
//! raw table rows — TypeDef, TypeRef, Field, MethodDef, MemberRef,
//! MethodSpec and Constant — so this module walks the PE, the CLI header,
//! the metadata root and the table stream itself, reusing the tree's own
//! row-size, coded-index and heap conventions. It reads structure only;
//! nothing is loaded, linked or executed.

use crate::Result;

/// Largest image this scanner reads; the tree's managed reader bound.
pub const MAX_SCAN_BYTES: usize = 64 * 1024 * 1024;

/// ECMA-335 table numbers this scanner resolves.
pub const TYPE_REF_TABLE: usize = 0x01;
pub const TYPE_DEF_TABLE: usize = 0x02;
pub const FIELD_TABLE: usize = 0x04;
pub const METHOD_DEF_TABLE: usize = 0x06;
pub const MEMBER_REF_TABLE: usize = 0x0a;
pub const CONSTANT_TABLE: usize = 0x0b;
pub const METHOD_SPEC_TABLE: usize = 0x2b;
pub const MODULE_TABLE: usize = 0x00;

/// The Field flag marking a static field.
pub const STATIC_FIELD: u32 = 0x0010;

#[derive(Clone, Copy)]
struct Sec {
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_offset: u32,
}

#[derive(Clone, Copy)]
struct Heaps {
    string: usize,
    guid: usize,
    blob: usize,
    uncompressed: bool,
}

/// One TypeDef row, resolved.
pub struct TypeDefRow {
    pub rid: usize,
    pub flags: u32,
    pub name: String,
    pub namespace: String,
    /// The Extends TypeDefOrRef token, when present.
    pub extends: Option<u32>,
    /// The first MethodDef row this type owns (1-based).
    pub method_list: u32,
    /// The first Field row this type owns (1-based).
    pub field_list: u32,
}

impl TypeDefRow {
    /// The namespace-qualified display name.
    pub fn display_name(&self) -> String {
        if self.namespace.is_empty() {
            self.name.clone()
        } else {
            format!("{}.{name}", self.namespace, name = self.name)
        }
    }
}

/// One Field row, resolved.
pub struct FieldRow {
    pub rid: usize,
    pub flags: u32,
    pub name: String,
    /// The `#Blob` index of the field signature.
    pub signature: u32,
}

/// One MethodDef row, resolved.
pub struct MethodRow {
    pub rid: usize,
    pub rva: u32,
    /// The ImplFlags column: code type, managed kind, internal call.
    pub impl_flags: u16,
    /// The Flags column: member access, static, P/Invoke marker.
    pub flags: u16,
    pub name: String,
    /// The `#Blob` index of the method signature.
    pub signature: u32,
}

/// One MemberRef row, resolved.
pub struct MemberRefRow {
    pub rid: usize,
    /// The raw member_parent coded index of the Class column.
    pub parent: u32,
    pub name: String,
    pub signature: u32,
}

fn rd_u16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn rd_u32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn rd_u64(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

fn simple(rows: &[u32; 64], table: usize, heaps: Heaps) -> usize {
    if heaps.uncompressed || rows[table] >= 0x10000 {
        4
    } else {
        2
    }
}

fn coded(rows: &[u32; 64], tag_bits: u32, tables: &[usize], heaps: Heaps) -> usize {
    let limit = 1u32 << (16 - tag_bits);
    if heaps.uncompressed || tables.iter().any(|table| rows[*table] >= limit) {
        4
    } else {
        2
    }
}

fn rva_to_offset(sections: &[Sec], rva: u32) -> Option<usize> {
    for section in sections {
        let span = section.virtual_size.max(section.raw_size);
        if section.virtual_address <= rva && rva < section.virtual_address + span {
            let delta = rva - section.virtual_address;
            return Some((section.raw_offset + delta) as usize);
        }
    }
    None
}

/// The ECMA compressed unsigned integer: value and width in bytes.
pub fn compressed_uint(bytes: &[u8], at: usize) -> Option<(u64, usize)> {
    let first = usize::from(*bytes.get(at)?);
    match first {
        0x00..=0x7f => Some((first as u64, 1)),
        0x80..=0xbf => {
            let second = usize::from(*bytes.get(at + 1)?);
            Some(((((first & 0x3f) << 8) | second) as u64, 2))
        }
        0xc0..=0xdf => {
            let b1 = usize::from(*bytes.get(at + 1)?);
            let b2 = usize::from(*bytes.get(at + 2)?);
            let b3 = usize::from(*bytes.get(at + 3)?);
            Some(((((first & 0x1f) << 24) | (b1 << 16) | (b2 << 8) | b3) as u64, 4))
        }
        _ => None,
    }
}

fn sections_of(bytes: &[u8], section_table: usize, section_count: usize) -> Result<Vec<Sec>> {
    let mut sections = Vec::new();
    for index in 0..section_count {
        let at = section_table + index * 40;
        let raw = bytes
            .get(at..at + 40)
            .ok_or("A PE section header is truncated.")?;
        sections.push(Sec {
            virtual_size: u32::from_le_bytes(raw[8..12].try_into().unwrap()),
            virtual_address: u32::from_le_bytes(raw[12..16].try_into().unwrap()),
            raw_size: u32::from_le_bytes(raw[16..20].try_into().unwrap()),
            raw_offset: u32::from_le_bytes(raw[20..24].try_into().unwrap()),
        });
    }
    Ok(sections)
}

fn row_size_for(index: usize, rows: &[u32; 64], heaps: Heaps) -> Option<usize> {
    let str_w = heaps.string;
    let guid = heaps.guid;
    let blob = heaps.blob;
    let t = |t: usize| simple(rows, t, heaps);
    let c = |bits: u32, tables: &[usize]| coded(rows, bits, tables, heaps);
    let resolution = c(2, &[0x00, 0x1a, 0x23, 0x01]);
    let type_def_or_ref = c(2, &[0x02, 0x01, 0x1b]);
    let has_constant = c(2, &[0x04, 0x08, 0x17]);
    let has_custom = c(
        5,
        &[
            0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0a, 0x00, 0x0e, 0x17, 0x14, 0x11, 0x1a, 0x1b,
            0x20, 0x23, 0x26, 0x27, 0x28, 0x2a, 0x2c, 0x2b,
        ],
    );
    let custom_type = c(3, &[0x06, 0x0a]);
    let has_marshal = c(1, &[0x04, 0x08]);
    let has_security = c(2, &[0x02, 0x06, 0x20]);
    let member_parent = c(3, &[0x02, 0x01, 0x1a, 0x06, 0x1b]);
    let has_semantics = c(1, &[0x14, 0x17]);
    let method_def_or_ref = c(1, &[0x06, 0x0a]);
    let member_forwarded = c(1, &[0x04, 0x06]);
    let implementation = c(2, &[0x26, 0x23, 0x27]);
    let type_or_method = c(1, &[0x02, 0x06]);
    Some(match index {
        0x00 => 2 + str_w + guid * 3,
        0x01 => resolution + str_w * 2,
        0x02 => 4 + str_w * 2 + type_def_or_ref + t(0x04) + t(0x06),
        0x03 => t(0x04),
        0x04 => 2 + str_w + blob,
        0x05 => t(0x06),
        0x06 => 4 + 2 + 2 + str_w + blob + t(0x08),
        0x07 => t(0x08),
        0x08 => 2 + 2 + str_w,
        0x09 => t(0x02) + type_def_or_ref,
        0x0a => member_parent + str_w + blob,
        0x0b => 1 + 1 + has_constant + blob,
        0x0c => has_custom + custom_type + blob,
        0x0d => has_marshal + blob,
        0x0e => 2 + has_security + blob,
        0x0f => 2 + 4 + t(0x02),
        0x10 => 4 + t(0x04),
        0x11 => blob,
        0x12 => t(0x02) + t(0x14),
        0x13 => t(0x14),
        0x14 => 2 + str_w + type_def_or_ref,
        0x15 => t(0x02) + t(0x17),
        0x16 => t(0x17),
        0x17 => 2 + str_w + blob,
        0x18 => 2 + t(0x06) + has_semantics,
        0x19 => t(0x02) + method_def_or_ref * 2,
        0x1a => str_w,
        0x1b => blob,
        0x1c => 2 + member_forwarded + str_w + t(0x1a),
        0x1d => 4 + t(0x04),
        0x1e => 4 + 4,
        0x1f => 4,
        0x20 => 4 + 2 * 4 + 4 + blob + str_w * 2,
        0x21 => 4,
        0x22 => 4 * 3,
        0x23 => 2 * 4 + 4 + blob + str_w * 2 + blob,
        0x24 => 4 + t(0x23),
        0x25 => 4 * 3 + t(0x23),
        0x26 => 4 + str_w + blob,
        0x27 => 4 + 4 + str_w * 2 + implementation,
        0x28 => 4 + 4 + str_w + implementation,
        0x29 => t(0x02) * 2,
        0x2a => 2 + 2 + type_or_method + str_w,
        0x2b => method_def_or_ref + blob,
        0x2c => t(0x2a) + type_def_or_ref,
        _ => return None,
    })
}

/// The parsed metadata of one PE image.
pub struct CilScan {
    bytes: Vec<u8>,
    sections: Vec<Sec>,
    strings_at: (usize, usize),
    blobs_at: (usize, usize),
    us_at: (usize, usize),
    tables_at: (usize, usize),
    valid: u64,
    rows: [u32; 64],
    table_at: [Option<usize>; 64],
    heaps: Heaps,
    str_w: usize,
    blob_w: usize,
    /// The COFF machine field of the image.
    pub machine: u16,
    pub metadata_version: String,
}

impl CilScan {
    /// Parse the PE image bytes into a metadata scanner.
    pub fn parse(bytes: &[u8]) -> Result<CilScan> {
        if bytes.len() > MAX_SCAN_BYTES {
            return Err(format!(
                "The managed image is {} bytes, above the {MAX_SCAN_BYTES} byte scanner bound.",
                bytes.len()
            ));
        }
        if bytes.get(0..2) != Some(b"MZ") {
            return Err("The file is not a PE image: the DOS header is absent.".into());
        }
        let lfanew =
            rd_u32(bytes, 0x3c).ok_or("The PE image header pointer is truncated.")? as usize;
        if bytes.get(lfanew..lfanew + 4) != Some(b"PE\0\0") {
            return Err("The file is not a PE image: the PE signature is absent.".into());
        }
        let coff = lfanew + 4;
        let section_count =
            rd_u16(bytes, coff + 2).ok_or("The COFF section count is truncated.")? as usize;
        let opt_size =
            rd_u16(bytes, coff + 16).ok_or("The optional header size is truncated.")? as usize;
        let opt = coff + 20;
        let magic = rd_u16(bytes, opt).ok_or("The optional header magic is truncated.")?;
        let wide = match magic {
            0x10b => false,
            0x20b => true,
            _ => {
                return Err(format!(
                    "The optional header magic {magic:#x} is neither PE32 nor PE32+."
                ))
            }
        };
        let machine = rd_u16(bytes, coff + 4).ok_or("The COFF machine field is truncated.")?;
        let dir_base = if wide { 112 } else { 96 };
        let entry_at = dir_base + 14 * 8;
        let section_table = opt + opt_size;
        let sections = sections_of(bytes, section_table, section_count)?;
        let cli_rva = rd_u32(bytes, opt + entry_at)
            .ok_or("The CLI data directory is truncated.")?;
        let cli_off = rva_to_offset(&sections, cli_rva)
            .ok_or("The CLI header RVA does not map into the file.")?;
        let metadata_rva = rd_u32(bytes, cli_off + 8)
            .ok_or("The CLI header metadata RVA is truncated.")?;
        let metadata_size = rd_u32(bytes, cli_off + 12)
            .ok_or("The CLI header metadata size is truncated.")?;

        let md_at = rva_to_offset(&sections, metadata_rva)
            .ok_or("The metadata RVA does not map into the file.")?;
        let md_end = md_at
            .checked_add(metadata_size as usize)
            .ok_or("The metadata size overflows.")?;
        if md_end > bytes.len() {
            return Err("The metadata extent runs past the end of the file.".into());
        }
        let meta = &bytes[md_at..md_end];
        if meta.get(0..4) != Some(b"BSJB") {
            return Err("The metadata signature is not BSJB.".into());
        }
        let version_len =
            rd_u32(meta, 12).ok_or("The metadata version length is truncated.")? as usize;
        if version_len > meta.len().saturating_sub(16) {
            return Err("The metadata version length runs past the metadata.".into());
        }
        let version =
            String::from_utf8_lossy(&meta[16..16 + version_len])
                .trim_matches('\0')
                .to_owned();
        let mut cursor = 16 + version_len + 2;
        let stream_count =
            rd_u16(meta, cursor).ok_or("The metadata stream count is truncated.")?;
        cursor += 2;

        let mut strings_at = (0usize, 0usize);
        let mut blobs_at = (0usize, 0usize);
        let mut us_at = (0usize, 0usize);
        let mut tables_at = (0usize, 0usize);
        let mut have_tables = false;
        for _ in 0..stream_count {
            let offset =
                rd_u32(meta, cursor).ok_or("A metadata stream offset is truncated.")? as usize;
            let size =
                rd_u32(meta, cursor + 4).ok_or("A metadata stream size is truncated.")? as usize;
            cursor += 8;
            let name_start = cursor;
            loop {
                let byte = *meta
                    .get(cursor)
                    .ok_or("A metadata stream name is truncated.")?;
                cursor += 1;
                if byte == 0 {
                    break;
                }
                if cursor - name_start > 32 {
                    return Err("A metadata stream name is too long.".into());
                }
            }
            let name = String::from_utf8_lossy(&meta[name_start..cursor - 1]).into_owned();
            cursor = (cursor + 3) & !3;
            let abs = md_at + offset;
            if abs + size > bytes.len() {
                return Err(format!("The metadata stream {name} runs past the end of the file."));
            }
            match name.as_str() {
                "#Strings" => strings_at = (abs, size),
                "#Blob" => blobs_at = (abs, size),
                "#US" => us_at = (abs, size),
                "#~" | "#-" => {
                    tables_at = (abs, size);
                    have_tables = true;
                }
                _ => {}
            }
        }
        if !have_tables {
            return Err("The metadata holds no table stream (#~ or #-).".into());
        }

        let table_stream = &bytes[tables_at.0..tables_at.0 + tables_at.1];
        if table_stream.len() < 24 {
            return Err("The table stream header is truncated.".into());
        }
        let heap_flags = table_stream[6];
        let valid =
            rd_u64(table_stream, 8).ok_or("The table stream valid mask is truncated.")?;
        let table_count = valid.count_ones() as usize;
        let header = 24usize
            .checked_add(
                table_count
                    .checked_mul(4)
                    .ok_or("The table stream header overflows.")?,
            )
            .ok_or("The table stream header overflows.")?;
        if table_stream.len() < header {
            return Err("The table stream row counts are truncated.".into());
        }
        let mut rows = [0u32; 64];
        let mut row_cursor = 24usize;
        for index in 0..64 {
            if valid & (1u64 << index) == 0 {
                continue;
            }
            rows[index] =
                rd_u32(table_stream, row_cursor).ok_or("A table row count is truncated.")?;
            row_cursor += 4;
        }

        let uncompressed = heap_flags & 0x08 != 0;
        let heaps = Heaps {
            string: if uncompressed || heap_flags & 0x01 != 0 { 4 } else { 2 },
            guid: if uncompressed || heap_flags & 0x02 != 0 { 4 } else { 2 },
            blob: if uncompressed || heap_flags & 0x04 != 0 { 4 } else { 2 },
            uncompressed,
        };
        let str_w = heaps.string;
        let blob_w = heaps.blob;

        let mut table_at: [Option<usize>; 64] = [None; 64];
        let mut offset = header;
        for index in 0..64 {
            if valid & (1u64 << index) == 0 {
                continue;
            }
            table_at[index] = Some(tables_at.0 + offset);
            let stride = row_size_for(index, &rows, heaps)
                .ok_or("A table row width is unresolved.")?;
            offset = offset
                .checked_add(
                    stride
                        .checked_mul(rows[index] as usize)
                        .ok_or("The table stream offsets overflow.")?,
                )
                .ok_or("The table stream offsets overflow.")?;
        }

        Ok(CilScan {
            bytes: bytes.to_vec(),
            sections,
            strings_at,
            blobs_at,
            us_at,
            tables_at,
            valid,
            rows,
            table_at,
            heaps,
            str_w,
            blob_w,
            machine,
            metadata_version: version,
        })
    }

    fn strings(&self) -> &[u8] {
        let (at, len) = self.strings_at;
        &self.bytes[at..at + len]
    }

    fn blobs(&self) -> &[u8] {
        let (at, len) = self.blobs_at;
        &self.bytes[at..at + len]
    }

    fn us(&self) -> &[u8] {
        let (at, len) = self.us_at;
        &self.bytes[at..at + len]
    }

    fn index(row: &[u8], at: usize, width: usize) -> Option<u32> {
        match width {
            2 => rd_u16(row, at).map(u32::from),
            4 => rd_u32(row, at),
            _ => None,
        }
    }

    /// The 1-based row count of a table.
    pub fn row_count(&self, table: usize) -> usize {
        self.rows[table] as usize
    }

    /// The size of the table stream in bytes; the representation budget
    /// accounts it.
    pub fn table_stream_bytes(&self) -> usize {
        self.tables_at.1
    }

    fn row(&self, table: usize, rid: usize) -> Option<&[u8]> {
        if rid == 0 || rid > self.row_count(table) {
            return None;
        }
        let at = self.table_at[table]?;
        let stride = row_size_for(table, &self.rows, self.heaps)?;
        let start = at + (rid - 1) * stride;
        let end = start + stride;
        if end > self.bytes.len() {
            return None;
        }
        Some(&self.bytes[start..end])
    }

    /// The index width a plain row index takes for `table`.
    pub fn simple_width(&self, table: usize) -> usize {
        simple(&self.rows, table, self.heaps)
    }

    /// The index width a coded index over `tables` with `tag_bits` tag bits
    /// takes.
    pub fn coded_width(&self, tag_bits: u32, tables: &[usize]) -> usize {
        coded(&self.rows, tag_bits, tables, self.heaps)
    }

    /// Read a NUL-terminated name out of `#Strings`.
    pub fn string(&self, index: u32) -> String {
        let index = index as usize;
        let heap = self.strings();
        if index == 0 || index >= heap.len() {
            return String::new();
        }
        let end = heap[index..]
            .iter()
            .position(|byte| *byte == 0)
            .map(|position| index + position)
            .unwrap_or(heap.len());
        String::from_utf8_lossy(&heap[index..end]).into_owned()
    }

    /// Read one blob out of `#Blob` (compressed length prefix).
    pub fn blob(&self, index: u32) -> Option<&[u8]> {
        let index = index as usize;
        let heap = self.blobs();
        if index == 0 || index >= heap.len() {
            return None;
        }
        let (len, used) = compressed_uint(heap, index)?;
        let start = index + used;
        let end = start.checked_add(len as usize)?;
        if end > heap.len() {
            return None;
        }
        Some(&heap[start..end])
    }

    /// Read a `#US` user string named by an `ldstr` token.
    ///
    /// Per ECMA-335 II.24.2.4, each `#US` entry is a compressed unsigned byte
    /// length followed directly by UTF-16LE code units and one trailing flag
    /// byte (`0x00` or `0x01`).
    pub fn us_string(&self, token: u32) -> Option<String> {
        let index = (token & 0x00ff_ffff) as usize;
        let heap = self.us();
        if index == 0 || index >= heap.len() {
            return None;
        }
        let (len, used) = compressed_uint(heap, index)?;
        let start = index + used;
        let end = start.checked_add(len as usize)?;
        if end > heap.len() || len == 0 {
            return None;
        }
        let payload = &heap[start..end.saturating_sub(1)];
        let units: Vec<u16> = payload
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        Some(String::from_utf16_lossy(&units))
    }

    /// One TypeDef row (1-based rid).
    pub fn type_def(&self, rid: usize) -> Option<TypeDefRow> {
        if self.valid & (1 << TYPE_DEF_TABLE) == 0 {
            return None;
        }
        let row = self.row(TYPE_DEF_TABLE, rid)?;
        let flags = rd_u32(row, 0)?;
        let name_index = Self::index(row, 4, self.str_w)?;
        let namespace_index = Self::index(row, 4 + self.str_w, self.str_w)?;
        let extends_width = self.coded_width(2, &[0x02, 0x01, 0x1b]);
        let extends_raw = Self::index(row, 4 + self.str_w * 2, extends_width)?;
        let field_list_width = self.simple_width(FIELD_TABLE);
        let field_list = Self::index(row, 4 + self.str_w * 2 + extends_width, field_list_width)?;
        let method_list_width = self.simple_width(METHOD_DEF_TABLE);
        let method_list = Self::index(
            row,
            4 + self.str_w * 2 + extends_width + field_list_width,
            method_list_width,
        )?;
        let extends = if extends_raw == 0 {
            None
        } else {
            Some(extends_raw)
        };
        Some(TypeDefRow {
            rid,
            flags,
            name: self.string(name_index),
            namespace: self.string(namespace_index),
            extends,
            field_list,
            method_list,
        })
    }

    /// One TypeRef row (1-based rid): namespace and name.
    pub fn type_ref(&self, rid: usize) -> Option<(String, String)> {
        if self.valid & (1 << TYPE_REF_TABLE) == 0 {
            return None;
        }
        let row = self.row(TYPE_REF_TABLE, rid)?;
        let resolution = self.coded_width(2, &[0x00, 0x1a, 0x23, 0x01]);
        let name_index = Self::index(row, resolution, self.str_w)?;
        let namespace_index = Self::index(row, resolution + self.str_w, self.str_w)?;
        Some((self.string(namespace_index), self.string(name_index)))
    }

    /// One Field row (1-based rid).
    pub fn field(&self, rid: usize) -> Option<FieldRow> {
        if self.valid & (1 << FIELD_TABLE) == 0 {
            return None;
        }
        let row = self.row(FIELD_TABLE, rid)?;
        let flags = rd_u16(row, 0)?;
        let name_index = Self::index(row, 2, self.str_w)?;
        let signature = Self::index(row, 2 + self.str_w, self.blob_w)?;
        Some(FieldRow {
            rid,
            flags: u32::from(flags),
            name: self.string(name_index),
            signature,
        })
    }

    /// One MethodDef row (1-based rid).
    pub fn method_def(&self, rid: usize) -> Option<MethodRow> {
        if self.valid & (1 << METHOD_DEF_TABLE) == 0 {
            return None;
        }
        let row = self.row(METHOD_DEF_TABLE, rid)?;
        let rva = rd_u32(row, 0)?;
        let impl_flags = rd_u16(row, 4)?;
        let flags = rd_u16(row, 6)?;
        let name_index = Self::index(row, 8, self.str_w)?;
        let signature = Self::index(row, 8 + self.str_w, self.blob_w)?;
        Some(MethodRow {
            rid,
            rva,
            impl_flags,
            flags,
            name: self.string(name_index),
            signature,
        })
    }

    /// One MemberRef row (1-based rid).
    pub fn member_ref(&self, rid: usize) -> Option<MemberRefRow> {
        if self.valid & (1 << MEMBER_REF_TABLE) == 0 {
            return None;
        }
        let row = self.row(MEMBER_REF_TABLE, rid)?;
        let parent_width = self.coded_width(3, &[0x02, 0x01, 0x1a, 0x06, 0x1b]);
        let parent = Self::index(row, 0, parent_width)?;
        let name_index = Self::index(row, parent_width, self.str_w)?;
        let signature = Self::index(row, parent_width + self.str_w, self.blob_w)?;
        Some(MemberRefRow {
            rid,
            parent,
            name: self.string(name_index),
            signature,
        })
    }

    /// The MethodDefOrRef token a MethodSpec row (1-based rid) names.
    pub fn method_spec_target(&self, rid: usize) -> Option<u32> {
        if self.valid & (1 << METHOD_SPEC_TABLE) == 0 {
            return None;
        }
        let row = self.row(METHOD_SPEC_TABLE, rid)?;
        let width = self.coded_width(1, &[0x06, 0x0a]);
        let encoded = Self::index(row, 0, width)?;
        let table = if encoded & 1 == 0 { METHOD_DEF_TABLE } else { MEMBER_REF_TABLE };
        let target_rid = (encoded >> 1) as usize;
        if target_rid == 0 {
            return None;
        }
        Some((table as u32) << 24 | target_rid as u32)
    }

    /// Resolve a TypeDefOrRef token (raw coded index with the tag in the low
    /// two bits, or a full token) to its namespace-qualified name.
    pub fn type_name(&self, token: u32) -> Option<String> {
        let tag = token & 3;
        let rid = (token >> 2) as usize;
        match tag {
            0 => {
                let row = self.type_def(rid)?;
                Some(row.display_name())
            }
            1 => {
                let (namespace, name) = self.type_ref(rid)?;
                Some(if namespace.is_empty() {
                    name
                } else {
                    format!("{namespace}.{name}")
                })
            }
            2 => {
                // TypeSpec: a blob; report its length, not a name.
                if self.valid & (1 << 0x1b) == 0 {
                    return None;
                }
                let row = self.row(0x1b, rid)?;
                let blob_index = Self::index(row, 0, self.blob_w)?;
                let data = self.blob(blob_index)?;
                Some(format!("TypeSpec({} bytes)", data.len()))
            }
            _ => None,
        }
    }

    /// Resolve a member_parent coded index (MemberRef Class column) to the
    /// owning type name, when it names a type table.
    pub fn parent_type_name(&self, parent: u32) -> Option<String> {
        let tag = parent & 7;
        let rid = (parent >> 3) as usize;
        let type_tag = match tag {
            0 => 0u32, // TypeDef
            1 => 1u32, // TypeRef
            4 => 2u32, // TypeSpec
            _ => return None,
        };
        self.type_name(type_tag | (rid as u32) << 2)
    }

    /// The module name from the Module table.
    pub fn module_name(&self) -> Option<String> {
        if self.valid & (1 << MODULE_TABLE) == 0 {
            return None;
        }
        let row = self.row(MODULE_TABLE, 1)?;
        let name_index = Self::index(row, 2, self.str_w)?;
        Some(self.string(name_index))
    }

    /// The declaring type display name of every MethodDef row, indexed by
    /// rid-1. None when the MethodList ranges do not attribute the row.
    pub fn method_owners(&self) -> Vec<Option<String>> {
        let type_count = self.row_count(TYPE_DEF_TABLE);
        let method_count = self.row_count(METHOD_DEF_TABLE);
        let mut owners: Vec<Option<String>> = vec![None; method_count];
        if type_count == 0 || self.valid & (1 << TYPE_DEF_TABLE) == 0 {
            return owners;
        }
        let mut starts: Vec<(usize, String)> = Vec::with_capacity(type_count);
        for rid in 1..=type_count {
            let Some(row) = self.type_def(rid) else {
                continue;
            };
            starts.push((row.method_list as usize, row.display_name()));
        }
        for method_rid in 1..=method_count {
            for position in (0..starts.len()).rev() {
                if method_rid >= starts[position].0 {
                    owners[method_rid - 1] = Some(starts[position].1.clone());
                    break;
                }
            }
        }
        owners
    }

    /// Every Constant row keyed by its Field rid: the element type and the
    /// raw value blob.
    pub fn field_constants(&self) -> Vec<(usize, u8, Vec<u8>)> {
        let mut out = Vec::new();
        if self.valid & (1 << CONSTANT_TABLE) == 0 {
            return out;
        }
        let parent_width = self.coded_width(2, &[0x04, 0x08, 0x17]);
        for rid in 1..=self.row_count(CONSTANT_TABLE) {
            let Some(row) = self.row(CONSTANT_TABLE, rid) else {
                continue;
            };
            let elem_type = row[0];
            // Per ECMA-335 II.22.9, Constant rows carry a 1-byte zero padding
            // between Type (offset 0) and Parent (offset 2).
            let parent = match Self::index(row, 2, parent_width) {
                Some(value) => value,
                None => continue,
            };
            if parent & 3 != 0 {
                // HasConstant tag 0 is the Field table.
                continue;
            }
            let field_rid = (parent >> 2) as usize;
            let blob_index = match Self::index(row, 2 + parent_width, self.blob_w) {
                Some(value) => value,
                None => continue,
            };
            let Some(data) = self.blob(blob_index) else {
                continue;
            };
            out.push((field_rid, elem_type, data.to_vec()));
        }
        out
    }

    /// The value-type parameters of one method signature blob: one entry per
    /// declared parameter, Some((table, rid)) only for a parameter whose type
    /// is exactly ELEMENT_TYPE_VALUETYPE naming a type; None otherwise. This
    /// mirrors the upstream value-type-parameter reader.
    pub fn value_type_parameters(&self, sig: &[u8]) -> Option<Vec<Option<(usize, usize)>>> {
        let mut at = 0usize;
        let convention = sig_byte(sig, &mut at)?;
        if !matches!(convention & 0x0f, 0 | 5) || convention & 0xc0 != 0 {
            return None;
        }
        if convention & 0x10 != 0 {
            let arity = sig_unsigned(sig, &mut at)?;
            if arity == 0 {
                return None;
            }
        }
        let count = sig_unsigned(sig, &mut at)?;
        if count as usize > sig.len() {
            return None;
        }
        // The return type is read and discarded; only parameters matter.
        sig_modifiers(sig, &mut at)?;
        if sig.get(at) == Some(&0x01) {
            sig_byte(sig, &mut at)?;
        } else {
            sig_type(sig, &mut at, 0)?;
        }
        let mut parameters = Vec::with_capacity(count as usize);
        for _ in 0..count {
            if sig.get(at) == Some(&0x41) && (convention & 0x0f) == 5 {
                // VARARG sentinel.
                sig_byte(sig, &mut at)?;
            }
            sig_modifiers(sig, &mut at)?;
            if sig.get(at) == Some(&0x10) {
                sig_byte(sig, &mut at)?; // BYREF
            }
            let (kinds, operand) = sig_type(sig, &mut at, 0)?;
            let coordinate = if kinds.len() == 1 && kinds[0] == 0x11 {
                operand.and_then(|token| decode_type_def_or_ref(token as u32))
            } else {
                None
            };
            parameters.push(coordinate);
        }
        Some(parameters)
    }
}

fn sig_byte(sig: &[u8], at: &mut usize) -> Option<u8> {
    let byte = *sig.get(*at)?;
    *at += 1;
    Some(byte)
}

fn sig_unsigned(sig: &[u8], at: &mut usize) -> Option<u64> {
    let (value, used) = compressed_uint(sig, *at)?;
    *at += used;
    Some(value)
}

/// Consume the custom-modifier prefixes (0x1f, 0x20) that may precede a type.
fn sig_modifiers(sig: &[u8], at: &mut usize) -> Option<()> {
    while matches!(sig.get(*at), Some(0x1f) | Some(0x20)) {
        sig_byte(sig, at)?;
        let token = sig_unsigned(sig, at)?;
        if token >> 2 == 0 || token >> 2 > 0x00ff_ffff {
            return None;
        }
    }
    Some(())
}

/// Read one signature type: the element-kind chain it names and the last
/// TypeDefOrRef operand it carries, with the modifier kinds stripped. The
/// chain is what the upstream single-value-type filter tests.
fn sig_type(sig: &[u8], at: &mut usize, depth: u8) -> Option<(Vec<u8>, Option<u64>)> {
    if depth == 32 {
        return None;
    }
    sig_modifiers(sig, at)?;
    let kind = sig_byte(sig, at)?;
    match kind {
        0x01..=0x0e | 0x18 | 0x19 | 0x1c => Some((vec![kind], None)),
        0x0f => {
            // PTR: void* carries 0x01, anything else is a nested type.
            sig_modifiers(sig, at)?;
            if sig.get(*at) == Some(&0x01) {
                sig_byte(sig, at)?;
                Some((vec![kind], None))
            } else {
                let (mut kinds, operand) = sig_type(sig, at, depth + 1)?;
                kinds.push(kind);
                Some((kinds, operand))
            }
        }
        0x11 | 0x12 => {
            let token = sig_unsigned(sig, at)?;
            if token >> 2 == 0 || token >> 2 > 0x00ff_ffff {
                return None;
            }
            Some((vec![kind], Some(token)))
        }
        0x13 | 0x1e => {
            sig_unsigned(sig, at)?;
            Some((vec![kind], None))
        }
        0x14 => {
            // ARRAY: the element type, then rank and bounds.
            let (mut kinds, operand) = sig_type(sig, at, depth + 1)?;
            kinds.push(kind);
            let rank = sig_unsigned(sig, at)?;
            let sizes = sig_unsigned(sig, at)?;
            if rank == 0 || sizes > rank {
                return None;
            }
            for _ in 0..sizes {
                sig_unsigned(sig, at)?;
            }
            let lower = sig_unsigned(sig, at)?;
            if lower > rank {
                return None;
            }
            for _ in 0..lower {
                sig_unsigned(sig, at)?;
            }
            Some((kinds, operand))
        }
        0x15 => {
            // GENERICINST: a class or value type, then its arguments.
            let class = sig_byte(sig, at)?;
            if !matches!(class, 0x11 | 0x12) {
                return None;
            }
            let token = sig_unsigned(sig, at)?;
            if token >> 2 == 0 || token >> 2 > 0x00ff_ffff {
                return None;
            }
            let arguments = sig_unsigned(sig, at)?;
            if arguments == 0 {
                return None;
            }
            let mut kinds = vec![class];
            for _ in 0..arguments {
                let (mut nested, _) = sig_type(sig, at, depth + 1)?;
                kinds.append(&mut nested);
            }
            Some((kinds, Some(token)))
        }
        0x10 | 0x1d => {
            // BYREF or BYLIKE wraps one type.
            let (kinds, operand) = sig_type(sig, at, depth + 1)?;
            Some((kinds, operand))
        }
        _ => None,
    }
}


/// The element-type name the tree's signature grammar prints.
pub fn element_type_name(kind: u8) -> Option<&'static str> {
    Some(match kind {
        0x01 => "void",
        0x02 => "bool",
        0x03 => "char",
        0x04 => "i1",
        0x05 => "u1",
        0x06 => "i2",
        0x07 => "u2",
        0x08 => "i4",
        0x09 => "u4",
        0x0a => "i8",
        0x0b => "u8",
        0x0c => "r4",
        0x0d => "r8",
        0x0e => "string",
        0x18 => "native-int",
        0x19 => "native-uint",
        0x1c => "object",
        _ => return None,
    })
}

/// The first element kind of a field signature blob.
pub fn signature_field_kind(sig: &[u8]) -> Option<u8> {
    // A field signature is 0x06 (FIELD), then the hazar type flag byte, then
    // the type. Only the kind of the declared type is needed here.
    if sig.first() != Some(&0x06) {
        return None;
    }
    let mut at = 2usize;
    while matches!(sig.get(at), Some(0x1f) | Some(0x20)) {
        at += 1;
        let (_, used) = compressed_uint(sig, at)?;
        at += used;
    }
    sig.get(at).copied()
}

/// Decode one Constant row value to the text the inventory prints: decimal
/// for every integer kind, the decoded text for a string, and None for the
/// kinds the upstream reader does not report.
pub fn constant_text(elem_type: u8, data: &[u8]) -> Option<String> {
    let le = |at: usize, len: usize| -> Option<u64> {
        let mut buffer = [0u8; 8];
        if at + len > data.len() {
            return None;
        }
        buffer[..len].copy_from_slice(&data[at..at + len]);
        Some(u64::from_le_bytes(buffer))
    };
    Some(match elem_type {
        // BOOLEAN: the upstream reader decodes it to a boolean and reports it
        // out of its number-or-string member window, so it is not reported.
        0x02 => return None,
        0x03 => {
            // CHAR
            let value = le(0, 2)?;
            char::from_u32(value as u32).map(|c| c.to_string())?
        }
        0x04 => (le(0, 1)? as i8).to_string(),
        0x05 => le(0, 1)?.to_string(),
        0x06 => (le(0, 2)? as i16).to_string(),
        0x07 => le(0, 2)?.to_string(),
        0x08 => (le(0, 4)? as i32).to_string(),
        0x09 => le(0, 4)?.to_string(),
        0x0a => (le(0, 8)? as i64).to_string(),
        0x0b => le(0, 8)?.to_string(),
        0x0c => {
            let raw = le(0, 4)? as u32;
            format_r4(raw)
        }
        0x0d => {
            let raw = le(0, 8)?;
            format_r8(raw)
        }
        0x0e => {
            // STRING: the blob holds UTF-16LE without a terminator.
            if data.len() % 2 != 0 {
                return None;
            }
            let mut out = String::new();
            for pair in data.chunks(2) {
                let code = u16::from_le_bytes([pair[0], pair[1]]);
                out.push(char::from_u32(u32::from(code)).unwrap_or('\u{fffd}'));
            }
            out
        }
        _ => return None,
    })
}

fn format_r4(raw: u32) -> String {
    format_finite(f32::from_bits(raw) as f64)
}

fn format_r8(raw: u64) -> String {
    format_finite(f64::from_bits(raw))
}

fn format_finite(value: f64) -> String {
    if value.is_nan() {
        return "NaN".to_string();
    }
    if value.is_infinite() {
        return if value > 0.0 { "Infinity" } else { "-Infinity" }.to_string();
    }
    if value == 0.0 {
        return if value.is_sign_negative() { "-0" } else { "0" }.to_string();
    }
    // A decimal rendering that round-trips through f64.
    let mut precision: usize = 1;
    loop {
        let text = format!("{value:.precision$}");
        if text.parse::<f64>() == Ok(value) {
            return text;
        }
        precision += 1;
        if precision > 32 {
            return format!("{value}");
        }
    }
}

/// Decode one TypeDefOrRef coded index to (table, rid).
pub fn decode_type_def_or_ref(encoded: u32) -> Option<(usize, usize)> {
    let tag = (encoded & 3) as usize;
    let rid = (encoded >> 2) as usize;
    let table = match tag {
        0 => TYPE_DEF_TABLE,
        1 => TYPE_REF_TABLE,
        2 => 0x1b,
        _ => return None,
    };
    if rid == 0 {
        return None;
    }
    Some((table, rid))
}

/// True when the MethodDef implementation columns name a non-IL body: a
/// native, optil or runtime code type, an unmanaged kind, a P/Invoke marker
/// or an internal call (ManagedMethodDefinitionRows.implementation). Such a
/// method is scanned and empty upstream.
pub fn native_implementation(impl_flags: u16, flags: u16) -> bool {
    impl_flags & 0x0003 != 0
        || impl_flags & 0x0004 != 0
        || flags & 0x2000 != 0
        || impl_flags & 0x1000 != 0
}

#[cfg(test)]
pub(crate) fn build_test_managed_pe(b64_descriptor: &str, guid_literal: &str) -> Vec<u8> {
    // Minimal valid ECMA-335 PE32 with a single .text section at RVA 0x2000 (raw 0x200):
    // - CLI header at RVA 0x2000 (raw 0x200), 72 bytes
    // - Method 1 (.cctor) tiny body at RVA 0x2080 (raw 0x280):
    //     ldstr <b64_descriptor> (0x72 token 0x70000001)
    //     call System.Convert::FromBase64String (0x28 token 0x0a000001)
    //     pop (0x26)
    //     ldstr <guid_literal> (0x72 token <guid_token>)
    //     pop (0x26)
    //     ret (0x2a)
    // - Metadata root (BSJB) at RVA 0x2100 (raw 0x300)
    //   Tables: Module (0x00), TypeRef (0x01), TypeDef (0x02), Field (0x04),
    //           MethodDef (0x06), MemberRef (0x0a), Constant (0x0b).

    fn push_u16(buf: &mut Vec<u8>, v: u16) {
        buf.extend_from_slice(&v.to_le_bytes());
    }
    fn push_u32(buf: &mut Vec<u8>, v: u32) {
        buf.extend_from_slice(&v.to_le_bytes());
    }
    fn push_u64(buf: &mut Vec<u8>, v: u64) {
        buf.extend_from_slice(&v.to_le_bytes());
    }
    fn add_str(heap: &mut Vec<u8>, s: &str) -> u16 {
        let off = heap.len() as u16;
        heap.extend_from_slice(s.as_bytes());
        heap.push(0);
        off
    }
    fn push_compressed_uint(heap: &mut Vec<u8>, len: usize) {
        if len <= 0x7f {
            heap.push(len as u8);
        } else if len <= 0x3fff {
            heap.push(0x80 | ((len >> 8) as u8));
            heap.push((len & 0xff) as u8);
        } else {
            heap.push(0xc0 | ((len >> 24) as u8));
            heap.push(((len >> 16) & 0xff) as u8);
            heap.push(((len >> 8) & 0xff) as u8);
            heap.push((len & 0xff) as u8);
        }
    }
    fn add_us(heap: &mut Vec<u8>, text: &str) -> u32 {
        let off = heap.len() as u32;
        let units: Vec<u16> = text.encode_utf16().collect();
        let byte_len = units.len() * 2 + 1;
        push_compressed_uint(heap, byte_len);
        for u in units {
            heap.extend_from_slice(&u.to_le_bytes());
        }
        heap.push(0);
        0x7000_0000 | off
    }
    fn add_blob(heap: &mut Vec<u8>, data: &[u8]) -> u16 {
        let off = heap.len() as u16;
        push_compressed_uint(heap, data.len());
        heap.extend_from_slice(data);
        off
    }
    fn pad4(buf: &mut Vec<u8>) {
        while buf.len() % 4 != 0 {
            buf.push(0);
        }
    }

    // Build heaps
    let mut strings_heap = vec![0u8];
    let s_module = add_str(&mut strings_heap, "Demo.dll");
    let s_system = add_str(&mut strings_heap, "System");
    let s_enum = add_str(&mut strings_heap, "Enum");
    let s_convert = add_str(&mut strings_heap, "Convert");
    let s_object = add_str(&mut strings_heap, "Object");
    let s_modtype = add_str(&mut strings_heap, "<Module>");
    let s_demo_ns = add_str(&mut strings_heap, "Demo");
    let s_feat_mode = add_str(&mut strings_heap, "FeatureMode");
    let s_refl = add_str(&mut strings_heap, "DemoReflection");
    let s_value_field = add_str(&mut strings_heap, "value__");
    let s_alpha = add_str(&mut strings_heap, "Alpha");
    let s_beta = add_str(&mut strings_heap, "Beta");
    let s_cctor = add_str(&mut strings_heap, ".cctor");
    let s_from_b64 = add_str(&mut strings_heap, "FromBase64String");
    pad4(&mut strings_heap);

    let mut us_heap = vec![0u8];
    let tok_b64 = add_us(&mut us_heap, b64_descriptor);
    let tok_guid = add_us(&mut us_heap, guid_literal);
    pad4(&mut us_heap);

    let guid_heap = vec![0u8; 16];

    let mut blob_heap = vec![0u8];
    // Field sig: FIELD(0x06) I4(0x08)
    let b_field_i4 = add_blob(&mut blob_heap, &[0x06, 0x08]);
    // Method sig: DEFAULT(0x00) param_count=0 VOID(0x01)
    let b_method_void = add_blob(&mut blob_heap, &[0x00, 0x00, 0x01]);
    // MemberRef sig: DEFAULT(0x00) param_count=1 SZARRAY(0x1d) U1(0x05) STRING(0x0e)
    let b_from_b64 = add_blob(&mut blob_heap, &[0x00, 0x01, 0x1d, 0x05, 0x0e]);
    // Constant blobs for i32 values 1 and 2
    let b_const_1 = add_blob(&mut blob_heap, &1i32.to_le_bytes());
    let b_const_2 = add_blob(&mut blob_heap, &2i32.to_le_bytes());
    pad4(&mut blob_heap);

    // CIL method body for .cctor (RVA 0x2080)
    let mut cil = Vec::new();
    cil.push(0x72); // ldstr b64
    push_u32(&mut cil, tok_b64);
    cil.push(0x28); // call FromBase64String (MemberRef rid 1)
    push_u32(&mut cil, 0x0a00_0001);
    cil.push(0x26); // pop
    cil.push(0x72); // ldstr guid
    push_u32(&mut cil, tok_guid);
    cil.push(0x26); // pop
    cil.push(0x2a); // ret
    assert!(cil.len() < 64);
    let mut method_body = vec![((cil.len() as u8) << 2) | 0x02];
    method_body.extend_from_slice(&cil);

    // Build #~ tables stream
    // Valid tables: 0x00(Module:1), 0x01(TypeRef:3), 0x02(TypeDef:3),
    //               0x04(Field:3), 0x06(MethodDef:1), 0x0a(MemberRef:1), 0x0b(Constant:2)
    let valid: u64 = (1 << 0x00)
        | (1 << 0x01)
        | (1 << 0x02)
        | (1 << 0x04)
        | (1 << 0x06)
        | (1 << 0x0a)
        | (1 << 0x0b);
    let mut tables = Vec::new();
    push_u32(&mut tables, 0); // Reserved
    tables.push(2); // MajorVersion
    tables.push(0); // MinorVersion
    tables.push(0); // HeapSizes (all 2-byte indexes)
    tables.push(1); // Reserved
    push_u64(&mut tables, valid);
    push_u64(&mut tables, 0); // Sorted
    // Row counts in table-number order
    push_u32(&mut tables, 1); // Module
    push_u32(&mut tables, 3); // TypeRef
    push_u32(&mut tables, 3); // TypeDef
    push_u32(&mut tables, 3); // Field
    push_u32(&mut tables, 1); // MethodDef
    push_u32(&mut tables, 1); // MemberRef
    push_u32(&mut tables, 2); // Constant

    // Table 0x00 Module (1 row): Generation(2) Name(2) Mvid(2) EncId(2) EncBaseId(2)
    push_u16(&mut tables, 0);
    push_u16(&mut tables, s_module);
    push_u16(&mut tables, 1);
    push_u16(&mut tables, 0);
    push_u16(&mut tables, 0);

    // Table 0x01 TypeRef (3 rows): ResolutionScope(2) TypeName(2) TypeNamespace(2)
    // rid 1: System.Enum
    push_u16(&mut tables, 0);
    push_u16(&mut tables, s_enum);
    push_u16(&mut tables, s_system);
    // rid 2: System.Convert
    push_u16(&mut tables, 0);
    push_u16(&mut tables, s_convert);
    push_u16(&mut tables, s_system);
    // rid 3: System.Object
    push_u16(&mut tables, 0);
    push_u16(&mut tables, s_object);
    push_u16(&mut tables, s_system);

    // Table 0x02 TypeDef (3 rows): Flags(4) Name(2) Namespace(2) Extends(2) FieldList(2) MethodList(2)
    // TypeDefOrRef coded index for TypeRef rid k is (k << 2) | 1
    // rid 1: <Module>
    push_u32(&mut tables, 0);
    push_u16(&mut tables, s_modtype);
    push_u16(&mut tables, 0);
    push_u16(&mut tables, 0);
    push_u16(&mut tables, 1);
    push_u16(&mut tables, 1);
    // rid 2: Demo.FeatureMode extends System.Enum (TypeRef rid 1 -> (1<<2)|1 = 5), Fields 1..=3
    push_u32(&mut tables, 0x0000_0101);
    push_u16(&mut tables, s_feat_mode);
    push_u16(&mut tables, s_demo_ns);
    push_u16(&mut tables, (1 << 2) | 1);
    push_u16(&mut tables, 1);
    push_u16(&mut tables, 1);
    // rid 3: Demo.DemoReflection extends System.Object (TypeRef rid 3 -> (3<<2)|1 = 13), Method 1
    push_u32(&mut tables, 0x0000_0101);
    push_u16(&mut tables, s_refl);
    push_u16(&mut tables, s_demo_ns);
    push_u16(&mut tables, (3 << 2) | 1);
    push_u16(&mut tables, 4);
    push_u16(&mut tables, 1);

    // Table 0x04 Field (3 rows): Flags(2) Name(2) Signature(2)
    // rid 1: value__ (instance specialname)
    push_u16(&mut tables, 0x0606);
    push_u16(&mut tables, s_value_field);
    push_u16(&mut tables, b_field_i4);
    // rid 2: Alpha (public static literal = 0x0056)
    push_u16(&mut tables, 0x0056);
    push_u16(&mut tables, s_alpha);
    push_u16(&mut tables, b_field_i4);
    // rid 3: Beta (public static literal = 0x0056)
    push_u16(&mut tables, 0x0056);
    push_u16(&mut tables, s_beta);
    push_u16(&mut tables, b_field_i4);

    // Table 0x06 MethodDef (1 row): RVA(4) ImplFlags(2) Flags(2) Name(2) Signature(2) ParamList(2)
    push_u32(&mut tables, 0x2080); // RVA of .cctor body
    push_u16(&mut tables, 0);      // IL managed
    push_u16(&mut tables, 0x1816); // static specialname rtspecialname
    push_u16(&mut tables, s_cctor);
    push_u16(&mut tables, b_method_void);
    push_u16(&mut tables, 1);

    // Table 0x0a MemberRef (1 row): Class(2) Name(2) Signature(2)
    // MemberRefParent coded index for TypeRef rid 2 (System.Convert) is (2 << 3) | 1 = 17
    push_u16(&mut tables, (2 << 3) | 1);
    push_u16(&mut tables, s_from_b64);
    push_u16(&mut tables, b_from_b64);

    // Table 0x0b Constant (2 rows): Type(1) Pad(1) Parent(2) Value(2)
    // HasConstant coded index for Field rid k is (k << 2) | 0
    // rid 1: Field 2 (Alpha) = I4(0x08) 1
    tables.push(0x08);
    tables.push(0x00);
    push_u16(&mut tables, 2 << 2);
    push_u16(&mut tables, b_const_1);
    // rid 2: Field 3 (Beta) = I4(0x08) 2
    tables.push(0x08);
    tables.push(0x00);
    push_u16(&mut tables, 3 << 2);
    push_u16(&mut tables, b_const_2);
    pad4(&mut tables);

    // Assemble BSJB metadata root
    let streams: [(&str, &[u8]); 5] = [
        ("#~", &tables),
        ("#Strings", &strings_heap),
        ("#US", &us_heap),
        ("#GUID", &guid_heap),
        ("#Blob", &blob_heap),
    ];
    let version = b"v4.0.30319\0\0"; // 12 bytes, 4-byte aligned
    let mut header_len = 16 + version.len() + 4;
    for (name, _) in &streams {
        let mut nlen = name.len() + 1;
        nlen = (nlen + 3) & !3;
        header_len += 8 + nlen;
    }

    let mut meta = Vec::new();
    meta.extend_from_slice(b"BSJB");
    push_u16(&mut meta, 1); // Major
    push_u16(&mut meta, 1); // Minor
    push_u32(&mut meta, 0); // Reserved
    push_u32(&mut meta, version.len() as u32);
    meta.extend_from_slice(version);
    push_u16(&mut meta, 0); // Flags
    push_u16(&mut meta, streams.len() as u16);

    let mut stream_off = header_len;
    for (name, data) in &streams {
        push_u32(&mut meta, stream_off as u32);
        push_u32(&mut meta, data.len() as u32);
        meta.extend_from_slice(name.as_bytes());
        meta.push(0);
        pad4(&mut meta);
        stream_off += data.len();
    }
    assert_eq!(meta.len(), header_len);
    for (_, data) in &streams {
        meta.extend_from_slice(data);
    }

    // Assemble PE32 file
    let text_raw_off = 0x200usize;
    let text_rva = 0x2000u32;
    let meta_rel = 0x100usize;
    let text_raw_size = ((meta_rel + meta.len() + 0x1ff) / 0x200) * 0x200;
    let mut pe = vec![0u8; text_raw_off + text_raw_size];

    // DOS header
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());

    // PE signature + COFF header at 0x80
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x84..0x86].copy_from_slice(&0x014cu16.to_le_bytes()); // i386
    pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    pe[0x94..0x96].copy_from_slice(&0xe0u16.to_le_bytes()); // OptionalHeader size = 224
    pe[0x96..0x98].copy_from_slice(&0x2102u16.to_le_bytes()); // DLL + 32-bit

    // Optional header PE32 at 0x98
    let opt = 0x98usize;
    pe[opt..opt + 2].copy_from_slice(&0x010bu16.to_le_bytes()); // PE32 magic
    pe[opt + 56..opt + 60].copy_from_slice(&(0x2000u32 + text_raw_size as u32).to_le_bytes()); // SizeOfImage
    pe[opt + 60..opt + 64].copy_from_slice(&(text_raw_off as u32).to_le_bytes()); // SizeOfHeaders
    pe[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
    // Data directory 14 (COM/CLI descriptor) at opt + 96 + 14*8 = opt + 208
    pe[opt + 208..opt + 212].copy_from_slice(&text_rva.to_le_bytes());
    pe[opt + 212..opt + 216].copy_from_slice(&72u32.to_le_bytes());

    // Section header .text at 0x98 + 0xe0 = 0x178
    let sh = opt + 0xe0;
    pe[sh..sh + 5].copy_from_slice(b".text");
    pe[sh + 8..sh + 12].copy_from_slice(&(text_raw_size as u32).to_le_bytes()); // VirtualSize
    pe[sh + 12..sh + 16].copy_from_slice(&text_rva.to_le_bytes()); // VirtualAddress
    pe[sh + 16..sh + 20].copy_from_slice(&(text_raw_size as u32).to_le_bytes()); // SizeOfRawData
    pe[sh + 20..sh + 24].copy_from_slice(&(text_raw_off as u32).to_le_bytes()); // PointerToRawData
    pe[sh + 36..sh + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // CODE|EXEC|READ

    // CLI header (IMAGE_COR20_HEADER) at text_raw_off
    pe[text_raw_off..text_raw_off + 4].copy_from_slice(&72u32.to_le_bytes()); // cb
    pe[text_raw_off + 4..text_raw_off + 6].copy_from_slice(&2u16.to_le_bytes()); // MajorRuntimeVersion
    pe[text_raw_off + 6..text_raw_off + 8].copy_from_slice(&5u16.to_le_bytes()); // MinorRuntimeVersion
    pe[text_raw_off + 8..text_raw_off + 12]
        .copy_from_slice(&(text_rva + meta_rel as u32).to_le_bytes()); // MetaData RVA
    pe[text_raw_off + 12..text_raw_off + 16].copy_from_slice(&(meta.len() as u32).to_le_bytes());
    pe[text_raw_off + 16..text_raw_off + 20].copy_from_slice(&1u32.to_le_bytes()); // ILONLY

    // Method body at raw 0x280 (RVA 0x2080)
    pe[text_raw_off + 0x80..text_raw_off + 0x80 + method_body.len()].copy_from_slice(&method_body);
    // Metadata root at raw 0x300 (RVA 0x2100)
    pe[text_raw_off + meta_rel..text_raw_off + meta_rel + meta.len()].copy_from_slice(&meta);

    pe
}