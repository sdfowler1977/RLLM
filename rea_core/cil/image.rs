//! Bounded reading of a managed PE image: the PE/CLI headers, the metadata
//! root and its `#~`/`#Strings`/`#Blob`/`#US` streams, the ECMA-335 table
//! stream, and the method-signature grammar.
//!
//! This module reads structure out of the artifact bytes. It resolves the
//! tokens a decompiler names — a method, field or type token becomes the
//! declaring name — and parses method and local signatures just far enough to
//! count parameters, detect the implicit `this`, and count locals. Nothing is
//! loaded, linked, verified or executed, and no external tool is consulted.

use crate::Result;

/// Largest managed image this lane reads.
pub const MAX_IMAGE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
struct Section {
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_offset: u32,
}

#[derive(Clone, Copy, Debug)]
struct Heap {
    string: usize,
    guid: usize,
    blob: usize,
    uncompressed: bool,
}

/// One MethodDef row, already resolved to its parts.
#[derive(Clone, Debug)]
pub struct MethodDefInfo {
    /// 1-based MethodDef row id (the token rid).
    pub rid: usize,
    /// The body RVA; zero when the method has no body (abstract, P/Invoke).
    pub rva: u32,
    /// The MethodDef.Flags column.
    pub flags: u16,
    /// The method name from `#Strings`.
    pub name: String,
    /// The `#Blob` index of the method signature.
    pub signature: u32,
}

/// The stack shape of one call target.
#[derive(Clone, Copy, Debug)]
pub struct CallShape {
    /// Declared parameters, excluding the implicit `this`.
    pub parameter_count: usize,
    /// True when the target takes an implicit `this`.
    pub has_this: bool,
    /// Evaluation-stack slots the call pushes (1, or 0 for void).
    pub return_slots: usize,
}

/// A parsed managed image.
pub struct Image {
    file_bytes: Vec<u8>,
    sections: Vec<Section>,
    /// The COFF machine field of the image.
    pub machine: u16,
    pub metadata_version: String,
    strings_at: (usize, usize),
    blobs_at: (usize, usize),
    us_at: (usize, usize),
    tables_at: (usize, usize),
    valid: u64,
    rows: [u32; 64],
    /// Absolute file offset of each table's row data; `None` when absent.
    table_at: [Option<usize>; 64],
    heap: Heap,
    str_w: usize,
    blob_w: usize,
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

impl Image {
    /// Parse a managed PE image from its full file bytes.
    pub fn parse(file_bytes: Vec<u8>) -> Result<Image> {
        if file_bytes.len() > MAX_IMAGE_BYTES {
            return Err(format!(
                "The managed image is {} bytes, above the {} byte reader bound.",
                file_bytes.len(),
                MAX_IMAGE_BYTES
            ));
        }
        if file_bytes.get(0..2) != Some(b"MZ") {
            return Err("The file is not a PE image: the DOS header is absent.".into());
        }
        let lfanew = rd_u32(&file_bytes, 0x3c).ok_or("The PE image header pointer is truncated.")? as usize;
        if file_bytes.get(lfanew..lfanew + 4) != Some(b"PE\0\0") {
            return Err("The file is not a PE image: the PE signature is absent.".into());
        }
        let coff = lfanew + 4;
        let section_count = rd_u16(&file_bytes, coff + 2).ok_or("The COFF section count is truncated.")? as usize;
        let opt_size = rd_u16(&file_bytes, coff + 16).ok_or("The optional header size is truncated.")? as usize;
        let opt = coff + 20;
        let magic = rd_u16(&file_bytes, opt).ok_or("The optional header magic is truncated.")?;
        let wide = match magic {
            0x10b => false,
            0x20b => true,
            _ => return Err(format!("The optional header magic {magic:#x} is neither PE32 nor PE32+.")),
        };
        let dir_base = if wide { 112 } else { 96 };
        let entry_at = dir_base + 14 * 8;
        let section_table = opt + opt_size;
        // Data-directory entry 14 is the CLI header.
        let cli_rva = rd_u32(&file_bytes, opt + entry_at).ok_or("The CLI data directory is truncated.")?;
        let cli_off = rva_to_offset(&sections_of(&file_bytes, section_table, section_count)?, cli_rva)
            .ok_or("The CLI header RVA does not map into the file.")?;
        let metadata_rva = rd_u32(&file_bytes, cli_off + 8).ok_or("The CLI header metadata RVA is truncated.")?;
        let metadata_size = rd_u32(&file_bytes, cli_off + 12).ok_or("The CLI header metadata size is truncated.")?;
        let machine = rd_u16(&file_bytes, coff + 4).ok_or("The COFF machine field is truncated.")?;
        let metadata = read_metadata(&file_bytes, metadata_rva, metadata_size, machine)?;
        Ok(metadata)
    }

    /// Translate an RVA to a file offset.
    pub fn offset_of(&self, rva: u32) -> Option<usize> {
        rva_to_offset(&self.sections, rva)
    }

    /// Copy `len` bytes starting at `rva`, translating across section headers
    /// so a body that straddles a section boundary still reads contiguously.
    pub fn map_range(&self, rva: u32, len: usize) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        let mut cursor = 0usize;
        while out.len() < len {
            let rva_now = (rva as usize).checked_add(cursor)?;
            let off = self.offset_of(rva_now as u32)?;
            let mut avail = None;
            for section in &self.sections {
                let va = section.virtual_address as usize;
                let span = section.virtual_size.max(section.raw_size) as usize;
                if rva_now >= va && rva_now < va + span {
                    avail = Some(va + span - rva_now);
                    break;
                }
            }
            let avail = avail?;
            let want = len - out.len();
            let take = want.min(avail);
            if take == 0 {
                return None;
            }
            let end = off.checked_add(take)?;
            if end > self.file_bytes.len() {
                return None;
            }
            out.extend_from_slice(&self.file_bytes[off..end]);
            cursor = cursor.checked_add(take)?;
        }
        Some(out)
    }

    fn strings(&self) -> &[u8] {
        let (at, len) = self.strings_at;
        &self.file_bytes[at..at + len]
    }

    fn blobs(&self) -> &[u8] {
        let (at, len) = self.blobs_at;
        &self.file_bytes[at..at + len]
    }

    fn us(&self) -> &[u8] {
        let (at, len) = self.us_at;
        &self.file_bytes[at..at + len]
    }

    fn tables(&self) -> &[u8] {
        let (at, len) = self.tables_at;
        &self.file_bytes[at..at + len]
    }

    /// Read one heap index (2 or 4 bytes) out of a table row.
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

    /// The bytes of one table row (1-based rid), bounded to the table stream.
    fn row(&self, table: usize, rid: usize) -> Option<&[u8]> {
        if rid == 0 || rid > self.row_count(table) {
            return None;
        }
        let at = self.table_at[table]?;
        let stride = self.row_size(table)?;
        let start = at + (rid - 1) * stride;
        let tables = self.tables();
        let base = self.tables_at.0;
        let end = start + stride;
        if end > base + tables.len() {
            return None;
        }
        Some(&self.file_bytes[start..end])
    }

    fn row_size(&self, table: usize) -> Option<usize> {
        let heap = self.heap;
        let rows = &self.rows;
        let str_w = heap.string;
        let guid = heap.guid;
        let blob = heap.blob;
        let t = |t: usize| simple(rows, t, heap);
        let c = |bits: u32, tables: &[usize]| coded(rows, bits, tables, heap);
        let resolution = c(2, &[0x00, 0x1a, 0x23, 0x01]);
        let type_def_or_ref = c(2, &[0x02, 0x01, 0x1b]);
        let has_constant = c(2, &[0x04, 0x08, 0x17]);
        let has_custom = c(
            5,
            &[
                0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0a, 0x00, 0x0e, 0x17, 0x14, 0x11, 0x1a, 0x1b, 0x20, 0x23, 0x26,
                0x27, 0x28, 0x2a, 0x2c, 0x2b,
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
        Some(match table {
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

    fn method_def(&self, rid: usize) -> Option<MethodDefInfo> {
        if self.valid & (1 << 0x06) == 0 {
            return None;
        }
        let row = self.row(0x06, rid)?;
        let rva = rd_u32(row, 0)?;
        let flags = rd_u16(row, 6)?;
        let name_index = Image::index(row, 8, self.str_w)?;
        let signature = Image::index(row, 8 + self.str_w, self.blob_w)?;
        Some(MethodDefInfo {
            rid,
            rva,
            flags,
            name: self.string(name_index),
            signature,
        })
    }

    /// Resolve a method token (upper byte `0x06`) or a bare MethodDef rid.
    pub fn method_by_token(&self, token: u32) -> Option<MethodDefInfo> {
        let rid = if token >> 24 == 0x06 {
            (token & 0x00ff_ffff) as usize
        } else {
            token as usize
        };
        if rid == 0 || rid > self.row_count(0x06) {
            return None;
        }
        self.method_def(rid)
    }

    /// Every MethodDef rid whose name matches, in row order.
    pub fn methods_named(&self, name: &str) -> Vec<usize> {
        let mut found = Vec::new();
        for rid in 1..=self.row_count(0x06) {
            if let Some(method) = self.method_def(rid) {
                if method.name == name {
                    found.push(rid);
                }
            }
        }
        found
    }

    /// The number of MethodDef rows.
    pub fn method_count(&self) -> usize {
        self.row_count(0x06)
    }

    /// The declared type of a MethodDef, from the TypeDef MethodList ranges.
    pub fn declaring_type(&self, rid: usize) -> Option<String> {
        if self.valid & (1 << 0x02) == 0 || self.valid & (1 << 0x06) == 0 {
            return None;
        }
        let type_count = self.row_count(0x02);
        if type_count == 0 {
            return None;
        }
        let method_index = rid.checked_sub(1)?;
        let mut starts: Vec<usize> = Vec::with_capacity(type_count);
        for row_rid in 1..=type_count {
            let row = self.row(0x02, row_rid)?;
            let offset = 4 + self.str_w * 2 + self.coded_width(2, &[0x02, 0x01, 0x1b]) + simple(&self.rows, 0x04, self.heap);
            let method_list = Image::index(row, offset, self.simple_width(0x06))? as usize;
            starts.push(method_list);
        }
        // Find the type whose MethodList range covers the method index.
        for position in (0..starts.len()).rev() {
            if method_index >= starts[position] {
                let row_rid = position + 1;
                let row = self.row(0x02, row_rid)?;
                let name = self.string(Image::index(row, 4, self.str_w)?);
                let namespace = self.string(Image::index(row, 4 + self.str_w, self.str_w)?);
                let qualified = if namespace.is_empty() { name } else { format!("{namespace}.{name}") };
                return Some(qualified);
            }
        }
        None
    }

    fn simple_width(&self, table: usize) -> usize {
        simple(&self.rows, table, self.heap)
    }

    fn coded_width(&self, tag_bits: u32, tables: &[usize]) -> usize {
        coded(&self.rows, tag_bits, tables, self.heap)
    }

    /// Resolve a TypeDefOrRef token (used by the value-type and cast opcodes
    /// and by `ldtoken`) to a qualified type name.
    pub fn type_name(&self, token: u32) -> Option<String> {
        let tag = token & 3;
        let rid = (token >> 2) as usize;
        match tag {
            0 => {
                // TypeDef
                let row = self.row(0x02, rid)?;
                let name = self.string(Image::index(row, 4, self.str_w)?);
                let namespace = self.string(Image::index(row, 4 + self.str_w, self.str_w)?);
                Some(if namespace.is_empty() { name } else { format!("{namespace}.{name}") })
            }
            1 => {
                // TypeRef
                let row = self.row(0x01, rid)?;
                let resolution = self.coded_width(2, &[0x00, 0x1a, 0x23, 0x01]);
                let name = self.string(Image::index(row, resolution, self.str_w)?);
                let namespace = self.string(Image::index(row, resolution + self.str_w, self.str_w)?);
                Some(if namespace.is_empty() { name } else { format!("{namespace}.{name}") })
            }
            2 => {
                // TypeSpec: a blob index; report the blob length, not a name.
                let row = self.row(0x1b, rid)?;
                let blob = Image::index(row, 0, self.blob_w)?;
                let data = self.blob(blob)?;
                Some(format!("TypeSpec(blob {})", hex(data)))
            }
            _ => None,
        }
    }

    /// Resolve a field token (Field or MemberRef) to a name.
    pub fn field_name(&self, token: u32) -> Option<String> {
        match token >> 24 {
            0x04 => {
                let row = self.row(0x04, (token & 0x00ff_ffff) as usize)?;
                let name = Image::index(row, 2, self.str_w)?;
                Some(self.string(name))
            }
            0x0a => {
                let row = self.row(0x0a, (token & 0x00ff_ffff) as usize)?;
                let parent = self.coded_width(3, &[0x02, 0x01, 0x1a, 0x06, 0x1b]);
                let name = Image::index(row, parent, self.str_w)?;
                Some(self.string(name))
            }
            _ => None,
        }
    }

    /// Resolve a method token (MethodDef, MemberRef or MethodSpec) to the
    /// callee name and, when the target is a MemberRef, its owning type.
    pub fn method_target(&self, token: u32) -> Option<(String, Option<String>)> {
        match token >> 24 {
            0x06 => {
                let method = self.method_def((token & 0x00ff_ffff) as usize)?;
                Some((method.name, self.declaring_type(method.rid)))
            }
            0x0a => {
                let row = self.row(0x0a, (token & 0x00ff_ffff) as usize)?;
                let parent_width = self.coded_width(3, &[0x02, 0x01, 0x1a, 0x06, 0x1b]);
                let parent = Image::index(row, 0, parent_width)?;
                let name = Image::index(row, parent_width, self.str_w)?;
                let owner = self.parent_type_name(parent);
                Some((self.string(name), owner))
            }
            0x2b => {
                // MethodSpec: unwrap the base MethodDefOrRef and reuse its name.
                let row = self.row(0x2b, (token & 0x00ff_ffff) as usize)?;
                let base_width = self.coded_width(1, &[0x06, 0x0a]);
                let encoded = Image::index(row, 0, base_width)?;
                let table = if encoded & 1 == 0 { 0x06 } else { 0x0a };
                let rid = (encoded >> 1) as usize;
                if rid == 0 {
                    return None;
                }
                let base_token = ((table as u32) << 24) | (rid as u32);
                self.method_target(base_token)
            }
            _ => None,
        }
    }

    fn parent_type_name(&self, parent: u32) -> Option<String> {
        // A MemberRef parent is a member_parent coded index (3 tag bits over
        // TypeDef, TypeRef, Module, MethodDef, TypeSpec). Only the three type
        // tables name an owning type; a MethodDef parent is a vararg call site
        // and a Module parent has no type, so both resolve to no owner.
        let tag = parent & 7;
        let rid = (parent >> 3) as usize;
        let type_tag = match tag {
            0 => 0u32, // TypeDef
            1 => 1u32, // TypeRef
            4 => 2u32, // TypeSpec
            _ => return None,
        };
        self.type_name(type_tag | ((rid as u32) << 2))
    }

    /// The signature blob of a MethodDef.
    pub fn method_signature(&self, rid: usize) -> Option<&[u8]> {
        let method = self.method_def(rid)?;
        self.blob(method.signature)
    }

    /// The stack shape of a call target named by a method token.
    pub fn call_shape(&self, token: u32) -> Option<CallShape> {
        match token >> 24 {
            0x06 => {
                let method = self.method_def((token & 0x00ff_ffff) as usize)?;
                let signature = self.blob(method.signature)?;
                let shape = Sig::from(signature).call_shape(Some(method.flags))?;
                Some(shape)
            }
            0x0a => {
                let row = self.row(0x0a, (token & 0x00ff_ffff) as usize)?;
                let parent_width = self.coded_width(3, &[0x02, 0x01, 0x1a, 0x06, 0x1b]);
                let blob = Image::index(row, parent_width + self.str_w, self.blob_w)?;
                let signature = self.blob(blob)?;
                Sig::from(signature).call_shape(None)
            }
            0x2b => {
                let row = self.row(0x2b, (token & 0x00ff_ffff) as usize)?;
                let base_width = self.coded_width(1, &[0x06, 0x0a]);
                let encoded = Image::index(row, 0, base_width)?;
                let table = if encoded & 1 == 0 { 0x06 } else { 0x0a };
                let rid = (encoded >> 1) as usize;
                if rid == 0 {
                    return None;
                }
                self.call_shape(((table as u32) << 24) | (rid as u32))
            }
            _ => None,
        }
    }

    /// The argument count and return slots of the method being decompiled.
    pub fn own_shape(&self, rid: usize) -> Option<(usize, usize)> {
        let method = self.method_def(rid)?;
        let signature = self.blob(method.signature)?;
        Sig::from(signature).method_shape(method.flags)
    }

    /// The local-variable count a fat-header local-signature token names.
    pub fn local_count(&self, local_sig: u32) -> Option<usize> {
        if local_sig == 0 {
            return Some(0);
        }
        if self.valid & (1 << 0x11) == 0 {
            return None;
        }
        let table = local_sig >> 24;
        let rid = (local_sig & 0x00ff_ffff) as usize;
        if table != 0x11 || rid == 0 || rid > self.row_count(0x11) {
            return None;
        }
        let row = self.row(0x11, rid)?;
        let blob = Image::index(row, 0, self.blob_w)?;
        let signature = self.blob(blob)?;
        Sig::from(signature).local_count()
    }

    /// Read a `#US` user string named by an `ldstr` token.
    pub fn us_string(&self, token: u32) -> Option<String> {
        let index = (token & 0x00ff_ffff) as usize;
        let heap = self.us();
        if index == 0 || index >= heap.len() {
            return None;
        }
        let (len, used) = compressed_uint(heap, index)?;
        let start = index + used;
        let end = start.checked_add(len as usize)?;
        if end > heap.len() || len < 2 {
            return None;
        }
        // A #US entry is a compressed length, then a fat/thin header byte and
        // UTF-16 bytes. The low two bits of the first byte give the header
        // width; the characters follow it.
        let first = heap[start];
        let header = match first & 3 {
            0 => 1,
            1 => 2,
            2 => 4,
            _ => return None,
        };
        if header + 2 > (end - start) {
            return None;
        }
        let chars = &heap[start + header..end.saturating_sub(1)];
        let mut out = String::new();
        let mut chunk = 0u16;
        for (position, byte) in chars.iter().enumerate() {
            if position % 2 == 0 {
                chunk = u16::from(*byte);
            } else {
                chunk |= u16::from(*byte) << 8;
                out.push(char::from_u32(u32::from(chunk)).unwrap_or('\u{fffd}'));
            }
        }
        Some(out)
    }

    /// The stack shape of a `calli` target named by a StandAloneSig token.
    pub fn calli_shape(&self, sig_token: u32) -> Option<CallShape> {
        if self.valid & (1 << 0x11) == 0 {
            return None;
        }
        let table = sig_token >> 24;
        let rid = (sig_token & 0x00ff_ffff) as usize;
        if table != 0x11 || rid == 0 || rid > self.row_count(0x11) {
            return None;
        }
        let row = self.row(0x11, rid)?;
        let blob = Image::index(row, 0, self.blob_w)?;
        let signature = self.blob(blob)?;
        Sig::from(signature).call_shape(None)
    }

    /// The module name from the Module table.
    pub fn module_name(&self) -> Option<String> {
        if self.valid & (1 << 0x00) == 0 {
            return None;
        }
        let row = self.row(0x00, 1)?;
        let name = Image::index(row, 2, self.str_w)?;
        Some(self.string(name))
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn simple(rows: &[u32; 64], table: usize, heap: Heap) -> usize {
    if heap.uncompressed || rows[table] >= 0x10000 {
        4
    } else {
        2
    }
}

fn coded(rows: &[u32; 64], tag_bits: u32, tables: &[usize], heap: Heap) -> usize {
    let limit = 1u32 << (16 - tag_bits);
    if heap.uncompressed || tables.iter().any(|table| rows[*table] >= limit) {
        4
    } else {
        2
    }
}

fn rva_to_offset(sections: &[Section], rva: u32) -> Option<usize> {
    for section in sections {
        let span = section.virtual_size.max(section.raw_size);
        if section.virtual_address <= rva && rva < section.virtual_address + span {
            let delta = rva - section.virtual_address;
            return Some((section.raw_offset + delta) as usize);
        }
    }
    None
}

fn sections_of(bytes: &[u8], section_table: usize, section_count: usize) -> Result<Vec<Section>> {
    let mut sections = Vec::new();
    for index in 0..section_count {
        let at = section_table + index * 40;
        let raw = bytes.get(at..at + 40).ok_or("A PE section header is truncated.")?;
        sections.push(Section {
            virtual_size: u32::from_le_bytes(raw[8..12].try_into().unwrap()),
            virtual_address: u32::from_le_bytes(raw[12..16].try_into().unwrap()),
            raw_size: u32::from_le_bytes(raw[16..20].try_into().unwrap()),
            raw_offset: u32::from_le_bytes(raw[20..24].try_into().unwrap()),
        });
    }
    Ok(sections)
}

/// The ECMA compressed unsigned integer. Returns the value and its width.
fn compressed_uint(bytes: &[u8], at: usize) -> Option<(u64, usize)> {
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

/// Read the metadata root and its streams, then the `#~` table stream header
/// and row counts, and compute every table's data offset.
fn read_metadata(file_bytes: &[u8], metadata_rva: u32, metadata_size: u32, machine: u16) -> Result<Image> {
    // Re-derive the section list from the file for RVA translation. The CLI
    // header was already located by the caller, but the section table offset
    // is not carried here, so recompute it from the headers.
    let lfanew = rd_u32(file_bytes, 0x3c).ok_or("The PE image header pointer is truncated.")? as usize;
    let coff = lfanew + 4;
    let section_count = rd_u16(file_bytes, coff + 2).ok_or("The COFF section count is truncated.")? as usize;
    let opt_size = rd_u16(file_bytes, coff + 16).ok_or("The optional header size is truncated.")? as usize;
    let opt = coff + 20;
    let sections = sections_of(file_bytes, opt + opt_size, section_count)?;

    let md_at = rva_to_offset(&sections, metadata_rva).ok_or("The metadata RVA does not map into the file.")?;
    let md_end = md_at.checked_add(metadata_size as usize).ok_or("The metadata size overflows.")?;
    if md_end > file_bytes.len() {
        return Err("The metadata extent runs past the end of the file.".into());
    }
    let meta = &file_bytes[md_at..md_end];
    if meta.get(0..4) != Some(b"BSJB") {
        return Err("The metadata signature is not BSJB.".into());
    }
    let version_len = rd_u32(meta, 12).ok_or("The metadata version length is truncated.")? as usize;
    if version_len > meta.len().saturating_sub(16) {
        return Err("The metadata version length runs past the metadata.".into());
    }
    let version = String::from_utf8_lossy(&meta[16..16 + version_len])
        .trim_matches('\0')
        .to_owned();
    let mut cursor = 16 + version_len + 2; // skip the version and the two flag bytes
    let stream_count = rd_u16(meta, cursor).ok_or("The metadata stream count is truncated.")?;
    cursor += 2;

    let mut strings_at = (0usize, 0usize);
    let mut blobs_at = (0usize, 0usize);
    let mut us_at = (0usize, 0usize);
    let mut tables_at = (0usize, 0usize);
    let mut have_tables = false;
    for _ in 0..stream_count {
        let offset = rd_u32(meta, cursor).ok_or("A metadata stream offset is truncated.")? as usize;
        let size = rd_u32(meta, cursor + 4).ok_or("A metadata stream size is truncated.")? as usize;
        cursor += 8;
        let name_start = cursor;
        loop {
            let byte = *meta.get(cursor).ok_or("A metadata stream name is truncated.")?;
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
        // Stream offsets are relative to the metadata root.
        let abs = md_at + offset;
        if abs + size > file_bytes.len() {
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

    // Parse the table stream header and row counts.
    let table_stream = &file_bytes[tables_at.0..tables_at.0 + tables_at.1];
    if table_stream.len() < 24 {
        return Err("The table stream header is truncated.".into());
    }
    let heaps = table_stream[6];
    let valid = rd_u64(table_stream, 8).ok_or("The table stream valid mask is truncated.")?;
    let table_count = valid.count_ones() as usize;
    let header = 24usize
        .checked_add(table_count.checked_mul(4).ok_or("The table stream header overflows.")?)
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
        rows[index] = rd_u32(table_stream, row_cursor).ok_or("A table row count is truncated.")?;
        row_cursor += 4;
    }

    let uncompressed = heaps & 0x08 != 0;
    let heap = Heap {
        string: if uncompressed || heaps & 0x01 != 0 { 4 } else { 2 },
        guid: if uncompressed || heaps & 0x02 != 0 { 4 } else { 2 },
        blob: if uncompressed || heaps & 0x04 != 0 { 4 } else { 2 },
        uncompressed,
    };
    let str_w = heap.string;
    let blob_w = heap.blob;

    // Compute each table's data offset: header plus the strides of every
    // earlier valid table.
    let mut table_at: [Option<usize>; 64] = [None; 64];
    let mut offset = header;
    for index in 0..64 {
        if valid & (1u64 << index) == 0 {
            continue;
        }
        table_at[index] = Some(tables_at.0 + offset);
        let stride = row_size_for(index, &rows, heap).ok_or("A table row width is unresolved.")?;
        offset = offset
            .checked_add(
                stride
                    .checked_mul(rows[index] as usize)
                    .ok_or("The table stream offsets overflow.")?,
            )
            .ok_or("The table stream offsets overflow.")?;
    }

    Ok(Image {
        file_bytes: file_bytes.to_vec(),
        sections,
        machine,
        metadata_version: version,
        strings_at,
        blobs_at,
        us_at,
        tables_at,
        valid,
        rows,
        table_at,
        heap,
        str_w,
        blob_w,
    })
}

fn row_size_for(index: usize, rows: &[u32; 64], heap: Heap) -> Option<usize> {
    // A thin wrapper so the offset walk above can resolve a stride without an
    // Image instance. It mirrors Image::row_size exactly.
    let str_w = heap.string;
    let guid = heap.guid;
    let blob = heap.blob;
    let t = |t: usize| simple(rows, t, heap);
    let c = |bits: u32, tables: &[usize]| coded(rows, bits, tables, heap);
    let resolution = c(2, &[0x00, 0x1a, 0x23, 0x01]);
    let type_def_or_ref = c(2, &[0x02, 0x01, 0x1b]);
    let has_constant = c(2, &[0x04, 0x08, 0x17]);
    let has_custom = c(
        5,
        &[
            0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0a, 0x00, 0x0e, 0x17, 0x14, 0x11, 0x1a, 0x1b, 0x20, 0x23, 0x26,
            0x27, 0x28, 0x2a, 0x2c, 0x2b,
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

// ---------------------------------------------------------------------------
// The method and local signature grammar (ECMA-335 II.23.2), read just far
// enough to count parameters, detect the implicit this, and count locals.
// ---------------------------------------------------------------------------

struct Sig<'a>(&'a [u8], usize);

impl<'a> Sig<'a> {
    fn from(bytes: &'a [u8]) -> Self {
        Sig(bytes, 0)
    }

    fn byte(&mut self) -> Option<u8> {
        let byte = *self.0.get(self.1)?;
        self.1 += 1;
        Some(byte)
    }

    fn peek(&self) -> Option<u8> {
        self.0.get(self.1).copied()
    }

    fn consume(&mut self, expected: u8) -> bool {
        if self.peek() == Some(expected) {
            self.1 += 1;
            true
        } else {
            false
        }
    }

    fn unsigned(&mut self) -> Option<usize> {
        let (value, _used) = compressed_uint(self.0, self.1)?;
        self.1 += _used;
        Some(value as usize)
    }

    fn modifiers(&mut self) -> Option<()> {
        while matches!(self.peek(), Some(0x1f) | Some(0x20)) {
            self.byte()?;
            self.type_reference()?;
        }
        Some(())
    }

    fn type_reference(&mut self) -> Option<()> {
        let encoded = self.unsigned()?;
        (encoded & 3 != 3 && (1..=0x00ff_ffff).contains(&(encoded >> 2))).then_some(())
    }

    fn parameter_type(&mut self) -> Option<()> {
        if self.consume(0x16) {
            // TYPEDBYREF carries no nested type.
            return Some(());
        }
        self.consume(0x10); // BYREF
        self.ty(0)
    }

    fn ty(&mut self, depth: u8) -> Option<()> {
        if depth == 32 {
            return None;
        }
        self.modifiers()?;
        match self.byte()? {
            0x02..=0x0e | 0x18 | 0x19 | 0x1c => Some(()),
            0x0f => {
                self.modifiers()?;
                if self.consume(0x01) {
                    Some(())
                } else {
                    self.ty(depth + 1)
                }
            }
            0x11 | 0x12 => self.type_reference(),
            0x13 | 0x1e => self.unsigned().map(|_| ()),
            0x14 => {
                self.ty(depth + 1)?;
                let rank = self.unsigned()?;
                let sizes = self.unsigned()?;
                if rank == 0 || sizes > rank {
                    return None;
                }
                for _ in 0..sizes {
                    self.unsigned()?;
                }
                let lower = self.unsigned()?;
                if lower > rank {
                    return None;
                }
                for _ in 0..lower {
                    self.unsigned()?;
                }
                Some(())
            }
            0x15 => {
                if !matches!(self.byte()?, 0x11 | 0x12) {
                    return None;
                }
                self.type_reference()?;
                let arguments = self.unsigned()?;
                if arguments == 0 {
                    return None;
                }
                for _ in 0..arguments {
                    self.ty(depth + 1)?;
                }
                Some(())
            }
            0x1d => self.ty(depth + 1),
            _ => None,
        }
    }

    fn method_parameters(&mut self) -> Option<(usize, usize)> {
        let count = self.unsigned()?;
        if count > self.0.len() {
            return None;
        }
        self.modifiers()?;
        let return_slots = if self.consume(0x01) {
            0
        } else {
            self.parameter_type()?;
            1
        };
        for _ in 0..count {
            self.modifiers()?;
            self.parameter_type()?;
        }
        Some((count, return_slots))
    }

    /// The argument count (including the implicit `this` when present) and the
    /// return slots of a method's own signature.
    fn method_shape(mut self, flags: u16) -> Option<(usize, usize)> {
        let convention = self.byte()?;
        if !matches!(convention & 0x0f, 0 | 5) || convention & 0xc0 != 0 {
            return None;
        }
        let has_this = convention & 0x20 != 0;
        if has_this == (flags & 0x10 != 0) {
            return None;
        }
        if convention & 0x10 != 0 && self.unsigned()? == 0 {
            return None;
        }
        let (count, return_slots) = self.method_parameters()?;
        Some((count + usize::from(has_this), return_slots))
    }

    /// The stack shape of a call target named by this signature.
    fn call_shape(mut self, flags: Option<u16>) -> Option<CallShape> {
        let convention = self.byte()?;
        // Bits 0-3 are the calling convention (DEFAULT or VARARG), bit 4 the
        // generic flag and bit 5 the implicit-this flag; bits 6-7 are zero.
        if convention & 0xc0 != 0 || !matches!(convention & 0x0f, 0 | 5) {
            return None;
        }
        let has_this = convention & 0x20 != 0;
        if flags.is_some_and(|flags| has_this == (flags & 0x10 != 0)) {
            return None;
        }
        if convention & 0x10 != 0 {
            let arity = self.unsigned()?;
            if arity == 0 {
                return None;
            }
        }
        let (parameter_count, return_slots) = self.method_parameters()?;
        Some(CallShape {
            parameter_count,
            has_this,
            return_slots,
        })
    }

    /// The number of local variables a local signature names.
    fn local_count(mut self) -> Option<usize> {
        if !self.consume(0x07) {
            return None;
        }
        let count = self.unsigned()?;
        if !(1..=0xfffe).contains(&count) {
            return None;
        }
        for _ in 0..count {
            self.modifiers()?;
            self.consume(0x45); // PINNED
            self.parameter_type()?;
        }
        Some(count)
    }
}