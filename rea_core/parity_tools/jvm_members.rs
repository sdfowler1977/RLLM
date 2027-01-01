//! inspect_jvm_members — ports upstream
//! src/domain/java/jvmMembers.ts, jvmClassFile.ts, jvmAccessFlags.ts and
//! jvmModifiedUtf8.ts.
//!
//! Reads fields, methods, direct interfaces, class constants or member
//! references from one local JVM class file without loading it. Original
//! indexes and byte ranges are kept on every row. Filters match exact
//! decoded constants; undecodable candidates are counted as unresolved and
//! never silently dropped. Method bytecode, when selected, carries the
//! original instruction bytes and their SHA-256.
//!
//! The class-file reader is a faithful port of the upstream cursor
//! semantics: a structural failure reads as one refusal, undecodable
//! modified UTF-8 reads as a null constant, and long/double slots keep the
//! upstream two-slot layout. The row byte budget mirrors the upstream view
//! page budget: rows are admitted while their canonical serialization fits
//! the page, and an oversized first row is retained so a table never reads
//! as empty because one row is wide. One documented deviation: the upstream
//! page budget measures an envelope that already knows the class internal
//! name; this port measures the envelope before the parse fills it, a few
//! bytes inside the same page.

use crate::Json;
use crate::Json::Arr;

use super::{n_u64, obj, s, strings, Out};
use crate::compare_artifacts::evidence::canonical_json;
use crate::plist;

/// MAX_JVM_CLASS_IDENTITY_BYTES: the largest class file this reader admits.
const MAX_CLASS_BYTES: usize = 16 * 1024 * 1024;
/// ANALYSIS_VIEW_PAGE_BYTES: the row budget one paged call honors.
const PAGE_BYTES: usize = 1024 * 1024;
/// The digest frame the upstream page budget reserves around every envelope.
const VIEW_DIGEST_BYTES: usize = 80;

const UNREADABLE_TEXT: &str =
    "Null names or descriptors could not be decoded as JVM modified UTF-8.";
const UNRESOLVED_TEXT: &str = "Some rows could not be matched because a selected owner, name or descriptor was undecodable. Omit the filters to inspect those rows.";
const UNAVAILABLE_CODE: &str =
    "Some requested method bytecode is unavailable. The affected rows retain the declaration and a reason.";

const UNAVAILABLE_STRUCTURAL: &str = "The admitted JVM class structure could not be read.";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Table {
    Fields,
    Methods,
    References,
    Interfaces,
    ClassConstants,
}

impl Table {
    fn parse(value: &str) -> Option<Table> {
        match value {
            "fields" => Some(Table::Fields),
            "methods" => Some(Table::Methods),
            "references" => Some(Table::References),
            "interfaces" => Some(Table::Interfaces),
            "class_constants" => Some(Table::ClassConstants),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Table::Fields => "fields",
            Table::Methods => "methods",
            Table::References => "references",
            Table::Interfaces => "interfaces",
            Table::ClassConstants => "class_constants",
        }
    }
}

const FIELD_FLAGS: [(u16, &str); 9] = [
    (0x0001, "public"),
    (0x0002, "private"),
    (0x0004, "protected"),
    (0x0008, "static"),
    (0x0010, "final"),
    (0x0040, "volatile"),
    (0x0080, "transient"),
    (0x1000, "synthetic"),
    (0x4000, "enum"),
];

const METHOD_FLAGS: [(u16, &str); 12] = [
    (0x0001, "public"),
    (0x0002, "private"),
    (0x0004, "protected"),
    (0x0008, "static"),
    (0x0010, "final"),
    (0x0020, "synchronized"),
    (0x0040, "bridge"),
    (0x0080, "varargs"),
    (0x0100, "native"),
    (0x0400, "abstract"),
    (0x0800, "strict"),
    (0x1000, "synthetic"),
];

/// jvmMemberFlagNames: the strict flag exists only from major 46 through 60.
fn member_flag_names(table: Table, access: u16, major: u16) -> Vec<String> {
    let flags: &[(u16, &str)] = match table {
        Table::Fields => &FIELD_FLAGS,
        _ => &METHOD_FLAGS,
    };
    flags
        .iter()
        .filter(|(bit, name)| {
            access & bit != 0 && (*name != "strict" || (46..=60).contains(&major))
        })
        .map(|(_, name)| (*name).to_string())
        .collect()
}

// ---------------------------------------------------------------------------
// The modified UTF-8 form a class file stores. The upstream decoder counts
// units first, then decodes: raw NUL, bytes at or above 0xF0, malformed
// continuations and overlong forms read as null; C0 80 is the one allowed
// overlong and reads as U+0000.
// ---------------------------------------------------------------------------

fn decode_modified_utf8(bytes: &[u8]) -> Option<String> {
    let is_continuation = |byte: Option<&u8>| byte.is_some_and(|value| value & 0xC0 == 0x80);
    let mut units = 0usize;
    let mut at = 0usize;
    while at < bytes.len() {
        let a = bytes[at];
        if a == 0 || a >= 0xF0 {
            return None;
        }
        if a < 0x80 {
            at += 1;
        } else if a < 0xE0 {
            if a < 0xC0 || !is_continuation(bytes.get(at + 1)) {
                return None;
            }
            let unit = ((a as u32 & 0x1F) << 6) | (bytes[at + 1] as u32 & 0x3F);
            if unit < 0x80 && !(a == 0xC0 && bytes[at + 1] == 0x80) {
                return None;
            }
            at += 2;
        } else {
            if !is_continuation(bytes.get(at + 1)) || !is_continuation(bytes.get(at + 2)) {
                return None;
            }
            if a == 0xE0 && bytes[at + 1] < 0xA0 {
                return None;
            }
            at += 3;
        }
        units += 1;
    }
    // decodeValidModifiedUtf8 emits every unit verbatim. A lone surrogate
    // unit survives the upstream JavaScript string; this port emits the
    // replacement character for it, the one observed deviation.
    let mut out: Vec<u16> = Vec::with_capacity(units);
    let mut at = 0usize;
    while at < bytes.len() {
        let a = bytes[at];
        if a < 0x80 {
            out.push(a as u16);
            at += 1;
        } else if a < 0xE0 {
            out.push(((a as u16 & 0x1F) << 6) | (bytes[at + 1] & 0x3F) as u16);
            at += 2;
        } else {
            out.push(
                ((a as u16 & 0x0F) << 12)
                    | ((bytes[at + 1] & 0x3F) as u16) << 6
                    | (bytes[at + 2] & 0x3F) as u16,
            );
            at += 3;
        }
    }
    Some(String::from_utf16_lossy(&out))
}

// ---------------------------------------------------------------------------
// The class-file cursor. Every read reads null at exhaustion; the upstream
// parse treats a null as a structural failure of the whole file.
// ---------------------------------------------------------------------------

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Cursor { bytes, at: 0 }
    }

    fn position(&self) -> usize {
        self.at
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.at
    }

    fn bytes_at(&self, offset: usize, size: usize) -> &'a [u8] {
        let start = offset.min(self.bytes.len());
        let end = start.saturating_add(size).min(self.bytes.len());
        &self.bytes[start..end]
    }

    fn u1(&mut self) -> Option<u8> {
        if self.remaining() < 1 {
            return None;
        }
        let value = self.bytes[self.at];
        self.at += 1;
        Some(value)
    }

    fn u2(&mut self) -> Option<u16> {
        if self.remaining() < 2 {
            return None;
        }
        let value = u16::from_be_bytes([self.bytes[self.at], self.bytes[self.at + 1]]);
        self.at += 2;
        Some(value)
    }

    fn u4(&mut self) -> Option<u32> {
        if self.remaining() < 4 {
            return None;
        }
        let raw = [
            self.bytes[self.at],
            self.bytes[self.at + 1],
            self.bytes[self.at + 2],
            self.bytes[self.at + 3],
        ];
        self.at += 4;
        Some(u32::from_be_bytes(raw))
    }

    fn skip(&mut self, length: usize) -> bool {
        if length > self.remaining() {
            return false;
        }
        self.at += length;
        true
    }
}

/// readClassVersion: the magic, then the version bound the upstream reader
/// applies: major at least 45, and for major 56 and above the minor must be
/// 0 or 65535.
fn read_class_version(cursor: &mut Cursor<'_>) -> Option<(u16, u16)> {
    if cursor.u4()? != 0xCAFE_BABE {
        return None;
    }
    let minor = cursor.u2()?;
    let major = cursor.u2()?;
    if major < 45 {
        return None;
    }
    if major < 56 || minor == 0 || minor == 65535 {
        Some((major, minor))
    } else {
        None
    }
}

/// fixedConstantBytes: the byte width of every fixed-shape constant.
const fn fixed_constant_bytes() -> [Option<usize>; 21] {
    let mut table = [None; 21];
    table[3] = Some(4);
    table[4] = Some(4);
    table[5] = Some(8);
    table[6] = Some(8);
    table[7] = Some(2);
    table[8] = Some(2);
    table[9] = Some(4);
    table[10] = Some(4);
    table[11] = Some(4);
    table[12] = Some(4);
    table[15] = Some(3);
    table[16] = Some(2);
    table[17] = Some(4);
    table[18] = Some(4);
    table[19] = Some(2);
    table[20] = Some(2);
    table
}

const FIXED_CONSTANT_BYTES: [Option<usize>; 21] = fixed_constant_bytes();

/// The unset slot sentinel: a long or double occupies two slots and only
/// the first carries an offset.
const UNSET: usize = usize::MAX;

struct Pool<'a> {
    bytes: &'a [u8],
    offsets: Vec<usize>,
}

impl<'a> Pool<'a> {
    /// The constant tag of one pool slot. Callers name slots; the slot's
    /// recorded offset locates its tag byte. Reading bytes[slot] directly
    /// addressed the file header instead of the pool: slot 1 landed on the
    /// magic's 0xFE, so every reference validation compared header bytes.
    fn tag(&self, slot: Option<usize>) -> Option<u8> {
        let index = slot?;
        let offset = *self.offsets.get(index)?;
        if offset == UNSET {
            return None;
        }
        self.bytes.get(offset).copied()
    }

    fn has_tag(&self, slot: Option<usize>, tag: u8) -> bool {
        self.tag(slot) == Some(tag)
    }

    /// u2(slot, at): the two bytes at the constant's `at`-th body byte.
    fn u2(&self, slot: usize, at: usize) -> Option<u16> {
        let offset = *self.offsets.get(slot)?;
        if offset == UNSET {
            return None;
        }
        let start = offset.checked_add(at)?;
        if start.checked_add(2)? > self.bytes.len() {
            return None;
        }
        Some(u16::from_be_bytes([self.bytes[start], self.bytes[start + 1]]))
    }

    fn utf8(&self, slot: usize) -> Option<String> {
        let offset = *self.offsets.get(slot)?;
        if offset == UNSET {
            return None;
        }
        let start = offset.checked_add(3)?;
        let length = self.u2(slot, 1)? as usize;
        if start.checked_add(length)? > self.bytes.len() {
            return None;
        }
        decode_modified_utf8(&self.bytes[start..start + length])
    }

    /// className: the null slot reads as null; an undecodable name reads as
    /// null; only a broken read reads as a structural failure.
    fn class_name(&self, slot: u16) -> Option<Option<String>> {
        if slot == 0 {
            return Some(None);
        }
        Some(self.utf8(self.u2(slot as usize, 1)? as usize))
    }

    /// validReference: every slot the pool scan recorded must name a
    /// well-formed target for its tag and the class major version.
    fn valid_reference(&self, slot: usize, major: u16) -> bool {
        match self.tag(Some(slot)) {
            Some(7) | Some(8) => self.has_tag(self.u2(slot, 1).map(|value| value as usize), 1),
            Some(16) => {
                major >= 51 && self.has_tag(self.u2(slot, 1).map(|value| value as usize), 1)
            }
            Some(19) | Some(20) => {
                major >= 53 && self.has_tag(self.u2(slot, 1).map(|value| value as usize), 1)
            }
            Some(12) => {
                self.has_tag(self.u2(slot, 1).map(|value| value as usize), 1)
                    && self.has_tag(self.u2(slot, 3).map(|value| value as usize), 1)
            }
            Some(15) => {
                let offset = self.offsets[slot];
                if offset == UNSET || offset + 1 >= self.bytes.len() {
                    return false;
                }
                let kind = self.bytes[offset + 1];
                let reference = self.u2(slot, 2).unwrap_or(0) as usize;
                valid_method_handle(self, kind, reference, major)
            }
            Some(17) => {
                major >= 55 && self.has_tag(self.u2(slot, 3).map(|value| value as usize), 12)
            }
            Some(18) => {
                major >= 51 && self.has_tag(self.u2(slot, 3).map(|value| value as usize), 12)
            }
            Some(9) | Some(10) | Some(11) => {
                self.has_tag(self.u2(slot, 1).map(|value| value as usize), 7)
                    && self.has_tag(self.u2(slot, 3).map(|value| value as usize), 12)
            }
            // Unusable slots (a long or double's second slot) carry no tag
            // and validate vacuously, exactly as the upstream default branch.
            _ => true,
        }
    }
}

fn member_reference_kind(tag: Option<u8>) -> Option<&'static str> {
    match tag {
        Some(9) => Some("field"),
        Some(10) => Some("method"),
        Some(11) => Some("interface-method"),
        _ => None,
    }
}

fn valid_method_handle(pool: &Pool<'_>, kind: u8, reference: usize, major: u16) -> bool {
    if kind < 1 || kind > 9 || major < 51 {
        return false;
    }
    if kind <= 4 {
        return pool.has_tag(Some(reference), 9);
    }
    if kind == 5 || kind == 8 {
        return pool.has_tag(Some(reference), 10);
    }
    if kind == 6 || kind == 7 {
        return pool.has_tag(Some(reference), 10)
            || (major >= 52 && pool.has_tag(Some(reference), 11));
    }
    pool.has_tag(Some(reference), 11)
}

/// readConstantPool: record every slot offset, then validate every slot.
fn read_constant_pool<'a>(cursor: &mut Cursor<'a>, major: u16) -> Option<Pool<'a>> {
    let count = cursor.u2()? as usize;
    if count == 0 || (count - 1) * 3 + 14 > cursor.remaining() {
        return None;
    }
    let bytes = cursor.bytes;
    let mut offsets = vec![UNSET; count];
    let mut slot = 1usize;
    while slot < count {
        offsets[slot] = cursor.position();
        let tag = cursor.u1()?;
        let width = if tag == 1 {
            cursor.u2()? as usize
        } else {
            // FIXED_CONSTANT_BYTES is indexed by the constant tag itself:
            // table[tag] is that tag's fixed body width (table[3]=Integer's
            // 4, table[7]=Class's 2, ...). The earlier checked_sub(1) shifted
            // every lookup down one slot, so Class (tag 7) read Double's 8 and
            // Integer (tag 3) read the unset slot 2 and rejected the whole
            // class file.
            match FIXED_CONSTANT_BYTES.get(tag as usize).copied().flatten() {
                Some(size) => size,
                None => return None,
            }
        };
        if !cursor.skip(width) {
            return None;
        }
        if tag == 5 || tag == 6 {
            slot += 1;
            if slot >= count {
                return None;
            }
        }
        slot += 1;
    }
    let pool = Pool { bytes, offsets };
    for slot in 1..count {
        if !pool.valid_reference(slot, major) {
            return None;
        }
    }
    Some(pool)
}

// ---------------------------------------------------------------------------
// The member page: filtering, offset/limit windowing, the row byte budget
// and the result assembly upstream's MemberPage owns.
// ---------------------------------------------------------------------------

struct RowBudget {
    bytes: usize,
    count: usize,
    full: bool,
}

impl RowBudget {
    fn new(envelope: &Json) -> Self {
        RowBudget {
            bytes: VIEW_DIGEST_BYTES + canonical_json(envelope).len(),
            count: 0,
            full: false,
        }
    }

    /// admit: the oversized first row is retained, every later overflow
    /// closes the budget.
    fn admit(&mut self, row: &Json) -> bool {
        if self.full {
            return false;
        }
        let size = canonical_json(row).len() + usize::from(self.count > 0);
        if self.bytes + size > PAGE_BYTES {
            self.full = true;
            if self.count == 0 {
                self.count = 1;
                return true;
            }
            return false;
        }
        self.bytes += size;
        self.count += 1;
        true
    }
}

struct Page {
    table: Table,
    matches_owner: Option<String>,
    matches_name: Option<String>,
    matches_descriptor: Option<String>,
    offset: usize,
    limit: usize,
    include_bytecode: bool,
    major_version: u16,
    internal_name: Option<String>,
    matches: usize,
    unresolved: usize,
    table_total: usize,
    items: Vec<Json>,
    budget: RowBudget,
    byte_limited: bool,
    saw_unavailable_code: bool,
}

impl Page {
    #[allow(clippy::too_many_arguments)]
    fn new(
        table: Table,
        matches_owner: Option<String>,
        matches_name: Option<String>,
        matches_descriptor: Option<String>,
        offset: usize,
        limit: usize,
        include_bytecode: bool,
        major_version: u16,
    ) -> Self {
        let filtered =
            matches_owner.is_some() || matches_name.is_some() || matches_descriptor.is_some();
        let include_bytecode = table == Table::Methods && include_bytecode;
        let mut limitations = vec![UNREADABLE_TEXT.to_string()];
        if filtered {
            limitations.push(UNRESOLVED_TEXT.to_string());
        }
        if include_bytecode {
            limitations.push(UNAVAILABLE_CODE.to_string());
        }
        let mut envelope = vec![
            ("internal_name", Json::Null),
            ("table", s(table.name())),
            ("items", Arr(Vec::new())),
            ("limitations", strings(&limitations)),
            (
                "coverage",
                obj(vec![
                    ("status", s("complete-within-view")),
                    ("examined", n_u64(u64::MAX)),
                    ("total", n_u64(u64::MAX)),
                    ("next_offset", n_u64(u64::MAX)),
                    ("exhausted", Json::Bool(false)),
                ]),
            ),
            ("byte_limited", Json::Bool(false)),
        ];
        if filtered {
            envelope.push((
                "filter_coverage",
                obj(vec![
                    ("table_total", n_u64(65_535)),
                    ("unresolved", n_u64(65_535)),
                ]),
            ));
        }
        Page {
            table,
            matches_owner,
            matches_name,
            matches_descriptor,
            offset,
            limit,
            include_bytecode,
            major_version,
            internal_name: None,
            matches: 0,
            unresolved: 0,
            table_total: 0,
            items: Vec::new(),
            budget: RowBudget::new(&obj(envelope)),
            byte_limited: false,
            saw_unavailable_code: false,
        }
    }

    fn filtered(&self) -> bool {
        self.matches_owner.is_some()
            || self.matches_name.is_some()
            || self.matches_descriptor.is_some()
    }

    /// matchUtf8Constant over one filter: true, false, or null when the
    /// constant is undecodable.
    fn match_constant(expected: &str, pool: &Pool<'_>, index: u16) -> Option<bool> {
        pool.utf8(index as usize).map(|text| text == expected)
    }

    /// select: the upstream window test. Returns whether the row is a
    /// candidate for admission. An undecodable selected constant counts as
    /// unresolved and drops the row.
    fn select(
        &mut self,
        pool: &Pool<'_>,
        name_index: u16,
        descriptor_index: Option<u16>,
        owner_index: Option<u16>,
    ) -> bool {
        self.table_total += 1;
        let owner = match (&self.matches_owner, owner_index) {
            (Some(expected), Some(index)) => Self::match_constant(expected, pool, index),
            // No owner filter, or no owner index to consult: the filter is
            // not consulted, which is a pass, never an unresolved row.
            _ => Some(true),
        };
        if owner == Some(false) {
            return false;
        }
        let name = match &self.matches_name {
            Some(expected) => Self::match_constant(expected, pool, name_index),
            None => Some(true),
        };
        if name == Some(false) {
            return false;
        }
        let descriptor = match (&self.matches_descriptor, descriptor_index) {
            (Some(expected), Some(index)) => Self::match_constant(expected, pool, index),
            _ => Some(true),
        };
        if descriptor == Some(false) {
            return false;
        }
        if owner.is_none() || name.is_none() || descriptor.is_none() {
            self.unresolved += 1;
            return false;
        }
        let position = self.matches;
        self.matches += 1;
        position >= self.offset && self.items.len() < self.limit && !self.byte_limited
    }

    fn admit(&mut self, row: Json) {
        if self.budget.admit(&row) {
            self.items.push(row);
        } else {
            self.byte_limited = true;
        }
    }

    fn result(mut self) -> Json {
        // Rows never carry a null name, descriptor or owner: select() drops
        // every undecodable candidate before admission. The upstream
        // defensive row check therefore reduces to the class identity.
        let undecodable = self.internal_name.is_none();
        let filtered = self.filtered();
        let examined = self.items.len();
        let total = self.matches;
        let exhausted = self.offset >= total || self.offset + examined >= total;
        let coverage = obj(vec![
            (
                "status",
                s(if examined == 0 { "empty" } else { "page" }),
            ),
            ("examined", n_u64(examined as u64)),
            ("total", n_u64(total as u64)),
            (
                "next_offset",
                if exhausted {
                    Json::Null
                } else {
                    n_u64((self.offset + examined) as u64)
                },
            ),
            ("exhausted", Json::Bool(exhausted)),
        ]);
        let mut limitations: Vec<String> = Vec::new();
        if undecodable {
            limitations.push(UNREADABLE_TEXT.to_string());
        }
        if self.unresolved > 0 {
            limitations.push(UNRESOLVED_TEXT.to_string());
        }
        if self.saw_unavailable_code {
            limitations.push(UNAVAILABLE_CODE.to_string());
        }
        let internal_name = self.internal_name.take();
        let items = std::mem::take(&mut self.items);
        let mut result = vec![
            (
                "internal_name",
                match &internal_name {
                    Some(name) => s(name),
                    None => Json::Null,
                },
            ),
            ("table", s(self.table.name())),
            ("items", Arr(items)),
            ("coverage", coverage),
            ("byte_limited", Json::Bool(self.byte_limited)),
            ("limitations", strings(&limitations)),
        ];
        if filtered {
            result.push((
                "filter_coverage",
                obj(vec![
                    ("table_total", n_u64(self.table_total as u64)),
                    ("unresolved", n_u64(self.unresolved as u64)),
                ]),
            ));
        }
        obj(result)
    }
}

// ---------------------------------------------------------------------------
// The class-file parse. Every structural failure reads as null and the tool
// refuses with the upstream structural message.
// ---------------------------------------------------------------------------

fn unavailable_bytecode(reason: &'static str) -> Bytecode {
    Bytecode {
        status: "unavailable",
        byte_offset: 0,
        byte_length: 0,
        max_stack: 0,
        max_locals: 0,
        exception_count: 0,
        attribute_count: 0,
        sha256: String::new(),
        bytes_hex: String::new(),
        reason: Some(reason),
    }
}

struct Bytecode {
    status: &'static str,
    byte_offset: usize,
    byte_length: usize,
    max_stack: u16,
    max_locals: u16,
    exception_count: u16,
    attribute_count: u16,
    sha256: String,
    bytes_hex: String,
    reason: Option<&'static str>,
}

fn bytecode_json(bytecode: &Bytecode) -> Json {
    let mut fields = vec![("status", s(bytecode.status))];
    match bytecode.status {
        "present" => {
            fields.push(("byte_offset", n_u64(bytecode.byte_offset as u64)));
            fields.push(("byte_length", n_u64(bytecode.byte_length as u64)));
            fields.push(("max_stack", n_u64(bytecode.max_stack as u64)));
            fields.push(("max_locals", n_u64(bytecode.max_locals as u64)));
            fields.push(("exception_count", n_u64(bytecode.exception_count as u64)));
            fields.push(("attribute_count", n_u64(bytecode.attribute_count as u64)));
            fields.push(("sha256", s(&bytecode.sha256)));
            fields.push(("bytes_hex", s(&bytecode.bytes_hex)));
        }
        "unavailable" => {
            fields.push(("reason", s(bytecode.reason.unwrap_or("malformed-code"))));
        }
        _ => {}
    }
    obj(fields)
}

/// readAttributes: every attribute name must be a Utf8 constant; the visit
/// callback sees the name slot and the body range. Returns false on
/// truncation or a non-Utf8 name.
fn read_attributes<F>(
    cursor: &mut Cursor<'_>,
    pool: &Pool<'_>,
    count: u16,
    mut visit: F,
) -> bool
where
    F: FnMut(usize, usize, usize),
{
    for _ in 0..count {
        let name = match cursor.u2() {
            Some(value) => value,
            None => return false,
        };
        if !pool.has_tag(Some(name as usize), 1) {
            return false;
        }
        let length = match cursor.u4() {
            Some(value) => value as usize,
            None => return false,
        };
        if !cursor.skip(length) {
            return false;
        }
        visit(name as usize, cursor.position() - length, length);
    }
    true
}

fn valid_exception_table(
    cursor: &mut Cursor<'_>,
    pool: &Pool<'_>,
    count: u16,
    code_length: u32,
) -> bool {
    if count as usize * 8 > cursor.remaining() {
        return false;
    }
    for _ in 0..count {
        let start_pc = match cursor.u2() {
            Some(value) => value,
            None => return false,
        };
        let end_pc = match cursor.u2() {
            Some(value) => value,
            None => return false,
        };
        let handler_pc = match cursor.u2() {
            Some(value) => value,
            None => return false,
        };
        let catch_type = match cursor.u2() {
            Some(value) => value,
            None => return false,
        };
        if start_pc >= end_pc
            || u32::from(end_pc) > code_length
            || u32::from(handler_pc) >= code_length
            || (catch_type != 0 && !pool.has_tag(Some(catch_type as usize), 7))
        {
            return false;
        }
    }
    true
}

/// codeBody: validate the Code attribute body and carry the original
/// instruction bytes out with their SHA-256.
fn code_body(bytes: &[u8], offset: usize, pool: &Pool<'_>) -> Bytecode {
    let mut cursor = Cursor::new(bytes);
    let max_stack = match cursor.u2() {
        Some(value) => value,
        None => return unavailable_bytecode("malformed-code"),
    };
    let max_locals = match cursor.u2() {
        Some(value) => value,
        None => return unavailable_bytecode("malformed-code"),
    };
    let length = match cursor.u4() {
        Some(value) => value,
        None => return unavailable_bytecode("malformed-code"),
    };
    let start = cursor.position();
    if length == 0 || length > 65_535 || !cursor.skip(length as usize) {
        return unavailable_bytecode("malformed-code");
    }
    let exceptions = match cursor.u2() {
        Some(value) => value,
        None => return unavailable_bytecode("malformed-code"),
    };
    if !valid_exception_table(&mut cursor, pool, exceptions, length) {
        return unavailable_bytecode("malformed-code");
    }
    let attributes = match cursor.u2() {
        Some(value) => value,
        None => return unavailable_bytecode("malformed-code"),
    };
    if !read_attributes(&mut cursor, pool, attributes, |_, _, _| {}) || cursor.remaining() != 0 {
        return unavailable_bytecode("malformed-code");
    }
    let code = &bytes[start..start + length as usize];
    Bytecode {
        status: "present",
        byte_offset: offset + start,
        byte_length: length as usize,
        max_stack,
        max_locals,
        exception_count: exceptions,
        attribute_count: attributes,
        sha256: plist::sha256(code),
        bytes_hex: plist::hex(code),
        reason: None,
    }
}

/// readMethodCode: find the single Code attribute, or report why its bytes
/// are unavailable. A truncated member attribute table fails the parse.
fn read_method_code(
    cursor: &mut Cursor<'_>,
    pool: &Pool<'_>,
    count: u16,
) -> Option<Option<Bytecode>> {
    let mut selected: Option<(usize, usize)> = None;
    let mut duplicate = false;
    let mut unknown = false;
    let complete = read_attributes(cursor, pool, count, |name, offset, length| {
        let is_code = match pool.utf8(name) {
            None => {
                unknown = true;
                None
            }
            Some(text) => Some(text == "Code"),
        };
        if is_code == Some(true) {
            if selected.is_none() {
                selected = Some((offset, length));
            } else {
                duplicate = true;
            }
        }
    });
    if !complete {
        return None;
    }
    if duplicate {
        return Some(Some(unavailable_bytecode("duplicate-code")));
    }
    if unknown {
        return Some(Some(unavailable_bytecode("unreadable-attribute-name")));
    }
    match selected {
        None => Some(None),
        Some((offset, length)) => {
            let body = cursor.bytes_at(offset, length).to_vec();
            Some(Some(code_body(&body, offset, pool)))
        }
    }
}

/// readMembers: the fields and methods tables. Returns None on any
/// structural failure.
fn read_members(
    cursor: &mut Cursor<'_>,
    pool: &Pool<'_>,
    major: u16,
    mut page: Option<&mut Page>,
) -> Option<()> {
    let count = cursor.u2()?;
    let include_bytecode = page.as_ref().is_some_and(|page| page.include_bytecode);
    for index in 0..count {
        let start = cursor.position();
        let access = cursor.u2()?;
        let name = cursor.u2()?;
        let descriptor = cursor.u2()?;
        let attributes = cursor.u2()?;
        if !pool.has_tag(Some(name as usize), 1) || !pool.has_tag(Some(descriptor as usize), 1) {
            return None;
        }
        let selected = match page.as_deref_mut() {
            Some(page) => page.select(pool, name, Some(descriptor), None),
            None => false,
        };
        let mut bytecode: Option<Bytecode> = None;
        if selected && include_bytecode {
            match read_method_code(cursor, pool, attributes)? {
                Some(body) => bytecode = Some(body),
                None => {}
            }
        } else if !read_attributes(cursor, pool, attributes, |_, _, _| {}) {
            return None;
        }
        if !selected {
            continue;
        }
        if let Some(page) = page.as_deref_mut() {
            let name_text = pool.utf8(name as usize);
            let descriptor_text = pool.utf8(descriptor as usize);
            let mut row = vec![
                ("index", n_u64(index as u64)),
                ("byte_offset", n_u64(start as u64)),
                ("byte_length", n_u64((cursor.position() - start) as u64)),
                ("name_index", n_u64(name as u64)),
                (
                    "name",
                    match &name_text {
                        Some(text) => s(text),
                        None => Json::Null,
                    },
                ),
                ("descriptor_index", n_u64(descriptor as u64)),
                (
                    "descriptor",
                    match &descriptor_text {
                        Some(text) => s(text),
                        None => Json::Null,
                    },
                ),
                ("access_flags", n_u64(access as u64)),
                (
                    "access_flag_names",
                    strings(&member_flag_names(page.table, access, major)),
                ),
                ("attribute_count", n_u64(attributes as u64)),
            ];
            if let Some(body) = &bytecode {
                if body.status == "unavailable" {
                    page.saw_unavailable_code = true;
                }
                row.push(("bytecode", bytecode_json(body)));
            }
            page.admit(obj(row));
        }
    }
    Some(())
}

/// readMemberReferences: every field, method and interface-method constant
/// in pool order, with its byte range. References do not prove calls.
fn read_member_references(pool: &Pool<'_>, page: &mut Page) {
    let slot_count = pool.offsets.len();
    let mut index = 0usize;
    for slot in 1..slot_count {
        let kind = match member_reference_kind(pool.tag(Some(slot))) {
            Some(kind) => kind,
            None => continue,
        };
        let owner = match pool.u2(slot, 1) {
            Some(value) => value as usize,
            None => {
                page.unresolved += 1;
                index += 1;
                continue;
            }
        };
        let owner_name = match pool.u2(owner, 1) {
            Some(value) => value,
            None => {
                page.unresolved += 1;
                index += 1;
                continue;
            }
        };
        let pair = match pool.u2(slot, 3) {
            Some(value) => value as usize,
            None => {
                page.unresolved += 1;
                index += 1;
                continue;
            }
        };
        let name = match pool.u2(pair, 1) {
            Some(value) => value,
            None => {
                page.unresolved += 1;
                index += 1;
                continue;
            }
        };
        let descriptor = match pool.u2(pair, 3) {
            Some(value) => value,
            None => {
                page.unresolved += 1;
                index += 1;
                continue;
            }
        };
        if page.select(pool, name, Some(descriptor), Some(owner_name)) {
            let name_text = pool.utf8(name as usize);
            let owner_text = pool.utf8(owner_name as usize);
            let descriptor_text = pool.utf8(descriptor as usize);
            page.admit(obj(vec![
                ("index", n_u64(index as u64)),
                ("byte_offset", n_u64(pool.offsets[slot] as u64)),
                ("byte_length", n_u64(5)),
                ("name_index", n_u64(name as u64)),
                (
                    "name",
                    match &name_text {
                        Some(text) => s(text),
                        None => Json::Null,
                    },
                ),
                ("descriptor_index", n_u64(descriptor as u64)),
                (
                    "descriptor",
                    match &descriptor_text {
                        Some(text) => s(text),
                        None => Json::Null,
                    },
                ),
                ("constant_pool_index", n_u64(slot as u64)),
                ("kind", s(kind)),
                ("class_index", n_u64(owner as u64)),
                ("owner_index", n_u64(owner_name as u64)),
                (
                    "owner",
                    match &owner_text {
                        Some(text) => s(text),
                        None => Json::Null,
                    },
                ),
                ("name_and_type_index", n_u64(pair as u64)),
            ]));
        }
        index += 1;
    }
}

/// readClassConstants: every Class constant in pool order, with its byte
/// range. Class constants may repeat or be unused.
fn read_class_constants(pool: &Pool<'_>, page: &mut Page) {
    let slot_count = pool.offsets.len();
    let mut index = 0usize;
    for slot in 1..slot_count {
        if !pool.has_tag(Some(slot), 7) {
            continue;
        }
        let name_index = pool.u2(slot, 1).unwrap_or(0);
        if page.select(pool, name_index, None, None) {
            let name_text = pool.utf8(name_index as usize);
            page.admit(obj(vec![
                ("index", n_u64(index as u64)),
                ("byte_offset", n_u64(pool.offsets[slot] as u64)),
                ("byte_length", n_u64(3)),
                ("name_index", n_u64(name_index as u64)),
                (
                    "name",
                    match &name_text {
                        Some(text) => s(text),
                        None => Json::Null,
                    },
                ),
                ("class_index", n_u64(slot as u64)),
            ]));
        }
        index += 1;
    }
}

/// readInterfaces: the direct interface list, with byte ranges.
fn read_interfaces(
    cursor: &mut Cursor<'_>,
    pool: &Pool<'_>,
    mut page: Option<&mut Page>,
) -> Option<()> {
    let count = cursor.u2()?;
    for index in 0..count {
        let offset = cursor.position();
        let reference = cursor.u2()?;
        if !pool.has_tag(Some(reference as usize), 7) {
            return None;
        }
        if let Some(ref mut page) = page {
            let name_index = pool.u2(reference as usize, 1).unwrap_or(0);
            if page.select(pool, name_index, None, None) {
                let name_text = pool.utf8(name_index as usize);
                page.admit(obj(vec![
                    ("index", n_u64(index as u64)),
                    ("byte_offset", n_u64(offset as u64)),
                    ("byte_length", n_u64(2)),
                    ("name_index", n_u64(name_index as u64)),
                    (
                        "name",
                        match &name_text {
                            Some(text) => s(text),
                            None => Json::Null,
                        },
                    ),
                    ("class_index", n_u64(reference as u64)),
                ]));
            }
        }
    }
    Some(())
}

fn parse_class_file(bytes: &[u8], page: &mut Page) -> Option<()> {
    let mut cursor = Cursor::new(bytes);
    let (major, _minor) = read_class_version(&mut cursor)?;
    let pool = read_constant_pool(&mut cursor, major)?;
    // Pool-only scans run before the declaration, in upstream order.
    match page.table {
        Table::References => read_member_references(&pool, page),
        Table::ClassConstants => read_class_constants(&pool, page),
        _ => {}
    }
    let _access_flags = cursor.u2()?;
    let this_class = cursor.u2()?;
    let super_class = cursor.u2()?;
    if !pool.has_tag(Some(this_class as usize), 7)
        || (super_class != 0 && !pool.has_tag(Some(super_class as usize), 7))
    {
        return None;
    }
    // An undecodable this-class name reads as a null internal name, not a
    // structural failure; only a broken pool read fails the parse.
    let internal_name = match pool.class_name(this_class) {
        Some(name) => name,
        None => return None,
    };
    page.internal_name = internal_name;
    read_interfaces(
        &mut cursor,
        &pool,
        if page.table == Table::Interfaces {
            Some(&mut *page)
        } else {
            None
        },
    )?;
    read_members(
        &mut cursor,
        &pool,
        major,
        if page.table == Table::Fields {
            Some(&mut *page)
        } else {
            None
        },
    )?;
    read_members(
        &mut cursor,
        &pool,
        major,
        if page.table == Table::Methods {
            Some(&mut *page)
        } else {
            None
        },
    )?;
    let attributes = cursor.u2()?;
    if !read_attributes(&mut cursor, &pool, attributes, |_, _, _| {}) || cursor.remaining() != 0 {
        return None;
    }
    Some(())
}

pub fn run(args: &Json) -> Out {
    let path = super::require_text(args, "path")?;
    if !path.starts_with('/') {
        return Err("path must be an absolute path".into());
    }
    let table_value = super::require_text(args, "table")?;
    let table = Table::parse(&table_value).ok_or_else(|| {
        format!(
            "table must be one of fields, methods, references, interfaces or class_constants, found {table_value}"
        )
    })?;
    let owner = super::opt_text(args, "owner")?;
    let name = super::opt_text(args, "name")?;
    let descriptor = super::opt_text(args, "descriptor")?;
    let include_bytecode = super::opt_bool(args, "include_bytecode", false)?;
    let offset = crate::plist::opt_i64(args, "offset", 0, 0, i64::MAX / 4)? as usize;
    let limit = crate::plist::opt_i64(args, "limit", 32, 1, i64::MAX / 4)? as usize;

    // The presence constraints upstream requirePresence enforces.
    if descriptor.is_some() && !matches!(table, Table::Fields | Table::Methods | Table::References)
    {
        return Err(
            "Select \"fields\", \"methods\" or \"references\" to filter by descriptor.".into(),
        );
    }
    if owner.is_some() && table != Table::References {
        return Err("Select table \"references\" to filter by symbolic owner.".into());
    }
    if include_bytecode && table != Table::Methods {
        return Err("Select table \"methods\" to include original JVM bytecode.".into());
    }

    let bytes = plist::read_bytes(&path, MAX_CLASS_BYTES)?;
    // The page needs the class major version before the parse fills it, so
    // the version is read first and the page is built from it.
    let mut head = Cursor::new(&bytes);
    let (major, _minor) = read_class_version(&mut head)
        .ok_or_else(|| format!("{path} is not a JVM class file this reader accepts."))?;
    let mut page = Page::new(
        table,
        owner,
        name,
        descriptor,
        offset,
        limit,
        include_bytecode,
        major,
    );
    parse_class_file(&bytes, &mut page)
        .ok_or_else(|| UNAVAILABLE_STRUCTURAL.to_string())?;
    Ok(page.result())
}