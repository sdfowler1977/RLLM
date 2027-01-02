//! The TIL (type library) inventory of an IDA database, ported from the
//! upstream zword contract: `src/i64/types.rs` with `src/i64/types/expr.rs`,
//! `src/i64/types/aggregate.rs` and `src/i64/types/ordinal.rs`, all at
//! reference clone commit 026c080 (zword v0.2.2).
//!
//! Encoded type bytes stay identifiable raw bytes and are never presented as
//! C text unless their semantics are unambiguous: a type renders only when
//! its name, layout, encoding and every ordinal reference resolve. Entries
//! are local TIL types, not original executable metadata. The declaration
//! budget is cumulative; once it runs out the remaining rows keep their
//! original bytes and the page reports the limit.

use super::Fault;
use super::i64::{context, inflate_zlib};
use crate::Json;
use crate::Json::Null;
use crate::plist::{encode_base64, n_u64, obj, s};

const MAX_BUCKET: usize = 64 * 1024 * 1024;
const MAX_TYPES: usize = 100_000;
const MAX_DECLARATION_BYTES: usize = 64 * 1024 * 1024;
const DECLARATION_LIMIT: &str = "til_declaration_bytes_limit";

macro_rules! ensure {
    ($cond:expr, $msg:expr) => {
        if !$cond {
            return Err(Fault::hard($msg));
        }
    };
}

/// A sequential reader over the TIL section and its buckets.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&[u8], Fault> {
        ensure!(n <= self.0.len(), "truncated TIL");
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }
    fn byte(&mut self) -> Result<u8, Fault> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, Fault> {
        let bytes: [u8; 4] = self.take(4)?.try_into().expect("4 bytes");
        Ok(u32::from_le_bytes(bytes))
    }
    fn u64(&mut self) -> Result<u64, Fault> {
        let bytes: [u8; 8] = self.take(8)?.try_into().expect("8 bytes");
        Ok(u64::from_le_bytes(bytes))
    }
    /// The bytes of one NUL-terminated string, as a reference into the
    /// section itself (never a copy), with the NUL consumed. The returned
    /// reference borrows the section's bytes, not the reader, so a record
    /// can hold several strings while the reader keeps advancing.
    fn cstr(&mut self) -> Result<&'a [u8], Fault> {
        let input = self.0;
        let n = input
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| Fault::hard("unterminated TIL string"))?;
        let (text, tail) = input.split_at(n + 1);
        self.0 = tail;
        Ok(&text[..n])
    }
    fn len_string(&mut self) -> Result<(), Fault> {
        let n = self.byte()? as usize;
        self.take(n)?;
        Ok(())
    }
}

/// One bucket of the TIL section: a count, an expanded length and, when the
/// section is zipped and the bucket is not empty, a compressed length. The
/// stored bytes are the raw DEFLATE body once the zlib wrapper is stripped;
/// the tree's shared capped inflater is the only inflater in the path.
fn bucket(input: &mut Reader<'_>, zipped: bool) -> Result<(usize, Vec<u8>), Fault> {
    let count = input.u32()? as usize;
    let len = input.u32()? as usize;
    let compressed_len = if zipped && (count != 0 || len != 0) {
        Some(input.u32()? as usize)
    } else {
        None
    };
    let stored = input.take(compressed_len.unwrap_or(len))?;
    if count > MAX_TYPES {
        return Err(Fault::Limit("til_record_count_limit"));
    }
    if len > MAX_BUCKET || compressed_len.is_some_and(|size| size > MAX_BUCKET) {
        return Err(Fault::Limit("til_bucket_bytes_limit"));
    }
    if compressed_len.is_some() {
        let bytes = inflate_zlib(stored, Some(len))
            .map_err(|fault| context(fault, "invalid compressed TIL bucket length"))?;
        Ok((count, bytes))
    } else {
        Ok((count, stored.to_vec()))
    }
}

/// One parsed type record of the types bucket.
struct TypeRecord<'a> {
    ordinal: u64,
    name: &'a [u8],
    ty: &'a [u8],
    fields: &'a [u8],
    field_comments: &'a [u8],
    storage: u8,
}

// Shortcut: IDA-specific layouts and unrepresentable attributes remain
// encoded until their semantics can be preserved.
fn declaration(
    name: &str,
    ty: &[u8],
    fields: &[u8],
    storage: u8,
    ordinals: &ordinal::Index,
) -> Option<String> {
    if !expr::identifier(name) || !matches!(storage, 0 | 1) {
        return None;
    }
    if let Some(decl) = aggregate::declaration(name, ty, fields, storage, ordinals) {
        return Some(decl);
    }
    if !fields.is_empty() {
        return None;
    }
    let (rendered, consumed) = expr::prefix(ty, name, ordinals)?;
    (consumed == ty.len()).then(|| format!("typedef {rendered};"))
}

/// Parse a decompressed IDB TIL section. Unsupported type encodings remain
/// identifiable raw bytes, never declarations.
pub(super) fn inventory(til: &[u8]) -> Result<(Vec<Json>, Option<&'static str>), Fault> {
    inventory_with_budget(til, MAX_DECLARATION_BYTES)
}

fn inventory_with_budget(
    til: &[u8],
    mut declaration_bytes: usize,
) -> Result<(Vec<Json>, Option<&'static str>), Fault> {
    let mut input = Reader(til);
    ensure!(input.take(6)? == b"IDATIL", "invalid TIL signature");
    let format = input.u32()?;
    ensure!(
        (0x10..=0x12).contains(&format),
        format!("unsupported TIL format {format:#x}")
    );
    let flags = input.u32()?;
    ensure!(flags & !0x1ff == 0, format!("unsupported TIL flags {flags:#x}"));
    input.len_string()?;
    input.len_string()?;
    input.take(6)?;
    if flags & 4 != 0 {
        input.take(3)?;
    }
    if flags & 0x100 != 0 {
        input.take(1)?;
    }
    let zipped = flags & 1 != 0;
    let _ = bucket(&mut input, zipped)
        .map_err(|fault| context(fault, "reading TIL symbols"))?;
    let mut aliases: Vec<(u32, u32)> = Vec::new();
    if flags & 0x10 != 0 {
        let next = input.u32()?;
        if flags & 0x20 != 0 && next != 0 {
            loop {
                let src = input.u32()?;
                if src == u32::MAX {
                    break;
                }
                if aliases.len() == MAX_TYPES {
                    return Err(Fault::Limit("til_alias_count_limit"));
                }
                let dst = input.u32()?;
                ensure!(src < next && dst < next, "invalid TIL ordinal alias");
                aliases.push((src, dst));
            }
        }
    }
    let (count, bytes) = bucket(&mut input, zipped)
        .map_err(|fault| context(fault, "reading TIL types"))?;
    let mut data = Reader(&bytes);
    let mut records: Vec<TypeRecord> = Vec::with_capacity(count);
    for _ in 0..count {
        let entry_flags = data.u32()?;
        ensure!(
            entry_flags == u32::MAX || entry_flags == 0x7fff_ffff,
            format!("unsupported TIL type record flags {entry_flags:#x}")
        );
        let name = data.cstr()?;
        let ordinal = if format >= 0x12 && entry_flags == u32::MAX {
            data.u64()?
        } else {
            u64::from(data.u32()?)
        };
        let ty = data.cstr()?;
        let _comment = data.cstr()?;
        let fields = data.cstr()?;
        let field_comments = data.cstr()?;
        let storage = data.byte()?;
        records.push(TypeRecord {
            ordinal,
            name,
            ty,
            fields,
            field_comments,
            storage,
        });
    }
    ensure!(data.0.is_empty(), "trailing data in TIL type bucket");
    let keys: Vec<_> = records
        .iter()
        .map(|record| (record.ordinal, record.name, record.ty, record.storage))
        .collect();
    let ordinals = ordinal::Index::new(&keys, &aliases);
    let mut partial: Option<&'static str> = None;
    let mut rows: Vec<Json> = Vec::with_capacity(count);
    for record in records {
        let TypeRecord {
            ordinal,
            name,
            ty,
            fields,
            field_comments,
            storage,
        } = record;
        let name_text = std::str::from_utf8(name).ok();
        // Short ordinal references can expand into long field declarations.
        // Stop retaining rendered text at the cumulative budget and keep
        // every remaining row's original type and field bytes.
        let mut decl = if partial.is_none() {
            name_text.and_then(|name| declaration(name, ty, fields, storage, &ordinals))
        } else {
            None
        };
        if let Some(text) = &decl {
            match declaration_bytes.checked_sub(text.len()) {
                Some(remaining) => declaration_bytes = remaining,
                None => {
                    partial = Some(DECLARATION_LIMIT);
                    decl = None;
                }
            }
        }
        let (status, reason) = match (decl.is_some(), partial) {
            (true, _) => ("decoded", None),
            (false, Some(limit)) => ("limit", Some(limit)),
            (false, None) => (
                "unsupported_encoding",
                Some(
                    "type encoding, storage class, name, or ordinal reference is not supported for declaration rendering",
                ),
            ),
        };
        rows.push(obj(vec![
            ("source", s("ida_til")),
            ("ordinal", n_u64(ordinal)),
            (
                "name",
                match name_text {
                    Some(text) => s(text),
                    None => Null,
                },
            ),
            ("name_base64", s(&encode_base64(name))),
            (
                "declaration",
                match &decl {
                    Some(text) => s(text),
                    None => Null,
                },
            ),
            (
                "declaration_basis",
                if decl.is_some() {
                    s("normalized_from_ida_type")
                } else {
                    Null
                },
            ),
            ("encoding", s("ida_type_blob")),
            ("type_base64", s(&encode_base64(ty))),
            ("fields_base64", s(&encode_base64(fields))),
            ("field_comments_base64", s(&encode_base64(field_comments))),
            ("storage_class", n_u64(u64::from(storage))),
            ("decode_status", s(status)),
            (
                "unsupported_reason",
                match reason {
                    Some(reason) => s(reason),
                    None => Null,
                },
            ),
        ]));
    }
    Ok((rows, partial))
}

// ---------------------------------------------------------------------------
// Ordinal references: one index over the local TIL types, resolved once.
// ---------------------------------------------------------------------------

mod ordinal {
    use std::collections::{HashMap, HashSet};

    struct Record {
        name: String,
        kind: Option<&'static str>,
        generic: bool,
    }

    pub(super) struct Index {
        records: HashMap<u32, Option<Record>>,
        /// The ordinal each alias source finally names, resolved once here,
        /// or `None` where the chain is ambiguous, cyclic or passes an
        /// ambiguous record. Every reference is then one lookup, however
        /// long its chain.
        aliases: HashMap<u32, Option<u32>>,
        #[cfg(test)]
        alias_steps: usize,
    }

    impl Index {
        pub(super) fn new(records: &[(u64, &[u8], &[u8], u8)], aliases: &[(u32, u32)]) -> Self {
            let mut index = Self {
                records: HashMap::new(),
                aliases: HashMap::new(),
                #[cfg(test)]
                alias_steps: 0,
            };
            for &(ordinal, name, ty, storage) in records {
                let Ok(ordinal) = u32::try_from(ordinal) else {
                    continue;
                };
                let record = std::str::from_utf8(name)
                    .ok()
                    .filter(|name| super::expr::identifier(name))
                    .map(|name| Record {
                        name: name.to_owned(),
                        kind: tag_kind(ty),
                        generic: storage == 1 || (storage == 0 && non_tag_type(ty)),
                    });
                index
                    .records
                    .entry(ordinal)
                    .and_modify(|entry| *entry = None)
                    .or_insert(record);
            }
            let mut links: HashMap<u32, Option<u32>> = HashMap::new();
            for &(source, destination) in aliases {
                links
                    .entry(source)
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(destination));
            }
            index.resolve_aliases(&links);
            index
        }

        /// Follow every alias chain once. Each source is entered at most once
        /// and settled when its chain is unwound, so the work is linear in
        /// the number of aliases.
        fn resolve_aliases(&mut self, links: &HashMap<u32, Option<u32>>) {
            let mut entered: HashSet<u32> = HashSet::new();
            let mut path: Vec<u32> = Vec::new();
            for &start in links.keys() {
                if self.aliases.contains_key(&start) {
                    continue;
                }
                let mut ordinal = start;
                let target = loop {
                    #[cfg(test)]
                    {
                        self.alias_steps += 1;
                    }
                    // A duplicate or invalid record remains ambiguous even
                    // when it has an alias.
                    if self.records.get(&ordinal).is_some_and(Option::is_none) {
                        break None;
                    }
                    let Some(&link) = links.get(&ordinal) else {
                        break Some(ordinal);
                    };
                    if let Some(&settled) = self.aliases.get(&ordinal) {
                        break settled;
                    }
                    if !entered.insert(ordinal) {
                        // Entered again on this walk: a cycle. Earlier walks
                        // are settled above.
                        break None;
                    }
                    path.push(ordinal);
                    match link {
                        Some(destination) => ordinal = destination,
                        None => break None,
                    }
                };
                for source in path.drain(..) {
                    self.aliases.insert(source, target);
                }
            }
        }

        pub(super) fn resolve(&self, ordinal: u32, kind: Option<&str>) -> Option<&str> {
            // A duplicate or invalid record remains ambiguous even when it
            // has an alias.
            if self.records.get(&ordinal).is_some_and(Option::is_none) {
                return None;
            }
            let target = match self.aliases.get(&ordinal) {
                Some(target) => (*target)?,
                None => ordinal,
            };
            let record = self.records.get(&target)?.as_ref()?;
            if (kind.is_some() && kind != record.kind) || (kind.is_none() && !record.generic) {
                return None;
            }
            Some(&record.name)
        }
    }

    fn tag_kind(ty: &[u8]) -> Option<&'static str> {
        let kind = match ty.first()? & 0x3f {
            0x0d => "struct",
            0x1d => "union",
            0x2d => "enum",
            _ => return None,
        };
        // A zero DT is a reference to a different tag, not a definition of
        // this name.
        let first = *ty.get(1)?;
        let encoded = if first & 0x80 == 0 {
            u32::from(first)
        } else {
            u32::from(first & 0x7f) | (u32::from(*ty.get(2)?) << 7)
        };
        (encoded > 1).then_some(kind)
    }

    fn non_tag_type(ty: &[u8]) -> bool {
        match ty.first().map(|byte| byte & 0x3f) {
            Some(0x0d | 0x1d | 0x2d) => ty.get(1) == Some(&1),
            Some(_) => true,
            None => false,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::Index;

        #[test]
        fn forward_records_aliases_and_tag_kinds() {
            let records: &[(u64, &[u8], &[u8], u8)] = &[
                (1, b"First", &[0x3d, 3, b'#', 2], 1),
                (2, b"Node", &[0x0d, 9, 0x17], 0),
                (3, b"Choice", &[0x1d, 9, 0x17], 0),
                (4, b"Color", &[0x2d, 2, 0x80, 1], 0),
                (5, b"Other", &[0x0d, 1, 5, b'N', b'o', b'd', b'e'], 1),
                (6, b"TypedefNode", &[0x0d, 9, 0x17], 1),
                (7, b"NoTypedef", &[0x17], 0),
                (8, b"UnknownStorage", &[0x17], 2),
                (9, b"TruncatedTag", &[0x0d], 0),
                (12, b"TagAlias", &[0x0d, 1, 5, b'N', b'o', b'd', b'e'], 0),
            ];
            let index = Index::new(records, &[(10, 11), (11, 2)]);
            assert_eq!(index.resolve(2, None), None);
            assert_eq!(index.resolve(10, None), None);
            assert_eq!(index.resolve(6, None), Some("TypedefNode"));
            assert_eq!(index.resolve(7, None), Some("NoTypedef"));
            assert_eq!(index.resolve(8, None), None);
            assert_eq!(index.resolve(9, None), None);
            assert_eq!(index.resolve(12, None), Some("TagAlias"));
            assert_eq!(index.resolve(10, Some("struct")), Some("Node"));
            assert_eq!(index.resolve(3, Some("union")), Some("Choice"));
            assert_eq!(index.resolve(4, Some("enum")), Some("Color"));
            assert_eq!(index.resolve(2, Some("union")), None);
            assert_eq!(index.resolve(1, Some("struct")), None);
            assert_eq!(index.resolve(5, Some("struct")), None);
            assert_eq!(index.resolve(5, None), Some("Other"));
        }

        #[test]
        fn rejects_missing_cycles_duplicates_and_invalid_names() {
            let records: &[(u64, &[u8], &[u8], u8)] = &[
                (1, b"Good", &[0x17], 1),
                (2, b"A", &[0x17], 1),
                (2, b"B", &[0x17], 1),
                (3, b"bad-name", &[0x17], 1),
                (4, b"int", &[0x17], 1),
                (5, b"\xff", &[0x17], 1),
                (u64::from(u32::MAX) + 1, b"TooLarge", &[0x17], 1),
            ];
            let index = Index::new(
                records,
                &[(10, 11), (11, 10), (12, 99), (13, 1), (13, 1), (2, 1)],
            );
            for ordinal in [2, 3, 4, 5, 10, 11, 12, 13, 99] {
                assert_eq!(index.resolve(ordinal, None), None);
            }
            assert_eq!(index.resolve(1, None), Some("Good"));
        }

        #[test]
        fn long_alias_chains_resolve_once() {
            // 1 <- 2 <- 3 <- ... <- 100_000: every alias names "Base" through
            // the chain.
            const LINKS: u32 = 100_000;
            let records: &[(u64, &[u8], &[u8], u8)] = &[(1, b"Base", &[0x17], 1)];
            let aliases: Vec<_> = (2..=LINKS).map(|source| (source, source - 1)).collect();
            let index = Index::new(records, &aliases);
            // Each alias source is entered once, plus one final step per walk.
            assert!(
                index.alias_steps <= 2 * aliases.len(),
                "{} steps for {} aliases",
                index.alias_steps,
                aliases.len()
            );
            for _ in 0..100_000 {
                assert_eq!(index.resolve(LINKS, None), Some("Base"));
            }
            assert_eq!(index.resolve(LINKS / 2, Some("struct")), None);
            // A cycle hanging off a long chain leaves every member of it
            // unresolved.
            let mut cyclic = aliases.clone();
            cyclic.push((1, LINKS));
            let index = Index::new(records, &cyclic);
            assert!(index.alias_steps <= 2 * cyclic.len());
            assert_eq!(index.resolve(LINKS, None), None);
            assert_eq!(index.resolve(2, None), None);
        }
    }
}

// ---------------------------------------------------------------------------
// The representable subset of TIL type expressions.
// ---------------------------------------------------------------------------

mod expr {
    use super::ordinal::Index;

    const MAX_DEPTH: usize = 32;
    const MAX_NODES: usize = 256;
    const MAX_OUTPUT: usize = 4096;

    pub(super) fn identifier(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= 256
            && name
                .bytes()
                .enumerate()
                .all(|(i, b)| {
                    b == b'_' || b.is_ascii_alphabetic() || (i != 0 && b.is_ascii_digit())
                })
            && !matches!(
                name,
                "auto"
                    | "break"
                    | "case"
                    | "char"
                    | "const"
                    | "continue"
                    | "default"
                    | "do"
                    | "double"
                    | "else"
                    | "enum"
                    | "extern"
                    | "float"
                    | "for"
                    | "goto"
                    | "if"
                    | "inline"
                    | "int"
                    | "long"
                    | "register"
                    | "restrict"
                    | "return"
                    | "short"
                    | "signed"
                    | "sizeof"
                    | "static"
                    | "struct"
                    | "switch"
                    | "typedef"
                    | "union"
                    | "unsigned"
                    | "void"
                    | "volatile"
                    | "while"
                    | "_Alignas"
                    | "_Alignof"
                    | "_Atomic"
                    | "_Bool"
                    | "_Complex"
                    | "_Generic"
                    | "_Imaginary"
                    | "_Noreturn"
                    | "_Static_assert"
                    | "_Thread_local"
                    | "alignas"
                    | "alignof"
                    | "bool"
                    | "constexpr"
                    | "false"
                    | "nullptr"
                    | "static_assert"
                    | "thread_local"
                    | "true"
                    | "typeof"
                    | "typeof_unqual"
            )
    }

    struct Decoder<'a> {
        input: &'a [u8],
        pos: usize,
        nodes: usize,
        index: &'a Index,
    }

    enum Type {
        Base(String),
        Pointer {
            qualifiers: &'static str,
            target: Box<Type>,
        },
        Array {
            count: usize,
            element: Box<Type>,
        },
        Function {
            cc: &'static str,
            args: Vec<Type>,
            void_args: bool,
            variadic: bool,
            result: Box<Type>,
        },
    }

    impl Decoder<'_> {
        fn byte(&mut self) -> Option<u8> {
            let b = *self.input.get(self.pos)?;
            self.pos += 1;
            Some(b)
        }

        fn dt(&mut self) -> Option<usize> {
            let a = self.byte()?;
            let n = if a & 0x80 != 0 {
                let b = self.byte()?;
                if b == 0 {
                    return None;
                }
                usize::from(a & 0x7f) | (usize::from(b) << 7)
            } else {
                usize::from(a)
            };
            n.checked_sub(1)
        }

        fn reference(&mut self, kind: Option<&str>, nested: bool) -> Option<String> {
            let len = self.dt()?;
            if len == 0 || len > 256 {
                return None;
            }
            let end = self.pos.checked_add(len)?;
            let payload = self.input.get(self.pos..end)?;
            self.pos = end;
            let payload = if nested && payload.first() == Some(&0x3d) {
                let mut inner = Decoder {
                    input: payload,
                    pos: 1,
                    nodes: 0,
                    index: self.index,
                };
                let name = inner.reference(kind, false)?;
                return (inner.pos == payload.len()).then_some(name);
            } else {
                payload
            };
            if let Some(bytes) = payload.strip_prefix(b"#") {
                let mut value = 0u32;
                for (i, &byte) in bytes.iter().enumerate() {
                    if i >= 5 {
                        return None;
                    }
                    let shift = if byte & 0x80 == 0 { 6 } else { 7 };
                    value = value
                        .checked_mul(1 << shift)?
                        .checked_add(u32::from(byte & if shift == 6 { 0x3f } else { 0x7f }))?;
                    if shift == 6 {
                        return (i + 1 == bytes.len())
                            .then(|| self.index.resolve(value, kind).map(str::to_owned))
                            .flatten();
                    }
                }
                None
            } else {
                let name = std::str::from_utf8(payload).ok()?;
                identifier(name).then(|| name.to_owned())
            }
        }

        fn ty(&mut self, depth: usize) -> Option<Type> {
            if depth >= MAX_DEPTH || self.nodes >= MAX_NODES {
                return None;
            }
            self.nodes += 1;
            let b = self.byte()?;
            let q = match b & 0xc0 {
                0 => "",
                0x40 => "const ",
                0x80 => "volatile ",
                _ => "const volatile ",
            };
            let code = b & 0x3f;
            let base = match code {
                0x01 => Some("void"),
                0x32 => Some("char"),
                0x12 => Some("signed char"),
                0x22 => Some("unsigned char"),
                // These fixed-width C typedefs are provided by <stdint.h>.
                0x13 => Some("int16_t"),
                0x23 => Some("uint16_t"),
                0x14 => Some("int32_t"),
                0x24 => Some("uint32_t"),
                0x15 => Some("int64_t"),
                0x25 => Some("uint64_t"),
                0x16 => Some("__int128"),
                0x26 => Some("unsigned __int128"),
                0x17 => Some("int"),
                0x27 => Some("unsigned int"),
                0x09 => Some("float"),
                0x19 => Some("double"),
                0x29 => Some("long double"),
                _ => None,
            };
            if let Some(base) = base {
                return Some(Type::Base(format!("{q}{base}")));
            }
            match code {
                0x0a => {
                    let target = self.ty(depth + 1)?;
                    Some(Type::Pointer {
                        qualifiers: q,
                        target: Box::new(target),
                    })
                }
                0x1b if q.is_empty() => {
                    let count = self.dt()?;
                    let element = self.ty(depth + 1)?;
                    if matches!(element, Type::Function { .. }) || is_void(&element) {
                        return None;
                    }
                    Some(Type::Array {
                        count,
                        element: Box::new(element),
                    })
                }
                0x0c if q.is_empty() => {
                    let cm = self.byte()?;
                    if cm & 0x0f != 0 {
                        return None;
                    }
                    let (cc, void_args, variadic) = match cm {
                        0x20 => ("", true, false),
                        0x30 => ("__cdecl", false, false),
                        0x40 => ("__cdecl", false, true),
                        0x50 => ("__stdcall", false, false),
                        0x70 => ("__fastcall", false, false),
                        0x80 => ("__thiscall", false, false),
                        _ => return None,
                    };
                    let result = self.ty(depth + 1)?;
                    if matches!(result, Type::Array { .. } | Type::Function { .. }) {
                        return None;
                    }
                    let count = if void_args { 0 } else { self.dt()? };
                    if count > MAX_NODES - self.nodes || (variadic && count == 0) {
                        return None;
                    }
                    let mut args = Vec::with_capacity(count);
                    for _ in 0..count {
                        let arg = self.ty(depth + 1)?;
                        if is_void(&arg) || matches!(arg, Type::Array { .. } | Type::Function { .. }) {
                            return None;
                        }
                        args.push(arg);
                    }
                    Some(Type::Function {
                        cc,
                        args,
                        void_args,
                        variadic,
                        result: Box::new(result),
                    })
                }
                0x3d => {
                    let name = self.reference(None, false)?;
                    Some(Type::Base(format!("{q}{name}")))
                }
                0x0d | 0x1d | 0x2d => {
                    if self.dt()? != 0 {
                        return None;
                    }
                    let kind = match code {
                        0x0d => "struct",
                        0x1d => "union",
                        _ => "enum",
                    };
                    let name = self.reference(Some(kind), true)?;
                    Some(Type::Base(format!("{q}{kind} {name}")))
                }
                _ => None,
            }
        }
    }

    fn is_void(ty: &Type) -> bool {
        matches!(ty, Type::Base(base) if matches!(base.as_str(), "void" | "const void" | "volatile void" | "const volatile void"))
    }

    fn render(ty: &Type, declarator: String) -> Option<String> {
        if declarator.len() > MAX_OUTPUT {
            return None;
        }
        let rendered = match ty {
            Type::Base(base) => {
                if declarator.is_empty() {
                    base.clone()
                } else {
                    format!("{base} {declarator}")
                }
            }
            Type::Pointer {
                qualifiers,
                target,
            } => {
                let pointer = if qualifiers.is_empty() {
                    format!("*{declarator}")
                } else if declarator.is_empty() {
                    format!("*{}", qualifiers.trim_end())
                } else {
                    format!("*{qualifiers}{declarator}")
                };
                let pointer = if matches!(**target, Type::Array { .. } | Type::Function { .. }) {
                    format!("({pointer})")
                } else {
                    pointer
                };
                return render(target, pointer);
            }
            Type::Array { count, element } => {
                let bound = if *count == 0 {
                    String::new()
                } else {
                    count.to_string()
                };
                return render(element, format!("{declarator}[{bound}]"));
            }
            Type::Function {
                cc,
                args,
                void_args,
                variadic,
                result,
            } => {
                let mut params = String::new();
                if *void_args {
                    params.push_str("void");
                }
                for arg in args {
                    if !params.is_empty() {
                        params.push_str(", ");
                    }
                    params.push_str(&render(arg, String::new())?);
                    if params.len() > MAX_OUTPUT {
                        return None;
                    }
                }
                if *variadic {
                    params.push_str(", ...");
                }
                let decl = if cc.is_empty() {
                    format!("{declarator}({params})")
                } else {
                    format!("{cc} {declarator}({params})")
                };
                return render(result, decl);
            }
        };
        (rendered.len() <= MAX_OUTPUT).then_some(rendered)
    }

    /// Decode one type prefix. The caller must check for trailing bytes and
    /// attributes.
    pub(super) fn prefix(ty: &[u8], name: &str, index: &Index) -> Option<(String, usize)> {
        if !name.is_empty() && !identifier(name) {
            return None;
        }
        let mut decoder = Decoder {
            input: ty,
            pos: 0,
            nodes: 0,
            index,
        };
        let ty = decoder.ty(0)?;
        Some((render(&ty, name.to_owned())?, decoder.pos))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        fn index() -> Index {
            Index::new(&[(4, b"Node", &[0x0d, 9, 0x17], 1)], &[])
        }

        #[test]
        fn precedence_and_qualifiers() {
            for (bytes, expected) in [
                (&[0x4a, 0x17][..], "int *const T"),
                (&[0x13], "int16_t T"),
                (&[0x23], "uint16_t T"),
                (&[0x0a, 0x57], "const int *T"),
                (&[0x0a, 0x1b, 0x05, 0x17], "int (*T)[4]"),
                (&[0x1b, 0x05, 0x0a, 0x17], "int *T[4]"),
                (&[0x1b, 0x01, 0x17], "int T[]"),
                (
                    &[0x0a, 0x0c, 0x70, 0x01, 0x03, 0x0a, 0x01, 0x0a, 0x01],
                    "void __fastcall (*T)(void *, void *)",
                ),
                (
                    &[0x0a, 0x0d, 0x01, 0x05, b'N', b'o', b'd', b'e'],
                    "struct Node *T",
                ),
                (&[0x0c, 0x20, 0x17], "int T(void)"),
                (&[0x0c, 0x30, 0x17, 0x01], "int __cdecl T()"),
                (
                    &[0x0c, 0x40, 0x17, 0x02, 0x0a, 0x72],
                    "int __cdecl T(const char *, ...)",
                ),
            ] {
                assert_eq!(
                    prefix(bytes, "T", &index()),
                    Some((expected.to_owned(), bytes.len()))
                );
            }
        }

        #[test]
        fn fixed_width_integer_encodings() {
            // Hex-Rays typeinf.hpp integer flags; gcc.til's uint64_t record
            // is 0x25.
            for (bytes, expected) in [
                (&[0x14][..], "int32_t T"),
                (&[0x24], "uint32_t T"),
                (&[0x15], "int64_t T"),
                (&[0x25], "uint64_t T"),
                (&[0x16], "__int128 T"),
                (&[0x26], "unsigned __int128 T"),
                (&[0x0a, 0x56], "const __int128 *T"),
                (&[0x1b, 0x03, 0x26], "unsigned __int128 T[2]"),
                (&[0x0a, 0xd4], "const volatile int32_t *T"),
                (&[0x1b, 0x03, 0x65], "const uint64_t T[2]"),
                (&[0x4a, 0x95], "volatile int64_t *const T"),
            ] {
                assert_eq!(
                    prefix(bytes, "T", &index()),
                    Some((expected.into(), bytes.len()))
                );
            }
            for bytes in [
                &[0x04][..],
                &[0x05],
                &[0x06],
                &[0x36],
                &[0x39],
                &[0x0a, 0x04],
            ] {
                assert!(prefix(bytes, "T", &index()).is_none(), "{bytes:02x?}");
            }
        }

        #[test]
        fn rejects_ambiguous_malformed_and_limits() {
            for bytes in [
                &[][..],
                &[0x0a],
                &[0x1b, 0x80],
                &[0x2b, 0x01, 0x17],
                &[0x0c, 0x10, 0x17],
                &[0x0c, 0x31, 0x17, 0x01],
                &[0x0c, 0x30, 0xfe, 0x17, 0x01],
                &[0x3d, 0x03, b'#', 5],
                &[0x3d, 0x04, b'i', b'n', b't'],
                &[0x0c, 0x40, 0x17, 0x01],
                &[0x1b, 0x02, 0x01],
                &[0x0c, 0x30, 0x17, 0x02, 0x01],
            ] {
                assert!(prefix(bytes, "T", &index()).is_none(), "{bytes:02x?}");
            }
            let mut deep = vec![0x0a; MAX_DEPTH];
            deep.push(0x17);
            assert!(prefix(&deep, "T", &index()).is_none());
            assert!(prefix(&[0x17], "_Atomic", &index()).is_none());
            assert_eq!(
                prefix(&[0x17, 0x17], "T", &index()),
                Some(("int T".into(), 1))
            );
        }

        #[test]
        fn ordinal_references_are_exact_and_kind_checked() {
            let index = index();
            for (bytes, expected) in [
                (&[0x3d, 3, b'#', 4][..], "Node T"),
                (&[0x0a, 0x0d, 1, 3, b'#', 4], "struct Node *T"),
                (&[0x0d, 1, 5, 0x3d, 3, b'#', 4], "struct Node T"),
                (&[0x1b, 3, 0x3d, 3, b'#', 4], "Node T[2]"),
                (&[0x0c, 0x20, 0x3d, 3, b'#', 4], "Node T(void)"),
            ] {
                assert_eq!(
                    prefix(bytes, "T", &index),
                    Some((expected.into(), bytes.len()))
                );
            }
            for bytes in [
                &[0x1d, 1, 3, b'#', 4][..],
                &[0x3d, 2, b'#'],
                &[0x3d, 3, b'#', 0x80],
                &[0x3d, 4, b'#', 4, 1],
                &[0x0d, 1, 6, 0x3d, 3, b'#', 4, 1],
                &[0x3d, 7, b'#', 0xff, 0xff, 0xff, 0xff, 0x3f],
            ] {
                assert!(prefix(bytes, "T", &index).is_none(), "{bytes:02x?}");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Aggregate definitions: only unambiguous ones render.
// ---------------------------------------------------------------------------

mod aggregate {
    use std::collections::HashSet;

    const MAX_MEMBERS: usize = 4096;
    const MAX_NAME: usize = 256;
    const MAX_OUTPUT: usize = 1024 * 1024;

    struct Reader<'a> {
        bytes: &'a [u8],
        pos: usize,
    }

    impl<'a> Reader<'a> {
        fn byte(&mut self) -> Option<u8> {
            let byte = *self.bytes.get(self.pos)?;
            self.pos += 1;
            Some(byte)
        }

        fn dt(&mut self) -> Option<u32> {
            let first = self.byte()?;
            let value = if first & 0x80 != 0 {
                let second = self.byte()?;
                if second == 0 {
                    return None;
                }
                u32::from(first & 0x7f) | (u32::from(second) << 7)
            } else {
                u32::from(first)
            };
            let value = value.checked_sub(1)?;
            (value <= 0x7ffe).then_some(value)
        }

        fn de(&mut self) -> Option<u32> {
            let mut value = 0u32;
            for _ in 0..5 {
                let byte = self.byte()?;
                let shift = if byte & 0x80 == 0 { 6 } else { 7 };
                value = value
                    .checked_mul(1 << shift)?
                    .checked_add(u32::from(byte & if shift == 6 { 0x3f } else { 0x7f }))?;
                if shift == 6 {
                    return Some(value);
                }
            }
            None
        }

        /// One field name, as a reference into the member bytes (never a
        /// copy), so a set of names seen earlier does not borrow the reader.
        fn name(&mut self) -> Option<&'a str> {
            let len = usize::try_from(self.dt()?).ok()?;
            if len == 0 || len > MAX_NAME {
                return None;
            }
            let end = self.pos.checked_add(len)?;
            let name = std::str::from_utf8(self.bytes.get(self.pos..end)?).ok()?;
            self.pos = end;
            super::expr::identifier(name).then_some(name)
        }
    }

    fn attribute(byte: u8) -> bool {
        matches!(
            byte,
            0xc0 | 0xc1 | 0xd0 | 0xd1 | 0xe0 | 0xe1 | 0xf0 | 0xf1 | 0xfe
        )
    }

    /// Render only definitions whose names, layout and value encoding are
    /// unambiguous.
    pub(super) fn declaration(
        name: &str,
        ty: &[u8],
        fields: &[u8],
        storage: u8,
        index: &super::ordinal::Index,
    ) -> Option<String> {
        if name.len() > MAX_NAME || !super::expr::identifier(name) || !matches!(storage, 0 | 1) {
            return None;
        }
        let mut input = Reader { bytes: ty, pos: 0 };
        let kind = match input.byte()? {
            0x0d => "struct",
            0x1d => "union",
            0x2d => "enum",
            _ => return None,
        };
        let mut count = input.dt()?;
        if count == 0 {
            return None;
        }
        if count == 0x7ffe {
            count = input.de()?;
        }
        if kind != "enum" {
            // Explicit packing cannot be expressed as a plain C aggregate.
            if count & 7 != 0 {
                return None;
            }
            count >>= 3;
        }
        let count = usize::try_from(count).ok()?;
        if count == 0 || count > MAX_MEMBERS {
            return None;
        }
        let mut names = Reader {
            bytes: fields,
            pos: 0,
        };
        let mut seen = HashSet::new();
        let mut result = if storage == 1 {
            format!("typedef {kind} {name} {{\n")
        } else {
            format!("{kind} {name} {{\n")
        };
        let mut value = 0u32;
        if kind == "enum" {
            // Explicit sizes, bitmask groups and attributes cannot be
            // represented here.
            let bte = input.byte()?;
            if bte & 0x9f != 0x80 {
                return None;
            }
        }
        for _ in 0..count {
            let field = names.name()?;
            if !seen.insert(field) || (kind == "enum" && storage == 1 && field == name) {
                return None;
            }
            if kind == "enum" {
                value = value.checked_add(input.de()?)?;
                // Without the TIL ABI header even the default enum width is
                // unknown.
                if value > 127 {
                    return None;
                }
                result.push_str(&format!("    {field} = {value},\n"));
            } else {
                let remaining = input.bytes.get(input.pos..)?;
                let first = *remaining.first()?;
                if attribute(first) || first & 0x3f == 0x01 || first & 0x0f == 0x0c {
                    return None;
                }
                let (member, consumed) = super::expr::prefix(remaining, field, index)?;
                if member.contains("[]") {
                    return None;
                }
                if consumed == 0 || consumed > remaining.len() {
                    return None;
                }
                input.pos += consumed;
                if input
                    .bytes
                    .get(input.pos)
                    .is_some_and(|&byte| attribute(byte))
                {
                    return None;
                }
                result.push_str("    ");
                result.push_str(&member);
                result.push_str(";\n");
            }
            if result.len() > MAX_OUTPUT {
                return None;
            }
        }
        if input.pos != ty.len() || names.pos != fields.len() {
            return None;
        }
        if storage == 1 {
            result.push_str(&format!("}} {name};"));
        } else {
            result.push_str("};");
        }
        Some(result)
    }

    #[cfg(test)]
    mod tests {
        use super::super::ordinal::Index;

        fn declaration(name: &str, ty: &[u8], fields: &[u8], storage: u8) -> Option<String> {
            super::declaration(name, ty, fields, storage, &Index::new(&[], &[]))
        }

        #[test]
        fn ordinary_definitions_and_storage() {
            assert_eq!(
                declaration("Pair", &[0x0d, 17, 0x17, 0x17], b"\x02a\x02b", 0).as_deref(),
                Some("struct Pair {\n    int a;\n    int b;\n};")
            );
            assert_eq!(
                declaration("Choice", &[0x1d, 9, 0x17], b"\x02x", 1).as_deref(),
                Some("typedef union Choice {\n    int x;\n} Choice;")
            );
            assert_eq!(
                declaration("E", &[0x2d, 3, 0x80, 1, 2], b"\x02A\x02B", 0).as_deref(),
                Some("enum E {\n    A = 1,\n    B = 3,\n};")
            );
        }

        #[test]
        fn resolves_ordinal_in_member() {
            let index = Index::new(&[(4, b"Node", &[0x0d, 9, 0x17], 0)], &[]);
            assert_eq!(
                super::declaration(
                    "List",
                    &[0x0d, 9, 0x0a, 0x0d, 1, 3, b'#', 4],
                    b"\x05next",
                    0,
                    &index
                )
                .as_deref(),
                Some("struct List {\n    struct Node *next;\n};")
            );
            assert!(
                super::declaration(
                    "List",
                    &[0x0d, 9, 0x0a, 0x1d, 1, 3, b'#', 4],
                    b"\x05next",
                    0,
                    &index
                )
                .is_none()
            );
        }

        #[test]
        fn rejects_ambiguous_or_malformed_definitions() {
            for (ty, names) in [
                (&[0x0d, 1][..], &b""[..]),
                (&[0x0d, 10, 0x17], &b"\x02a"[..]),
                (&[0x0d, 9, 0x17, 0xc0], &b"\x02a"[..]),
                (&[0x0d, 9, 0x17], &b"\x02a\x02b"[..]),
                (&[0x0d, 9, 0x17], &b"\x80"[..]),
                (&[0x0d, 17, 0x17, 0x17], &b"\x02a\x02a"[..]),
                (&[0x2d, 2, 0x81, 1], &b"\x02A"[..]),
                (&[0x2d, 2, 0x80, 0x80], &b"\x02A"[..]),
                (&[0x2d, 2, 0x80, 0x82, 0], &b"\x02A"[..]),
                (&[0x0d, 0x80, 0x80], &b""[..]),
            ] {
                assert!(declaration("T", ty, names, 0).is_none());
            }
            assert!(declaration("int", &[0x0d, 9, 0x17], b"\x02a", 0).is_none());
            assert!(declaration("T", &[0x0d, 9, 0x17], b"\x04int", 0).is_none());
            assert!(declaration("T", &[0x0d, 9, 0x17], b"\x02a", 2).is_none());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Json::Obj;

    fn rows_of(til: &[u8]) -> Vec<Json> {
        let (rows, partial) = super::inventory(til).expect("the fixture parses");
        assert!(partial.is_none());
        rows
    }

    fn field<'a>(rows: &'a [Json], index: usize, key: &str) -> &'a Json {
        match &rows[index] {
            Obj(map) => map.get(key).unwrap_or_else(|| panic!("row {index} lacks {key}")),
            _ => panic!("row {index} is not an object"),
        }
    }

    fn text(rows: &[Json], index: usize, key: &str) -> Option<String> {
        match field(rows, index, key) {
            crate::Json::Str(value) => Some(value.clone()),
            crate::Json::Null => None,
            other => panic!("field {key} is {other:?}"),
        }
    }

    fn fixture(records: &[u8], count: u32) -> Vec<u8> {
        let mut til = b"IDATIL".to_vec();
        til.extend(0x12u32.to_le_bytes());
        til.extend(0x10u32.to_le_bytes());
        til.extend([0, 0, 0, 0, 4, 1, 0, 0]);
        til.extend([0; 8]);
        til.extend(3u32.to_le_bytes());
        til.extend(count.to_le_bytes());
        til.extend((records.len() as u32).to_le_bytes());
        til.extend(records);
        til
    }

    fn record(name: &[u8], ty: &[u8]) -> Vec<u8> {
        let mut out = u32::MAX.to_le_bytes().to_vec();
        out.extend(name);
        out.push(0);
        out.extend(1u64.to_le_bytes());
        out.extend(ty);
        out.extend([0, 0, 0, 0, 1]);
        out
    }

    fn record_at(name: &[u8], ty: &[u8], ordinal: u64) -> Vec<u8> {
        let mut bytes = record(name, ty);
        let start = 4 + name.len() + 1;
        bytes[start..start + 8].copy_from_slice(&ordinal.to_le_bytes());
        bytes
    }

    fn fixture_with_aliases(records: &[u8], aliases: &[(u32, u32)]) -> Vec<u8> {
        let mut til = fixture(records, 2);
        til[10..14].copy_from_slice(&0x30u32.to_le_bytes());
        til[30..34].copy_from_slice(&100u32.to_le_bytes());
        let mut encoded = Vec::new();
        for &(src, dst) in aliases {
            encoded.extend(src.to_le_bytes());
            encoded.extend(dst.to_le_bytes());
        }
        encoded.extend(u32::MAX.to_le_bytes());
        til.splice(34..34, encoded);
        til
    }

    #[test]
    fn declaration_limit_keeps_original_types_and_marks_unrendered_rows() {
        let mut records = record_at(b"Root", &[0x17], 1);
        records.extend(record_at(b"Field", &[0x3d, 3, b'#', 1], 2));
        records.extend(record_at(b"Next", &[0x17], 3));
        let bytes = fixture(&records, 3);
        let original = rows_of(&bytes);
        let budget = text(&original, 0, "declaration").expect("renders").len();
        let (capped, reason) = inventory_with_budget(&bytes, budget).expect("parses");
        assert_eq!(reason, Some(DECLARATION_LIMIT));
        assert_eq!(capped[0], original[0]);
        assert_eq!(capped.len(), original.len());
        for index in 1..capped.len() {
            assert_eq!(
                field(&capped, index, "type_base64"),
                field(&original, index, "type_base64")
            );
            assert_eq!(
                text(&capped, index, "decode_status").as_deref(),
                Some("limit")
            );
            assert_eq!(
                text(&capped, index, "unsupported_reason").as_deref(),
                Some(DECLARATION_LIMIT)
            );
            assert!(matches!(field(&capped, index, "declaration"), crate::Json::Null));
        }
    }

    #[test]
    fn resolves_forward_ordinals_and_aliases_without_fabricating_missing_types() {
        let mut records = record_at(b"Use", &[0x0a, 0x3d, 3, b'#', 2], 1);
        records.extend(record_at(b"Later", &[0x17], 4));
        let direct = fixture_with_aliases(&records, &[(2, 4)]);
        let rows = rows_of(&direct);
        assert_eq!(
            text(&rows, 0, "declaration").as_deref(),
            Some("typedef Later *Use;")
        );
        let cycle = fixture_with_aliases(&records, &[(2, 3), (3, 2)]);
        let rows = rows_of(&cycle);
        assert_eq!(text(&rows, 0, "declaration"), None);
        assert_eq!(
            text(&rows, 0, "type_base64").as_deref(),
            Some("Cj0DIwI=")
        );
    }

    #[test]
    fn primitive_and_encoded_are_distinct() {
        let mut records = record(b"number", &[0x17]);
        records.extend(record(b"ptr", &[0x0a, 0x17]));
        records.extend(record(b"unknown", &[0x3a, 0x17]));
        let rows = rows_of(&fixture(&records, 3));
        assert_eq!(
            text(&rows, 0, "declaration").as_deref(),
            Some("typedef int number;")
        );
        assert_eq!(
            text(&rows, 1, "declaration").as_deref(),
            Some("typedef int *ptr;")
        );
        assert_eq!(text(&rows, 2, "declaration"), None);
        assert_eq!(
            text(&rows, 2, "decode_status").as_deref(),
            Some("unsupported_encoding")
        );
        assert_eq!(text(&rows, 2, "type_base64").as_deref(), Some("Ohc="));
    }

    #[test]
    fn inventory_renders_fixed_width_integer_and_preserves_ambiguous_type() {
        let mut records = record_at(b"word", &[0x25], 1);
        records.extend(record_at(b"ambiguous", &[0x05], 2));
        records.extend(record_at(b"wide", &[0x16], 3));
        records.extend(record_at(b"uwide", &[0x26], 4));
        let rows = rows_of(&fixture(&records, 4));
        assert_eq!(
            text(&rows, 0, "declaration").as_deref(),
            Some("typedef uint64_t word;")
        );
        assert_eq!(text(&rows, 0, "decode_status").as_deref(), Some("decoded"));
        assert_eq!(text(&rows, 1, "declaration"), None);
        assert_eq!(text(&rows, 1, "type_base64").as_deref(), Some("BQ=="));
        assert_eq!(
            text(&rows, 2, "declaration").as_deref(),
            Some("typedef __int128 wide;")
        );
        assert_eq!(
            text(&rows, 3, "declaration").as_deref(),
            Some("typedef unsigned __int128 uwide;")
        );
    }

    #[test]
    fn inventory_renders_struct_and_preserves_unsupported_field_names() {
        let mut pair = record(b"Pair", &[0x0d, 17, 0x17, 0x17]);
        pair.truncate(pair.len() - 3);
        pair.extend(b"\x02a\x02b\0\0");
        pair.push(0);
        let mut unsupported = record(b"Broken", &[0x0d, 9, 0x17]);
        unsupported.truncate(unsupported.len() - 3);
        unsupported.extend(b"\x02a\x02b\0\0");
        unsupported.push(0);
        pair.extend(unsupported);
        let rows = rows_of(&fixture(&pair, 2));
        assert_eq!(
            text(&rows, 0, "declaration").as_deref(),
            Some("struct Pair {\n    int a;\n    int b;\n};")
        );
        assert_eq!(text(&rows, 1, "declaration"), None);
        assert_eq!(
            text(&rows, 1, "fields_base64").as_deref(),
            Some("AmECYg==")
        );
    }

    #[test]
    fn keyword_and_unsupported_format_are_not_declarations() {
        let rows = rows_of(&fixture(&record(b"int", &[0x17]), 1));
        assert_eq!(text(&rows, 0, "declaration"), None);
        assert!(matches!(
            field(&rows, 0, "unsupported_reason"),
            crate::Json::Str(_)
        ));
        let mut til = fixture(&[], 0);
        til[6..10].copy_from_slice(&0x13u32.to_le_bytes());
        assert!(super::inventory(&til).is_err());
    }

    #[test]
    fn rejects_truncated_and_excessive_buckets() {
        let mut til = fixture(&record(b"n", &[0x17]), 1);
        til.pop();
        assert!(super::inventory(&til).is_err());
        assert!(super::inventory(&fixture(&[], 100_001)).is_err());
    }
}