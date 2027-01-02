//! Read-only access to the 64-bit IDA database format version 6 (`.i64`),
//! ported from the upstream zword contract: `src/i64.rs` (the query page),
//! `src/i64/id0.rs` (the ID0 B-tree), `src/i64/id1.rs` (the ID1 flags) and
//! `src/i64/functions.rs` (the `$ funcs` inventory), all at reference clone
//! commit 026c080 (zword v0.2.2).
//!
//! The ID0 records and ID1 flags are database data, not verified original
//! executable bytes, and every page says so. Every section is read through
//! the same bounded reader the upstream ships: a nine-byte section header, a
//! stored or zlib payload, and a 512 MiB ceiling on either side. The zlib
//! wrapper is stripped by hand (CMF/FLG check plus an adler32 verify) and the
//! raw DEFLATE body goes through the tree's shared inflater
//! (`crate::application::compression`). Where the upstream streams an
//! unknown expanded size through flate2, this port grows the declared size
//! against the same capped inflater, so the shared component stays the only
//! inflater in the path.

use super::Fault;
use crate::Json;
use crate::Json::{Arr, Null, Obj, Str};
use crate::plist::{encode_base64, flag, n_u64, obj, s, strings};
use std::collections::HashSet;

/// The maximum compressed or expanded size of one database section.
const MAX_SECTION_BYTES: usize = 512 * 1024 * 1024;
/// The whole-file read ceiling: the header plus every section at its cap.
const MAX_FILE_BYTES: usize = 2 * 1024 * 1024 * 1024;
/// Rows of one page, the upstream inventory ceiling.
const MAX_FUNCTIONS: usize = 100_000;
/// Total function name bytes before the inventory goes partial.
const MAX_NAME_BYTES: usize = 32 * 1024 * 1024;
/// The `$ funcs` tail flag; a tail is not a function start.
const FUNC_TAIL: u16 = 0x8000;
/// The partial reason for `$ funcs` rows left out of the inventory.
const MALFORMED_ROW: &str = "malformed_$ funcs_rows_skipped";
/// The partial reason for a second name at one address.
const DUPLICATE_NAME: &str = "duplicate_function_name_skipped";
/// The `$ funcs` netnode key: its value is the node id.
const FUNCS_NETNODE: &[u8] = b"N$ funcs";
/// One ID1 page.
const ID1_PAGE: usize = 0x2000;
/// Total ID1 flag bytes before the section goes partial.
const MAX_ID1_FLAGS: usize = 64 * 1024 * 1024;
/// The six sections the query answers.
const SECTIONS: [&str; 6] = ["records", "ranges", "flags", "functions", "names", "types"];

/// ID0 records in key order: each key and value as stored.
type Records = Vec<(Vec<u8>, Vec<u8>)>;

/// One half-open address range and its raw, per-address IDA flags.
/// The low byte is the byte value; bit 0x100 indicates it is initialized.
struct Range {
    start: u64,
    end: u64,
    flags: Vec<u32>,
}

/// The validated database header: the three section offsets.
#[derive(Debug)]
struct Header {
    id0: u64,
    id1: u64,
    til: u64,
}

macro_rules! ensure {
    ($cond:expr, $msg:expr) => {
        if !$cond {
            return Err(Fault::hard($msg));
        }
    };
}

/// The `i64_inspect` entry point: one bounded page of one database section.
pub fn run(args: &Json) -> super::Out {
    let path = crate::plist::require_path(args)?;
    let section = match crate::plist::opt_str(args, "section")? {
        Some(value) => value.to_string(),
        None => "ranges".to_string(),
    };
    if !SECTIONS.contains(&section.as_str()) {
        return Err("unknown i64 section".to_string());
    }
    let offset = crate::plist::opt_i64(args, "offset", 0, 0, i64::MAX)?;
    let limit = crate::plist::opt_i64(args, "limit", 100, 1, 256)?;
    if !(1..=256).contains(&(limit as usize)) {
        return Err("i64 page limit must be 1..=256".to_string());
    }
    let bytes = crate::plist::read_bytes(path, MAX_FILE_BYTES)?;
    let header = header(&bytes)?;
    query(&bytes, &header, &section, offset as usize, limit as usize)
}

/// Validate the 32-byte header and read the three section offsets.
fn header(bytes: &[u8]) -> Result<Header, Fault> {
    ensure!(bytes.len() >= 56, "truncated IDA database header");
    ensure!(&bytes[..4] == b"IDA2", "not a 64-bit IDA database");
    ensure!(bytes[4..6] == [0, 0], "invalid IDA database header");
    ensure!(
        &bytes[26..30] == b"\xdd\xcc\xbb\xaa",
        "invalid IDA database signature"
    );
    ensure!(
        u16::from_le_bytes([bytes[30], bytes[31]]) == 6,
        "unsupported IDA database format version (only version 6 is supported)"
    );
    let id0 = u64::from_le_bytes(bytes[6..14].try_into().expect("14-6 == 8"));
    let id1 = u64::from_le_bytes(bytes[14..22].try_into().expect("22-14 == 8"));
    ensure!(id0 != id1, "overlapping IDA database sections");
    let til = u64::from_le_bytes(bytes[48..56].try_into().expect("56-48 == 8"));
    Ok(Header { id0, id1, til })
}

/// The upstream `Inventory::query` contract, one call per page: the section
/// is read and parsed fresh, the page shape and the partial semantics are
/// the upstream's, and the database identity is the file itself.
fn query(
    bytes: &[u8],
    header: &Header,
    section: &str,
    offset: usize,
    limit: usize,
) -> super::Out {
    if section == "types" {
        let mut rows: Vec<Json> = Vec::new();
        let mut type_partial: Vec<&'static str> = Vec::new();
        let mut no_til = false;
        if header.til == 0 {
            no_til = true;
        } else {
            match read_section(bytes, header.til)
                .map_err(|fault| context(fault, "reading TIL section"))
                .and_then(|til| {
                    super::i64_til::inventory(&til).map_err(|fault| context(fault, "reading TIL types"))
                }) {
                Ok((inventory, partial)) => {
                    rows = inventory;
                    if let Some(reason) = partial {
                        type_partial.push(reason);
                    }
                }
                Err(fault) => match fault.limit() {
                    Some(reason) => type_partial.push(reason),
                    None => return Err(fault.into_string()),
                },
            }
        }
        let mut page = inventory_page(section, &rows, offset, limit);
        if no_til {
            set_field(&mut page, "availability", s("no_til_section"));
        }
        mark_partial(&mut page, &type_partial);
        return Ok(page);
    }

    // The claims the `functions` and `names` sections read: the `$ funcs`
    // netnode, its supvals and the address names, in two bounded walks.
    let mut claims: Records = Vec::new();
    let mut claims_partial: Vec<&'static str> = Vec::new();
    if matches!(section, "functions" | "names") {
        match read_section(bytes, header.id0)
            .map_err(|fault| context(fault, "reading ID0 section"))
            .and_then(|id0| claim_records(&id0))
        {
            Ok((records, reasons)) => {
                claims = records;
                claims_partial = reasons;
            }
            Err(fault) => match fault.limit() {
                Some(reason) => {
                    claims = Vec::new();
                    claims_partial.push(reason);
                }
                None => return Err(fault.into_string()),
            },
        }
    }

    let mut ranges: Vec<Range> = Vec::new();
    let mut id1_partial: Option<&'static str> = None;
    if matches!(section, "ranges" | "flags" | "names") {
        match read_section(bytes, header.id1)
            .map_err(|fault| context(fault, "reading ID1 section"))
            .and_then(|id1| id1_parse(&id1).map_err(|fault| context(fault, "parsing ID1 section")))
        {
            Ok(parsed) => ranges = parsed,
            Err(fault) => match fault.limit() {
                Some(reason) => id1_partial = Some(reason),
                None => return Err(fault.into_string()),
            },
        }
    }

    if section == "functions" {
        if !claims.iter().any(|(key, _)| key == FUNCS_NETNODE) {
            let mut page = inventory_page(section, &[], offset, limit);
            let mut reasons = claims_partial.clone();
            if reasons.is_empty() {
                reasons.push("missing_$ funcs_netnode");
            }
            mark_partial(&mut page, &reasons);
            return Ok(page);
        }
        let mut function_partial: Vec<&'static str> = Vec::new();
        let rows = functions_inventory(&claims, &mut function_partial)?;
        let mut page = inventory_page(section, &rows, offset, limit);
        let mut reasons = function_partial;
        reasons.extend(claims_partial.iter().copied());
        mark_partial(&mut page, &reasons);
        return Ok(page);
    }

    if section == "names" {
        let mut name_partial: Vec<&'static str> = Vec::new();
        let rows = names_inventory(&claims, &ranges, &mut name_partial)?;
        let mut page = inventory_page(section, &rows, offset, limit);
        let mut reasons = name_partial;
        reasons.extend(claims_partial.iter().copied());
        reasons.extend(id1_partial.iter().copied());
        mark_partial(&mut page, &reasons);
        return Ok(page);
    }

    if section == "records" {
        let mut records: Records = Vec::new();
        let partial: Option<&'static str>;
        match read_section(bytes, header.id0)
            .map_err(|fault| context(fault, "reading ID0 section"))
            .and_then(|id0| id0_parse(&id0))
        {
            Ok((parsed, reason)) => {
                records = parsed;
                partial = reason;
            }
            Err(fault) => match fault.limit() {
                Some(reason) => partial = Some(reason),
                None => return Err(fault.into_string()),
            },
        }
        return Ok(records_page(&records, offset, limit, partial));
    }

    // ranges and flags.
    let total = match section {
        "ranges" => ranges.len(),
        "flags" => ranges.iter().map(|range| range.flags.len()).sum::<usize>(),
        _ => 0,
    };
    let start = offset.min(total);
    let mut rows: Vec<Json> = Vec::new();
    if section == "ranges" {
        for range in ranges.iter().skip(start).take(limit) {
            rows.push(obj(vec![
                ("start", s(&format!("0x{:x}", range.start))),
                ("end", s(&format!("0x{:x}", range.end))),
                ("flags_count", n_u64(range.flags.len() as u64)),
            ]));
        }
    } else {
        let mut skip = start;
        for range in &ranges {
            if skip >= range.flags.len() {
                skip -= range.flags.len();
                continue;
            }
            for (index, value) in range
                .flags
                .iter()
                .enumerate()
                .skip(skip)
                .take(limit - rows.len())
            {
                rows.push(obj(vec![
                    ("address", s(&format!("0x{:x}", range.start + index as u64))),
                    ("flags", n_u64(*value as u64)),
                    ("initialized", flag(value & 0x100 != 0)),
                    ("byte", n_u64((value & 0xff) as u64)),
                ]));
            }
            skip = 0;
            if rows.len() == limit {
                break;
            }
        }
    }
    let next = start + rows.len();
    let mut page = page_shell(section, start, total, next, rows);
    mark_partial(&mut page, &id1_partial.into_iter().collect::<Vec<_>>());
    Ok(page)
}

/// Wrap a limit or hard fault with the reading step that produced it, the
/// way the upstream `.context(...)` chains do.
pub(super) fn context(fault: Fault, what: &str) -> Fault {
    match fault {
        Fault::Hard(message) => Fault::Hard(format!("{what}: {message}")),
        limit => limit,
    }
}

fn set_field(page: &mut Json, key: &str, value: Json) {
    if let Obj(map) = page {
        map.insert(key.to_string(), value);
    }
}

fn mark_partial(page: &mut Json, reasons: &[&'static str]) {
    if reasons.is_empty() {
        return;
    }
    set_field(page, "partial", flag(true));
    set_field(
        page,
        "partial_reasons",
        strings(&reasons.iter().map(|reason| reason.to_string()).collect::<Vec<String>>()),
    );
}

/// The page shell every section answer carries. `next_offset` is present
/// exactly while more rows remain, and null otherwise, as upstream ships it.
fn page_shell(section: &str, start: usize, total: usize, next: usize, rows: Vec<Json>) -> Json {
    obj(vec![
        ("source", s("ida_database")),
        ("observation", s("database_derived_not_original_file")),
        ("section", s(section)),
        ("offset", n_u64(start as u64)),
        ("total", n_u64(total as u64)),
        ("next_offset", if next < total { n_u64(next as u64) } else { Null }),
        ("rows", Arr(rows)),
    ])
}

fn serialized_size(value: &Json) -> usize {
    value.string().len()
}

/// The upstream `inventory_page`: a bounded page of prebuilt rows under a
/// 256 KiB cumulative ceiling, with the oversized-row truncation the
/// upstream ships (text fields clipped at 16 KiB, then the row replaced).
fn inventory_page(section: &str, rows: &[Json], offset: usize, limit: usize) -> Json {
    let total = rows.len();
    let start = offset.min(total);
    let mut page_rows: Vec<Json> = Vec::new();
    let mut size = 0usize;
    for source in rows.iter().skip(start).take(limit) {
        let (row, row_size) = if serialized_size(source) <= 256 * 1024 {
            (source.clone(), serialized_size(source))
        } else {
            let mut fields: Vec<(&str, Json)> = Vec::new();
            if let Obj(map) = source {
                for (key, value) in map.ordered_pairs() {
                    match value {
                        Str(text) => {
                            let mut end = text.len().min(16 * 1024);
                            while !text.is_char_boundary(end) {
                                end -= 1;
                            }
                            fields.push((key, s(&text[..end])));
                        }
                        other => {
                            if serialized_size(other) <= 16 * 1024 {
                                fields.push((key, other.clone()));
                            }
                        }
                    }
                }
            }
            fields.push(("truncated", flag(true)));
            fields.push(("reason", s("row_exceeds_response_size_limit")));
            let mut row = obj(fields);
            let mut row_size = serialized_size(&row);
            if row_size > 256 * 1024 {
                row = obj(vec![
                    ("truncated", flag(true)),
                    ("reason", s("row_exceeds_response_size_limit")),
                ]);
                row_size = serialized_size(&row);
            }
            (row, row_size)
        };
        if !page_rows.is_empty() && size + row_size > 256 * 1024 {
            break;
        }
        size += row_size;
        page_rows.push(row);
    }
    let next = start + page_rows.len();
    page_shell(section, start, total, next, page_rows)
}

/// The upstream records page: raw key and value bytes, base64, with the
/// 240 KiB per-record truncation and the 256 KiB cumulative ceiling.
fn records_page(
    records: &Records,
    offset: usize,
    limit: usize,
    partial: Option<&'static str>,
) -> Json {
    let total = records.len();
    let start = offset.min(total);
    let mut rows: Vec<Json> = Vec::new();
    let mut size = 0usize;
    for (key, value) in records.iter().skip(start).take(limit) {
        let original_size = div_ceil3(key.len()) * 4 + div_ceil3(value.len()) * 4;
        let truncated = original_size > 240 * 1024;
        let key_part = &key[..key.len().min(if truncated { 90 * 1024 } else { key.len() })];
        let value_part = &value[..value.len().min(if truncated { 90 * 1024 } else { value.len() })];
        let encoded_size = div_ceil3(key_part.len()) * 4 + div_ceil3(value_part.len()) * 4;
        if !rows.is_empty() && size + encoded_size > 256 * 1024 {
            break;
        }
        size += encoded_size;
        let mut fields: Vec<(&str, Json)> = vec![
            ("key_base64", s(&encode_base64(key_part))),
            ("value_base64", s(&encode_base64(value_part))),
        ];
        if truncated {
            fields.push(("truncated", flag(true)));
            fields.push(("key_bytes", n_u64(key.len() as u64)));
            fields.push(("value_bytes", n_u64(value.len() as u64)));
        }
        rows.push(obj(fields));
    }
    let next = start + rows.len();
    let mut page = page_shell("records", start, total, next, rows);
    mark_partial(&mut page, &partial.into_iter().collect::<Vec<_>>());
    page
}

fn div_ceil3(len: usize) -> usize {
    (len + 2) / 3
}

// ---------------------------------------------------------------------------
// The bounded section reader.
// ---------------------------------------------------------------------------

/// Read one section at its offset: the nine-byte section header, then the
/// stored or zlib payload, under the 512 MiB ceiling on either side.
fn read_section(bytes: &[u8], offset: u64) -> Result<Vec<u8>, Fault> {
    let file_len = bytes.len() as u64;
    ensure!(
        offset >= 32
            && offset.checked_add(9).is_some_and(|end| end <= file_len),
        "invalid section offset"
    );
    let start = offset as usize;
    let header = bytes
        .get(start..start + 9)
        .ok_or_else(|| Fault::hard("invalid section offset"))?;
    let length = u64::from_le_bytes(header[1..].try_into().expect("9-1 == 8"));
    ensure!(
        offset
            .checked_add(9)
            .and_then(|begin| begin.checked_add(length))
            .is_some_and(|end| end <= file_len),
        "invalid section length"
    );
    ensure!(
        matches!(header[0], 0 | 2),
        format!("unsupported IDA section compression {}", header[0])
    );
    if length > MAX_SECTION_BYTES as u64 {
        return Err(Fault::Limit("section_compressed_bytes_limit"));
    }
    let length = length as usize;
    let input = &bytes[start + 9..start + 9 + length];
    let output = match header[0] {
        // A stored section is exactly its length.
        0 => input.to_vec(),
        2 => inflate_zlib(input, None)?,
        codec => return Err(Fault::hard(format!("unsupported IDA section compression {codec}"))),
    };
    if output.len() > MAX_SECTION_BYTES {
        return Err(Fault::Limit("section_expanded_bytes_limit"));
    }
    Ok(output)
}

/// The standard adler32 checksum, computed over the expanded bytes.
fn adler32(bytes: &[u8]) -> u32 {
    let mut one = 1u32;
    let mut zero = 0u32;
    for chunk in bytes.chunks(5552) {
        for &byte in chunk {
            one = (one + u32::from(byte)) % 65521;
            zero = (zero + one) % 65521;
        }
    }
    (zero << 16) | one
}

/// Inflate one complete zlib stream. `known` is the exact expanded size when
/// the container declares it (the TIL buckets do); without it the declared
/// size is grown against the tree's capped inflater until the stream fits, so
/// the shared inflater stays the only inflater and the ceiling still holds.
pub(super) fn inflate_zlib(stream: &[u8], known: Option<usize>) -> Result<Vec<u8>, Fault> {
    ensure!(stream.len() >= 6, "zlib stream is too short");
    let cmf = u16::from(stream[0]);
    let flg = u16::from(stream[1]);
    if (cmf * 256 + flg) % 31 != 0 || cmf & 0x0f != 8 || flg & 0x20 != 0 {
        return Err(Fault::hard("zlib header is not a raw deflate wrapper"));
    }
    let body = &stream[2..stream.len() - 4];
    let expected_adler =
        u32::from_be_bytes(stream[stream.len() - 4..].try_into().expect("4 bytes"));
    let out = match known {
        Some(size) => {
            crate::application::compression::inflate_capped(body, size, MAX_SECTION_BYTES, body.len())
                .map_err(Fault::hard)?
        }
        None => {
            // The shared inflater demands the exact expanded size. Grow the
            // guess until the stream no longer overflows it, then bisect the
            // last overflow against the first non-overflow. Each probe is
            // bounded by the same input ceiling, so the search costs at most
            // a logarithmic number of bounded inflations.
            const EXCEEDS: &str = "Compressed member exceeds declared size";
            const MISMATCH: &str = "Compressed member size or trailing data mismatch";
            let probe = |expected: usize| {
                crate::application::compression::inflate_capped(
                    body,
                    expected,
                    MAX_SECTION_BYTES,
                    body.len(),
                )
            };
            let mut expected = 4096usize;
            let mut low: Option<usize> = None;
            let out = 'expand: loop {
                match probe(expected) {
                    Ok(out) => break out,
                    Err(error) if error == EXCEEDS => {
                        low = Some(expected);
                        if expected >= MAX_SECTION_BYTES {
                            return Err(Fault::Limit("section_expanded_bytes_limit"));
                        }
                        expected *= 2;
                    }
                    Err(error) if error == MISMATCH => {
                        // The true size sits strictly between the last
                        // overflow and this probe.
                        let mut low = low.unwrap_or(0);
                        let mut high = expected;
                        loop {
                            if low + 1 == high {
                                // Nothing between them fits: the member
                                // carries trailing data the section does not
                                // declare.
                                return Err(Fault::hard(
                                    "compressed IDA section has trailing data",
                                ));
                            }
                            let middle = low + (high - low) / 2;
                            match probe(middle) {
                                Ok(out) => break 'expand out,
                                Err(error) if error == EXCEEDS => low = middle,
                                Err(error) if error == MISMATCH => high = middle,
                                Err(other) => return Err(Fault::hard(other)),
                            }
                        }
                    }
                    Err(other) => return Err(Fault::hard(other)),
                }
            };
            out
        }
    };
    ensure!(
        adler32(&out) == expected_adler,
        "zlib adler32 does not match the expanded bytes"
    );
    Ok(out)
}

// ---------------------------------------------------------------------------
// The ID0 B-tree v2 walk.
// ---------------------------------------------------------------------------

/// Limits apply to expanded keys as well as values, since prefix compression
/// can otherwise amplify a small section into an arbitrarily large result.
const MAX_ID0_RECORDS: usize = 2_000_000;
const MAX_ID0_OUTPUT_BYTES: usize = 256 * 1024 * 1024;

/// How many records, and how many key and value bytes, a walk keeps.
#[derive(Clone, Copy)]
struct Limits {
    records: usize,
    bytes: usize,
    walk_bytes: usize,
}

const LIMITS: Limits = Limits {
    records: MAX_ID0_RECORDS,
    bytes: MAX_ID0_OUTPUT_BYTES,
    // Allow more key bytes than the 512 MiB input so normal prefix
    // compression still works on the filtered function and name walks.
    walk_bytes: 1024 * 1024 * 1024,
};

fn u16_at(data: &[u8], offset: usize) -> Result<usize, Fault> {
    let bytes = data
        .get(offset..offset + 2)
        .ok_or_else(|| Fault::hard("truncated ID0 u16"))?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]) as usize)
}

fn u32_at(data: &[u8], offset: usize) -> Result<usize, Fault> {
    let bytes = data
        .get(offset..offset + 4)
        .ok_or_else(|| Fault::hard("truncated ID0 u32"))?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize)
}

fn record(page: &[u8], offset: usize, min_offset: usize) -> Result<(&[u8], &[u8]), Fault> {
    ensure!(offset >= min_offset, "ID0 record overlaps page directory");
    let key_len = u16_at(page, offset)?;
    let key_start = offset + 2;
    let key_end = key_start + key_len;
    let key = page
        .get(key_start..key_end)
        .ok_or_else(|| Fault::hard("truncated ID0 key"))?;
    let value_len = u16_at(page, key_end)?;
    let value = page
        .get(key_end + 2..key_end + 2 + value_len)
        .ok_or_else(|| Fault::hard("truncated ID0 value"))?;
    Ok((key, value))
}

enum Item {
    Page(usize),
    Record(Vec<u8>, Vec<u8>),
}

/// Every record of the tree, in key order, up to the caps.
fn id0_parse(data: &[u8]) -> Result<(Records, Option<&'static str>), Fault> {
    id0_parse_matching(data, &|_| true, LIMITS)
}

/// The records whose keys `keep` accepts, in key order. The whole tree is
/// walked, each page once. Only kept records count towards the output
/// limits. The walk itself has a separate budget for expanded keys.
fn id0_parse_matching(
    data: &[u8],
    keep: &dyn Fn(&[u8]) -> bool,
    limits: Limits,
) -> Result<(Records, Option<&'static str>), Fault> {
    ensure!(data.len() >= 64, "truncated ID0 header");
    ensure!(
        data.get(19..29) == Some(&b"B-tree v2\0"[..]),
        "unsupported ID0 B-tree version"
    );
    let page_size = u16_at(data, 4)?;
    let root = u32_at(data, 6)?;
    let declared_records = u32_at(data, 10)?;
    let page_count = u32_at(data, 14)?;
    ensure!(
        page_size >= 64 && data.len() >= page_size,
        "invalid ID0 page size"
    );
    ensure!(page_count < data.len() / page_size, "truncated ID0 pages");
    let mut partial = None;
    if root == 0 {
        ensure!(declared_records == 0, "missing ID0 root page");
        return Ok((Vec::new(), None));
    }

    let mut pending = vec![Item::Page(root)];
    let mut visited = HashSet::new();
    let mut output: Records = Vec::new();
    let mut output_bytes = 0usize;
    let mut remaining_keys = limits.walk_bytes;
    // An inventory can select only a few keys. Compare the header with
    // everything the tree reached, including records the caller discarded.
    let mut encountered = 0usize;
    'walk: while let Some(item) = pending.pop() {
        let page_index = match item {
            Item::Record(key, value) => {
                if output.len() == limits.records {
                    partial = Some("id0_record_limit");
                    break;
                }
                output.push((key, value));
                continue;
            }
            Item::Page(index) => index,
        };
        ensure!(
            page_index != 0 && page_index < data.len() / page_size,
            "invalid ID0 page reference"
        );
        if !visited.insert(page_index) {
            return Err(Fault::hard("cyclic or shared ID0 page"));
        }
        if visited.len() > page_count {
            return Err(Fault::hard("too many reachable ID0 pages"));
        }
        let page = &data[page_index * page_size..(page_index + 1) * page_size];
        let preceding = u32_at(page, 0)?;
        let count = u16_at(page, 4)?;
        let min_offset = (count + 2) * 6;
        ensure!(min_offset <= page_size, "invalid ID0 page directory");
        encountered += count;
        let mut entries = Vec::with_capacity(count);
        let mut last_key: Vec<u8> = Vec::new();
        let mut key: Vec<u8> = Vec::new();
        for index in 0..count {
            let entry = 6 + index * 6;
            let offset = u16_at(page, entry + 4)?;
            ensure!(offset != 0, "deleted ID0 record in active page");
            let (suffix, value) = record(page, offset, min_offset)?;
            let indent = if preceding == 0 {
                u16_at(page, entry)?
            } else {
                0
            };
            ensure!(indent <= last_key.len(), "invalid ID0 key prefix");
            // A filtered-out record still costs the whole expanded key.
            let Some(remaining) = remaining_keys.checked_sub(indent + suffix.len()) else {
                partial = Some("id0_key_walk_bytes_limit");
                break 'walk;
            };
            remaining_keys = remaining;
            key.clear();
            key.extend_from_slice(&last_key[..indent]);
            key.extend_from_slice(suffix);
            if preceding == 0 {
                last_key.clear();
                last_key.extend_from_slice(&key);
            }
            let child = if preceding != 0 {
                u32_at(page, entry)?
            } else {
                0
            };
            let kept = keep(&key);
            if kept {
                output_bytes = output_bytes
                    .checked_add(key.len() + value.len())
                    .ok_or_else(|| Fault::hard("ID0 output size overflow"))?;
                if output_bytes > limits.bytes {
                    partial = Some("id0_output_bytes_limit");
                    break 'walk;
                }
            }
            entries.push((
                if kept {
                    Some((key.clone(), value.to_vec()))
                } else {
                    None
                },
                child,
            ));
        }
        let kept = entries
            .iter()
            .filter(|(found, _)| found.is_some())
            .count();
        if output.len() + pending.len() + kept > limits.records + page_count {
            partial = Some("id0_entry_limit");
            break;
        }
        for (found, child) in entries.into_iter().rev() {
            if child != 0 {
                pending.push(Item::Page(child));
            }
            if let Some(found) = found {
                pending.push(Item::Record(found.0, found.1));
            }
        }
        if preceding != 0 {
            pending.push(Item::Page(preceding));
        }
    }
    if partial.is_none() && encountered != declared_records {
        partial = Some("id0_record_count_mismatch");
    }
    Ok((output, partial))
}

/// An address name: `.`, the address, then tag `N`.
fn is_name_key(key: &[u8]) -> bool {
    key.len() == 10 && key[0] == b'.' && key[9] == b'N'
}

/// The ID0 records `functions` and `names` read: the `$ funcs` netnode,
/// its supvals and the address names. The netnode sorts after every node
/// key, so it is found in a walk of its own where other records do not use
/// the output budget. The second walk keeps only the supvals and names.
fn claim_records(id0: &[u8]) -> Result<(Records, Vec<&'static str>), Fault> {
    let (mut records, first) = id0_parse_matching(id0, &|key| key == FUNCS_NETNODE, LIMITS)?;
    let prefix = match records.as_slice() {
        [(_, value)] => <[u8; 8]>::try_from(value.as_slice())
            .ok()
            .map(|node| {
                let mut prefix = [0u8; 10];
                prefix[0] = b'.';
                prefix[1..9].copy_from_slice(&u64::from_le_bytes(node).to_be_bytes());
                prefix[9] = b'S';
                prefix
            }),
        _ => None,
    };
    let keep = |key: &[u8]| is_name_key(key) || prefix.is_some_and(|p| key.starts_with(&p));
    let (rest, second) = id0_parse_matching(id0, &keep, LIMITS)?;
    records.extend(rest);
    let mut reasons: Vec<&'static str> = first.into_iter().collect();
    reasons.extend(second.filter(|reason| !reasons.contains(reason)));
    Ok((records, reasons))
}

// ---------------------------------------------------------------------------
// The ID1 flags.
// ---------------------------------------------------------------------------

fn id1_parse(data: &[u8]) -> Result<Vec<Range>, Fault> {
    ensure!(data.len() >= ID1_PAGE, "truncated ID1 header page");
    let (count, pages, header, entry, explicit_offsets) = match &data[..4] {
        b"VA*\0" => {
            let version = u32::from_le_bytes(data[4..8].try_into().expect("4 bytes"));
            let header_size = u32::from_le_bytes(data[12..16].try_into().expect("4 bytes"));
            ensure!(version == 3 && header_size == 2048, "invalid ID1 header");
            (
                u32::from_le_bytes(data[8..12].try_into().expect("4 bytes")) as usize,
                u32::from_le_bytes(data[16..20].try_into().expect("4 bytes")) as usize,
                20,
                16,
                false,
            )
        }
        b"Va0\0" | b"Va1\0" | b"Va2\0" | b"Va3\0" | b"Va4\0" => (
            u16::from_le_bytes(data[4..6].try_into().expect("2 bytes")) as usize,
            u16::from_le_bytes(data[6..8].try_into().expect("2 bytes")) as usize,
            8,
            24,
            true,
        ),
        _ => return Err(Fault::hard("unsupported ID1 signature")),
    };
    ensure!(
        pages > 0
            && pages
                .checked_mul(ID1_PAGE)
                .is_some_and(|size| size <= data.len()),
        "invalid ID1 page count"
    );
    ensure!(
        count <= (ID1_PAGE - header) / entry,
        "ID1 range table exceeds header page"
    );
    let page_end = pages * ID1_PAGE;
    let mut ranges: Vec<Range> = Vec::with_capacity(count);
    let mut spans: Vec<(usize, usize)> = Vec::with_capacity(count);
    let mut next = ID1_PAGE;
    let mut total = 0usize;
    for index in 0..count {
        let at = header + index * entry;
        let start = u64::from_le_bytes(
            data
                .get(at..at + 8)
                .ok_or_else(|| Fault::hard("truncated ID1 header"))?
                .try_into()
                .expect("8 bytes"),
        );
        let end = u64::from_le_bytes(
            data
                .get(at + 8..at + 16)
                .ok_or_else(|| Fault::hard("truncated ID1 header"))?
                .try_into()
                .expect("8 bytes"),
        );
        let len = usize::try_from(end.checked_sub(start).ok_or_else(|| {
            Fault::hard("invalid ID1 address range")
        })?)
        .map_err(|_| Fault::hard("invalid ID1 address range"))?;
        total = total
            .checked_add(len)
            .ok_or_else(|| Fault::hard("ID1 range size overflow"))?;
        let offset = if explicit_offsets {
            usize::try_from(u64::from_le_bytes(
                data
                    .get(at + 16..at + 24)
                    .ok_or_else(|| Fault::hard("truncated ID1 header"))?
                    .try_into()
                    .expect("8 bytes"),
            ))
            .map_err(|_| Fault::hard("invalid ID1 data offset"))?
        } else {
            next
        };
        let finish = offset
            .checked_add(
                len.checked_mul(4)
                    .ok_or_else(|| Fault::hard("ID1 data size overflow"))?,
            )
            .ok_or_else(|| Fault::hard("ID1 data offset overflow"))?;
        ensure!(
            offset >= ID1_PAGE && finish <= page_end,
            "ID1 range data outside section"
        );
        if total > MAX_ID1_FLAGS {
            return Err(Fault::Limit("id1_flags_limit"));
        }
        spans.push((offset, finish));
        let flags = data[offset..finish]
            .chunks_exact(4)
            .map(|chunk| u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
            .collect();
        ranges.push(Range { start, end, flags });
        next = finish;
    }
    spans.sort_unstable();
    ensure!(
        spans.windows(2).all(|pair| pair[0].1 <= pair[1].0),
        "overlapping ID1 data ranges"
    );
    ranges.sort_unstable_by_key(|range| range.start);
    ensure!(
        ranges.windows(2).all(|pair| pair[0].end <= pair[1].start),
        "overlapping ID1 address ranges"
    );
    Ok(ranges)
}

// ---------------------------------------------------------------------------
// The `$ funcs` inventory and the address names.
// ---------------------------------------------------------------------------

/// IDA's packed 32-bit integer, used twice (low word first) for 64-bit values.
fn dd(data: &[u8], pos: &mut usize) -> Result<u32, Fault> {
    let first = *data
        .get(*pos)
        .ok_or_else(|| Fault::hard("truncated packed function value"))?;
    let len = if first & 0x80 == 0 {
        1
    } else if first & 0xc0 != 0xc0 {
        2
    } else if first & 0xe0 != 0xe0 {
        4
    } else {
        5
    };
    let bytes = data
        .get(*pos..*pos + len)
        .ok_or_else(|| Fault::hard("truncated packed function value"))?;
    *pos += len;
    Ok(match len {
        1 => first as u32,
        2 => (((first & 0x7f) as u32) << 8) | bytes[1] as u32,
        4 => {
            (((first & 0x3f) as u32) << 24)
                | ((bytes[1] as u32) << 16)
                | ((bytes[2] as u32) << 8)
                | bytes[3] as u32
        }
        _ => u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]),
    })
}

fn dq(data: &[u8], pos: &mut usize) -> Result<u64, Fault> {
    let low = dd(data, pos)? as u64;
    Ok(low | ((dd(data, pos)? as u64) << 32))
}

fn dw(data: &[u8], pos: &mut usize) -> Result<u16, Fault> {
    let first = *data
        .get(*pos)
        .ok_or_else(|| Fault::hard("truncated packed function flags"))?;
    let len = if first & 0x80 == 0 {
        1
    } else if first & 0xc0 != 0xc0 {
        2
    } else {
        3
    };
    let bytes = data
        .get(*pos..*pos + len)
        .ok_or_else(|| Fault::hard("truncated packed function flags"))?;
    *pos += len;
    Ok(match len {
        1 => first as u16,
        2 => (((first & 0x7f) as u16) << 8) | bytes[1] as u16,
        _ => u16::from_be_bytes([bytes[1], bytes[2]]),
    })
}

/// Decode one `$ funcs` supval row: the entry chunk's start, end and flags.
fn function_row(key: &[u8], value: &[u8]) -> Result<(u64, u64, u16), Fault> {
    ensure!(
        key.len() == 18,
        "unsupported $ funcs supval key length"
    );
    let index = u64::from_be_bytes(key[10..18].try_into().expect("8 bytes"));
    let mut pos = 0;
    let start = dq(value, &mut pos).map_err(|fault| context(fault, "invalid $ funcs start"))?;
    let size = dq(value, &mut pos).map_err(|fault| context(fault, "invalid $ funcs size"))?;
    let flags = dw(value, &mut pos).map_err(|fault| context(fault, "invalid $ funcs flags"))?;
    ensure!(
        index == start,
        "$ funcs index does not match function start"
    );
    let end = start
        .checked_add(size)
        .ok_or_else(|| Fault::hard("$ funcs end overflow"))?;
    ensure!(size != 0, "empty $ funcs range");
    Ok((start, end, flags))
}

/// IDA-stated entry chunks from the `$ funcs` netnode, not inferred code.
fn functions_inventory(
    records: &Records,
    partial: &mut Vec<&'static str>,
) -> Result<Vec<Json>, String> {
    let mut node = None;
    for (key, value) in records {
        if key == FUNCS_NETNODE {
            if node.is_some() {
                return Err("duplicate $ funcs netnode".to_string());
            }
            let bytes: [u8; 8] = value
                .as_slice()
                .try_into()
                .map_err(|_| "invalid $ funcs netnode ID".to_string())?;
            node = Some(u64::from_le_bytes(bytes));
        }
    }
    let Some(node) = node else {
        return Err("missing $ funcs netnode; function inventory unavailable".to_string());
    };
    let mut prefix = [0u8; 10];
    prefix[0] = b'.';
    prefix[1..9].copy_from_slice(&node.to_be_bytes());
    prefix[9] = b'S';

    let mut rows: Vec<Json> = Vec::new();
    let mut starts = std::collections::HashMap::new();
    let mut skipped = false;
    for (key, value) in records {
        if !key.starts_with(&prefix) {
            continue;
        }
        // One row the reader cannot use is left out, and the page says so,
        // instead of failing the whole section.
        let Ok((start, end, flags)) = function_row(key, value) else {
            skipped = true;
            continue;
        };
        if flags & FUNC_TAIL != 0 {
            continue;
        }
        if rows.len() == MAX_FUNCTIONS {
            partial.push("function_count_limit");
            break;
        }
        if starts.contains_key(&start) {
            skipped = true;
            continue;
        }
        starts.insert(start, rows.len());
        rows.push(obj(vec![
            ("start", s(&format!("0x{start:x}"))),
            ("end", s(&format!("0x{end:x}"))),
            ("flags", n_u64(flags as u64)),
            ("name", Null),
            ("origin", s("ida_database")),
            ("observation", s("database_claim")),
        ]));
    }
    if skipped {
        partial.push(MALFORMED_ROW);
    }

    let mut name_bytes = 0usize;
    for (key, value) in records {
        if key.len() != 10 || key[0] != b'.' || key[9] != b'N' {
            continue;
        }
        let address = u64::from_be_bytes(key[1..9].try_into().expect("8 bytes"));
        let Some(&row) = starts.get(&address) else {
            continue;
        };
        let Some(entry) = rows.get_mut(row) else {
            continue;
        };
        if field_text(entry, "name").is_some() || field_present(entry, "name_raw_base64") {
            // A B-tree holds one value per key, so a second name for an
            // address is malformed; the first is kept.
            if !partial.contains(&DUPLICATE_NAME) {
                partial.push(DUPLICATE_NAME);
            }
            continue;
        }
        let name = value.strip_suffix(&[0]).unwrap_or(value);
        name_bytes = name_bytes
            .checked_add(name.len())
            .ok_or_else(|| "function names too large".to_string())?;
        if name_bytes > MAX_NAME_BYTES {
            partial.push("function_name_bytes_limit");
            break;
        }
        match std::str::from_utf8(name) {
            Ok(name) => set_field(entry, "name", s(name)),
            Err(_) => set_field(entry, "name_raw_base64", s(&encode_base64(name))),
        }
    }
    Ok(rows)
}

/// Names whose addresses are in IDA's stored address ranges.
fn names_inventory(
    records: &Records,
    ranges: &[Range],
    partial: &mut Vec<&'static str>,
) -> Result<Vec<Json>, String> {
    let mut rows: Vec<Json> = Vec::new();
    let mut name_bytes = 0usize;
    for (key, value) in records {
        if key.len() != 10 || key[0] != b'.' || key[9] != b'N' {
            continue;
        }
        let address = u64::from_be_bytes(key[1..9].try_into().expect("8 bytes"));
        let index = ranges.partition_point(|range| range.start <= address);
        if index == 0 || address >= ranges[index - 1].end {
            continue;
        }
        if rows.len() == MAX_FUNCTIONS {
            partial.push("address_name_count_limit");
            break;
        }
        let name = value.strip_suffix(&[0]).unwrap_or(value);
        name_bytes = name_bytes
            .checked_add(name.len())
            .ok_or_else(|| "address names too large".to_string())?;
        if name_bytes > MAX_NAME_BYTES {
            partial.push("address_name_bytes_limit");
            break;
        }
        let mut row = obj(vec![
            ("address", s(&format!("0x{address:x}"))),
            ("name", Null),
            ("origin", s("ida_database")),
            ("observation", s("database_claim")),
        ]);
        match std::str::from_utf8(name) {
            Ok(name) => set_field(&mut row, "name", s(name)),
            Err(_) => set_field(&mut row, "name_raw_base64", s(&encode_base64(name))),
        }
        rows.push(row);
    }
    Ok(rows)
}

/// Whether a row's text field is present and non-null.
fn field_text(row: &Json, key: &str) -> Option<String> {
    match row {
        Obj(map) => match map.get(key) {
            Some(Str(text)) => Some(text.clone()),
            _ => None,
        },
        _ => None,
    }
}

fn field_present(row: &Json, key: &str) -> bool {
    match row {
        Obj(map) => map
            .get(key)
            .is_some_and(|value| !matches!(value, Null)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One stored section: the compression byte, the little-endian length
    /// and the payload, exactly as the bounded reader expects.
    fn push_section(bytes: &mut Vec<u8>, payload: &[u8]) {
        bytes.push(0);
        bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        bytes.extend_from_slice(payload);
    }

    /// A minimal version 6 database in memory: the header, one stored ID0
    /// section and one stored ID1 section. The fixtures below build on it.
    fn database(id0: &[u8], id1: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0u8; 56];
        bytes[..4].copy_from_slice(b"IDA2");
        bytes[6..14].copy_from_slice(&56u64.to_le_bytes());
        bytes[14..22].copy_from_slice(&((56 + 9 + id0.len()) as u64).to_le_bytes());
        bytes[26..30].copy_from_slice(b"\xdd\xcc\xbb\xaa");
        bytes[30..32].copy_from_slice(&6u16.to_le_bytes());
        bytes[48..56].copy_from_slice(&0u64.to_le_bytes());
        push_section(&mut bytes, id0);
        push_section(&mut bytes, id1);
        bytes
    }

    #[test]
    fn header_rejects_a_non_version_six_database() {
        let bytes = database(&[0; 64], &[0; 64]);
        let parsed = header(&bytes).expect("the fixture header parses");
        assert_eq!(parsed.id0, 56);
        let mut broken = bytes.clone();
        broken[30] = 5;
        assert!(header(&broken)
            .expect_err("version 5 is refused")
            .into_string()
            .contains("only version 6"));
    }

    #[test]
    fn zlib_wrapper_is_stripped_and_verified() {
        // A stored DEFLATE block holding "hello", wrapped in zlib.
        let mut stream = vec![0x78, 0x9c];
        stream.push(0x01); // final, stored
        stream.extend_from_slice(&[5, 0, 0xfa, 0xff]);
        stream.extend_from_slice(b"hello");
        // The full adler32 — both halves — the way the verifier computes
        // it: `a` is the running byte sum, `b` the running sum of `a`.
        let mut one = 1u32;
        let mut zero = 0u32;
        for &byte in b"hello" {
            one = (one + u32::from(byte)) % 65521;
            zero = (zero + one) % 65521;
        }
        stream.extend_from_slice(&((zero << 16) | one).to_be_bytes());
        assert_eq!(inflate_zlib(&stream, None).expect("inflates"), b"hello");
        let mut corrupt = stream.clone();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xff;
        assert!(inflate_zlib(&corrupt, None).is_err());
    }

    #[test]
    fn id1_parses_a_vax_range_with_raw_flags() {
        let mut data = vec![0; ID1_PAGE * 2];
        data[..4].copy_from_slice(b"VA*\0");
        data[4..8].copy_from_slice(&3u32.to_le_bytes());
        data[8..12].copy_from_slice(&1u32.to_le_bytes());
        data[12..16].copy_from_slice(&2048u32.to_le_bytes());
        // Two pages: the header page plus the page that carries the range
        // data at 0x2000, so the two flag words sit inside the declared
        // page count.
        data[16..20].copy_from_slice(&2u32.to_le_bytes());
        data[20..28].copy_from_slice(&0x1000u64.to_le_bytes());
        data[28..36].copy_from_slice(&0x1002u64.to_le_bytes());
        for (index, value) in [0x100_0190u32, 0x42].iter().enumerate() {
            data[ID1_PAGE + index * 4..ID1_PAGE + index * 4 + 4]
                .copy_from_slice(&value.to_le_bytes());
        }
        let ranges = id1_parse(&data).expect("parses");
        assert_eq!(ranges.len(), 1);
        assert_eq!(ranges[0].start, 0x1000);
        assert_eq!(ranges[0].end, 0x1002);
        assert_eq!(ranges[0].flags, vec![0x100_0190, 0x42]);
    }

    #[test]
    fn packed_integers_decode_ida_widths() {
        let mut pos = 0;
        // One-byte value 0x7f.
        let mut data = vec![0x7f];
        assert_eq!(dd(&data, &mut pos).expect("dd"), 0x7f);
        // Two-byte value: 0x80 | high, then low.
        pos = 0;
        data = vec![0x80 | 0x01, 0x02];
        assert_eq!(dd(&data, &mut pos).expect("dd"), 0x102);
        // Three-byte dw: the top two bits set, then two big-endian bytes.
        pos = 0;
        data = vec![0xc0 | 0x0a, 0x0b, 0x0c];
        assert_eq!(dw(&data, &mut pos).expect("dw"), 0x0b0c);
        assert_eq!(pos, 3);
        // Two-byte dw stops short of the third byte.
        pos = 0;
        data = vec![0x80 | 0x0a, 0x0b];
        assert_eq!(dw(&data, &mut pos).expect("dw"), 0x0a0b);
        assert_eq!(pos, 2);
    }
}