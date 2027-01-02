//! Offline Windows Event Log (`.evtx`) archive inventory.
//!
//! Ports the observable contract of:
//! - `src/domain/evtxArchive/evtxArchiveFormat.ts`
//! - `src/domain/evtxArchive/evtxArchiveQuery.ts`
//! - `src/domain/evtxArchive/evtxArchive.ts`
//! - `src/domain/evtxArchive/eventXml.ts`
//! - `src/domain/evtxArchive/parseEvtxArchive.ts`
//!
//! Reads one local `.evtx` file offline without contacting any Event Log
//! service or executing event content. Validates `ElfFile` and `ElfChnk`
//! headers, evaluates IEEE CRC-32 header checksums when enabled, walks event
//! records in file order, parses embedded UTF-8/UTF-16 event XML documents
//! with explicit depth and node ceilings, distinguishes BinXML streams
//! (`binary-xml`) from malformed text, and pages results via `offset` and
//! `max_records`.

use std::collections::BTreeSet;
use std::fs;

use crate::plist::sha256;
use crate::Json;

use super::{n_i64, n_u64, null, obj, opt_i64, opt_text, require_text, s, strings};

const EVTX_SIGNATURE: &[u8; 8] = b"ElfFile\0";
const CHUNK_MAGIC: &[u8; 8] = b"ElfChnk\0";
const CUT_SIGNATURE_MIN_BYTES: usize = 4;
const EVTX_FILE_HEADER_BYTES: usize = 128;
const EVTX_ARCHIVE_CHUNK_BYTES: usize = 65_536;
const CHUNK_HEADER_BYTES: usize = 512;
const RECORD_HEADER_BYTES: usize = 24;
const RECORD_MIN_BYTES: usize = RECORD_HEADER_BYTES + 4;
const RECORD_MAGIC: u32 = 0x0000_2a2a;
const NO_HEADER_CHECKSUM: u32 = 0x4;
const WINDOWS_EPOCH_OFFSET_MS: i128 = 11_644_473_600_000;

pub const EVTX_ARCHIVE_MAX_FILE_BYTES: i64 = 64 * 1024 * 1024;
pub const EVTX_ARCHIVE_MAX_RECORDS: i64 = 20_000;
const EVTX_ARCHIVE_MAX_DIAGNOSTICS: usize = 10_000;
const EVTX_EVENT_XML_MAX_NODES: usize = 8_192;
const EVTX_EVENT_XML_MAX_DEPTH: usize = 256;

const LIMITATIONS: &[&str] = &[
    "Record headers and embedded event XML are read; event templates are not resolved.",
    "UserData contents and binary event payloads are not decoded.",
    "File and chunk header checksums are evaluated when enabled; per-record integrity and template resolution are not verified.",
];

pub fn run(args: &Json) -> super::Out {
    let path = require_text(args, "path")?;
    let format = opt_text(args, "format")?.unwrap_or_else(|| "evtx".to_string());
    if format != "evtx" {
        return Err(format!("format must be \"evtx\", got \"{format}\""));
    }
    let max_file_bytes = opt_i64(
        args,
        "max_file_bytes",
        EVTX_ARCHIVE_MAX_FILE_BYTES,
        1,
        EVTX_ARCHIVE_MAX_FILE_BYTES,
    )? as usize;
    let offset = opt_i64(args, "offset", 0, 0, i64::MAX)? as usize;
    let max_records = opt_i64(
        args,
        "max_records",
        EVTX_ARCHIVE_MAX_RECORDS,
        1,
        EVTX_ARCHIVE_MAX_RECORDS,
    )? as usize;
    if let Some(detail) = opt_text(args, "detail")? {
        if detail != "complete" && detail != "summary" {
            return Err(format!("detail must be \"complete\" or \"summary\", got \"{detail}\""));
        }
    }

    let meta = fs::metadata(&path).map_err(|e| format!("cannot stat {path}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{path} is not a regular file"));
    }
    let file_len = meta.len() as usize;
    if file_len > max_file_bytes {
        return Err(format!(
            "{path} is {file_len} bytes, exceeding max_file_bytes ({max_file_bytes})"
        ));
    }
    let bytes = fs::read(&path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let artifact_sha = sha256(&bytes);

    Ok(parse_evtx_archive(
        &bytes,
        &path,
        &artifact_sha,
        offset,
        max_records,
    ))
}

fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    crc = !crc;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn crc32(data: &[u8]) -> u32 {
    crc32_update(0, data)
}

fn read_u16_le(bytes: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([bytes[off], bytes[off + 1]])
}

fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

fn read_u64_le(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        bytes[off],
        bytes[off + 1],
        bytes[off + 2],
        bytes[off + 3],
        bytes[off + 4],
        bytes[off + 5],
        bytes[off + 6],
        bytes[off + 7],
    ])
}

fn has_evtx_header(bytes: &[u8], file_size: usize) -> bool {
    let len = file_size.min(EVTX_SIGNATURE.len());
    len >= CUT_SIGNATURE_MIN_BYTES
        && bytes.len() >= len
        && bytes[..len] == EVTX_SIGNATURE[..len]
}

fn prefixed_digest(prefix: &str, parts: &[String]) -> String {
    let joined = parts.join("\0");
    format!("{prefix}_{}", sha256(joined.as_bytes()))
}

fn timestamp_ms(ticks: u64) -> Option<i64> {
    if ticks == 0 {
        return None;
    }
    let ms = (ticks as i128 / 10_000) - WINDOWS_EPOCH_OFFSET_MS;
    i64::try_from(ms).ok()
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

fn format_filetime_iso(ticks: u64) -> (Option<i64>, Option<String>) {
    let Some(ms) = timestamp_ms(ticks) else {
        return (None, None);
    };
    let total_secs = ms.div_euclid(1_000);
    let days = total_secs.div_euclid(86_400);
    let sec_of_day = total_secs.rem_euclid(86_400) as u32;
    let hour = sec_of_day / 3600;
    let min = (sec_of_day % 3600) / 60;
    let sec = sec_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    let frac = ticks % 10_000_000;
    let iso = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{frac:07}Z");
    (Some(ms), Some(iso))
}

struct Diagnostic {
    chunk_number: Option<u64>,
    ordinal: Option<u64>,
    code: &'static str,
    message: String,
}

struct DecodeState {
    artifact_digest: String,
    events: Vec<Json>,
    diagnostics: Vec<Diagnostic>,
    offset: usize,
    max_records: usize,
    records: usize,
    max_record_id: Option<u64>,
    without_xml: usize,
    node_limit_refused: usize,
    has_payload_values: bool,
    diagnostics_suppressed: bool,
}

impl DecodeState {
    fn diagnose(
        &mut self,
        chunk_number: Option<u64>,
        ordinal: Option<u64>,
        code: &'static str,
        message: String,
    ) {
        if self.diagnostics.len() >= EVTX_ARCHIVE_MAX_DIAGNOSTICS {
            self.diagnostics_suppressed = true;
            return;
        }
        self.diagnostics.push(Diagnostic {
            chunk_number,
            ordinal,
            code,
            message,
        });
    }
}

fn chunk_header_checksum(chunk: &[u8]) -> &'static str {
    let flags = read_u32_le(chunk, 0x78);
    if (flags & NO_HEADER_CHECKSUM) != 0 {
        return "not-checked";
    }
    let prefix_crc = crc32(&chunk[0..0x78]);
    let checksum = crc32_update(prefix_crc, &chunk[0x80..CHUNK_HEADER_BYTES]);
    if checksum == read_u32_le(chunk, 0x7c) {
        "matched"
    } else {
        "mismatched"
    }
}

fn read_chunk(
    chunk: &[u8],
    chunk_number: usize,
    ordinal: usize,
    state: &mut DecodeState,
) -> Json {
    let mut cursor = CHUNK_HEADER_BYTES;
    let mut first_record_id: Option<u64> = None;
    let mut last_record_id: Option<u64> = None;
    let mut events = 0usize;
    let mut truncation: Option<String> = None;
    let start_ordinal = state.records;
    let mut last_cursor = 0usize;

    let free_space_offset = read_u32_le(chunk, 0x30) as usize;
    let valid_offset = free_space_offset >= CHUNK_HEADER_BYTES && free_space_offset <= chunk.len();
    if !valid_offset {
        state.diagnose(
            Some(chunk_number as u64),
            Some(start_ordinal as u64),
            "invalid-chunk",
            format!("Invalid free-space offset {free_space_offset}; the record region is unknown."),
        );
    }
    let record_limit = if valid_offset {
        free_space_offset
    } else {
        CHUNK_HEADER_BYTES
    };
    let last_record_offset = read_u32_le(chunk, 0x2c) as usize;
    let empty = last_record_offset == 0
        && chunk[CHUNK_HEADER_BYTES..record_limit]
            .iter()
            .all(|&b| b == 0);
    let valid_last = last_record_offset >= CHUNK_HEADER_BYTES
        && last_record_offset + RECORD_HEADER_BYTES <= record_limit;
    if valid_offset && !empty && !valid_last {
        state.diagnose(
            Some(chunk_number as u64),
            Some(start_ordinal as u64),
            "invalid-chunk",
            format!("Invalid last-record offset {last_record_offset}; the record region is unknown."),
        );
    }

    while valid_last && cursor <= last_record_offset {
        if cursor + RECORD_HEADER_BYTES > record_limit || read_u32_le(chunk, cursor) != RECORD_MAGIC
        {
            truncation = Some(format!(
                "Unexpected bytes at byte {cursor} before the chunk's free space."
            ));
            break;
        }
        let size = read_u32_le(chunk, cursor + 4) as usize;
        if size < RECORD_MIN_BYTES
            || cursor + size > record_limit
            || (cursor < last_record_offset && cursor + size > last_record_offset)
        {
            truncation = Some(format!(
                "Record at byte {cursor} declares {size} bytes, inconsistent with the declared last-record or free-space offset."
            ));
            break;
        }
        if read_u32_le(chunk, cursor + size - 4) as usize != size {
            truncation = Some(format!(
                "Record at byte {cursor} has a trailing size that disagrees with its {size}-byte header extent."
            ));
            break;
        }
        let record_ordinal = start_ordinal + events;
        let record_id = read_u64_le(chunk, cursor + 8);
        state.max_record_id = Some(match state.max_record_id {
            Some(prev) => prev.max(record_id),
            None => record_id,
        });

        if record_ordinal >= state.offset && state.events.len() < state.max_records {
            let written_ticks = read_u64_le(chunk, cursor + 16);
            let (ts_ms, ts_iso) = format_filetime_iso(written_ticks);
            let xml_start = cursor + RECORD_HEADER_BYTES;
            let xml_end = cursor + size - 4;
            let parsed_xml = if xml_end <= xml_start {
                Err(XmlProblem::Simple("empty"))
            } else {
                read_evtx_event_xml(&chunk[xml_start..xml_end])
            };
            let (fields, problem_str, node_limit_json) = match parsed_xml {
                Ok(fields) => {
                    if fields.data.iter().any(|(_, v)| v.is_some()) {
                        state.has_payload_values = true;
                    }
                    (fields, null(), null())
                }
                Err(prob) => {
                    state.without_xml += 1;
                    match prob {
                        XmlProblem::Simple(code) => (EvtxEventXml::default(), s(code), null()),
                        XmlProblem::NodeLimit { maximum, required } => {
                            state.node_limit_refused += 1;
                            (
                                EvtxEventXml::default(),
                                s("node-limit"),
                                obj(vec![
                                    ("maximum", n_u64(maximum as u64)),
                                    ("required", n_u64(required as u64)),
                                ]),
                            )
                        }
                    }
                }
            };
            let event_id = prefixed_digest(
                "evtx_event",
                &[
                    state.artifact_digest.clone(),
                    chunk_number.to_string(),
                    cursor.to_string(),
                ],
            );
            let data_json: Vec<Json> = fields
                .data
                .into_iter()
                .map(|(name, value)| {
                    obj(vec![
                        ("name", name.map(|v| s(&v)).unwrap_or_else(null)),
                        ("value", value.map(|v| s(&v)).unwrap_or_else(null)),
                    ])
                })
                .collect();
            state.events.push(obj(vec![
                ("event_id", s(&event_id)),
                ("ordinal", n_u64(record_ordinal as u64)),
                ("chunk_number", n_u64(chunk_number as u64)),
                ("chunk_offset", n_u64(cursor as u64)),
                ("event_record_id", s(&record_id.to_string())),
                (
                    "header_timestamp",
                    ts_iso.map(|v| s(&v)).unwrap_or_else(null),
                ),
                (
                    "header_timestamp_ms",
                    ts_ms.map(n_i64).unwrap_or_else(null),
                ),
                ("record_bytes", n_u64(size as u64)),
                ("channel", opt_str_json(fields.channel)),
                ("provider_name", opt_str_json(fields.provider_name)),
                ("provider_guid", opt_str_json(fields.provider_guid)),
                ("xml_event_id", opt_str_json(fields.event_id)),
                ("version", opt_str_json(fields.version)),
                ("level", opt_str_json(fields.level)),
                ("task", opt_str_json(fields.task)),
                ("opcode", opt_str_json(fields.opcode)),
                ("keywords", opt_str_json(fields.keywords)),
                ("event_timestamp", opt_str_json(fields.timestamp)),
                ("computer", opt_str_json(fields.computer)),
                ("xml_record_id", opt_str_json(fields.record_id)),
                ("activity_id", opt_str_json(fields.activity_id)),
                (
                    "related_activity_id",
                    opt_str_json(fields.related_activity_id),
                ),
                ("process_id", opt_str_json(fields.process_id)),
                ("thread_id", opt_str_json(fields.thread_id)),
                ("user_id", opt_str_json(fields.user_id)),
                ("user_data_element", opt_str_json(fields.user_data_element)),
                ("data", Json::Arr(data_json)),
                ("xml_problem", problem_str),
                ("xml_node_limit", node_limit_json),
            ]));
        }

        if events == 0 {
            first_record_id = Some(record_id);
        }
        last_record_id = Some(record_id);
        last_cursor = cursor;
        events += 1;
        cursor += size;
    }

    if let Some(msg) = truncation.as_ref() {
        state.diagnose(
            Some(chunk_number as u64),
            Some((start_ordinal + events) as u64),
            "truncated-record",
            msg.clone(),
        );
    }

    let unexamined = truncation.is_none()
        && valid_offset
        && valid_last
        && chunk[cursor..record_limit].iter().any(|&b| b != 0);
    if unexamined {
        state.diagnose(
            Some(chunk_number as u64),
            Some((start_ordinal + events) as u64),
            "invalid-chunk",
            format!(
                "Non-zero bytes between byte {cursor} and the free-space offset {record_limit} were not inventoried; the declared last record does not reach the end of the used region."
            ),
        );
    }

    state.records += events;

    let stated_first = read_u64_le(chunk, 0x18);
    let stated_last = read_u64_le(chunk, 0x20);
    let observed_first = first_record_id;
    let observed_last = if truncation.is_none() && !unexamined {
        last_record_id
    } else {
        None
    };

    for (endpoint, stated, seen, code) in [
        ("first", stated_first, observed_first, "first-record-id-mismatch"),
        ("last", stated_last, observed_last, "last-record-id-mismatch"),
    ] {
        if let Some(seen_id) = seen {
            if stated != seen_id {
                state.diagnose(
                    Some(chunk_number as u64),
                    None,
                    code,
                    format!(
                        "Chunk at position {chunk_number} states its {endpoint} record identifier is {stated}, but the {endpoint} record reads {seen_id}."
                    ),
                );
            }
        } else if valid_offset && empty && stated != 0 {
            state.diagnose(
                Some(chunk_number as u64),
                None,
                code,
                format!(
                    "Chunk at position {chunk_number} states its {endpoint} record identifier is {stated}, but the chunk contains no records."
                ),
            );
        }
    }

    let first_ts_ms = observed_first
        .and_then(|_| timestamp_ms(read_u64_le(chunk, CHUNK_HEADER_BYTES + 16)));
    let last_ts_ms = observed_last.and_then(|_| timestamp_ms(read_u64_le(chunk, last_cursor + 16)));

    obj(vec![
        ("chunk_number", n_u64(chunk_number as u64)),
        ("ordinal", n_u64(ordinal as u64)),
        ("bytes", n_u64(chunk.len() as u64)),
        (
            "first_event_record_id",
            observed_first
                .map(|v| s(&v.to_string()))
                .unwrap_or_else(null),
        ),
        (
            "last_event_record_id",
            observed_last
                .map(|v| s(&v.to_string()))
                .unwrap_or_else(null),
        ),
        (
            "first_timestamp_ms",
            first_ts_ms.map(n_i64).unwrap_or_else(null),
        ),
        (
            "last_timestamp_ms",
            last_ts_ms.map(n_i64).unwrap_or_else(null),
        ),
        ("events", n_u64(events as u64)),
        ("checksum", s(chunk_header_checksum(chunk))),
    ])
}

fn opt_str_json(value: Option<String>) -> Json {
    value.map(|v| s(&v)).unwrap_or_else(null)
}

fn finish_archive(
    state: &DecodeState,
    path: &str,
    artifact_sha: &str,
    artifact_bytes: usize,
    file_version: Json,
    chunks: Vec<Json>,
    complete: bool,
    limitations: &[String],
) -> Json {
    let end = state.offset + state.events.len();
    let next_offset = if end < state.records {
        n_u64(end as u64)
    } else {
        null()
    };
    let page = obj(vec![
        ("offset", n_u64(state.offset as u64)),
        ("limit", n_u64(state.max_records as u64)),
        ("returned", n_u64(state.events.len() as u64)),
        ("total", n_u64(state.records as u64)),
        ("next_offset", next_offset),
    ]);

    let diagnostics_json: Vec<Json> = state
        .diagnostics
        .iter()
        .enumerate()
        .map(|(idx, d)| {
            let diag_id = prefixed_digest(
                "evtx_diagnostic",
                &[
                    artifact_sha.to_string(),
                    idx.to_string(),
                    d.code.to_string(),
                ],
            );
            obj(vec![
                ("diagnostic_id", s(&diag_id)),
                ("chunk_number", d.chunk_number.map(n_u64).unwrap_or_else(null)),
                ("ordinal", d.ordinal.map(n_u64).unwrap_or_else(null)),
                ("code", s(d.code)),
                ("message", s(&d.message)),
            ])
        })
        .collect();

    let xml_projection_limit = if state.node_limit_refused == 0 {
        "not-reached"
    } else if state.node_limit_refused == state.without_xml {
        "refused-every-undecoded-record"
    } else {
        "refused-some-records"
    };

    let archive_id = prefixed_digest("evtx_archive", &[artifact_sha.to_string()]);
    obj(vec![
        ("archive_id", s(&archive_id)),
        ("format", s("evtx")),
        (
            "artifact",
            obj(vec![
                ("path", s(path)),
                ("sha256", s(artifact_sha)),
                ("bytes", n_u64(artifact_bytes as u64)),
            ]),
        ),
        ("file_version", file_version),
        ("chunks", Json::Arr(chunks.clone())),
        ("events", Json::Arr(state.events.clone())),
        ("page", page),
        ("diagnostics", Json::Arr(diagnostics_json)),
        (
            "summary",
            obj(vec![
                ("chunks", n_u64(chunks.len() as u64)),
                ("events", n_u64(state.records as u64)),
                ("events_without_xml", n_u64(state.without_xml as u64)),
                ("diagnostics", n_u64(state.diagnostics.len() as u64)),
            ]),
        ),
        (
            "source_coverage",
            obj(vec![
                ("scope", s("record-headers")),
                (
                    "status",
                    s(if complete {
                        "complete-within-scope"
                    } else {
                        "partial"
                    }),
                ),
                (
                    "event_xml",
                    s(if state.without_xml == 0 {
                        "decoded"
                    } else {
                        "partial"
                    }),
                ),
                (
                    "typed_payload_values",
                    s(if state.has_payload_values {
                        "decoded"
                    } else {
                        "not-decoded"
                    }),
                ),
                ("templates", s("not-resolved")),
                ("record_checksums", s("not-verified")),
                ("network", s("not-contacted")),
                ("xml_projection_limit", s(xml_projection_limit)),
            ]),
        ),
        ("limitations", strings(limitations)),
    ])
}

fn empty_file_version() -> Json {
    obj(vec![
        ("major", n_u64(0)),
        ("minor", n_u64(0)),
        ("header_block_bytes", n_u64(0)),
        ("chunk_count", n_u64(0)),
        ("physical_chunk_count", n_u64(0)),
    ])
}

fn parse_evtx_archive(
    bytes: &[u8],
    path: &str,
    artifact_sha: &str,
    offset: usize,
    max_records: usize,
) -> Json {
    let mut state = DecodeState {
        artifact_digest: artifact_sha.to_string(),
        events: Vec::new(),
        diagnostics: Vec::new(),
        offset,
        max_records,
        records: 0,
        max_record_id: None,
        without_xml: 0,
        node_limit_refused: 0,
        has_payload_values: false,
        diagnostics_suppressed: false,
    };
    let mut limitations: Vec<String> = LIMITATIONS.iter().map(|v| (*v).to_string()).collect();

    if !has_evtx_header(bytes, bytes.len()) {
        state.diagnose(
            None,
            None,
            "not-an-evtx-file",
            "The file does not start with the ElfFile signature.".to_string(),
        );
        return finish_archive(
            &state,
            path,
            artifact_sha,
            bytes.len(),
            empty_file_version(),
            Vec::new(),
            false,
            &limitations,
        );
    }

    if bytes.len() < EVTX_FILE_HEADER_BYTES {
        state.diagnose(
            None,
            None,
            "truncated-header",
            "The EVTX file header is truncated before its 128-byte extent.".to_string(),
        );
        return finish_archive(
            &state,
            path,
            artifact_sha,
            bytes.len(),
            empty_file_version(),
            Vec::new(),
            false,
            &limitations,
        );
    }

    let minor_version = read_u16_le(bytes, 0x24) as u64;
    let major_version = read_u16_le(bytes, 0x26) as u64;
    let header_block_bytes = read_u16_le(bytes, 0x28) as usize;
    let declared_chunk_count = read_u16_le(bytes, 0x2a) as usize;

    if header_block_bytes < EVTX_FILE_HEADER_BYTES {
        state.diagnose(
            None,
            None,
            "invalid-header",
            format!(
                "The file header states a {header_block_bytes}-byte header block, which is smaller than its own 128-byte header."
            ),
        );
    }

    let flags = read_u32_le(bytes, 0x78);
    if (flags & NO_HEADER_CHECKSUM) == 0 && crc32(&bytes[0..0x78]) != read_u32_le(bytes, 0x7c) {
        state.diagnose(
            None,
            None,
            "file-header-checksum-mismatch",
            "The file header stores a checksum that does not match its first 120 bytes."
                .to_string(),
        );
    }
    if (flags & 1) != 0 {
        state.diagnose(
            None,
            None,
            "file-header-dirty",
            "The file header marks the log dirty (not cleanly closed); its chunk count and tail records may be stale.".to_string(),
        );
    }
    if (flags & 2) != 0 {
        limitations.push(
            "The file header marks the log full; if it wrapped, earlier records may have been overwritten and file order may not be oldest first.".to_string(),
        );
    }

    let chunk_count = if header_block_bytes < EVTX_FILE_HEADER_BYTES || bytes.len() < header_block_bytes {
        0
    } else {
        (bytes.len() - header_block_bytes) / EVTX_ARCHIVE_CHUNK_BYTES
    };

    let mut unused_slots = BTreeSet::new();
    for index in declared_chunk_count..chunk_count {
        let start = header_block_bytes + index * EVTX_ARCHIVE_CHUNK_BYTES;
        if bytes[start..start + EVTX_ARCHIVE_CHUNK_BYTES]
            .iter()
            .all(|&b| b == 0)
        {
            unused_slots.insert(index);
        }
    }
    let used_slot_count = chunk_count.saturating_sub(unused_slots.len());

    let first_chunk_number = read_u64_le(bytes, 0x08);
    let last_chunk_number = read_u64_le(bytes, 0x10);
    let span_matches = if declared_chunk_count == 0 {
        first_chunk_number == 0
            && (last_chunk_number == u64::MAX || (last_chunk_number == 0 && used_slot_count == 0))
    } else {
        last_chunk_number >= first_chunk_number
            && (last_chunk_number - first_chunk_number)
                .checked_add(1)
                .map(|span| span == declared_chunk_count as u64)
                .unwrap_or(false)
    };
    if !span_matches {
        state.diagnose(
            None,
            None,
            "chunk-number-mismatch",
            format!(
                "The file header states first and last chunk numbers {first_chunk_number} and {last_chunk_number}, which do not span the declared {declared_chunk_count} chunk(s)."
            ),
        );
    }

    let file_version = obj(vec![
        ("major", n_u64(major_version)),
        ("minor", n_u64(minor_version)),
        ("header_block_bytes", n_u64(header_block_bytes as u64)),
        ("chunk_count", n_u64(declared_chunk_count as u64)),
        ("physical_chunk_count", n_u64(used_slot_count as u64)),
    ]);

    if header_block_bytes < EVTX_FILE_HEADER_BYTES {
        return finish_archive(
            &state,
            path,
            artifact_sha,
            bytes.len(),
            file_version,
            Vec::new(),
            false,
            &limitations,
        );
    }

    let header_diagnostics = state.diagnostics.len();
    if declared_chunk_count != used_slot_count {
        state.diagnose(
            None,
            None,
            "chunk-count-mismatch",
            format!(
                "The file header declares {declared_chunk_count} chunks, but {used_slot_count} complete chunk-sized slots are present, not counting zero-filled slots after the declared chunks."
            ),
        );
    }
    if header_block_bytes > bytes.len() {
        state.diagnose(
            None,
            None,
            "invalid-header",
            format!("The {header_block_bytes}-byte header block extends beyond the file."),
        );
    } else if (bytes.len() - header_block_bytes) % EVTX_ARCHIVE_CHUNK_BYTES != 0 {
        state.diagnose(
            Some(chunk_count as u64),
            None,
            "invalid-chunk",
            "The final chunk is incomplete and was not inventoried.".to_string(),
        );
    }

    let mut chunks = Vec::new();
    for index in 0..chunk_count {
        if unused_slots.contains(&index) {
            continue;
        }
        let start = header_block_bytes + index * EVTX_ARCHIVE_CHUNK_BYTES;
        let chunk = &bytes[start..start + EVTX_ARCHIVE_CHUNK_BYTES];
        if &chunk[0..8] != CHUNK_MAGIC {
            state.diagnose(
                Some(index as u64),
                None,
                "invalid-chunk",
                "Chunk does not start with the ElfChnk signature and was skipped.".to_string(),
            );
            continue;
        }
        let inventory = read_chunk(chunk, index, index, &mut state);
        if inventory.get("checksum").and_then(Json::text).ok() == Some("mismatched") {
            state.diagnose(
                Some(index as u64),
                None,
                "chunk-checksum-mismatch",
                format!(
                    "Chunk at position {index} stores a header checksum that does not match its bytes."
                ),
            );
        }
        chunks.push(inventory);
    }

    let next_record_id = read_u64_le(bytes, 0x18);
    if !state.diagnostics_suppressed && state.diagnostics.len() == header_diagnostics {
        if let Some(max_id) = state.max_record_id {
            if next_record_id != max_id.saturating_add(1) {
                state.diagnose(
                    None,
                    None,
                    "next-record-id-mismatch",
                    format!(
                        "The file header states the next record identifier is {next_record_id}, but the highest observed record identifier is {max_id}."
                    ),
                );
            }
        }
    }

    let complete = state.diagnostics.is_empty() && !state.diagnostics_suppressed;
    finish_archive(
        &state,
        path,
        artifact_sha,
        bytes.len(),
        file_version,
        chunks,
        complete,
        &limitations,
    )
}

// ---------------------------------------------------------------------------
// Embedded Event XML decoder (pure-std, depth- and node-bounded)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct EvtxEventXml {
    channel: Option<String>,
    provider_name: Option<String>,
    provider_guid: Option<String>,
    event_id: Option<String>,
    version: Option<String>,
    level: Option<String>,
    task: Option<String>,
    opcode: Option<String>,
    keywords: Option<String>,
    timestamp: Option<String>,
    computer: Option<String>,
    record_id: Option<String>,
    activity_id: Option<String>,
    related_activity_id: Option<String>,
    process_id: Option<String>,
    thread_id: Option<String>,
    user_id: Option<String>,
    user_data_element: Option<String>,
    data: Vec<(Option<String>, Option<String>)>,
}

enum XmlProblem {
    Simple(&'static str),
    NodeLimit { maximum: usize, required: usize },
}

fn opens_like_binary_xml(bytes: &[u8]) -> bool {
    if bytes.len() >= 4 && bytes[0] == 0x0f && bytes[1] == 0x01 {
        return true;
    }
    const BINXML_SIGS: &[&[u8]] = &[b"ElfChnk", b"ElfCrsr", b"ElfSoF\0", b"ElfSl\0"];
    BINXML_SIGS.iter().any(|sig| bytes.starts_with(sig))
}

fn decode_utf16_le(bytes: &[u8]) -> Option<String> {
    if bytes.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16(&units).ok()
}

fn decode_utf16_be(bytes: &[u8]) -> Option<String> {
    if bytes.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16(&units).ok()
}

fn decode_event_text(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    if bytes.len() >= 3 && bytes[0] == 0xef && bytes[1] == 0xbb && bytes[2] == 0xbf {
        return std::str::from_utf8(&bytes[3..]).ok().map(|s| s.to_string());
    }
    if bytes.len() >= 2 && bytes[0] == 0xff && bytes[1] == 0xfe {
        return decode_utf16_le(&bytes[2..]);
    }
    if bytes.len() >= 2 && bytes[0] == 0xfe && bytes[1] == 0xff {
        return decode_utf16_be(&bytes[2..]);
    }
    if bytes.len() >= 2 && bytes[0] != 0 && bytes[1] == 0 {
        return decode_utf16_le(bytes);
    }
    if bytes.len() >= 2 && bytes[0] == 0 && bytes[1] != 0 {
        return decode_utf16_be(bytes);
    }
    std::str::from_utf8(bytes)
        .ok()
        .map(|s| s.to_string())
        .or_else(|| decode_utf16_le(bytes))
}

#[derive(Debug)]
struct XmlElement {
    local_name: String,
    attrs: Vec<(String, String)>,
    children: Vec<XmlElement>,
    direct_text: String,
}

impl XmlElement {
    fn attr_trimmed(&self, key: &str) -> Option<String> {
        self.attrs
            .iter()
            .find(|(k, _)| local_name(k) == key)
            .map(|(_, v)| v.trim().to_string())
            .filter(|v| !v.is_empty())
    }

    fn attr_raw(&self, key: &str) -> Option<String> {
        self.attrs
            .iter()
            .find(|(k, _)| local_name(k) == key)
            .map(|(_, v)| v.clone())
    }

    fn first_child(&self, name: &str) -> Option<&XmlElement> {
        self.children.iter().find(|c| c.local_name == name)
    }

    fn children_named<'a>(&'a self, name: &'a str) -> Vec<&'a XmlElement> {
        self.children.iter().filter(|c| c.local_name == name).collect()
    }

    fn direct_text_trimmed(&self) -> Option<String> {
        let trimmed = self.direct_text.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    fn direct_text_raw(&self) -> Option<String> {
        if self.direct_text.is_empty() {
            None
        } else {
            Some(self.direct_text.clone())
        }
    }
}

fn local_name(qname: &str) -> &str {
    match qname.rsplit_once(':') {
        Some((_, local)) => local,
        None => qname,
    }
}

fn unescape_xml(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp + 1..];
        if let Some(semi) = rest.find(';') {
            let entity = &rest[..semi];
            match entity {
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "amp" => out.push('&'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    if let Some(ch) = u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                    {
                        out.push(ch);
                    } else {
                        out.push('&');
                        out.push_str(entity);
                        out.push(';');
                    }
                }
                _ if entity.starts_with('#') => {
                    if let Some(ch) = entity[1..]
                        .parse::<u32>()
                        .ok()
                        .and_then(char::from_u32)
                    {
                        out.push(ch);
                    } else {
                        out.push('&');
                        out.push_str(entity);
                        out.push(';');
                    }
                }
                _ => {
                    out.push('&');
                    out.push_str(entity);
                    out.push(';');
                }
            }
            rest = &rest[semi + 1..];
        } else {
            out.push('&');
            break;
        }
    }
    out.push_str(rest);
    out
}

fn parse_xml_document(body: &str) -> std::result::Result<XmlElement, XmlProblem> {
    let normalized = body.replace("\r\n", "\n").replace('\r', "\n");
    let bytes = normalized.as_bytes();
    let mut i = 0usize;
    let mut node_count = 0usize;
    let mut stack: Vec<(String, XmlElement)> = Vec::new();
    let mut root: Option<XmlElement> = None;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            if normalized[i..].starts_with("<!--") {
                let Some(end) = normalized[i + 4..].find("-->") else {
                    return Err(XmlProblem::Simple("not-well-formed"));
                };
                i += 4 + end + 3;
                continue;
            }
            if normalized[i..].starts_with("<?") {
                let Some(end) = normalized[i + 2..].find("?>") else {
                    return Err(XmlProblem::Simple("not-well-formed"));
                };
                i += 2 + end + 2;
                continue;
            }
            if normalized[i..].starts_with("<![CDATA[") {
                let Some(end) = normalized[i + 9..].find("]]>") else {
                    return Err(XmlProblem::Simple("not-well-formed"));
                };
                let cdata = &normalized[i + 9..i + 9 + end];
                if let Some((_, top)) = stack.last_mut() {
                    top.direct_text.push_str(cdata);
                }
                i += 9 + end + 3;
                continue;
            }
            if normalized[i..].starts_with("<!DOCTYPE") || normalized[i..].starts_with("<!doctype")
            {
                return Err(XmlProblem::Simple("doctype-refused"));
            }
            if normalized[i..].starts_with("</") {
                i += 2;
                let start = i;
                while i < bytes.len() && bytes[i] != b'>' && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                let close_name = &normalized[start..i];
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i >= bytes.len() || bytes[i] != b'>' {
                    return Err(XmlProblem::Simple("not-well-formed"));
                }
                i += 1;
                let Some((open_name, elem)) = stack.pop() else {
                    return Err(XmlProblem::Simple("not-well-formed"));
                };
                if open_name != close_name {
                    return Err(XmlProblem::Simple("not-well-formed"));
                }
                if let Some((_, parent)) = stack.last_mut() {
                    parent.children.push(elem);
                } else {
                    if root.is_some() {
                        return Err(XmlProblem::Simple("not-well-formed"));
                    }
                    root = Some(elem);
                }
                continue;
            }

            // Start tag
            i += 1;
            let name_start = i;
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && bytes[i] != b'>'
                && bytes[i] != b'/'
            {
                i += 1;
            }
            if i == name_start {
                return Err(XmlProblem::Simple("not-well-formed"));
            }
            let qname = normalized[name_start..i].to_string();
            let mut attrs = Vec::new();
            let mut self_closing = false;

            loop {
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(XmlProblem::Simple("not-well-formed"));
                }
                if bytes[i] == b'/' {
                    i += 1;
                    if i >= bytes.len() || bytes[i] != b'>' {
                        return Err(XmlProblem::Simple("not-well-formed"));
                    }
                    i += 1;
                    self_closing = true;
                    break;
                }
                if bytes[i] == b'>' {
                    i += 1;
                    break;
                }
                let attr_start = i;
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace()
                    && bytes[i] != b'='
                    && bytes[i] != b'>'
                {
                    i += 1;
                }
                if i == attr_start {
                    return Err(XmlProblem::Simple("not-well-formed"));
                }
                let attr_name = normalized[attr_start..i].to_string();
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i >= bytes.len() || bytes[i] != b'=' {
                    return Err(XmlProblem::Simple("not-well-formed"));
                }
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i >= bytes.len() || (bytes[i] != b'"' && bytes[i] != b'\'') {
                    return Err(XmlProblem::Simple("not-well-formed"));
                }
                let quote = bytes[i];
                i += 1;
                let val_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(XmlProblem::Simple("not-well-formed"));
                }
                let attr_val = unescape_xml(&normalized[val_start..i]);
                i += 1;
                attrs.push((attr_name, attr_val));
            }

            node_count += 1;
            if node_count > EVTX_EVENT_XML_MAX_NODES {
                return Err(XmlProblem::NodeLimit {
                    maximum: EVTX_EVENT_XML_MAX_NODES,
                    required: node_count,
                });
            }
            if stack.len() + 1 > EVTX_EVENT_XML_MAX_DEPTH {
                return Err(XmlProblem::Simple("element-depth-limit"));
            }

            let elem = XmlElement {
                local_name: local_name(&qname).to_string(),
                attrs,
                children: Vec::new(),
                direct_text: String::new(),
            };
            if self_closing {
                if let Some((_, parent)) = stack.last_mut() {
                    parent.children.push(elem);
                } else {
                    if root.is_some() {
                        return Err(XmlProblem::Simple("not-well-formed"));
                    }
                    root = Some(elem);
                }
            } else {
                stack.push((qname, elem));
            }
        } else {
            let text_start = i;
            while i < bytes.len() && bytes[i] != b'<' {
                i += 1;
            }
            let chunk = &normalized[text_start..i];
            if let Some((_, top)) = stack.last_mut() {
                if !chunk.is_empty() {
                    node_count += 1;
                    if node_count > EVTX_EVENT_XML_MAX_NODES {
                        return Err(XmlProblem::NodeLimit {
                            maximum: EVTX_EVENT_XML_MAX_NODES,
                            required: node_count,
                        });
                    }
                    top.direct_text.push_str(&unescape_xml(chunk));
                }
            } else if !chunk.trim().is_empty() {
                return Err(XmlProblem::Simple("not-well-formed"));
            }
        }
    }

    if !stack.is_empty() {
        return Err(XmlProblem::Simple("not-well-formed"));
    }
    root.ok_or(XmlProblem::Simple("not-well-formed"))
}

fn read_evtx_event_xml(bytes: &[u8]) -> std::result::Result<EvtxEventXml, XmlProblem> {
    if bytes.is_empty() {
        return Err(XmlProblem::Simple("empty"));
    }
    if opens_like_binary_xml(bytes) {
        return Err(XmlProblem::Simple("binary-xml"));
    }
    let Some(source) = decode_event_text(bytes) else {
        return Err(XmlProblem::Simple("not-utf8"));
    };
    let trimmed = source
        .trim_end_matches(|c: char| c == '\0' || c.is_whitespace())
        .trim_start();
    if trimmed.is_empty() {
        return Err(XmlProblem::Simple("empty"));
    }
    if !trimmed.starts_with('<') {
        return Err(XmlProblem::Simple("binary-xml"));
    }

    let root = parse_xml_document(trimmed)?;
    if root.local_name != "Event" {
        return Err(XmlProblem::Simple("missing-event-element"));
    }
    let systems = root.children_named("System");
    if systems.is_empty() {
        return Err(XmlProblem::Simple("missing-system-element"));
    }
    if systems.len() > 1 {
        return Err(XmlProblem::Simple("repeated-system-element"));
    }
    let system = systems[0];
    let provider = system.first_child("Provider");
    let time_created = system.first_child("TimeCreated");
    let execution = system.first_child("Execution");
    let correlation = system.first_child("Correlation");
    let security = system.first_child("Security");
    let event_data = root.first_child("EventData");
    let user_data = root.first_child("UserData");

    let data = match event_data {
        Some(ed) => ed
            .children_named("Data")
            .into_iter()
            .map(|entry| (entry.attr_raw("Name"), entry.direct_text_raw()))
            .collect(),
        None => Vec::new(),
    };

    Ok(EvtxEventXml {
        channel: system.first_child("Channel").and_then(XmlElement::direct_text_trimmed),
        provider_name: provider.and_then(|p| p.attr_trimmed("Name")),
        provider_guid: provider.and_then(|p| p.attr_trimmed("Guid")),
        event_id: system.first_child("EventID").and_then(XmlElement::direct_text_trimmed),
        version: system.first_child("Version").and_then(XmlElement::direct_text_trimmed),
        level: system.first_child("Level").and_then(XmlElement::direct_text_trimmed),
        task: system.first_child("Task").and_then(XmlElement::direct_text_trimmed),
        opcode: system.first_child("Opcode").and_then(XmlElement::direct_text_trimmed),
        keywords: system.first_child("Keywords").and_then(XmlElement::direct_text_trimmed),
        timestamp: time_created.and_then(|t| t.attr_trimmed("SystemTime")),
        computer: system.first_child("Computer").and_then(XmlElement::direct_text_trimmed),
        record_id: system
            .first_child("EventRecordID")
            .and_then(XmlElement::direct_text_trimmed),
        activity_id: correlation.and_then(|c| c.attr_trimmed("ActivityID")),
        related_activity_id: correlation.and_then(|c| c.attr_trimmed("RelatedActivityID")),
        process_id: execution.and_then(|e| e.attr_trimmed("ProcessID")),
        thread_id: execution.and_then(|e| e.attr_trimmed("ThreadID")),
        user_id: security.and_then(|sec| sec.attr_trimmed("UserID")),
        user_data_element: user_data.and_then(|u| u.children.first().map(|c| c.local_name.clone())),
        data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u16(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u64(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn build_record(record_id: u64, filetime: u64, payload: &[u8]) -> Vec<u8> {
        let size = RECORD_HEADER_BYTES + payload.len() + 4;
        let mut rec = vec![0u8; size];
        put_u32(&mut rec, 0, RECORD_MAGIC);
        put_u32(&mut rec, 4, size as u32);
        put_u64(&mut rec, 8, record_id);
        put_u64(&mut rec, 16, filetime);
        rec[RECORD_HEADER_BYTES..RECORD_HEADER_BYTES + payload.len()].copy_from_slice(payload);
        put_u32(&mut rec, size - 4, size as u32);
        rec
    }

    fn build_synthesized_evtx() -> Vec<u8> {
        let header_block = 4096usize;
        let mut out = vec![0u8; header_block + EVTX_ARCHIVE_CHUNK_BYTES];

        // File header (ElfFile\0)
        out[0..8].copy_from_slice(EVTX_SIGNATURE);
        put_u64(&mut out, 0x08, 0); // first chunk
        put_u64(&mut out, 0x10, 0); // last chunk
        put_u64(&mut out, 0x18, 4); // next record id (records 1..=3)
        put_u32(&mut out, 0x20, EVTX_FILE_HEADER_BYTES as u32);
        put_u16(&mut out, 0x24, 1); // minor
        put_u16(&mut out, 0x26, 3); // major
        put_u16(&mut out, 0x28, header_block as u16);
        put_u16(&mut out, 0x2a, 1); // 1 chunk
        put_u32(&mut out, 0x78, 0); // flags: clean, checksum enabled
        let file_crc = crc32(&out[0..0x78]);
        put_u32(&mut out, 0x7c, file_crc);

        // Chunk 0 (ElfChnk\0)
        let chunk = &mut out[header_block..header_block + EVTX_ARCHIVE_CHUNK_BYTES];
        chunk[0..8].copy_from_slice(CHUNK_MAGIC);
        put_u64(chunk, 0x08, 1);
        put_u64(chunk, 0x10, 3);
        put_u64(chunk, 0x18, 1);
        put_u64(chunk, 0x20, 3);
        put_u32(chunk, 0x28, 128);

        let xml1 = br#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Security-Auditing" Guid="{54849625-5478-4994-A5BA-3E3B0328C30D}"/><EventID>4624</EventID><Version>2</Version><Level>0</Level><Task>12544</Task><Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime="2026-12-24T05:00:00.0000000Z"/><EventRecordID>1</EventRecordID><Correlation ActivityID="{11111111-2222-3333-4444-555555555555}"/><Execution ProcessID="680" ThreadID="1024"/><Channel>Security</Channel><Computer>LAB-HOST-01</Computer><Security UserID="S-1-5-18"/></System><EventData><Data Name="TargetUserName">analyst</Data><Data Name="LogonType">3</Data></EventData></Event>"#;
        let xml2 = br#"<Event><System><Provider Name="Service Control Manager"/><EventID>7045</EventID><Channel>System</Channel><Computer>LAB-HOST-01</Computer><EventRecordID>2</EventRecordID></System><UserData><ServiceInstalled/></UserData></Event>"#;
        let binxml3: &[u8] = &[0x0f, 0x01, 0x01, 0x00, 0x0c, 0x01, 0x00, 0x00];

        // 2026-12-24T05:00:00Z in Windows FILETIME ticks
        let ft1: u64 = 134_111_124_000_000_000;
        let ft2: u64 = ft1 + 10_000_000;
        let ft3: u64 = ft1 + 20_000_000;

        let r1 = build_record(1, ft1, xml1);
        let r2 = build_record(2, ft2, xml2);
        let r3 = build_record(3, ft3, binxml3);

        let off1 = CHUNK_HEADER_BYTES;
        let off2 = off1 + r1.len();
        let off3 = off2 + r2.len();
        let free_off = off3 + r3.len();

        chunk[off1..off2].copy_from_slice(&r1);
        chunk[off2..off3].copy_from_slice(&r2);
        chunk[off3..free_off].copy_from_slice(&r3);

        put_u32(chunk, 0x2c, off3 as u32);
        put_u32(chunk, 0x30, free_off as u32);
        put_u32(chunk, 0x78, 0);
        let c1 = crc32(&chunk[0..0x78]);
        let chunk_crc = crc32_update(c1, &chunk[0x80..CHUNK_HEADER_BYTES]);
        put_u32(chunk, 0x7c, chunk_crc);

        out
    }

    #[test]
    fn evtx_archive_inventories_synthesized_evtx_fixture_and_paginates() {
        let dir = crate::root_hygiene::test_fixture_root("c81-evtx-archive");
        let path = dir.join("sample.evtx");
        fs::write(&path, build_synthesized_evtx()).expect("write synthesized evtx");

        let args = obj(vec![
            ("path", s(path.to_str().unwrap())),
            ("offset", n_u64(0)),
            ("max_records", n_u64(2)),
        ]);
        let out = super::super::call("inspect_evtx_archive", &args).expect("inspect_evtx_archive");

        assert_eq!(out.get("format").unwrap().text().unwrap(), "evtx");
        assert_eq!(
            out.get("summary").unwrap().get("events").unwrap(),
            &n_u64(3)
        );
        assert_eq!(
            out.get("summary").unwrap().get("diagnostics").unwrap(),
            &n_u64(0)
        );
        assert_eq!(
            out.get("source_coverage")
                .unwrap()
                .get("status")
                .unwrap()
                .text()
                .unwrap(),
            "complete-within-scope"
        );
        let chunks = out.get("chunks").unwrap().array().unwrap();
        assert_eq!(chunks.len(), 1);
        assert_eq!(
            chunks[0].get("checksum").unwrap().text().unwrap(),
            "matched"
        );

        let page = out.get("page").unwrap();
        assert_eq!(page.get("returned").unwrap(), &n_u64(2));
        assert_eq!(page.get("total").unwrap(), &n_u64(3));
        assert_eq!(page.get("next_offset").unwrap(), &n_u64(2));

        let events = out.get("events").unwrap().array().unwrap();
        assert_eq!(events[0].get("channel").unwrap().text().unwrap(), "Security");
        assert_eq!(
            events[0].get("provider_name").unwrap().text().unwrap(),
            "Security-Auditing"
        );
        assert_eq!(events[0].get("xml_event_id").unwrap().text().unwrap(), "4624");
        assert_eq!(
            events[0].get("user_id").unwrap().text().unwrap(),
            "S-1-5-18"
        );
        let data0 = events[0].get("data").unwrap().array().unwrap();
        assert_eq!(data0.len(), 2);
        assert_eq!(data0[0].get("name").unwrap().text().unwrap(), "TargetUserName");
        assert_eq!(data0[0].get("value").unwrap().text().unwrap(), "analyst");

        assert_eq!(
            events[1].get("user_data_element").unwrap().text().unwrap(),
            "ServiceInstalled"
        );

        // Page 2: fetches the 3rd event (BinXML payload -> xml_problem: "binary-xml")
        let args2 = obj(vec![
            ("path", s(path.to_str().unwrap())),
            ("offset", n_u64(2)),
            ("max_records", n_u64(2)),
        ]);
        let out2 = super::super::call("inspect_evtx_archive", &args2).expect("page 2");
        let events2 = out2.get("events").unwrap().array().unwrap();
        assert_eq!(events2.len(), 1);
        assert_eq!(
            events2[0].get("xml_problem").unwrap().text().unwrap(),
            "binary-xml"
        );
        assert_eq!(out2.get("page").unwrap().get("next_offset").unwrap(), &null());
    }
}
