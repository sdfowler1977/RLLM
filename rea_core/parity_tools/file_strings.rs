//! inspect_file_strings — a faithful port of the upstream file-strings
//! scanner (src/domain/native/fileStrings.ts) and its report shape
//! (src/application/binaryDiagnostics/FileStringsService.ts).
//!
//! The scanner keeps one byte lane per selected encoding. UTF-8 is decoded
//! with overlong and surrogate rejection (c2-df carries one continuation,
//! e0-a0 and ed-9f bound the two-byte range, f0-90 and f4-8f bound the
//! three-byte range). UTF-16LE and UTF-16BE are each scanned at both byte
//! alignments through a pending-unit parity register; a code unit is
//! printable only when it is a printable Latin-1 character. A run is a
//! maximal sequence of printable code points; a run is reported when it
//! holds at least min_length characters.
//!
//! The selected window is [offset, offset+length). A run that touches a
//! window edge which is not a file edge carries window_edge, because it may
//! continue outside the window. When the window holds more than
//! MAX_FILE_STRINGS qualifying runs, the scan fails with a capacity error
//! naming the byte count that fits.
//!
//! The file-wide hash covers the entire file; strings cover only the window.

use super::{flag, n_u64, obj, opt_i64, opt_text_array, require_text, s, strings, Out};
use crate::Json;
use crate::Json::{Arr, Null};

const MAX_FILE_STRINGS: usize = 32_768;
const MAX_FILE_STRING_VALUE_CHARACTERS: usize = 256;
const MAX_FILE_BYTES: usize = 512 * 1024 * 1024;

const ENCODING_NAMES: [&str; 3] = ["utf-8", "utf-16le", "utf-16be"];

const LIMITATION_RUNS: &str = "Strings are runs of printable characters, not parsed structure; a run can join unrelated fields or be coincidental bytes.";
const LIMITATION_UTF16: &str = "UTF-16 strings are reported only when every code unit is a printable Latin-1 character. With both UTF-16 byte orders selected, the same bytes can appear once in each order, shifted by one byte.";
const LIMITATION_VALUE: &str = "A value holds at most 256 characters; length and byte_length describe the whole string.";
const LIMITATION_HASH: &str = "The file-wide hash covers the entire file; strings cover only the selected window.";
const ZERO_SIZE_LIMITATION: &str = "The file reports a size of 0, so no bytes were read. Generated files such as Linux /proc entries can report 0 while holding content; this result does not show that the file is empty.";

fn printable_code_point(code_point: u32) -> bool {
    code_point == 0x09
        || (code_point >= 0x20 && code_point <= 0x7e)
        || (code_point >= 0xa0
            && code_point != 0xfffe
            && code_point != 0xffff
            && code_point <= 0x10ffff)
}

#[derive(Clone)]
struct FileString {
    offset: usize,
    byte_length: usize,
    encoding: &'static str,
    length: usize,
    value: String,
    value_truncated: bool,
    window_edge: Option<&'static str>,
}

struct Run {
    id: usize,
    start: usize,
    bytes: usize,
    characters: usize,
    value: String,
    cut_at_start: bool,
}

struct Scanner {
    min_length: usize,
    window_start: usize,
    window_end: usize,
    file_bytes: usize,
    strings: Vec<FileString>,
    counts: [usize; 3],
    open_starts: Vec<(usize, usize)>,
    next_id: usize,
    last_fitting_end: usize,
    qualifying_open_runs: usize,
    overflow: Option<usize>,
    utf8_selected: bool,
    u8_run: Option<Run>,
    u8_sequence_start: usize,
    u8_code_point: u32,
    u8_needed: u8,
    u8_lower: u8,
    u8_upper: u8,
    u8_leading_continuations: usize,
    u8_at_window_start: bool,
    le_selected: bool,
    be_selected: bool,
    le_runs: [Option<Run>; 2],
    le_pending: [Option<u8>; 2],
    be_runs: [Option<Run>; 2],
    be_pending: [Option<u8>; 2],
}

impl Scanner {
    fn new(min_length: usize, selected: &[bool; 3], window_start: usize, window_end: usize, file_bytes: usize) -> Self {
        Self {
            min_length,
            window_start,
            window_end,
            file_bytes,
            strings: Vec::new(),
            counts: [0; 3],
            open_starts: Vec::new(),
            next_id: 0,
            last_fitting_end: window_start,
            qualifying_open_runs: 0,
            overflow: None,
            utf8_selected: selected[0],
            u8_run: None,
            u8_sequence_start: 0,
            u8_code_point: 0,
            u8_needed: 0,
            u8_lower: 0x80,
            u8_upper: 0xbf,
            u8_leading_continuations: 0,
            u8_at_window_start: true,
            le_selected: selected[1],
            be_selected: selected[2],
            le_runs: [None, None],
            le_pending: [None, None],
            be_runs: [None, None],
            be_pending: [None, None],
        }
    }

    fn begin(&mut self, start: usize, cut_at_start: bool) -> Run {
        self.next_id += 1;
        let run = Run {
            id: self.next_id,
            start,
            bytes: 0,
            characters: 0,
            value: String::new(),
            cut_at_start,
        };
        self.open_starts.push((run.id, start));
        run
    }

    fn append(&mut self, run: &mut Run, code_point: u32, bytes: usize) {
        run.bytes += bytes;
        run.characters += 1;
        if run.characters == self.min_length {
            self.qualifying_open_runs += 1;
        }
        if run.characters <= MAX_FILE_STRING_VALUE_CHARACTERS {
            if let Some(character) = char::from_u32(code_point) {
                run.value.push(character);
            }
        }
    }

    fn close(&mut self, run: Option<Run>, encoding: usize, cut_at_end: bool) {
        let Some(run) = run else { return };
        self.open_starts.retain(|(id, _)| *id != run.id);
        let qualifies = run.characters >= self.min_length;
        if qualifies {
            self.qualifying_open_runs -= 1;
        }
        if !qualifies || self.overflow.is_some() {
            return;
        }
        if self.strings.len() == MAX_FILE_STRINGS {
            let mut complete_before = run.start;
            for (_, start) in &self.open_starts {
                complete_before = complete_before.min(*start);
            }
            self.overflow = Some(if complete_before > self.window_start {
                complete_before
            } else {
                self.last_fitting_end
            });
            return;
        }
        let end = run.start + run.bytes;
        let at_start = (run.start == self.window_start || run.cut_at_start) && self.window_start > 0;
        let at_end = (end == self.window_end || cut_at_end) && self.window_end < self.file_bytes;
        self.counts[encoding] += 1;
        self.strings.push(FileString {
            offset: run.start,
            byte_length: run.bytes,
            encoding: ENCODING_NAMES[encoding],
            length: run.characters,
            value: run.value,
            value_truncated: run.characters > MAX_FILE_STRING_VALUE_CHARACTERS,
            window_edge: if at_start && at_end {
                Some("both")
            } else if at_start {
                Some("start")
            } else if at_end {
                Some("end")
            } else {
                None
            },
        });
    }

    fn push_byte(&mut self, byte: u8, offset: usize) {
        if self.overflow.is_some() {
            return;
        }
        if self.utf8_selected {
            self.push_utf8_byte(byte, offset);
        }
        if self.overflow.is_some() {
            return;
        }
        if self.le_selected {
            self.push_utf16(true, true, byte, offset);
        }
        if self.overflow.is_some() {
            return;
        }
        if self.be_selected {
            self.push_utf16(false, false, byte, offset);
        }
        if self.overflow.is_some() {
            return;
        }
        if self.strings.len() + self.qualifying_open_runs <= MAX_FILE_STRINGS {
            self.last_fitting_end = offset + 1;
        }
    }

    fn push_utf8_byte(&mut self, byte: u8, offset: usize) {
        if self.u8_needed == 0 {
            self.utf8_lead(byte, offset);
            return;
        }
        if byte < self.u8_lower || byte > self.u8_upper {
            self.u8_needed = 0;
            let run = self.u8_run.take();
            self.close(run, 0, false);
            self.utf8_lead(byte, offset);
            return;
        }
        self.u8_lower = 0x80;
        self.u8_upper = 0xbf;
        self.u8_code_point = (self.u8_code_point << 6) | (byte & 0x3f) as u32;
        self.u8_needed -= 1;
        if self.u8_needed > 0 {
            return;
        }
        let sequence_start = self.u8_sequence_start;
        let bytes = offset - sequence_start + 1;
        let cut = self.u8_leading_continuations > 0
            && sequence_start == self.window_start + self.u8_leading_continuations;
        let code_point = self.u8_code_point;
        if printable_code_point(code_point) {
            let mut run = match self.u8_run.take() {
                Some(run) => run,
                None => self.begin(sequence_start, cut),
            };
            self.append(&mut run, code_point, bytes);
            self.u8_run = Some(run);
        } else {
            let run = self.u8_run.take();
            self.close(run, 0, false);
        }
    }

    fn utf8_lead(&mut self, byte: u8, offset: usize) {
        if self.u8_at_window_start
            && byte >= 0x80
            && byte <= 0xbf
            && self.u8_leading_continuations < 3
        {
            self.u8_leading_continuations += 1;
            return;
        }
        self.u8_at_window_start = false;
        let cut = self.u8_leading_continuations > 0
            && offset == self.window_start + self.u8_leading_continuations;
        if (byte as u32) < 0x80 {
            if printable_code_point(byte as u32) {
                let mut run = match self.u8_run.take() {
                    Some(run) => run,
                    None => self.begin(offset, cut),
                };
                self.append(&mut run, byte as u32, 1);
                self.u8_run = Some(run);
            } else {
                let run = self.u8_run.take();
                self.close(run, 0, false);
            }
            return;
        }
        self.u8_lower = 0x80;
        self.u8_upper = 0xbf;
        if (0xc2..=0xdf).contains(&byte) {
            self.u8_needed = 1;
            self.u8_code_point = (byte & 0x1f) as u32;
        } else if (0xe0..=0xef).contains(&byte) {
            self.u8_needed = 2;
            self.u8_code_point = (byte & 0x0f) as u32;
            if byte == 0xe0 {
                self.u8_lower = 0xa0;
            }
            if byte == 0xed {
                self.u8_upper = 0x9f;
            }
        } else if (0xf0..=0xf4).contains(&byte) {
            self.u8_needed = 3;
            self.u8_code_point = (byte & 0x07) as u32;
            if byte == 0xf0 {
                self.u8_lower = 0x90;
            }
            if byte == 0xf4 {
                self.u8_upper = 0x8f;
            }
        } else {
            let run = self.u8_run.take();
            self.close(run, 0, false);
            return;
        }
        self.u8_sequence_start = offset;
    }

    fn utf8_end(&mut self) {
        let split = self.u8_needed > 0
            && self.u8_run.is_some()
            && self.u8_sequence_start
                == self.u8_run.as_ref().unwrap().start + self.u8_run.as_ref().unwrap().bytes;
        self.u8_needed = 0;
        let run = self.u8_run.take();
        self.close(run, 0, split);
    }

    fn push_utf16(&mut self, little: bool, le: bool, byte: u8, offset: usize) {
        let starts = if offset % 2 == 0 { 0 } else { 1 };
        let completes = 1 - starts;
        let first = if le {
            self.le_pending[completes]
        } else {
            self.be_pending[completes]
        };
        if le {
            self.le_pending[starts] = Some(byte);
        } else {
            self.be_pending[starts] = Some(byte);
        }
        let Some(first) = first else { return };
        if le {
            self.le_pending[completes] = None;
        } else {
            self.be_pending[completes] = None;
        }
        let unit: u32 = if little {
            (first as u32) | ((byte as u32) << 8)
        } else {
            ((first as u32) << 8) | (byte as u32)
        };
        let start = offset - 1;
        let encoding = if little { 1 } else { 2 };
        if unit < 0x100 && printable_code_point(unit) {
            let cut = start == self.window_start + 1 && (self.window_start % 2) != completes;
            let has_run = if le {
                self.le_runs[completes].is_some()
            } else {
                self.be_runs[completes].is_some()
            };
            if !has_run {
                let run = self.begin(start, cut);
                if le {
                    self.le_runs[completes] = Some(run);
                } else {
                    self.be_runs[completes] = Some(run);
                }
            }
            let mut run = if le {
                self.le_runs[completes].take().unwrap()
            } else {
                self.be_runs[completes].take().unwrap()
            };
            self.append(&mut run, unit, 2);
            if le {
                self.le_runs[completes] = Some(run);
            } else {
                self.be_runs[completes] = Some(run);
            }
        } else {
            let run = if le {
                self.le_runs[completes].take()
            } else {
                self.be_runs[completes].take()
            };
            self.close(run, encoding, false);
        }
    }

    fn utf16_end(&mut self, le: bool) {
        let encoding = if le { 1 } else { 2 };
        for parity in [0usize, 1usize] {
            let pending = if le {
                self.le_pending[parity]
            } else {
                self.be_pending[parity]
            };
            let run = if le {
                self.le_runs[parity].take()
            } else {
                self.be_runs[parity].take()
            };
            let split = pending.is_some()
                && run.is_some()
                && run.as_ref().unwrap().start + run.as_ref().unwrap().bytes
                    == self.window_end.saturating_sub(1);
            if le {
                self.le_pending[parity] = None;
            }
            self.close(run, encoding, split);
            if self.overflow.is_some() {
                break;
            }
        }
    }

    fn finish(mut self) -> Result<(Vec<FileString>, [usize; 3]), usize> {
        if self.overflow.is_some() {
            return Err(self.overflow.unwrap());
        }
        if self.utf8_selected {
            self.utf8_end();
        }
        if self.overflow.is_some() {
            return Err(self.overflow.unwrap());
        }
        if self.le_selected {
            self.utf16_end(true);
        }
        if self.overflow.is_some() {
            return Err(self.overflow.unwrap());
        }
        if self.be_selected {
            self.utf16_end(false);
        }
        if self.overflow.is_some() {
            return Err(self.overflow.unwrap());
        }
        self.strings.sort_by(|left, right| {
            left.offset
                .cmp(&right.offset)
                .then(
                    ENCODING_NAMES
                        .iter()
                        .position(|name| *name == left.encoding)
                        .unwrap_or(0)
                        .cmp(&ENCODING_NAMES.iter().position(|name| *name == right.encoding).unwrap_or(0)),
                )
        });
        Ok((self.strings, self.counts))
    }
}

pub fn run(args: &Json) -> Out {
    let path = require_text(args, "path")?;
    if !path.starts_with('/') {
        return Err("path must be an absolute path".into());
    }
    let min_length = opt_i64(args, "min_length", 4, 1, 4096)? as usize;
    let encodings = opt_text_array(args, "encodings", &["utf-8", "utf-16le"])?;
    if encodings.is_empty() {
        return Err("encodings must hold at least one entry".into());
    }
    let mut selected = [false; 3];
    for encoding in &encodings {
        let index = match encoding.as_str() {
            "utf-8" => 0,
            "utf-16le" => 1,
            "utf-16be" => 2,
            other => {
                return Err(format!(
                    "encodings must hold only utf-8, utf-16le or utf-16be, found {other}"
                ))
            }
        };
        if selected[index] {
            return Err("encodings must not repeat".into());
        }
        selected[index] = true;
    }
    let offset = opt_i64(args, "offset", 0, 0, i64::MAX)? as usize;
    let length = match args.get("length") {
        Ok(Null) | Err(_) => None,
        Ok(_) => Some(opt_i64(args, "length", 0, 0, i64::MAX)? as usize),
    };

    let bytes = crate::plist::read_bytes(&path, MAX_FILE_BYTES)?;
    let size = bytes.len();
    if offset > size {
        return Err("Selected byte window starts beyond the end of the file.".into());
    }
    let length = match length {
        Some(length) => {
            if length > size - offset {
                return Err("Selected byte window extends beyond the end of the file.".into());
            }
            length
        }
        None => size - offset,
    };
    let window_end = offset + length;

    let mut scanner = Scanner::new(min_length, &selected, offset, window_end, size);
    for (index, byte) in bytes[offset..window_end].iter().enumerate() {
        scanner.push_byte(*byte, offset + index);
    }
    let (found, counts) = match scanner.finish() {
        Ok(result) => result,
        Err(complete_before) => {
            let fitting = complete_before - offset;
            return Err(format!(
                "The selected window holds more than {MAX_FILE_STRINGS} strings. A window of {fitting} bytes from offset {offset} fits; page the file with later offsets, or raise min_length."
            ));
        }
    };

    let digest = crate::plist::sha256(&bytes);
    let strings_json: Vec<Json> = found
        .iter()
        .map(|item| {
            let mut fields = vec![
                ("offset", n_u64(item.offset as u64)),
                ("byte_length", n_u64(item.byte_length as u64)),
                ("encoding", s(item.encoding)),
                ("length", n_u64(item.length as u64)),
                ("value", s(&item.value)),
            ];
            if item.value_truncated {
                fields.push(("value_truncated", flag(true)));
            }
            if let Some(edge) = item.window_edge {
                fields.push(("window_edge", s(edge)));
            }
            obj(fields)
        })
        .collect();
    let counts_json: Vec<Json> = encodings
        .iter()
        .map(|encoding| {
            let index = match encoding.as_str() {
                "utf-8" => 0,
                "utf-16le" => 1,
                _ => 2,
            };
            obj(vec![
                ("encoding", s(encoding)),
                ("count", n_u64(counts[index] as u64)),
            ])
        })
        .collect();
    let mut limitations = vec![
        LIMITATION_RUNS.to_string(),
        LIMITATION_UTF16.to_string(),
        LIMITATION_VALUE.to_string(),
        LIMITATION_HASH.to_string(),
    ];
    if size == 0 {
        limitations.push(ZERO_SIZE_LIMITATION.to_string());
    }

    Ok(obj(vec![
        (
            "artifact",
            obj(vec![
                ("path", s(&path)),
                ("bytes", n_u64(size as u64)),
                ("sha256", s(&digest)),
            ]),
        ),
        (
            "window",
            obj(vec![
                ("offset", n_u64(offset as u64)),
                ("length", n_u64(length as u64)),
            ]),
        ),
        ("min_length", n_u64(min_length as u64)),
        ("encodings", strings(&encodings)),
        ("encoding_counts", Arr(counts_json)),
        ("strings", Arr(strings_json)),
        ("limitations", strings(&limitations)),
    ]))
}