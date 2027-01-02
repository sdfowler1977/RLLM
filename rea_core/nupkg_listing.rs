//! Package .nuspec member names.
//! Names come from the central directory of a local ZIP.
//! Member bodies are not opened. The package is not restored or executed.

#![cfg_attr(not(test), allow(dead_code))]

const CENTRAL: &[u8] = b"PK\x01\x02";
const END: &[u8] = b"PK\x05\x06";
const END_LEN: usize = 22;
const CENTRAL_LEN: usize = 46;
const MAX_COMMENT: usize = 65535;
const NUSPEC: &[u8] = b".nuspec";

/// List `.nuspec` member names from a local package ZIP.
/// Names are taken from the central directory. Member bodies are not opened.
/// The package is not restored or executed.
pub fn nupkg_listing(bytes: &[u8]) -> String {
    match read_names(bytes) {
        Read::Absent => "The bytes are not a ZIP archive. The package was not read.".into(),
        Read::Unread(reason) => format!("{reason} The package was not read."),
        Read::Names(names) => {
            let mut out = format!("Nuspec members: {}.\n", names.len());
            for name in names {
                out.push_str(&format!("member {name}.\n"));
            }
            out.push_str("The package was not restored. The package was not executed.\n");
            out
        }
    }
}

enum Read {
    Absent,
    Unread(&'static str),
    Names(Vec<String>),
}

enum End {
    Absent,
    Unread(&'static str),
    Record {
        entries: usize,
        size: usize,
        offset: usize,
    },
}

fn read_names(bytes: &[u8]) -> Read {
    let record = match end_record(bytes) {
        End::Absent => return Read::Absent,
        End::Unread(reason) => return Read::Unread(reason),
        End::Record {
            entries,
            size,
            offset,
        } => (entries, size, offset),
    };
    let Some(dir) = directory(bytes, record.1, record.2) else {
        return Read::Unread("The package archive directory is outside the bytes.");
    };
    let mut at = 0usize;
    let mut names = Vec::new();
    for _ in 0..record.0 {
        if at.checked_add(CENTRAL_LEN).is_none_or(|end| end > dir.len()) {
            return Read::Unread("The package archive directory does not match its size.");
        }
        if &dir[at..at + 4] != CENTRAL {
            return Read::Unread("The package archive directory does not match its size.");
        }
        let name_len = u16_le(&dir[at + 28..]) as usize;
        let extra_len = u16_le(&dir[at + 30..]) as usize;
        let comment_len = u16_le(&dir[at + 32..]) as usize;
        let Some(next) = at
            .checked_add(CENTRAL_LEN)
            .and_then(|pos| pos.checked_add(name_len))
            .and_then(|pos| pos.checked_add(extra_len))
            .and_then(|pos| pos.checked_add(comment_len))
        else {
            return Read::Unread("The package archive directory does not match its size.");
        };
        if next > dir.len() {
            return Read::Unread("The package archive directory does not match its size.");
        }
        let raw = &dir[at + CENTRAL_LEN..at + CENTRAL_LEN + name_len];
        if is_nuspec(raw) {
            names.push(member_name(raw));
        }
        at = next;
    }
    if at != dir.len() {
        return Read::Unread("The package archive directory does not match its size.");
    }
    Read::Names(names)
}

fn is_nuspec(raw: &[u8]) -> bool {
    if raw.len() < NUSPEC.len() || raw.ends_with(b"/") {
        return false;
    }
    raw[raw.len() - NUSPEC.len()..].eq_ignore_ascii_case(NUSPEC)
}

fn end_record(bytes: &[u8]) -> End {
    if bytes.len() < END_LEN {
        return End::Absent;
    }
    let start = bytes.len().saturating_sub(END_LEN + MAX_COMMENT);
    let mut index = bytes.len() - END_LEN;
    loop {
        if bytes.get(index..index + 4) == Some(END) {
            let comment = u16_le(&bytes[index + 20..]) as usize;
            if index.checked_add(END_LEN + comment) == Some(bytes.len()) {
                return classify(&bytes[index..index + END_LEN]);
            }
        }
        if index == start {
            break;
        }
        index -= 1;
    }
    End::Absent
}

fn classify(eocd: &[u8]) -> End {
    let disk = u16_le(&eocd[4..]);
    let cd_disk = u16_le(&eocd[6..]);
    let here = u16_le(&eocd[8..]);
    let entries = u16_le(&eocd[10..]);
    let size = u32_le(&eocd[12..]);
    let offset = u32_le(&eocd[16..]);
    if disk != 0 || cd_disk != 0 {
        return End::Unread("The package archive spans disks.");
    }
    if entries == 0xffff || size == 0xffff_ffff || offset == 0xffff_ffff {
        return End::Unread("The package archive directory is wide.");
    }
    if here != entries {
        return End::Unread("The package archive directory counts do not match.");
    }
    End::Record {
        entries: entries as usize,
        size: size as usize,
        offset: offset as usize,
    }
}

fn directory(bytes: &[u8], size: usize, offset: usize) -> Option<&[u8]> {
    let end = offset.checked_add(size)?;
    bytes.get(offset..end)
}

fn member_name(raw: &[u8]) -> String {
    let mut out = String::new();
    for ch in String::from_utf8_lossy(raw).chars() {
        if ch == '\n' || ch == '\r' || ch == '\t' {
            out.push(' ');
        } else if ch.is_control() {
            out.push('\u{FFFD}');
        } else {
            out.push(ch);
        }
    }
    out
}

fn u16_le(bytes: &[u8]) -> u16 {
    u16::from_le_bytes([bytes[0], bytes[1]])
}

fn u32_le(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}
