//! Saved packet-capture records. Classic little- and big-endian captures, plus
//! section and enhanced-packet blocks of the next capture format. Payload notes
//! are what the bytes themselves show. IPv4 and IPv6 fragments are reassembled
//! into one datagram before the transport header is read, so a split datagram
//! is reported as the datagram it carried rather than as unrelated pieces.
#![cfg_attr(not(test), allow(dead_code))]

use std::collections::BTreeMap;

#[derive(Clone)]
pub struct Record {
    pub index: u64,
    pub timestamp_seconds: u64,
    pub timestamp_fraction: u64,
    pub original_len: u64,
    pub link: u32,
    pub summary: String,
    piece: Option<Datagram>,
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
    little: bool,
}

impl<'a> Cursor<'a> {
    fn rest(&self) -> &'a [u8] {
        self.bytes.get(self.at..).unwrap_or(&[])
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let slice = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(slice)
    }
    #[allow(dead_code)]
    fn u16(&mut self) -> Option<u16> {
        let bytes: [u8; 2] = self.take(2)?.try_into().ok()?;
        Some(if self.little { u16::from_le_bytes(bytes) } else { u16::from_be_bytes(bytes) })
    }
    fn u32(&mut self) -> Option<u32> {
        let bytes: [u8; 4] = self.take(4)?.try_into().ok()?;
        Some(if self.little { u32::from_le_bytes(bytes) } else { u32::from_be_bytes(bytes) })
    }
}

const TEXT_CAP: usize = 64;

fn shown(text: &str) -> String {
    let mut out = String::new();
    let mut more = false;
    for (index, ch) in text.chars().enumerate() {
        if index == TEXT_CAP {
            more = true;
            break;
        }
        out.push(ch);
    }
    if more {
        out.push_str("...");
    }
    out
}

fn payload_note(data: &[u8]) -> String {
    let mut notes = Vec::new();
    if data.len() >= 4 && matches!(&data[..4], b"GET " | b"POST" | b"HEAD" | b"PUT ") {
        let line_end = data.iter().position(|b| *b == b'\r' || *b == b'\n').unwrap_or(data.len().min(80));
        notes.push(format!("http {}", shown(&String::from_utf8_lossy(&data[..line_end]))));
    }
    if data.first() == Some(&22) && data.len() > 5 && data[5] == 1 {
        if let Some(name) = server_name(data) {
            notes.push(format!("handshake server name {}", shown(&name)));
        } else {
            notes.push("handshake client hello".into());
        }
    }
    if notes.is_empty() {
        "payload unclassified".into()
    } else {
        notes.join("; ")
    }
}

fn server_name(data: &[u8]) -> Option<String> {
    // Handshake bytes follow the 5-byte record header. The server-name extension
    // is type 0 and carries one host name. Other extensions are skipped by length.
    let hello = data.get(5..)?;
    if hello.first() != Some(&1) || hello.len() < 38 {
        return None;
    }
    let mut at = 4 + 2 + 32; // type+length, version, random
    let session = *hello.get(at)? as usize;
    at = at.checked_add(1 + session)?;
    let cipher_bytes = u16::from_be_bytes(hello.get(at..at + 2)?.try_into().ok()?) as usize;
    at = at.checked_add(2 + cipher_bytes)?;
    let comp = *hello.get(at)? as usize;
    at = at.checked_add(1 + comp)?;
    let ext_bytes = u16::from_be_bytes(hello.get(at..at + 2)?.try_into().ok()?) as usize;
    at += 2;
    let ext_end = at.checked_add(ext_bytes)?.min(hello.len());
    while at + 4 <= ext_end {
        let kind = u16::from_be_bytes(hello.get(at..at + 2)?.try_into().ok()?);
        let len = u16::from_be_bytes(hello.get(at + 2..at + 4)?.try_into().ok()?) as usize;
        at += 4;
        let body = hello.get(at..at.checked_add(len)?)?;
        if kind == 0 && body.len() >= 5 {
            let name_len = u16::from_be_bytes(body[3..5].try_into().ok()?) as usize;
            let name = body.get(5..5 + name_len)?;
            if name.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
                return Some(String::from_utf8_lossy(name).into_owned());
            }
        }
        at += len;
    }
    None
}

/// Where one datagram piece sits inside the whole datagram, and the protocol
/// that carries the upper-layer header once every piece is present.
#[derive(Clone, Copy)]
struct Fragment {
    id: u32,
    offset: usize,
    more: bool,
    next: u8,
    valid: bool,
    max_len: usize,
}

/// One network-layer datagram as captured. `payload` holds the whole transport
/// segment when the datagram is intact, and one piece when it is fragmented.
#[derive(Clone)]
struct Datagram {
    number: u64,
    v6: bool,
    src: String,
    dst: String,
    next: u8,
    fragment: Option<Fragment>,
    payload: Vec<u8>,
}

/// What one frame contributes to the report. `Piece` is held until the rest of
/// its datagram arrives; `Plain` is already the complete description.
enum FrameView {
    Plain(String),
    Piece(Datagram),
}

fn frame_view(link: u32, frame: &[u8]) -> FrameView {
    let Some((kind, packet)) = link_l3(link, frame) else {
        return FrameView::Plain(format!("link {link}; {}", payload_note(frame)));
    };
    match kind {
        0x0800 if packet.len() >= 20 => ipv4(packet),
        0x86DD if packet.len() >= 40 => ipv6(packet),
        0x0806 => FrameView::Plain("arp".into()),
        _ => FrameView::Plain(format!("ethertype {kind:#06x}; {}", payload_note(packet))),
    }
}

fn link_l3(link: u32, frame: &[u8]) -> Option<(u16, &[u8])> {
    match link {
        1 if frame.len() >= 14 => {
            let kind = u16::from_be_bytes([frame[12], frame[13]]);
            let (kind, rest) = if kind == 0x8100 && frame.len() >= 18 {
                (u16::from_be_bytes([frame[16], frame[17]]), &frame[18..])
            } else {
                (kind, &frame[14..])
            };
            Some((kind, rest))
        }
        101 => Some((if frame.first().is_some_and(|b| b >> 4 == 4) { 0x0800 } else { 0x86DD }, frame)),
        _ => None,
    }
}

fn ipv4(packet: &[u8]) -> FrameView {
    let ihl = (packet[0] & 0x0f) as usize * 4;
    if ihl < 20 || packet.len() < ihl {
        return FrameView::Plain("ipv4 header short".into());
    }
    let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let src = format!("{}.{}.{}.{}", packet[12], packet[13], packet[14], packet[15]);
    let dst = format!("{}.{}.{}.{}", packet[16], packet[17], packet[18], packet[19]);
    let next = packet[9];
    let payload = &packet[ihl..total.max(ihl).min(packet.len())];
    let flags = u16::from_be_bytes([packet[6], packet[7]]);
    let offset = (flags & 0x1fff) as usize * 8;
    let more = flags & 0x2000 != 0;
    if offset != 0 || more {
        return FrameView::Piece(Datagram {
            number: 0,
            v6: false,
            src,
            dst,
            next,
            fragment: Some(Fragment {
                id: u16::from_be_bytes([packet[4], packet[5]]) as u32,
                offset,
                more,
                next,
                valid: total >= ihl && total <= packet.len(),
                max_len: 65535usize.saturating_sub(ihl),
            }),
            payload: payload.to_vec(),
        });
    }
    FrameView::Plain(transport(next, payload, &src, &dst))
}

fn ipv6(packet: &[u8]) -> FrameView {
    let src = ipv6_text(&packet[8..24]);
    let dst = ipv6_text(&packet[24..40]);
    let declared = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let valid = declared != 0 && declared <= packet.len().saturating_sub(40);
    ipv6_chain(packet[6], &packet[40..], &src, &dst, valid)
}

/// Walk the IPv6 extension chain, then decode the upper-layer header. A
/// fragment header stops the walk and hands the remaining bytes to reassembly.
fn ipv6_chain(next: u8, initial: &[u8], src: &str, dst: &str, valid: bool) -> FrameView {
    let mut next = next;
    let mut rest = initial;
    let mut max_len = 65535usize;
    for _ in 0..8 {
        match next {
            0 | 43 | 60 => {
                if rest.len() < 2 {
                    return FrameView::Plain("IPv6 extension is short.".into());
                }
                let len = (rest[1] as usize + 1) * 8;
                if rest.len() < len {
                    return FrameView::Plain("IPv6 extension is truncated.".into());
                }
                next = rest[0];
                rest = &rest[len..];
                max_len = max_len.saturating_sub(len);
            }
            44 => {
                if rest.len() < 8 {
                    return FrameView::Plain("IPv6 fragment header is short.".into());
                }
                next = rest[0];
                let word = u16::from_be_bytes([rest[2], rest[3]]);
                let offset = (word >> 3) as usize * 8;
                let more = word & 0x0001 != 0;
                let id = u32::from_be_bytes(rest[4..8].try_into().unwrap());
                rest = &rest[8..];
                if offset != 0 || more {
                    return FrameView::Piece(Datagram {
                        number: 0,
                        v6: true,
                        src: src.to_string(),
                        dst: dst.to_string(),
                        next,
                        fragment: Some(Fragment { id, offset, more, next, valid, max_len }),
                        payload: rest.to_vec(),
                    });
                }
            }
            51 => {
                if rest.len() < 2 {
                    return FrameView::Plain("IPv6 authentication header is short.".into());
                }
                let len = (rest[1] as usize + 2) * 4;
                if rest.len() < len {
                    return FrameView::Plain("IPv6 authentication header is truncated.".into());
                }
                next = rest[0];
                rest = &rest[len..];
                max_len = max_len.saturating_sub(len);
            }
            50 => return FrameView::Plain("IPv6 encapsulated security payload was not decrypted.".into()),
            _ => break,
        }
    }
    FrameView::Plain(transport(next, rest, src, dst))
}

// RFC 8200 requires the initial fragment to carry the extension chain and the
// upper-layer header. Check that fragment's own bytes, never bytes supplied by
// a later fragment.
fn ipv6_initial_headers(next: u8, initial: &[u8]) -> Result<(), String> {
    let mut next = next;
    let mut rest = initial;
    for depth in 0..=8 {
        let len = match next {
            0 | 43 | 60 if depth < 8 && rest.len() >= 2 => (rest[1] as usize + 1) * 8,
            51 if depth < 8 && rest.len() >= 2 => (rest[1] as usize + 2) * 4,
            44 => return Err("the initial fragment is followed by another fragment header".into()),
            6 if rest.len() >= 20 => {
                let length = (rest[12] >> 4) as usize * 4;
                if length >= 20 && rest.len() >= length {
                    return Ok(());
                }
                break;
            }
            17 if rest.len() >= 8 => return Ok(()),
            132 if rest.len() >= 12 => return Ok(()),
            1 | 58 if rest.len() >= 4 => return Ok(()),
            59 => return Ok(()),
            _ => break,
        };
        if rest.len() < len {
            break;
        }
        next = rest[0];
        rest = &rest[len..];
    }
    Err("the initial fragment does not contain a complete known extension and upper-layer header chain".into())
}

fn ipv6_text(bytes: &[u8]) -> String {
    let mut parts = Vec::new();
    for chunk in bytes.chunks(2) {
        parts.push(format!("{:02x}{:02x}", chunk[0], chunk[1]));
    }
    parts.join(":")
}

fn transport(proto: u8, bytes: &[u8], src: &str, dst: &str) -> String {
    match proto {
        6 | 17 if bytes.len() >= 4 => {
            let sport = u16::from_be_bytes([bytes[0], bytes[1]]);
            let dport = u16::from_be_bytes([bytes[2], bytes[3]]);
            let name = if proto == 6 { "tcp" } else { "udp" };
            let payload = if proto == 6 && bytes.len() >= 13 {
                let offset = ((bytes[12] >> 4) as usize) * 4;
                bytes.get(offset..).unwrap_or(&[])
            } else if proto == 17 && bytes.len() >= 8 {
                &bytes[8..]
            } else {
                &[]
            };
            let extra = if sport == 53 || dport == 53 {
                dns_question(payload).unwrap_or_else(|| payload_note(payload))
            } else {
                payload_note(payload)
            };
            format!("{name} {src}:{sport} -> {dst}:{dport}; {extra}")
        }
        1 => format!("ipv4 icmp {src} -> {dst}"),
        58 => format!("ipv6 icmp {src} -> {dst}"),
        other => format!("protocol {other} {src} -> {dst}; {}", payload_note(bytes)),
    }
}

fn dns_question(payload: &[u8]) -> Option<String> {
    if payload.len() < 12 {
        return None;
    }
    let mut at = 12;
    let mut name = String::new();
    while at < payload.len() {
        let len = payload[at] as usize;
        at += 1;
        if len == 0 {
            break;
        }
        if len > 63 || at + len > payload.len() {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        let label = &payload[at..at + len];
        if !label.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_') {
            return None;
        }
        name.push_str(&String::from_utf8_lossy(label));
        at += len;
    }
    if name.is_empty() { None } else { Some(format!("dns question {}", shown(&name))) }
}

/// A fragmented datagram is reassembled within a fixed lifetime measured from
/// its first piece. RFC 791 reassembly timeout practice supplies this bound and
/// gives RFC 8200 the finite lifetime its fragmentation requires.
const FRAGMENT_LIFETIME_SECONDS: u64 = 15;

/// One piece of a datagram, retained until the datagram is whole or expires.
struct Member {
    number: u64,
    offset: usize,
    more: bool,
    stop: usize,
    next: u8,
    valid: bool,
    max_len: usize,
    payload: Vec<u8>,
}

/// One datagram's pieces, grouped by source, destination, protocol and
/// identification. `ranges` are the merged byte spans already held.
struct Generation {
    v6: bool,
    src: String,
    dst: String,
    members: Vec<Member>,
    since: Option<u64>,
    ranges: Vec<(usize, usize)>,
    end: Option<usize>,
    expired: bool,
}

/// What one resolved generation says about each of its packets.
struct Resolution {
    notes: Vec<(u64, String)>,
}

/// Result of admitting one piece: which generation holds it, whether that
/// generation is now complete and can be resolved, and whether the generation
/// the identification pointed at outlived its lifetime and was retired.
struct Admission {
    group: usize,
    retired: bool,
    expired: Option<usize>,
}

#[derive(Default)]
struct Reassembler {
    active: BTreeMap<(bool, String, String, u8, u32), usize>,
    groups: Vec<Generation>,
}

impl Reassembler {
    fn group(&self, index: usize) -> Option<&Generation> {
        self.groups.get(index)
    }

    /// Generations still collecting pieces. A retired generation is complete
    /// and already resolved, so it is not here.
    fn open(&self) -> Vec<usize> {
        let mut seen = Vec::new();
        for &index in self.active.values() {
            if !seen.contains(&index) {
                seen.push(index);
            }
        }
        seen
    }

    /// Retire every generation still collecting pieces whose lifetime has
    /// passed, so a later piece that reuses the identification starts a new
    /// datagram instead of joining one that can no longer be completed.
    fn expire(&mut self, seconds: Option<u64>) -> Vec<usize> {
        let Some(now) = seconds else { return Vec::new() };
        let stale: Vec<usize> = self.active.values().copied()
            .filter(|&index| {
                let group = &self.groups[index];
                !group.expired && group.since.is_some_and(|since| now.saturating_sub(since) >= FRAGMENT_LIFETIME_SECONDS)
            })
            .collect();
        if stale.is_empty() {
            return Vec::new();
        }
        for index in &stale {
            self.groups[*index].expired = true;
        }
        self.active.retain(|_, group| !stale.contains(group));
        stale
    }

    fn admit(&mut self, seconds: Option<u64>, datagram: &Datagram) -> Admission {
        let fragment = datagram.fragment.expect("a piece carries its fragment header");
        let key = (
            datagram.v6,
            datagram.src.clone(),
            datagram.dst.clone(),
            if datagram.v6 { 0 } else { fragment.next },
            fragment.id,
        );
        // Expiry is decided before this piece joins, so a piece that arrives
        // after the lifetime starts a new datagram instead of completing one
        // that is already too old to be reported as reassembled.
        let mut expired = None;
        if let Some(&index) = self.active.get(&key) {
            let stale = self.groups[index].since.is_some_and(|since| {
                seconds.is_some_and(|now| now.saturating_sub(since) >= FRAGMENT_LIFETIME_SECONDS)
            });
            if stale {
                self.groups[index].expired = true;
                self.active.remove(&key);
                expired = Some(index);
            }
        }
        let index = *self.active.entry(key.clone()).or_insert_with(|| {
            self.groups.push(Generation {
                v6: datagram.v6,
                src: datagram.src.clone(),
                dst: datagram.dst.clone(),
                members: Vec::new(),
                since: seconds,
                ranges: Vec::new(),
                end: None,
                expired: false,
            });
            self.groups.len() - 1
        });
        let stop = fragment.offset.saturating_add(datagram.payload.len());
        {
            let group = &mut self.groups[index];
            if group.since.is_none() {
                group.since = seconds;
            }
            group.members.push(Member {
                number: datagram.number,
                offset: fragment.offset,
                more: fragment.more,
                stop,
                next: fragment.next,
                valid: fragment.valid,
                max_len: fragment.max_len,
                payload: datagram.payload.clone(),
            });
            if !fragment.more {
                group.end = Some(stop);
            }
            group.ranges.push((fragment.offset, stop));
        }
        // Merge the held spans so completion is measured against contiguous
        // coverage rather than against how many pieces happened to arrive.
        self.groups[index].ranges.sort_unstable();
        let mut merged = 0;
        for at in 0..self.groups[index].ranges.len() {
            let range = self.groups[index].ranges[at];
            if merged > 0 && range.0 <= self.groups[index].ranges[merged - 1].1 {
                self.groups[index].ranges[merged - 1].1 = self.groups[index].ranges[merged - 1].1.max(range.1);
            } else {
                self.groups[index].ranges[merged] = range;
                merged += 1;
            }
        }
        self.groups[index].ranges.truncate(merged);
        // Retire at coverage completion, before any later reuse of the same
        // identification can join this datagram.
        let retired = self.groups[index].ranges.len() == 1
            && self.groups[index].ranges[0].0 == 0
            && self.groups[index].end == Some(self.groups[index].ranges[0].1);
        if retired {
            self.active.remove(&key);
        }
        Admission { group: index, retired, expired }
    }
}

/// Decide what one generation says and describe the datagram it reassembled.
fn resolve(group: &Generation) -> Resolution {
    let first = group.members.first().expect("a generation is never empty");
    let mut end: Option<usize> = None;
    let mut extent = 0usize;
    let mut max_len = 65535usize;
    let mut invalid = false;
    let mut conflict = false;
    for member in &group.members {
        extent = extent.max(member.stop);
        max_len = max_len.min(member.max_len);
        invalid |= !member.valid
            || member.next != first.next
            || member.payload.is_empty()
            || (member.more && member.payload.len() % 8 != 0);
        if !member.more {
            if end.is_some_and(|previous| previous != member.stop) {
                invalid = true;
            }
            end = Some(member.stop);
        }
    }
    // The joined datagram plus the presence map use the memory the transport
    // decode would use anyway. IP's own length also bounds the offsets.
    let overlong = extent > max_len;
    let mut joined = Vec::new();
    let mut present = Vec::new();
    if !overlong {
        joined.resize(extent, 0);
        present.resize(extent, false);
        for member in &group.members {
            for (at, &byte) in member.payload.iter().enumerate() {
                let position = member.offset + at;
                if present[position] && joined[position] != byte {
                    conflict = true;
                }
                joined[position] = byte;
                present[position] = true;
            }
        }
    }
    let header_error = if group.v6 {
        group.members.iter().find(|member| member.offset == 0)
            .and_then(|member| ipv6_initial_headers(first.next, &member.payload).err())
    } else {
        None
    };
    let complete = !overlong
        && !conflict
        && !invalid
        && !group.expired
        && header_error.is_none()
        && end == Some(extent)
        && present.iter().all(|seen| *seen);
    let target = group.members.last().expect("a generation has members").number;
    let mut notes = Vec::with_capacity(group.members.len());
    if complete {
        let decoded = transport(first.next, &joined, &group.src, &group.dst);
        let joined_note = format!("IP fragments reassembled into the datagram reported at packet {target}");
        for member in &group.members {
            let note = if member.number == target {
                format!("{decoded}; reassembled from {} fragments", group.members.len())
            } else {
                joined_note.clone()
            };
            notes.push((member.number, note));
        }
    } else {
        let reason: String = if group.expired {
            format!("the {}-second lifetime expired", FRAGMENT_LIFETIME_SECONDS)
        } else if overlong {
            "the joined datagram exceeds the IP length".to_string()
        } else if conflict {
            "overlapping bytes disagree".to_string()
        } else if let Some(error) = header_error {
            return Resolution { notes: group.members.iter().map(|member| {
                (member.number, format!("IP fragment {}+{} held; not reassembled: {error}", member.offset, member.payload.len()))
            }).collect() };
        } else {
            "fragments are missing or invalid".to_string()
        };
        for member in &group.members {
            notes.push((
                member.number,
                format!("IP fragment {}+{} held; not reassembled: {reason}", member.offset, member.payload.len()),
            ));
        }
    }
    Resolution { notes }
}

/// Reassembling pass over a retained capture. Every packet has already been
/// read, so each generation can be resolved against the whole capture.
fn reassemble(records: &mut [Record]) {
    let mut reassembler = Reassembler::default();
    let mut notes: BTreeMap<u64, String> = BTreeMap::new();
    for record in records.iter() {
        let Some(mut piece) = record.piece.clone() else { continue };
        piece.number = record.index;
        let admission = reassembler.admit(Some(record.timestamp_seconds), &piece);
        for index in admission.expired.into_iter().chain(admission.retired.then_some(admission.group)) {
            if let Some(group) = reassembler.group(index) {
                for (number, note) in resolve(group).notes {
                    notes.entry(number).or_insert(note);
                }
            }
        }
    }
    let last = records.last().map(|record| record.timestamp_seconds);
    let mut open = reassembler.expire(last);
    open.extend(reassembler.open());
    for index in open {
        if let Some(group) = reassembler.group(index) {
            for (number, note) in resolve(group).notes {
                notes.entry(number).or_insert(note);
            }
        }
    }
    for record in records.iter_mut() {
        if let Some(note) = notes.get(&record.index) {
            record.summary = note.clone();
        }
    }
}

/// One record's description, and the piece it carries when its datagram is
/// split. A split record is described once the reassembling pass has run.
fn record_view(link: u32, frame: &[u8], suffix: &str) -> (String, Option<Datagram>) {
    match frame_view(link, frame) {
        FrameView::Plain(note) => (format!("{note}{suffix}"), None),
        FrameView::Piece(datagram) => (
            format!("IP fragment {}+{} held", datagram.fragment.expect("a piece carries its header").offset, datagram.payload.len()),
            Some(datagram),
        ),
    }
}

fn classic(bytes: &[u8], little: bool, nano: bool, cancelled: &mut dyn FnMut() -> bool) -> Result<Vec<Record>, String> {
    let mut cursor = Cursor { bytes, at: 24, little };
    let link = {
        let mut head = Cursor { bytes, at: 20, little };
        head.u32().ok_or("capture header is short")?
    };
    let mut records = Vec::new();
    while cursor.rest().len() >= 16 {
        if records.len() % 32 == 0 && cancelled() {
            return Err("cancelled".into());
        }
        let seconds = cursor.u32().ok_or("packet header is short")? as u64;
        let fraction = cursor.u32().ok_or("packet header is short")? as u64;
        let included = cursor.u32().ok_or("packet header is short")? as usize;
        let original = cursor.u32().ok_or("packet header is short")? as u64;
        let frame = cursor.take(included).ok_or("packet payload is short")?;
        let (summary, piece) = record_view(link, frame, if nano { " (fraction is nanoseconds)" } else { "" });
        records.push(Record {
            index: records.len() as u64,
            timestamp_seconds: seconds,
            timestamp_fraction: fraction,
            original_len: original,
            link,
            summary,
            piece,
        });
    }
    if !cursor.rest().is_empty() {
        return Err("trailing capture bytes do not form a packet header".into());
    }
    Ok(records)
}

fn blocks(bytes: &[u8], cancelled: &mut dyn FnMut() -> bool) -> Result<Vec<Record>, String> {
    if bytes.len() < 12 || &bytes[..4] != b"\n\r\r\n" {
        return Err("capture does not start with a section header".into());
    }
    let little = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) == 0x1A2B3C4D;
    if !little && u32::from_be_bytes(bytes[8..12].try_into().unwrap()) != 0x1A2B3C4D {
        return Err("section byte order is not recognized".into());
    }
    let mut at = 0usize;
    let mut link = 1u32;
    let mut records = Vec::new();
    while at + 8 <= bytes.len() {
        if records.len() % 32 == 0 && cancelled() {
            return Err("cancelled".into());
        }
        let kind = if little { u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) } else { u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) };
        let total = if little { u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap()) } else { u32::from_be_bytes(bytes[at + 4..at + 8].try_into().unwrap()) } as usize;
        if total < 12 || at + total > bytes.len() {
            return Err("capture block length is outside the file".into());
        }
        let body = &bytes[at + 8..at + total - 4];
        if kind == 0x0000_0001 && body.len() >= 2 {
            link = if little { u16::from_le_bytes(body[0..2].try_into().unwrap()) } else { u16::from_be_bytes(body[0..2].try_into().unwrap()) } as u32;
        }
        if kind == 0x0000_0006 && body.len() >= 20 {
            let included = if little { u32::from_le_bytes(body[12..16].try_into().unwrap()) } else { u32::from_be_bytes(body[12..16].try_into().unwrap()) } as usize;
            let original = if little { u32::from_le_bytes(body[16..20].try_into().unwrap()) } else { u32::from_be_bytes(body[16..20].try_into().unwrap()) } as u64;
            let frame = body.get(20..20 + included).ok_or("enhanced packet is short")?;
            let seconds = if little { u32::from_le_bytes(body[4..8].try_into().unwrap()) } else { u32::from_be_bytes(body[4..8].try_into().unwrap()) } as u64;
            let (summary, piece) = record_view(link, frame, "");
            records.push(Record {
                index: records.len() as u64,
                timestamp_seconds: seconds,
                timestamp_fraction: 0,
                original_len: original,
                link,
                summary,
                piece,
            });
        }
        at += total;
    }
    if at != bytes.len() {
        return Err("trailing capture bytes do not form a block".into());
    }
    Ok(records)
}

pub fn read(bytes: &[u8], cancelled: &mut dyn FnMut() -> bool) -> Result<Vec<Record>, String> {
    if bytes.len() < 24 {
        return Err("capture is shorter than a file header".into());
    }
    let mut records = match &bytes[..4] {
        b"\xd4\xc3\xb2\xa1" => classic(bytes, true, false, cancelled)?,
        b"\xa1\xb2\xc3\xd4" => classic(bytes, false, false, cancelled)?,
        b"\x4d\x3c\xb2\xa1" => classic(bytes, true, true, cancelled)?,
        b"\xa1\xb2\x3c\x4d" => classic(bytes, false, true, cancelled)?,
        b"\n\r\r\n" => blocks(bytes, cancelled)?,
        _ => return Err("capture magic is not a classic or section-block file".into()),
    };
    reassemble(&mut records);
    Ok(records)
}

fn read_exact(input: &mut dyn std::io::Read, n: usize) -> Result<Option<Vec<u8>>, String> {
    let mut buf = vec![0u8; n];
    let mut filled = 0;
    while filled < n {
        match input.read(&mut buf[filled..]).map_err(|e| e.to_string())? {
            0 if filled == 0 => return Ok(None),
            0 => return Err("capture record is shorter than its header".into()),
            got => filled += got,
        }
    }
    Ok(Some(buf))
}

fn read_some(input: &mut dyn std::io::Read, n: usize) -> Result<Vec<u8>, String> {
    read_exact(input, n)?.ok_or_else(|| "capture record is shorter than its header".into())
}

fn discard(input: &mut dyn std::io::Read, mut n: usize) -> Result<(), String> {
    let mut buf = [0u8; 65536];
    while n > 0 {
        let chunk = n.min(buf.len());
        let got = input.read(&mut buf[..chunk]).map_err(|e| e.to_string())?;
        if got == 0 {
            return Err("capture record is shorter than its header".into());
        }
        n -= got;
    }
    Ok(())
}

/// A report line held while a fragment generation it belongs to is unresolved.
struct Held {
    prefix: String,
    tail: String,
    note: Option<String>,
}

fn write_held<W: std::io::Write>(held: &BTreeMap<u64, Held>, output: &mut W) -> Result<(), String> {
    for entry in held.values() {
        let note = entry.note.as_deref().unwrap_or("packet was not described");
        writeln!(output, "{} {note}{}", entry.prefix, entry.tail).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Streams a capture forward and reassembles split datagrams without retaining
/// the capture. Only the pieces of datagrams still incomplete and the lines
/// behind them are held, so the report keeps one line per packet in capture
/// order while a fragmented datagram is described as the datagram it carried.
struct Stream<W: std::io::Write> {
    output: W,
    pending: BTreeMap<u64, Held>,
    reassembler: Reassembler,
}

impl<W: std::io::Write> Stream<W> {
    fn new(output: W) -> Self {
        Self { output, pending: BTreeMap::new(), reassembler: Reassembler::default() }
    }

    /// Write one packet line, or hold it behind an open fragment generation.
    fn report(&mut self, number: u64, prefix: String, tail: &str, note: String) -> Result<(), String> {
        if self.pending.is_empty() {
            writeln!(self.output, "{prefix} {note}{tail}").map_err(|e| e.to_string())
        } else {
            self.pending.insert(number, Held { prefix, tail: tail.to_string(), note: Some(note) });
            Ok(())
        }
    }

    /// Record one piece of a datagram, then resolve every generation that is
    /// now complete or has outlived its lifetime.
    fn piece(&mut self, number: u64, seconds: u64, prefix: String, tail: &str, datagram: Datagram) -> Result<(), String> {
        let mut datagram = datagram;
        datagram.number = number;
        self.pending.insert(number, Held { prefix, tail: tail.to_string(), note: None });
        let admission = self.reassembler.admit(Some(seconds), &datagram);
        for index in admission.expired.into_iter().chain(admission.retired.then_some(admission.group)) {
            if let Some(group) = self.reassembler.group(index) {
                self.settle(resolve(group));
            }
        }
        for index in self.reassembler.expire(Some(seconds)) {
            if let Some(group) = self.reassembler.group(index) {
                self.settle(resolve(group));
            }
        }
        if self.pending.values().all(|held| held.note.is_some()) {
            let held = std::mem::take(&mut self.pending);
            write_held(&held, &mut self.output)?;
        }
        Ok(())
    }

    fn settle(&mut self, resolution: Resolution) {
        for (number, note) in resolution.notes {
            if let Some(held) = self.pending.get_mut(&number) {
                held.note = Some(note);
            }
        }
    }

    /// End of capture: resolve every generation still open against what was
    /// actually captured, then write the held lines in capture order.
    fn finish(&mut self, seconds: Option<u64>) -> Result<(), String> {
        let mut open = self.reassembler.expire(seconds);
        open.extend(self.reassembler.open());
        for index in open {
            if let Some(group) = self.reassembler.group(index) {
                self.settle(resolve(group));
            }
        }
        let held = std::mem::take(&mut self.pending);
        write_held(&held, &mut self.output)
    }
}

/// Write one line per packet without retaining the capture. A classic file and a
/// section-block file both stream forward; a truncated record is an error.
/// Notes use the first 4096 bytes of a packet. The rest is read and counted.
pub fn transcribe(input: &mut dyn std::io::Read, output: &mut dyn std::io::Write, cancelled: &mut dyn FnMut() -> bool) -> Result<u64, String> {
    const NOTE: usize = 4096;
    let magic = read_some(input, 4)?;
    let mut count = 0u64;
    let mut last_seconds: Option<u64> = None;
    let mut stream = Stream::new(output);
    match magic.as_slice() {
        b"\xd4\xc3\xb2\xa1" | b"\xa1\xb2\xc3\xd4" | b"\x4d\x3c\xb2\xa1" | b"\xa1\xb2\x3c\x4d" => {
            let little = matches!(magic.as_slice(), b"\xd4\xc3\xb2\xa1" | b"\x4d\x3c\xb2\xa1");
            let nano = matches!(magic.as_slice(), b"\x4d\x3c\xb2\xa1" | b"\xa1\xb2\x3c\x4d");
            let rest = read_some(input, 20)?;
            let mut head = Cursor { bytes: &rest, at: 16, little };
            let link = head.u32().ok_or("capture header is short")?;
            loop {
                if count % 32 == 0 && cancelled() {
                    return Err("cancelled".into());
                }
                let Some(header) = read_exact(input, 16)? else { break };
                let mut cursor = Cursor { bytes: &header, at: 0, little };
                let seconds = cursor.u32().ok_or("packet header is short")? as u64;
                let fraction = cursor.u32().ok_or("packet header is short")? as u64;
                let included = cursor.u32().ok_or("packet header is short")? as usize;
                let original = cursor.u32().ok_or("packet header is short")? as u64;
                let note_len = included.min(NOTE);
                let frame = read_some(input, note_len)?;
                if included > note_len {
                    discard(input, included - note_len)?;
                }
                let note = if nano { " (fraction is nanoseconds)" } else { "" };
                let tail = if included > note_len { " (note covers the first 4096 packet bytes)" } else { "" };
                let prefix = format!("#{count} t={seconds}.{fraction:06} original={original} link={link}");
                last_seconds = Some(seconds);
                match frame_view(link, &frame) {
                    FrameView::Plain(text) => stream.report(count, prefix, tail, format!("{text}{note}"))?,
                    FrameView::Piece(datagram) => stream.piece(count, seconds, prefix, tail, datagram)?,
                }
                count += 1;
            }
        }
        b"\n\r\r\n" => {
            let first = read_some(input, 8)?;
            let mut block = magic;
            block.extend_from_slice(&first);
            let little = u32::from_le_bytes(block[8..12].try_into().unwrap()) == 0x1A2B3C4D;
            if !little && u32::from_be_bytes(block[8..12].try_into().unwrap()) != 0x1A2B3C4D {
                return Err("section byte order is not recognized".into());
            }
            let mut link = 1u32;
            loop {
                if count % 32 == 0 && cancelled() {
                    return Err("cancelled".into());
                }
                let kind = if little { u32::from_le_bytes(block[0..4].try_into().unwrap()) } else { u32::from_be_bytes(block[0..4].try_into().unwrap()) };
                let total = if little { u32::from_le_bytes(block[4..8].try_into().unwrap()) } else { u32::from_be_bytes(block[4..8].try_into().unwrap()) } as usize;
                if total < block.len() || total < 12 {
                    return Err("capture block length is outside the file".into());
                }
                let body = total - block.len();
                if kind == 0x0000_0006 && body >= 24 {
                    let head = read_some(input, 20)?;
                    let included = if little { u32::from_le_bytes(head[12..16].try_into().unwrap()) } else { u32::from_be_bytes(head[12..16].try_into().unwrap()) } as usize;
                    let original = if little { u32::from_le_bytes(head[16..20].try_into().unwrap()) } else { u32::from_be_bytes(head[16..20].try_into().unwrap()) } as u64;
                    let seconds = if little { u32::from_le_bytes(head[4..8].try_into().unwrap()) } else { u32::from_be_bytes(head[4..8].try_into().unwrap()) } as u64;
                    if included > body - 24 {
                        return Err("enhanced packet is short".into());
                    }
                    let note_len = included.min(NOTE);
                    let frame = read_some(input, note_len)?;
                    discard(input, body - 20 - note_len)?;
                    let tail = if included > note_len { " (note covers the first 4096 packet bytes)" } else { "" };
                    let prefix = format!("#{count} t={seconds}.000000 original={original} link={link}");
                    last_seconds = Some(seconds);
                    match frame_view(link, &frame) {
                        FrameView::Plain(text) => stream.report(count, prefix, tail, text)?,
                        FrameView::Piece(datagram) => stream.piece(count, seconds, prefix, tail, datagram)?,
                    }
                    count += 1;
                } else if kind == 0x0000_0006 {
                    return Err("enhanced packet is short".into());
                } else {
                    let take = body.min(64);
                    let sample = read_some(input, take)?;
                    if body > take {
                        discard(input, body - take)?;
                    }
                    if kind == 0x0000_0001 && sample.len() >= 2 {
                        link = if little { u16::from_le_bytes(sample[0..2].try_into().unwrap()) } else { u16::from_be_bytes(sample[0..2].try_into().unwrap()) } as u32;
                    }
                }
                match read_exact(input, 8)? {
                    Some(next) => block = next,
                    None => break,
                }
            }
        }
        _ => return Err("capture magic is not a classic or section-block file".into()),
    }
    stream.finish(last_seconds)?;
    Ok(count)
}

pub fn report(records: &[Record]) -> String {
    let mut out = format!("packets: {}\n", records.len());
    for record in records {
        out.push_str(&format!(
            "#{} t={}.{:06} original={} link={} {}\n",
            record.index, record.timestamp_seconds, record.timestamp_fraction, record.original_len, record.link, record.summary
        ));
    }
    if records.is_empty() {
        out.push_str("The capture contains no packet records.\n");
    }
    out
}
