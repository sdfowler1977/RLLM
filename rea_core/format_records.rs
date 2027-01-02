//! Static file records read from the bytes in hand. No process is started.
use super::incremental_digest::Digest;

struct Section {
    rva: u32,
    virtual_size: u32,
    raw: u32,
    raw_size: u32,
}

struct Image<'a> {
    bytes: &'a [u8],
    wide: bool,
    image_base: Option<u64>,
    dir_at: usize,
    dir_count: usize,
    sections: Vec<Section>,
    partial: bool,
}

pub(crate) const RECORD_BUDGET: usize = 65_536;

fn u16(bytes: &[u8], at: usize) -> Option<u16> {
    let end = at.checked_add(2)?;
    Some(u16::from_le_bytes(bytes.get(at..end)?.try_into().ok()?))
}

fn u32(bytes: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    Some(u32::from_le_bytes(bytes.get(at..end)?.try_into().ok()?))
}

fn bytes_at(bytes: &[u8], at: usize, len: usize) -> Option<&[u8]> {
    let end = at.checked_add(len)?;
    bytes.get(at..end)
}

fn view<'a>(bytes: &'a [u8], base: usize, extra: usize, len: usize) -> Option<&'a [u8]> {
    bytes_at(bytes, base.checked_add(extra)?, len)
}

fn scaled(base: usize, index: usize, stride: usize) -> Option<usize> {
    index.checked_mul(stride)?.checked_add(base)
}

// True when a declared table of `count` entries of `entry_size` bytes each,
// starting at `table_off`, extends past the captured bytes. A scan that finds
// nothing in such a table cannot prove absence: part of the declared table
// was never examined, so the target may lie beyond the examined prefix.
fn table_beyond_capture(bytes: &[u8], table_off: usize, entry_size: usize, count: usize) -> bool {
    if count == 0 {
        return false;
    }
    match scaled(table_off, count, entry_size) {
        Some(table_end) => table_end > bytes.len(),
        None => true,
    }
}

fn digest(bytes: &[u8]) -> String {
    let mut hasher = Digest::new();
    hasher.update(bytes).ok();
    hasher.finish()
}

fn image(bytes: &[u8]) -> Option<Image<'_>> {
    if bytes.len() < 0x40 || &bytes[..2] != b"MZ" {
        return None;
    }
    let pe = u32(bytes, 0x3c)? as usize;
    if bytes_at(bytes, pe, 4)? != b"PE\0\0" {
        return None;
    }
    let optional_size = u16(bytes, pe.checked_add(20)?)? as usize;
    let optional = pe.checked_add(24)?;
    if optional_size < 2 {
        return None;
    }
    let magic = u16(bytes, optional)?;
    let wide = match magic {
        0x10b => false,
        0x20b => true,
        _ => return None,
    };
    let count_at = optional.checked_add(if wide { 108 } else { 92 })?;
    let dir_at = optional.checked_add(if wide { 112 } else { 96 })?;
    let header_end = optional.saturating_add(optional_size);
    let image_base_at = optional.checked_add(if wide { 24 } else { 28 })?;
    let image_base_width = if wide { 8 } else { 4 };
    let image_base = if image_base_at.checked_add(image_base_width).is_some_and(|end| end <= header_end) {
        if wide {
            bytes_at(bytes, image_base_at, 8)
                .and_then(|raw| raw.try_into().ok())
                .map(u64::from_le_bytes)
        } else {
            u32(bytes, image_base_at).map(u64::from)
        }
    } else {
        None
    };
    let declared = if count_at.checked_add(4).is_some_and(|end| end <= header_end) {
        u32(bytes, count_at)? as usize
    } else {
        0
    };
    let fitted = header_end.saturating_sub(dir_at) / 8;
    let dir_count = declared.min(fitted);
    let table = optional.checked_add(optional_size)?;
    let count = u16(bytes, pe.checked_add(6)?)? as usize;
    let mut sections = Vec::new();
    let mut partial = false;
    for index in 0..count {
        let Some(at) = scaled(table, index, 40) else {
            partial = true;
            break;
        };
        let Some(header) = bytes_at(bytes, at, 40) else {
            partial = true;
            break;
        };
        let Some(virtual_size) = u32(header, 8) else { partial = true; break; };
        let Some(rva) = u32(header, 12) else { partial = true; break; };
        let Some(raw_size) = u32(header, 16) else { partial = true; break; };
        let Some(raw) = u32(header, 20) else { partial = true; break; };
        sections.push(Section { virtual_size, rva, raw_size, raw });
    }
    Some(Image { bytes, wide, image_base, dir_at, dir_count, sections, partial })
}

impl Image<'_> {
    fn directory(&self, index: usize) -> Option<(u32, u32)> {
        if index >= self.dir_count {
            return None;
        }
        let at = self.dir_at.checked_add(index.checked_mul(8)?)?;
        Some((u32(self.bytes, at)?, u32(self.bytes, at.checked_add(4)?)?))
    }

    fn rva(&self, rva: u32, need: u32) -> Option<usize> {
        let end = rva.checked_add(need)?;
        for section in &self.sections {
            let raw_end = section.raw.checked_add(section.raw_size)?;
            let span = section.virtual_size.max(section.raw_size);
            let virtual_end = section.rva.checked_add(span)?;
            if rva >= section.rva && end <= virtual_end && rva - section.rva < section.raw_size {
                let off = section.raw + (rva - section.rva);
                let file_at = (off as usize).checked_add(need as usize)?;
                if off.checked_add(need)? <= raw_end && file_at <= self.bytes.len() {
                    return Some(off as usize);
                }
            }
        }
        None
    }

    fn name(&self, rva: u32) -> Option<String> {
        let mut out = String::new();
        let mut at = rva;
        for _ in 0..256 {
            let off = self.rva(at, 1)?;
            let byte = *self.bytes.get(off)?;
            if byte == 0 {
                return if out.is_empty() { None } else { Some(out) };
            }
            if !(0x20..0x7f).contains(&byte) {
                return None;
            }
            out.push(byte as char);
            at = at.checked_add(1)?;
        }
        None
    }
}

fn der_split(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *bytes.first()?;
    let (len, used) = der_length(bytes.get(1..)?)?;
    let header = 1usize.checked_add(used)?;
    let end = header.checked_add(len)?;
    if end > bytes.len() {
        return None;
    }
    Some((tag, &bytes[header..end], &bytes[end..]))
}

fn der_length(bytes: &[u8]) -> Option<(usize, usize)> {
    let first = *bytes.first()?;
    if first < 128 {
        return Some((first as usize, 1));
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 4 || bytes.len() < 1 + count {
        return None;
    }
    let mut value = 0usize;
    for byte in bytes.get(1..1 + count)? {
        value = value.checked_mul(256)?.checked_add(*byte as usize)?;
    }
    Some((value, 1 + count))
}

fn oid_text(bytes: &[u8]) -> String {
    if bytes.is_empty() || bytes.len() > 32 {
        return "oid was not decoded".into();
    }
    let mut parts = Vec::new();
    let mut value = 0u64;
    let mut pending = false;
    for &byte in bytes {
        let Some(next) = value.checked_mul(128).and_then(|item| item.checked_add(u64::from(byte & 0x7f))) else {
            return "oid was not decoded".into();
        };
        value = next;
        pending = true;
        if byte & 0x80 == 0 {
            if parts.is_empty() {
                let first = if value < 40 { 0u64 } else if value < 80 { 1 } else { 2 };
                parts.push(first.to_string());
                parts.push((value - first * 40).to_string());
            } else {
                parts.push(value.to_string());
            }
            value = 0;
            pending = false;
        }
    }
    if pending || parts.is_empty() {
        return "oid was not decoded".into();
    }
    let dotted = parts.join(".");
    let name = match dotted.as_str() {
        "1.2.840.113549.1.7.1" => "data",
        "1.2.840.113549.1.7.2" => "signed-data",
        "1.2.840.113549.1.1.1" => "rsa",
        "1.2.840.113549.1.1.5" => "sha1-rsa",
        "1.2.840.113549.1.1.11" => "sha256-rsa",
        "1.2.840.113549.1.1.12" => "sha384-rsa",
        "1.2.840.113549.1.1.13" => "sha512-rsa",
        "1.3.14.3.2.26" => "sha1",
        "2.16.840.1.101.3.4.2.1" => "sha256",
        "2.5.4.3" => "common-name",
        "2.5.4.6" => "country",
        "2.5.4.10" => "organization",
        "2.5.4.11" => "unit",
        _ => "",
    };
    if name.is_empty() { dotted } else { format!("{name} {dotted}") }
}

fn der_hex(bytes: &[u8]) -> String {
    bytes.iter().take(32).map(|byte| format!("{byte:02x}")).collect::<Vec<_>>().join("")
}

fn der_chars(tag: u8, value: &[u8]) -> Option<String> {
    if !matches!(tag, 0x13 | 0x0c | 0x16 | 0x1a | 0x17 | 0x18) {
        return None;
    }
    Some(String::from_utf8_lossy(value).into_owned())
}

fn name_text(body: &[u8]) -> String {
    let mut rest = body;
    let mut parts = Vec::new();
    while !rest.is_empty() && parts.len() < 16 {
        let Some((0x31, set_body, next)) = der_split(rest) else { break };
        rest = next;
        let Some((0x30, pair, _)) = der_split(set_body) else { continue };
        let Some((0x06, oid, after)) = der_split(pair) else { continue };
        let Some((tag, value, _)) = der_split(after) else { continue };
        let text = der_chars(tag, value).unwrap_or_else(|| der_hex(value));
        parts.push(format!("{}={text}", oid_text(oid)));
    }
    if parts.is_empty() { "name was not decoded".into() } else { parts.join(", ") }
}

fn x509_lines(body: &[u8], index: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let Some((0x30, tbs, after_tbs)) = der_split(body) else {
        lines.push(format!("certificate {index} body was not decoded"));
        return lines;
    };
    let mut rest = tbs;
    if rest.first() == Some(&0xa0) {
        if let Some((_, _, next)) = der_split(rest) {
            rest = next;
        }
    }
    let serial = if let Some((0x02, value, next)) = der_split(rest) {
        rest = next;
        der_hex(value)
    } else {
        "not decoded".into()
    };
    let algorithm = if let Some((0x30, alg, next)) = der_split(rest) {
        rest = next;
        match der_split(alg) {
            Some((0x06, oid, _)) => oid_text(oid),
            _ => "not decoded".into(),
        }
    } else {
        "not decoded".into()
    };
    let issuer = if let Some((0x30, name, next)) = der_split(rest) {
        rest = next;
        name_text(name)
    } else {
        "not decoded".into()
    };
    let (not_before, not_after, next_rest) = if let Some((0x30, validity, next)) = der_split(rest) {
        let (before, after_time) = match der_split(validity) {
            Some((tag, value, next_time)) => (der_chars(tag, value).unwrap_or_else(|| "not decoded".into()), next_time),
            None => ("not decoded".into(), &[][..]),
        };
        let after = match der_split(after_time) {
            Some((tag, value, _)) => der_chars(tag, value).unwrap_or_else(|| "not decoded".into()),
            None => "not decoded".into(),
        };
        (before, after, next)
    } else {
        ("not decoded".into(), "not decoded".into(), rest)
    };
    rest = next_rest;
    let subject = if let Some((0x30, name, _)) = der_split(rest) {
        name_text(name)
    } else {
        "not decoded".into()
    };
    let outer = match der_split(after_tbs) {
        Some((0x30, alg, _)) => match der_split(alg) {
            Some((0x06, oid, _)) => oid_text(oid),
            _ => "not decoded".into(),
        },
        _ => "not decoded".into(),
    };
    lines.push(format!(
        "certificate {index} serial {serial} signature {algorithm} issuer {issuer} subject {subject} not-before {not_before} not-after {not_after} outer-signature {outer}"
    ));
    lines
}

fn signer_lines(body: &[u8], index: usize) -> Vec<String> {
    let mut rest = body;
    let version = if let Some((0x02, value, next)) = der_split(rest) {
        rest = next;
        der_hex(value)
    } else {
        "not decoded".into()
    };
    let (issuer, serial, key_identifier) = match der_split(rest) {
        Some((0x30, identity, next)) => {
            rest = next;
            let mut id_rest = identity;
            let issuer = if let Some((0x30, name, next_name)) = der_split(id_rest) {
                id_rest = next_name;
                name_text(name)
            } else {
                "not decoded".into()
            };
            let serial = if let Some((0x02, value, _)) = der_split(id_rest) { der_hex(value) } else { "not decoded".into() };
            (issuer, serial, None)
        }
        Some((0x80, value, next)) => {
            rest = next;
            ("not present".into(), "not present".into(), Some(value.iter().map(|byte| format!("{byte:02x}")).collect::<String>()))
        }
        _ => ("not decoded".into(), "not decoded".into(), None),
    };
    let digest = if let Some((0x30, alg, next)) = der_split(rest) {
        rest = next;
        match der_split(alg) {
            Some((0x06, oid, _)) => oid_text(oid),
            _ => "not decoded".into(),
        }
    } else {
        "not decoded".into()
    };
    if rest.first() == Some(&0xa0) {
        if let Some((_, _, next)) = der_split(rest) {
            rest = next;
        }
    }
    let encryption = if let Some((0x30, alg, _)) = der_split(rest) {
        match der_split(alg) {
            Some((0x06, oid, _)) => oid_text(oid),
            _ => "not decoded".into(),
        }
    } else {
        "not decoded".into()
    };
    let identity = key_identifier.map(|value| format!(" key identifier {value}")).unwrap_or_default();
    vec![format!("signer {index} version {version} issuer {issuer} serial {serial}{identity} digest {digest} encryption {encryption}")]
}

fn signed_data_lines(body: &[u8]) -> Vec<String> {
    let mut rest = body;
    let mut lines = Vec::new();
    if let Some((0x02, value, next)) = der_split(rest) {
        lines.push(format!("signed-data version {}", der_hex(value)));
        rest = next;
    }
    if let Some((0x31, _, next)) = der_split(rest) {
        rest = next;
    }
    if let Some((0x30, _, next)) = der_split(rest) {
        rest = next;
    }
    if rest.first() == Some(&0xa0) {
        if let Some((_, certs, next)) = der_split(rest) {
            rest = next;
            let mut cert_rest = certs;
            let mut index = 0usize;
            while !cert_rest.is_empty() && index < 8 {
                let Some((0x30, cert, next_cert)) = der_split(cert_rest) else {
                    lines.push("partial: a certificate encoding stopped before the next field".into());
                    break;
                };
                lines.extend(x509_lines(cert, index));
                cert_rest = next_cert;
                index += 1;
            }
            if !cert_rest.is_empty() {
                lines.push("partial: certificate budget 8 was exhausted".into());
            }
        }
    }
    if rest.first() == Some(&0xa1) {
        if let Some((_, _, next)) = der_split(rest) {
            rest = next;
            lines.push("revocation list is present and was not expanded".into());
        }
    }
    if let Some((0x31, signers, _)) = der_split(rest) {
        let mut signer_rest = signers;
        let mut index = 0usize;
        while !signer_rest.is_empty() && index < 8 {
            let Some((0x30, info, next)) = der_split(signer_rest) else {
                lines.push("partial: a signer encoding stopped before the next field".into());
                break;
            };
            lines.extend(signer_lines(info, index));
            signer_rest = next;
            index += 1;
        }
        if !signer_rest.is_empty() {
            lines.push("partial: signer budget 8 was exhausted".into());
        }
        if index == 0 {
            lines.push("signer set was empty".into());
        }
    } else {
        lines.push("signer set was not decoded".into());
    }
    if lines.is_empty() {
        lines.push("signed-data fields were not decoded".into());
    }
    lines
}

fn pkcs7_lines(body: &[u8]) -> Vec<String> {
    let Some((0x30, content, _)) = der_split(body) else {
        return vec!["signed-data fields were not decoded".into()];
    };
    if let Some((0x06, oid, after)) = der_split(content) {
        let mut lines = vec![format!("content type {}", oid_text(oid))];
        let Some((0xa0, explicit_body, _)) = der_split(after) else {
            lines.push("signed-data content was not present".into());
            return lines;
        };
        let Some((0x30, signed, _)) = der_split(explicit_body) else {
            lines.push("signed-data sequence was not decoded".into());
            return lines;
        };
        lines.extend(signed_data_lines(signed));
        lines
    } else {
        let mut lines = vec!["content type was not a wrapped signed-data value".into()];
        lines.extend(signed_data_lines(content));
        lines
    }
}

pub(crate) fn certificates(bytes: &[u8]) -> Option<String> {
    certificates_limited(bytes, RECORD_BUDGET)
}

pub(crate) fn certificates_limited(bytes: &[u8], max_entries: usize) -> Option<String> {
    let image = image(bytes)?;
    let max_entries = max_entries.clamp(1, RECORD_BUDGET);
    let Some((offset, size)) = image.directory(4) else {
        return Some("Certificate directory is not in the declared data directories.\n".into());
    };
    if offset == 0 && size == 0 {
        return Some("Certificate directory is empty. No certificate bytes were read and no signature was checked.\n".into());
    }
    let mut at = offset as usize;
    let declared_end = match at.checked_add(size as usize) {
        Some(end) => end,
        None => return Some("Certificate table offset does not fit. No signature was checked.\n".into()),
    };
    let end = declared_end.min(bytes.len());
    let mut lines = vec![format!("Certificate table file {offset:#x} size {size}. Signature trust was not checked.")];
    if image.partial {
        lines.push("partial: not every section header fit in the captured image.".into());
    }
    if declared_end > bytes.len() {
        lines.push("partial: the certificate table extends past the captured bytes.".into());
    }
    let mut seen = 0usize;
    let mut stopped_for_budget = false;
    while at < end {
        let Some(header_end) = at.checked_add(8) else {
            lines.push("partial: a certificate record offset does not fit.".into());
            break;
        };
        if header_end > end {
            break;
        }
        if seen >= max_entries {
            stopped_for_budget = true;
            break;
        }
        let length = match u32(bytes, at) {
            Some(value) => value as usize,
            None => break,
        };
        let revision = u16(bytes, at.saturating_add(4)).unwrap_or(0);
        let kind = u16(bytes, at.saturating_add(6)).unwrap_or(0);
        let Some(record_end) = at.checked_add(length) else {
            lines.push(format!("Certificate record at {at:#x} does not fit the declared table."));
            break;
        };
        if length < 8 || record_end > end {
            lines.push(format!("Certificate record at {at:#x} does not fit the declared table."));
            break;
        }
        let body = &bytes[at + 8..record_end];
        lines.push(format!(
            "record {seen} revision {revision:#x} type {kind:#x} body {} bytes SHA-256 {}",
            body.len(),
            digest(body)
        ));
        lines.extend(pkcs7_lines(body));
        seen += 1;
        let step = (length + 7) & !7;
        if step == 0 {
            lines.push("partial: a certificate record length did not advance.".into());
            break;
        }
        let Some(next) = at.checked_add(step) else {
            lines.push("partial: the next certificate record offset does not fit.".into());
            break;
        };
        at = next;
    }
    if stopped_for_budget {
        lines.push(format!("partial: certificate record budget {max_entries} was exhausted; later records were not read."));
    }
    if seen == 0 {
        lines.push("No complete certificate record was inside the declared table.".into());
    }
    Some(lines.join("\n"))
}

fn delay_address_to_rva(image: &Image<'_>, address: u64, attributes: u32) -> Option<u32> {
    if attributes & 1 != 0 {
        u32::try_from(address).ok()
    } else {
        u32::try_from(address.checked_sub(image.image_base?)?).ok()
    }
}

pub(crate) fn delay_imports(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(13) else {
        return Some("Delay-load directory is not in the declared data directories.\n".into());
    };
    if rva == 0 || size < 32 {
        return Some("Delay-load directory is absent or shorter than one descriptor.\n".into());
    }
    let mut lines = vec![format!("Delay-load directory RVA {rva:#x} size {size}.")];
    let descriptor_count = (size / 32) as usize;
    let descriptor_limit = descriptor_count.min(RECORD_BUDGET);
    let mut terminated = false;
    let mut descriptor_walk_complete = true;
    for index in 0..descriptor_limit {
        let Some(delta) = index.checked_mul(32).and_then(|value| u32::try_from(value).ok()) else {
            lines.push("partial: a delay-load descriptor offset does not fit.".into());
            descriptor_walk_complete = false;
            break;
        };
        let Some(descriptor_rva) = rva.checked_add(delta) else {
            lines.push("partial: a delay-load descriptor RVA does not fit.".into());
            descriptor_walk_complete = false;
            break;
        };
        let Some(off) = image.rva(descriptor_rva, 32) else {
            lines.push(format!("partial: delay-load descriptor {index} is outside the captured sections."));
            descriptor_walk_complete = false;
            break;
        };
        let Some(descriptor) = bytes_at(bytes, off, 32) else {
            lines.push(format!("partial: delay-load descriptor {index} is outside the captured bytes."));
            descriptor_walk_complete = false;
            break;
        };
        if descriptor.iter().all(|byte| *byte == 0) {
            terminated = true;
            break;
        }
        let Some(attributes) = u32(bytes, off) else {
            lines.push(format!("partial: delay-load descriptor {index} attributes were not captured."));
            descriptor_walk_complete = false;
            break;
        };
        let Some(name_address) = u32(bytes, off + 4) else {
            lines.push(format!("partial: delay-load descriptor {index} name address was not captured."));
            descriptor_walk_complete = false;
            break;
        };
        let Some(int_address) = u32(bytes, off + 16) else {
            lines.push(format!("partial: delay-load descriptor {index} thunk-table address was not captured."));
            descriptor_walk_complete = false;
            break;
        };
        let name_rva = delay_address_to_rva(&image, u64::from(name_address), attributes);
        if let Some(name_rva) = name_rva {
            let name = image.name(name_rva).unwrap_or_else(|| "name unavailable".into());
            lines.push(format!("delay {index} {name} name RVA {name_rva:#x}"));
        } else {
            lines.push(format!("delay {index} name address {name_address:#x} could not be converted to an RVA."));
        }
        let word = if image.wide { 8 } else { 4 };
        let Some(mut slot) = delay_address_to_rva(&image, u64::from(int_address), attributes) else {
            lines.push(format!("partial: delay-load descriptor {index} thunk-table address {int_address:#x} could not be converted to an RVA."));
            continue;
        };
        let mut thunk_count = 0usize;
        loop {
            if thunk_count >= RECORD_BUDGET {
                lines.push(format!("partial: delay-load thunk budget {RECORD_BUDGET} was exhausted for descriptor {index}; later entries were not read."));
                break;
            }
            let Some(entry) = image.rva(slot, word) else {
                lines.push(format!("partial: delay-load thunk {thunk_count} for descriptor {index} is outside the captured sections."));
                break;
            };
            let Some(raw) = bytes_at(bytes, entry, word as usize) else {
                lines.push(format!("partial: delay-load thunk {thunk_count} for descriptor {index} is outside the captured bytes."));
                break;
            };
            let value = if image.wide {
                let Ok(raw) = <[u8; 8]>::try_from(raw) else {
                    lines.push(format!("partial: delay-load thunk {thunk_count} for descriptor {index} was not captured."));
                    break;
                };
                u64::from_le_bytes(raw)
            } else {
                let Ok(raw) = <[u8; 4]>::try_from(raw) else {
                    lines.push(format!("partial: delay-load thunk {thunk_count} for descriptor {index} was not captured."));
                    break;
                };
                u64::from(u32::from_le_bytes(raw))
            };
            if value == 0 {
                break;
            }
            let ordinal_bit = if image.wide { 1u64 << 63 } else { 1u64 << 31 };
            if value & ordinal_bit != 0 {
                lines.push(format!("  ordinal {}", value & 0xffff));
            } else {
                let text = delay_address_to_rva(&image, value, attributes)
                    .and_then(|rva| rva.checked_add(2))
                    .and_then(|name_rva| image.name(name_rva));
                if let Some(text) = text {
                    lines.push(format!("  {text}"));
                } else {
                    lines.push(format!("  name at {value:#x} was not captured"));
                }
            }
            thunk_count += 1;
            let Some(next_slot) = slot.checked_add(word) else {
                lines.push(format!("partial: delay-load thunk table for descriptor {index} offset does not fit."));
                break;
            };
            slot = next_slot;
        }
    }
    if descriptor_walk_complete && !terminated {
        if descriptor_count > RECORD_BUDGET {
            lines.push(format!("partial: delay-load descriptor budget {RECORD_BUDGET} was exhausted; later descriptors were not read."));
        } else {
            lines.push("partial: the delay-load descriptor directory ended without a null descriptor.".into());
        }
    }
    if size % 32 != 0 {
        lines.push("partial: the delay-load directory ends with an incomplete descriptor.".into());
    }
    Some(lines.join("\n"))
}

pub(crate) fn delay_stamp_text(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(13) else {
        return Some("Delay-load directory is not in the declared data directories. The import was not loaded.\n".into());
    };
    if rva == 0 || size < 32 {
        return Some("Delay-load directory is absent or shorter than one descriptor. The import was not loaded.\n".into());
    }
    let Some(off) = image.rva(rva, 32) else {
        return Some("Delay-load descriptor is outside the captured sections. The import was not loaded.\n".into());
    };
    let attributes = u32(bytes, off)?;
    let name = u32(bytes, off + 4)?;
    let stamp = u32(bytes, off + 28)?;
    if attributes == 0 && name == 0 && stamp == 0 {
        return Some("No PE delay-load import was declared. The import was not loaded.\n".into());
    }
    Some(super::pe_delay_stamp::pe_delay_stamp(stamp))
}

fn be_u32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(bytes_at(bytes, at, 4)?.try_into().ok()?))
}

fn be_u64(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(bytes_at(bytes, at, 8)?.try_into().ok()?))
}

fn align_up(at: usize, align: usize) -> Option<usize> {
    let mask = align.checked_sub(1)?;
    at.checked_add(mask).map(|value| value & !mask)
}

pub(crate) fn device_tree(bytes: &[u8]) -> Option<String> {
    device_tree_limited(bytes, 4_096, 16_384, 64, bytes.len())
}

pub(crate) fn device_tree_limited(bytes: &[u8], max_nodes: usize, max_properties: usize, max_depth: usize, max_bytes: usize) -> Option<String> {
    if bytes.len() < 8 || be_u32(bytes, 0)? != 0xd00d_feed {
        return None;
    }
    let max_nodes = max_nodes.clamp(1, RECORD_BUDGET);
    let max_properties = max_properties.clamp(1, RECORD_BUDGET);
    let max_depth = max_depth.clamp(1, RECORD_BUDGET);
    let total = be_u32(bytes, 4)? as usize;
    let off_struct = be_u32(bytes, 8)? as usize;
    let off_strings = be_u32(bytes, 12)? as usize;
    let off_reserve = be_u32(bytes, 16).map(|value| value as usize);
    let Some(version) = be_u32(bytes, 20) else {
        return Some(format!("Flattened device tree totalsize {total}. partial: the header ends before the version field."));
    };
    let mut lines = Vec::new();
    let mut notes = Vec::new();
    let captured = bytes.len().min(max_bytes);
    if max_bytes < bytes.len() {
        notes.push(format!("partial: file-size budget {max_bytes} stopped the walk"));
    }
    if total > bytes.len() {
        notes.push(format!("partial: totalsize {total} extends past the captured {} bytes", bytes.len()));
    }
    let blob_end = total.min(captured);
    let header_end = if version >= 17 { 40 } else if version >= 3 { 36 } else if version >= 2 { 32 } else { 28 };
    if blob_end < header_end {
        notes.push(format!("partial: totalsize does not cover the version {version} header"));
    }
    let size_strings = if version >= 3 && blob_end >= 36 { be_u32(bytes, 32).map(|value| value as usize) } else { None };
    let size_struct = if version >= 17 && blob_end >= 40 { be_u32(bytes, 36).map(|value| value as usize) } else { None };
    if version >= 17 {
        if let Some(size_struct) = size_struct {
            let strings = size_strings.unwrap_or(0);
            lines.push(format!("Flattened device tree version {version}; totalsize {total}; struct {size_struct} at {off_struct:#x}; strings {strings} at {off_strings:#x}."));
        } else {
            lines.push(format!("Flattened device tree version {version}; totalsize {total}; struct size was not captured at {off_struct:#x}."));
        }
    } else if version >= 16 {
        let strings = size_strings.unwrap_or(0);
        lines.push(format!("Flattened device tree version {version}; totalsize {total}; struct block is bounded by totalsize at {off_struct:#x}; the structure size field is not in version {version}; strings {strings} at {off_strings:#x}."));
    } else {
        lines.push(format!("Flattened device tree version {version}; totalsize {total}."));
        lines.push("Version is below the v16 header used here. The structure was not walked.".into());
        lines.extend(notes);
        return Some(lines.join("\n"));
    }
    if let Some(last) = be_u32(bytes, 24).filter(|_| blob_end >= 28) {
        lines.push(format!("last compatible version {last}"));
    }
    if version >= 2 && blob_end >= 32 {
        if let Some(cpu) = be_u32(bytes, 28) {
            lines.push(format!("boot cpu {cpu:#x}"));
        }
    }
    if let Some(reserve_at) = off_reserve.filter(|at| *at >= header_end) {
        let mut cursor = reserve_at;
        let mut shown = 0usize;
        while shown < 32 {
            let Some(next) = cursor.checked_add(16) else {
                notes.push("partial: a memory reserve entry offset does not fit".into());
                break;
            };
            if next > blob_end {
                break;
            }
            let Some(address) = be_u64(bytes, cursor) else { break };
            let Some(size) = be_u64(bytes, cursor + 8) else { break };
            if address == 0 && size == 0 {
                lines.push("memory reserve terminator".into());
                break;
            }
            lines.push(format!("reserve address {address:#x} size {size:#x}"));
            shown += 1;
            cursor = next;
        }
        if shown == 32 {
            notes.push("partial: memory reserve budget 32 was exhausted".into());
        }
    }
    let struct_end = if let Some(size_struct) = size_struct {
        match off_struct.checked_add(size_struct) {
            Some(end) if off_struct <= blob_end && end <= total => end.min(blob_end),
            Some(_) => {
                notes.push("partial: the structure block does not fit inside totalsize".into());
                off_struct.min(blob_end)
            }
            None => {
                notes.push("partial: the structure block offset does not fit".into());
                off_struct.min(blob_end)
            }
        }
    } else if version < 17 {
        blob_end
    } else {
        off_struct.min(blob_end)
    };
    let strings_end = match size_strings {
        Some(size) => match off_strings.checked_add(size) {
            Some(end) if off_strings <= blob_end && end <= total => end.min(blob_end),
            Some(_) => {
                notes.push("partial: the string block does not fit inside totalsize".into());
                off_strings.min(blob_end)
            }
            None => off_strings.min(blob_end),
        },
        None => blob_end,
    };
    let mut at = off_struct;
    let mut nodes = 0usize;
    let mut properties = 0usize;
    let mut depth = 0usize;
    let mut saw_end = false;
    if at > struct_end {
        notes.push("partial: the structure block starts past the captured totalsize".into());
    }
    while at < struct_end && !saw_end {
        let Some(token_end) = at.checked_add(4) else {
            notes.push("partial: a structure token offset does not fit".into());
            break;
        };
        if token_end > struct_end {
            notes.push("partial: a structure token continues past the structure block".into());
            break;
        }
        let Some(token) = be_u32(bytes, at) else { break };
        at = token_end;
        match token {
            1 => {
                if nodes >= max_nodes {
                    notes.push(format!("partial: node budget {max_nodes} was exhausted before the structure end"));
                    break;
                }
                if depth >= max_depth {
                    notes.push(format!("partial: depth budget {max_depth} was exhausted before the structure end"));
                    break;
                }
                let start = at;
                while at < struct_end && bytes[at] != 0 {
                    at += 1;
                }
                if at >= struct_end {
                    notes.push("partial: a node name continues past the structure block".into());
                    break;
                }
                let name = String::from_utf8_lossy(&bytes[start..at]).into_owned();
                at = match align_up(at.saturating_add(1), 4) {
                    Some(next) => next,
                    None => {
                        notes.push("partial: a node name alignment does not fit".into());
                        break;
                    }
                };
                if at > struct_end {
                    notes.push("partial: node name padding continues past the structure block".into());
                    break;
                }
                depth += 1;
                nodes += 1;
                lines.push(format!("node {name} depth {depth}"));
            }
            2 => {
                if depth == 0 {
                    notes.push("partial: an end-node token had no open node".into());
                    break;
                }
                depth -= 1;
            }
            3 => {
                if properties >= max_properties {
                    notes.push(format!("partial: property budget {max_properties} was exhausted before the structure end"));
                    break;
                }
                let Some(header_end) = at.checked_add(8) else {
                    notes.push("partial: a property header offset does not fit".into());
                    break;
                };
                if header_end > struct_end {
                    lines.push("Property header continues past the structure.".into());
                    notes.push("partial: a property header continues past the structure block".into());
                    break;
                }
                let Some(len) = be_u32(bytes, at).map(|value| value as usize) else { break };
                let Some(nameoff) = be_u32(bytes, at + 4).map(|value| value as usize) else { break };
                at = header_end;
                let name = match off_strings.checked_add(nameoff) {
                    Some(name_at) if name_at < strings_end => {
                        let end = bytes[name_at..strings_end].iter().position(|byte| *byte == 0).and_then(|count| name_at.checked_add(count)).unwrap_or(strings_end);
                        String::from_utf8_lossy(&bytes[name_at..end]).into_owned()
                    }
                    _ => "name outside the string block".into(),
                };
                let Some(data_end) = at.checked_add(len) else {
                    notes.push("partial: a property length does not fit".into());
                    break;
                };
                if data_end > struct_end {
                    notes.push("partial: a property value continues past the structure block".into());
                    break;
                }
                let mut property = format!("property {name} {len} bytes");
                if len == 4 {
                    if let Some(cell) = be_u32(bytes, at) {
                        property.push_str(&format!(" cell {cell:#x}"));
                    }
                } else if (1..64).contains(&len) && bytes[at..data_end].iter().all(|byte| (0x20..0x7f).contains(byte)) {
                    property.push_str(" text ");
                    property.push_str(&String::from_utf8_lossy(&bytes[at..data_end]));
                }
                lines.push(property);
                properties += 1;
                at = match align_up(data_end, 4) {
                    Some(next) => next,
                    None => {
                        notes.push("partial: a property alignment does not fit".into());
                        break;
                    }
                };
                if at > struct_end {
                    notes.push("partial: property padding continues past the structure block".into());
                    break;
                }
            }
            4 => {}
            9 => {
                lines.push("structure end".into());
                saw_end = true;
            }
            other => {
                lines.push(format!("unrecognized token {other:#x}; the walk stopped"));
                notes.push("partial: the structure walk stopped on an unrecognized token".into());
                break;
            }
        }
    }
    if !saw_end && !notes.iter().any(|note| note.contains("structure")) {
        notes.push("partial: the structure walk stopped before the end token".into());
    }
    lines.extend(notes);
    Some(lines.join("\n"))
}

pub(crate) fn signing_block(bytes: &[u8]) -> Option<String> {
    let start = bytes.len().saturating_sub(22 + 65535);
    let tail = &bytes[start..];
    let eocd = tail.windows(4).rposition(|mark| mark == b"PK\x05\x06")?;
    if eocd + 22 > tail.len() {
        return None;
    }
    let cd_offset = u32(tail, eocd + 16)? as usize;
    if cd_offset < 24 || cd_offset > bytes.len() {
        return Some("Archive end record names a central-directory offset that does not leave room for a signing block.\n".into());
    }
    let magic_at = cd_offset - 16;
    if bytes.get(magic_at..cd_offset) != Some(b"APK Sig Block 42") {
        return Some("No APK signing-block magic before the central directory. Signatures were not checked.\n".into());
    }
    let Some(trailing_at) = magic_at.checked_sub(8) else {
        return Some("Signing-block trailing size was not captured.\n".into());
    };
    let Some(trailing_bytes) = bytes.get(trailing_at..magic_at) else {
        return Some("Signing-block trailing size was not captured.\n".into());
    };
    let trailing = u64::from_le_bytes(trailing_bytes.try_into().ok()?);
    if trailing < 24 || trailing > 1 << 20 {
        return Some("Signing-block size is outside the 24 byte to 1 MiB span read here.\n".into());
    }
    let size = trailing as usize;
    let Some(span) = size.checked_add(8) else {
        return Some("Signing-block size does not fit before the central directory.\n".into());
    };
    let Some(block_at) = cd_offset.checked_sub(span) else {
        return Some("Signing-block size does not fit before the central directory.\n".into());
    };
    let Some(leading_end) = block_at.checked_add(8) else {
        return Some("Signing-block leading size was not captured.\n".into());
    };
    let Some(leading_bytes) = bytes.get(block_at..leading_end) else {
        return Some("Signing-block leading size was not captured.\n".into());
    };
    let leading = u64::from_le_bytes(leading_bytes.try_into().ok()?);
    if leading != trailing {
        return Some("APK signing block size fields do not match. The block was not accepted.\n".into());
    }
    let Some(pairs_at) = block_at.checked_add(8) else {
        return Some("Signing-block pairs do not fit between the size fields.\n".into());
    };
    if pairs_at > trailing_at {
        return Some("Signing-block pairs do not fit between the size fields.\n".into());
    }
    let pairs = &bytes[pairs_at..trailing_at];
    let mut lines = vec!["APK signing block is present. Signature values were not checked.".into()];
    let mut at = 0usize;
    let mut seen = 0usize;
    while seen < 16 {
        let Some(header_end) = at.checked_add(12) else {
            lines.push("partial: a signing-block pair offset does not fit.".into());
            break;
        };
        if header_end > pairs.len() {
            break;
        }
        let pair_len = u64::from_le_bytes(pairs[at..at + 8].try_into().ok()?);
        let Some(pair) = usize::try_from(pair_len).ok() else {
            lines.push("partial: a signing-block pair length does not fit.".into());
            break;
        };
        let Some(value_end) = at.checked_add(8).and_then(|start| start.checked_add(pair)) else {
            lines.push("partial: a signing-block pair length does not fit.".into());
            break;
        };
        if pair < 4 || value_end > pairs.len() {
            lines.push("A signing-block pair does not fit.".into());
            break;
        }
        let id = u32(pairs, at + 8).unwrap_or(0);
        lines.push(format!("pair {seen} id {id:#x} value {} bytes", pair - 4));
        seen += 1;
        at = value_end;
    }
    if seen == 16 && at.checked_add(12).is_some_and(|end| end <= pairs.len()) {
        lines.push("partial: signing-block pair budget 16 was exhausted; later pairs were not read.".into());
    }
    Some(lines.join("\n"))
}

pub(crate) fn hardening(bytes: &[u8]) -> Option<String> {
    if let Some(_image) = image(bytes) {
        let pe = u32(bytes, 0x3c)? as usize;
        let optional = pe.checked_add(24)?;
        let optional_size = u16(bytes, pe.checked_add(20)?)? as usize;
        let flags_at = optional.checked_add(70)?;
        if flags_at.checked_add(2)? > optional.saturating_add(optional_size) {
            return Some("PE DLL characteristics sit outside the declared optional header, so hardening flags were not read.\n".into());
        }
        let flags = u16(bytes, flags_at)?;
        let names = [
            (0x0020, "high-entropy VA"),
            (0x0040, "dynamic base"),
            (0x0080, "force integrity"),
            (0x0100, "NX compatible"),
            (0x0400, "no isolation"),
            (0x0800, "no structured exception handling"),
            (0x1000, "no bind"),
            (0x4000, "control-flow guard"),
        ];
        let mut line = format!("PE DLL characteristics {flags:#06x}:");
        for (bit, name) in names {
            if flags & bit != 0 {
                line.push(' ');
                line.push_str(name);
            }
        }
        line.push_str(". These are declared flags, not a measured runtime policy.");
        return Some(line);
    }
    if bytes.len() >= 64 && bytes.starts_with(b"\x7fELF") && bytes[5] == 1 {
        let class = bytes[4];
        if class != 1 && class != 2 {
            return Some("ELF class is not 32 or 64, so hardening flags were not read.\n".into());
        }
        let kind = u16(bytes, 16)?;
        let phoff_raw = if class == 2 { u64::from_le_bytes(bytes.get(32..40)?.try_into().ok()?) } else { u32(bytes, 28)? as u64 };
        let phentsize = u16(bytes, if class == 2 { 54 } else { 42 })? as usize;
        let phnum = u16(bytes, if class == 2 { 56 } else { 44 })? as usize;
        let flag_at = if class == 2 { 4 } else { 24 };
        let minimum = flag_at + 4;
        if phentsize < minimum {
            return Some("ELF program header entry is shorter than the flag field, so hardening flags were not read.\n".into());
        }
        let Some(phoff) = usize::try_from(phoff_raw).ok() else {
            return Some("partial: ELF program header offset does not fit, so hardening flags were not read.\n".into());
        };
        let mut stack = None;
        let mut relro = false;
        let mut examined = 0usize;
        let mut unread = None;
        for index in 0..phnum {
            let Some(at) = scaled(phoff, index, phentsize) else {
                unread = Some("partial: a program header offset does not fit");
                break;
            };
            let Some(header) = bytes_at(bytes, at, phentsize) else {
                unread = Some("partial: a program header was not captured");
                break;
            };
            examined += 1;
            let Some(kind_ph) = u32(header, 0) else {
                unread = Some("partial: a program header type was not captured");
                break;
            };
            if kind_ph == 0x6474_e551 {
                stack = u32(header, flag_at);
            }
            if kind_ph == 0x6474_e552 {
                relro = true;
            }
        }
        let relro_text = if unread.is_some() || examined < phnum {
            "not fully examined"
        } else if relro {
            "present"
        } else {
            "absent"
        };
        let mut line = format!("ELF type {kind}; GNU_RELRO {relro_text}.");
        if let Some(reason) = unread {
            line.push(' ');
            line.push_str(reason);
            line.push('.');
        }
        if let Some(flags) = stack {
            line.push_str(&format!(" GNU_STACK flags {flags:#x}; execute bit {}.", if flags & 1 != 0 { "set" } else { "clear" }));
        } else if unread.is_some() || examined < phnum {
            line.push_str(" GNU_STACK was not fully examined.");
        } else {
            line.push_str(" GNU_STACK header was not in the captured program headers.");
        }
        return Some(line);
    }
    macho_header_flags(bytes).map(|flags| {
        let position = if flags & 0x0020_0000 != 0 { "position independent is declared" } else { "position independent was not declared" };
        let stack = if flags & 0x0002_0000 != 0 { "stack execution is allowed by a declared flag" } else { "allow-stack-execution was not declared" };
        format!("Mach-O header flags: {position}; {stack}.")
    })
}

fn macho_header_flags(bytes: &[u8]) -> Option<u32> {
    if bytes.len() < 28 {
        return None;
    }
    let magic = u32::from_be_bytes(bytes.get(0..4)?.try_into().ok()?);
    let little = matches!(magic, 0xcefaedfe | 0xcffaedfe);
    let big = matches!(magic, 0xfeedface | 0xfeedfacf);
    if !little && !big {
        return None;
    }
    let raw = bytes.get(24..28)?;
    Some(if little { u32::from_le_bytes(raw.try_into().ok()?) } else { u32::from_be_bytes(raw.try_into().ok()?) })
}

fn lookup_names(image: &Image<'_>, bytes: &[u8], start: u32, lines: &mut Vec<String>) -> Option<()> {
    let word = if image.wide { 8u32 } else { 4 };
    let mut slot = start;
    for _ in 0..64 {
        let entry = image.rva(slot, word)?;
        let value = if image.wide {
            u64::from_le_bytes(bytes.get(entry..entry + 8)?.try_into().ok()?)
        } else {
            u32(bytes, entry)? as u64
        };
        if value == 0 {
            break;
        }
        let ordinal_bit = if image.wide { 1u64 << 63 } else { 1u64 << 31 };
        if value & ordinal_bit != 0 {
            lines.push(format!("  ordinal {}", value & 0xffff));
        } else {
            match image.name((value as u32).saturating_add(2)) {
                Some(text) => lines.push(format!("  {text}")),
                None => lines.push(format!("  name at {value:#x} was not captured")),
            }
        }
        slot = slot.saturating_add(word);
    }
    Some(())
}

pub(crate) fn standard_imports(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(1) else {
        return Some("Import directory is not in the declared data directories.\n".into());
    };
    if rva == 0 || size < 20 {
        return Some("Import directory is absent or shorter than one descriptor.\n".into());
    }
    let mut lines = vec![format!("Import directory RVA {rva:#x} size {size}. Names are declarations, not loaded addresses.")];
    let mut cursor = rva;
    for index in 0..32 {
        let off = match image.rva(cursor, 20) {
            Some(off) => off,
            None => {
                lines.push("An import descriptor is outside the captured sections.".into());
                break;
            }
        };
        let oft = u32(bytes, off).unwrap_or(0);
        let name_rva = u32(bytes, off + 12).unwrap_or(0);
        let ft = u32(bytes, off + 16).unwrap_or(0);
        if oft == 0 && name_rva == 0 && ft == 0 {
            break;
        }
        let name = image.name(name_rva).unwrap_or_else(|| "name unavailable".into());
        lines.push(format!("import {index} {name}"));
        let table = if oft != 0 { oft } else { ft };
        if lookup_names(&image, bytes, table, &mut lines).is_none() {
            lines.push("  the lookup table was not captured".into());
        }
        cursor = cursor.saturating_add(20);
    }
    Some(lines.join("\n"))
}

pub(crate) fn standard_exports(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(0) else {
        return Some("Export directory is not in the declared data directories.\n".into());
    };
    if rva == 0 || size < 40 {
        return Some("Export directory is absent or shorter than its header.\n".into());
    }
    let off = match image.rva(rva, 40) {
        Some(off) => off,
        None => return Some("Export directory is outside the captured sections.\n".into()),
    };
    let library = image.name(u32(bytes, off + 12).unwrap_or(0)).unwrap_or_else(|| "name unavailable".into());
    let base = u32(bytes, off + 16).unwrap_or(0);
    let functions = u32(bytes, off + 20).unwrap_or(0);
    let names = u32(bytes, off + 24).unwrap_or(0);
    let fn_rva = u32(bytes, off + 28).unwrap_or(0);
    let name_rva = u32(bytes, off + 32).unwrap_or(0);
    let ord_rva = u32(bytes, off + 36).unwrap_or(0);
    let mut lines = vec![format!("Export directory {library}; base {base}; functions {functions}; names {names}.")];
    let listed = names.min(64);
    for index in 0..listed {
        let ord_off = match image.rva(ord_rva.saturating_add(index * 2), 2) {
            Some(off) => off,
            None => {
                lines.push(format!("name {index} ordinal was not captured"));
                continue;
            }
        };
        let ordinal = u16(bytes, ord_off).unwrap_or(0);
        let name_ptr = match image.rva(name_rva.saturating_add(index * 4), 4) {
            Some(off) => u32(bytes, off).unwrap_or(0),
            None => 0,
        };
        let export_name = image.name(name_ptr).unwrap_or_else(|| "name unavailable".into());
        let fn_off = image.rva(fn_rva.saturating_add(ordinal as u32 * 4), 4);
        let target = fn_off.and_then(|off| u32(bytes, off)).unwrap_or(0);
        lines.push(format!("export {export_name} ordinal {} RVA {target:#x}", base.saturating_add(ordinal as u32)));
    }
    if names > listed {
        lines.push(format!("Listed {listed} of {names} export names."));
    }
    Some(lines.join("\n"))
}

pub(crate) fn compare_bytes(left: &[u8], right: &[u8]) -> String {
    let same = left == right;
    format!(
        "left {} bytes SHA-256 {}\nright {} bytes SHA-256 {}\n{}",
        left.len(),
        digest(left),
        right.len(),
        digest(right),
        if same { "bytes match" } else { "bytes differ" }
    )
}

fn section_span(bytes: &[u8], header: usize, class: u8, entry: usize) -> Option<(usize, usize)> {
    let need = if class == 2 { 40 } else { 24 };
    let entry_end = header.checked_add(entry)?;
    let field_end = header.checked_add(need)?;
    if entry < need || field_end > entry_end {
        return None;
    }
    if class == 2 {
        let off = u64::from_le_bytes(bytes_at(bytes, header.checked_add(24)?, 8)?.try_into().ok()?);
        let size = u64::from_le_bytes(bytes_at(bytes, header.checked_add(32)?, 8)?.try_into().ok()?);
        Some((usize::try_from(off).ok()?, usize::try_from(size).ok()?))
    } else {
        Some((u32(bytes, header.checked_add(16)?)? as usize, u32(bytes, header.checked_add(20)?)? as usize))
    }
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn candidate_note(name: &str, crc: Option<u32>, candidate: Option<&str>) -> String {
    let Some(path) = candidate.filter(|path| !path.is_empty() && !path.contains('\0')) else {
        return "candidate was not supplied. The named file was not opened.".into();
    };
    let file_name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let name_note = if file_name == name {
        "candidate file name matches the debug link"
    } else {
        "candidate file name does not match the debug link"
    };
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) => return format!("{name_note}. candidate was not opened ({error})."),
    };
    let mut captured = Vec::new();
    let mut read = 0usize;
    let budget = 16 * 1024 * 1024;
    let mut buffer = [0u8; 8192];
    loop {
        if read >= budget {
            return format!("{name_note}. partial: candidate exceeds 16 MiB, so the checksum was not compared.");
        }
        let count = match std::io::Read::read(&mut file, &mut buffer) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) => return format!("{name_note}. candidate read stopped ({error})."),
        };
        let room = budget - read;
        if count > room {
            return format!("{name_note}. partial: candidate exceeds 16 MiB, so the checksum was not compared.");
        }
        captured.extend_from_slice(&buffer[..count]);
        read += count;
    }
    // One owner computes the debuglink CRC-32: the batch reader below.
    let sum = crc32(&captured);
    match crc {
        Some(expected) if expected == sum => format!("{name_note}. candidate checksum {sum:#x} matches."),
        Some(expected) => format!("{name_note}. candidate checksum {sum:#x} does not match declared {expected:#x}."),
        None => format!("{name_note}. candidate checksum {sum:#x}. The declared checksum was not captured."),
    }
}

fn c_text(bytes: &[u8], at: usize) -> String {
    if at >= bytes.len() {
        return String::new();
    }
    let end = bytes[at..].iter().position(|byte| *byte == 0).and_then(|n| at.checked_add(n)).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[at..end]).into_owned()
}

pub(crate) fn debug_link(bytes: &[u8]) -> Option<String> {
    debug_link_with(bytes, None, RECORD_BUDGET)
}

pub(crate) fn debug_link_with(bytes: &[u8], candidate: Option<&str>, max_entries: usize) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
        return None;
    }
    if bytes[5] != 1 {
        return Some("ELF endian is not little-endian, so the debug link was not read. The separate debug file was not opened.\n".into());
    }
    let class = bytes[4];
    let max_entries = max_entries.clamp(1, RECORD_BUDGET);
    let (shoff_raw, shentsize, shnum, shstrndx) = if class == 2 {
        (u64::from_le_bytes(bytes.get(40..48)?.try_into().ok()?), u16(bytes, 58)? as usize, u16(bytes, 60)? as usize, u16(bytes, 62)? as usize)
    } else if class == 1 {
        (u32(bytes, 32)? as u64, u16(bytes, 46)? as usize, u16(bytes, 48)? as usize, u16(bytes, 50)? as usize)
    } else {
        return Some("ELF class is not 32 or 64, so the debug link was not read. The separate debug file was not opened.\n".into());
    };
    let minimum = if class == 2 { 40 } else { 24 };
    if shentsize < minimum {
        return Some(format!("ELF section entry is {shentsize} bytes, shorter than the {minimum} bytes needed for the file span. The debug link was not read. The separate debug file was not opened.\n"));
    }
    if shnum == 0 || shstrndx >= shnum {
        return Some("ELF section headers do not name a string table, so the debug link was not read. The separate debug file was not opened.\n".into());
    }
    let Some(shoff) = usize::try_from(shoff_raw).ok() else {
        return Some("partial: ELF section header offset does not fit. The separate debug file was not opened.\n".into());
    };
    let Some(name_header) = scaled(shoff, shstrndx, shentsize) else {
        return Some("partial: the section-name header offset does not fit. The separate debug file was not opened.\n".into());
    };
    let (str_off, str_size) = match section_span(bytes, name_header, class, shentsize) {
        Some(span) => span,
        None => return Some("The section-name table was not captured. The separate debug file was not opened.\n".into()),
    };
    let Some(str_end) = str_off.checked_add(str_size) else {
        return Some("partial: the section-name table offset does not fit. The separate debug file was not opened.\n".into());
    };
    let Some(strings) = bytes.get(str_off..str_end.min(bytes.len())) else {
        return Some("The section-name table was not captured. The separate debug file was not opened.\n".into());
    };
    if str_end > bytes.len() {
        return Some("partial: the section-name table extends past the captured bytes. The separate debug file was not opened.\n".into());
    }
    let mut found = None;
    let mut examined = 0usize;
    let limit = shnum.min(max_entries);
    for index in 0..limit {
        let Some(at) = scaled(shoff, index, shentsize) else {
            return Some("partial: a section header offset does not fit. The separate debug file was not opened.\n".into());
        };
        let Some(name_off) = u32(bytes, at) else {
            return Some("partial: a section header was not captured. The separate debug file was not opened.\n".into());
        };
        examined += 1;
        if c_text(strings, name_off as usize) == ".gnu_debuglink" {
            found = section_span(bytes, at, class, shentsize);
            break;
        }
    }
    let Some((off, size)) = found else {
        if examined < shnum {
            return Some(format!("partial: section budget {max_entries} examined {examined} of {shnum} headers, so a later .gnu_debuglink was not read. The separate debug file was not opened.\n"));
        }
        return Some("No .gnu_debuglink section was in the captured section headers. The separate debug file was not opened.\n".into());
    };
    let Some(body_end) = off.checked_add(size) else {
        return Some("partial: .gnu_debuglink offset does not fit. The separate debug file was not opened.\n".into());
    };
    let Some(body) = bytes.get(off..body_end.min(bytes.len())) else {
        return Some(".gnu_debuglink was declared outside the captured bytes. The separate debug file was not opened.\n".into());
    };
    if body_end > bytes.len() {
        return Some("partial: .gnu_debuglink extends past the captured bytes. The separate debug file was not opened.\n".into());
    }
    let name_end = body.iter().position(|byte| *byte == 0).unwrap_or(body.len());
    let file = String::from_utf8_lossy(&body[..name_end]);
    let crc_at = name_end.checked_add(4).map(|value| value & !3).unwrap_or(usize::MAX);
    let crc_value = if crc_at.checked_add(4).is_some_and(|end| end <= body.len()) { u32(body, crc_at) } else { None };
    let crc = crc_value.map(|value| format!("{value:#x}")).unwrap_or_else(|| "not captured".into());
    let note = candidate_note(&file, crc_value, candidate);
    Some(format!(".gnu_debuglink {file}; crc {crc}. {note}\n"))
}

struct Load {
    offset: u64,
    vaddr: u64,
    filesz: u64,
}

fn map_va(loads: &[Load], va: u64) -> Option<usize> {
    for load in loads {
        if va >= load.vaddr {
            let delta = va - load.vaddr;
            if delta < load.filesz {
                return usize::try_from(load.offset.checked_add(delta)?).ok();
            }
        }
    }
    None
}

fn named_bits(value: u64, bits: &[(u64, &str)]) -> String {
    let names: Vec<&str> = bits.iter().filter(|(bit, _)| value & bit != 0).map(|(_, name)| *name).collect();
    if names.is_empty() { "none".into() } else { names.join(" ") }
}

pub(crate) fn elf_dependencies(bytes: &[u8]) -> Option<String> {
    elf_dependencies_limited(bytes, RECORD_BUDGET, RECORD_BUDGET, RECORD_BUDGET)
}

pub(crate) fn elf_dependencies_limited(bytes: &[u8], max_needed: usize, max_versions: usize, max_imports: usize) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
        return None;
    }
    if bytes[5] != 1 {
        return Some("ELF endian is not little-endian, so dynamic dependencies were not read.\n".into());
    }
    let class = bytes[4];
    let max_needed = max_needed.clamp(1, RECORD_BUDGET);
    let max_versions = max_versions.clamp(1, RECORD_BUDGET);
    let max_imports = max_imports.clamp(1, RECORD_BUDGET);
    let (phoff_raw, phentsize, phnum, dyn_step) = if class == 2 {
        (u64::from_le_bytes(bytes.get(32..40)?.try_into().ok()?), u16(bytes, 54)? as usize, u16(bytes, 56)? as usize, 16usize)
    } else if class == 1 {
        (u32(bytes, 28)? as u64, u16(bytes, 42)? as usize, u16(bytes, 44)? as usize, 8usize)
    } else {
        return Some("ELF class is not 32 or 64, so dynamic dependencies were not read.\n".into());
    };
    let minimum = if class == 2 { 40 } else { 28 };
    if phentsize < minimum {
        return Some("ELF program header entry is shorter than the load fields. Dependencies were not inferred.\n".into());
    }
    let Some(phoff) = usize::try_from(phoff_raw).ok() else {
        return Some("partial: ELF program header offset does not fit. Dependencies were not inferred.\n".into());
    };
    let mut loads = Vec::new();
    let mut dynamic: Option<(usize, usize)> = None;
    let mut interps = Vec::new();
    let mut header_note = None;
    for index in 0..phnum {
        let Some(at) = scaled(phoff, index, phentsize) else {
            header_note = Some("partial: a program header offset does not fit");
            break;
        };
        let Some(header) = bytes_at(bytes, at, phentsize) else {
            header_note = Some("partial: a program header was not captured");
            break;
        };
        let kind = u32(header, 0).unwrap_or(0);
        let (offset, vaddr, filesz, flags) = if class == 2 {
            let Some(offset) = bytes_at(header, 8, 8).and_then(|raw| raw.try_into().ok()).map(u64::from_le_bytes) else {
                header_note = Some("partial: a program header field was not captured");
                break;
            };
            let Some(vaddr) = bytes_at(header, 16, 8).and_then(|raw| raw.try_into().ok()).map(u64::from_le_bytes) else {
                header_note = Some("partial: a program header field was not captured");
                break;
            };
            let Some(filesz) = bytes_at(header, 32, 8).and_then(|raw| raw.try_into().ok()).map(u64::from_le_bytes) else {
                header_note = Some("partial: a program header field was not captured");
                break;
            };
            (offset, vaddr, filesz, u32(header, 4).unwrap_or(0))
        } else {
            let Some(offset) = u32(header, 4) else {
                header_note = Some("partial: a program header field was not captured");
                break;
            };
            let Some(vaddr) = u32(header, 8) else {
                header_note = Some("partial: a program header field was not captured");
                break;
            };
            let Some(filesz) = u32(header, 16) else {
                header_note = Some("partial: a program header field was not captured");
                break;
            };
            (offset as u64, vaddr as u64, filesz as u64, u32(header, 24).unwrap_or(0))
        };
        let flag_text = named_bits(u64::from(flags), &[(4, "read"), (2, "write"), (1, "execute")]);
        if kind == 1 {
            loads.push(Load { offset, vaddr, filesz });
            if loads.len() <= 8 {
                interps.push(format!("PT_LOAD flags {flag_text}"));
            }
        } else if kind == 2 {
            match (usize::try_from(offset), usize::try_from(filesz)) {
                (Ok(file_at), Ok(size)) => dynamic = Some((file_at, size)),
                _ => header_note = Some("partial: the dynamic segment offset does not fit"),
            }
        } else if kind == 3 {
            let path = match usize::try_from(offset).ok().zip(usize::try_from(filesz).ok()).and_then(|(file_at, size)| {
                let end = file_at.checked_add(size)?;
                bytes.get(file_at..end.min(bytes.len())).map(|raw| {
                    let stop = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
                    String::from_utf8_lossy(&raw[..stop]).into_owned()
                })
            }) {
                Some(path) => path,
                None => "path was not captured".into(),
            };
            interps.push(format!("PT_INTERP {path} flags {flag_text}"));
        }
    }
    if dynamic.is_none() {
        if let Some(reason) = header_note {
            return Some(format!("{reason}. Dependencies were not inferred.\n"));
        }
        return Some("No dynamic program header was captured. Dependencies were not inferred.\n".into());
    }
    let (dyn_at, dyn_size) = dynamic.unwrap();
    let Some(table) = bytes.get(dyn_at..dyn_at.saturating_add(dyn_size)) else {
        return Some("The dynamic segment is outside the captured bytes.\n".into());
    };
    let mut strtab = None;
    let mut needed = Vec::new();
    let mut names = Vec::new();
    let mut init = None;
    let mut fini = None;
    let mut verneed = None;
    let mut verdef = None;
    let mut sysv_hash = None;
    let mut gnu_hash = None;
    let mut flags = None;
    let mut flags1 = None;
    let mut at = 0usize;
    let mut seen = 0usize;
    let mut import_note = None;
    let mut needed_note = false;
    let mut name_note = false;
    while seen < max_imports {
        let Some(next) = at.checked_add(dyn_step) else {
            import_note = Some("partial: a dynamic entry offset does not fit");
            break;
        };
        if next > table.len() {
            break;
        }
        let (tag, value) = if class == 2 {
            (i64::from_le_bytes(table[at..at + 8].try_into().ok()?), u64::from_le_bytes(table[at + 8..at + 16].try_into().ok()?))
        } else {
            (i64::from(i32::from_le_bytes(table[at..at + 4].try_into().ok()?)), u32(table, at + 4)? as u64)
        };
        if tag == 0 {
            break;
        }
        match tag {
            1 => {
                if needed.len() < max_needed {
                    needed.push(value);
                } else {
                    needed_note = true;
                }
            }
            5 => strtab = Some(value),
            12 => init = Some(value),
            13 => fini = Some(value),
            14 | 15 | 29 => {
                if names.len() < max_needed {
                    names.push((tag, value));
                } else {
                    name_note = true;
                }
            }
            30 => flags = Some(value),
            0x6fff_fffb => flags1 = Some(value),
            0x6fff_fffe => verneed = Some(value),
            0x6fff_fffc => verdef = Some(value),
            4 => sysv_hash = Some(value),
            0x6fff_fef5 => gnu_hash = Some(value),
            _ => {}
        }
        seen += 1;
        at = next;
        if seen == max_imports && next.checked_add(dyn_step).is_some_and(|end| end <= table.len()) {
            let more = if class == 2 {
                i64::from_le_bytes(table[next..next + 8].try_into().ok()?)
            } else {
                i64::from(i32::from_le_bytes(table[next..next + 4].try_into().ok()?))
            };
            if more != 0 {
                import_note = Some("partial: dynamic entry budget was exhausted");
            }
        }
    }
    let mut lines = vec!["ELF dynamic dependencies. The libraries were not loaded. Search paths were not used.".to_string()];
    lines.extend(interps);
    if let Some(reason) = header_note {
        lines.push(reason.into());
    }
    if let Some(value) = flags {
        lines.push(format!("DT_FLAGS {value:#x} {}", named_bits(value, &[(1, "origin"), (2, "symbolic"), (4, "text-reloc"), (8, "bind-now"), (16, "static-tls")])));
    }
    if let Some(value) = flags1 {
        lines.push(format!(
            "DT_FLAGS_1 {value:#x} {}",
            named_bits(value, &[(1, "now"), (2, "global"), (8, "no-delete"), (0x0800_0000, "pie")])
        ));
    }
    if let Some(value) = init {
        lines.push(format!("DT_INIT {value:#x}"));
    }
    if let Some(value) = fini {
        lines.push(format!("DT_FINI {value:#x}"));
    }
    for (va, gnu, label) in [(sysv_hash, false, "DT_HASH"), (gnu_hash, true, "DT_GNU_HASH")] {
        let Some(va) = va else { continue };
        let Some(file_at) = map_va(&loads, va) else {
            lines.push(format!("{label} is outside the captured loads"));
            continue;
        };
        let need = if gnu { 16 } else { 8 };
        if let Some(body) = bytes_at(bytes, file_at, need) {
            if let Some(line) = hash_header(body, gnu) {
                lines.push(line);
            }
        }
    }
    let Some(str_va) = strtab else {
        lines.push(format!("{} DT_NEEDED records were present, and DT_STRTAB was not captured.", needed.len()));
        if needed_note {
            lines.push(format!("partial: needed-library budget {max_needed} was exhausted"));
        }
        if let Some(reason) = import_note {
            lines.push(reason.into());
        }
        return Some(lines.join("\n"));
    };
    let mut imports = Vec::new();
    for offset in needed {
        let file_at = match map_va(&loads, str_va.saturating_add(offset)) {
            Some(file_at) => file_at,
            None => {
                lines.push(format!("DT_NEEDED offset {offset:#x} is outside the captured loads"));
                continue;
            }
        };
        let name = c_text(bytes, file_at);
        lines.push(format!("DT_NEEDED {name}"));
        imports.push(name);
    }
    if imports.is_empty() {
        lines.push("dynamic imports: none".into());
    } else {
        lines.push(format!("dynamic imports: {}", imports.join(", ")));
    }
    if needed_note {
        lines.push(format!("partial: needed-library budget {max_needed} was exhausted"));
    }
    if name_note {
        lines.push(format!("partial: dynamic name budget {max_needed} was exhausted"));
    }
    if let Some(reason) = import_note {
        lines.push(reason.into());
    }
    for (tag, offset) in names {
        let label = match tag {
            14 => "DT_SONAME",
            15 => "DT_RPATH",
            _ => "DT_RUNPATH",
        };
        let file_at = match map_va(&loads, str_va.saturating_add(offset)) {
            Some(file_at) => file_at,
            None => {
                lines.push(format!("{label} offset {offset:#x} is outside the captured loads"));
                continue;
            }
        };
        lines.push(format!("{label} {}", c_text(bytes, file_at)));
    }
    let mut versions_shown = 0usize;
    if let Some(va) = verneed {
        if versions_shown >= max_versions {
            lines.push(format!("partial: version budget {max_versions} was exhausted"));
        } else {
            versions_shown += 1;
            match (map_va(&loads, va), map_va(&loads, str_va)) {
                (Some(file_at), Some(str_file)) => {
                    if let Some(record) = bytes_at(bytes, file_at, 16) {
                        if let Some(line) = version_need(record, &bytes[str_file..]) {
                            lines.push(line);
                        }
                    }
                }
                _ => lines.push("DT_VERNEED is outside the captured loads".into()),
            }
        }
    }
    if let Some(va) = verdef {
        if versions_shown >= max_versions {
            lines.push(format!("partial: version budget {max_versions} was exhausted"));
        } else {
        match (map_va(&loads, va), map_va(&loads, str_va)) {
            (Some(file_at), Some(str_file)) => {
                let end = file_at.saturating_add(64).min(bytes.len());
                if let Some(record) = bytes.get(file_at..end) {
                    if let Some(line) = version_definition(record, &bytes[str_file..]) {
                        lines.push(line);
                    }
                }
            }
            _ => lines.push("DT_VERDEF is outside the captured loads".into()),
        }
        }
    }
    Some(lines.join("\n"))
}

pub(crate) fn version_need(record: &[u8], strings: &[u8]) -> Option<String> {
    if record.len() < 16 {
        return None;
    }
    let count = u16::from_le_bytes([record[2], record[3]]);
    let file_offset = u32::from_le_bytes([record[4], record[5], record[6], record[7]]) as usize;
    if file_offset >= strings.len() {
        return None;
    }
    let end = file_offset.saturating_add(64).min(strings.len());
    let name_bytes = &strings[file_offset..end];
    let name_bytes = match name_bytes.iter().position(|byte| *byte == 0) {
        Some(index) => &name_bytes[..index],
        None => name_bytes,
    };
    let file_name = String::from_utf8_lossy(name_bytes);
    Some(format!("version need {file_name} count {count}. Symbol versions were not resolved."))
}

pub(crate) fn version_definition(record: &[u8], strings: &[u8]) -> Option<String> {
    if record.len() < 20 {
        return None;
    }
    let index = u16::from_le_bytes([record[4], record[5]]);
    let hash = u32::from_le_bytes([record[8], record[9], record[10], record[11]]);
    let aux_offset = u32::from_le_bytes([record[12], record[13], record[14], record[15]]) as usize;
    let missing = format!("version definition index {index} hash 0x{hash:x}. The version name was not captured.");
    if aux_offset == 0 {
        return Some(missing);
    }
    let Some(name_bytes) = aux_offset.checked_add(4).and_then(|end| record.get(aux_offset..end)) else {
        return Some(missing);
    };
    let name_offset = u32::from_le_bytes([name_bytes[0], name_bytes[1], name_bytes[2], name_bytes[3]]) as usize;
    let Some(name_bytes) = strings.get(name_offset..) else {
        return Some(missing);
    };
    let name_bytes = &name_bytes[..name_bytes.len().min(64)];
    let name_len = name_bytes.iter().position(|byte| *byte == 0).unwrap_or(name_bytes.len());
    let name = String::from_utf8_lossy(&name_bytes[..name_len]);
    Some(format!("version definition index {index} hash 0x{hash:x} name {name}. Other versions were not walked."))
}

pub(crate) fn hash_header(body: &[u8], gnu: bool) -> Option<String> {
    let read = |at: usize| -> Option<u32> { u32(body, at) };
    if gnu {
        if body.len() < 16 {
            return None;
        }
        Some(format!(
            "GNU hash buckets {} symbol offset {} bloom words {} shift {}. Symbols were not resolved.",
            read(0)?,
            read(4)?,
            read(8)?,
            read(12)?
        ))
    } else {
        if body.len() < 8 {
            return None;
        }
        Some(format!("SysV hash buckets {} chains {}. Symbols were not resolved.", read(0)?, read(4)?))
    }
}

fn walk_resources(image: &Image<'_>, bytes: &[u8], root: u32, at: u32, depth: usize, lines: &mut Vec<String>, left: &mut usize) {
    if depth > 2 {
        lines.push("A deeper resource directory was not opened.".into());
        return;
    }
    let Some(off) = image.rva(at, 16) else {
        lines.push("A resource directory was outside the captured sections.".into());
        return;
    };
    let named = off.checked_add(12).and_then(|at| u16(bytes, at)).unwrap_or(0) as usize;
    let ids = off.checked_add(14).and_then(|at| u16(bytes, at)).unwrap_or(0) as usize;
    let entries = named.saturating_add(ids);
    let take = entries.min(*left);
    for index in 0..take {
        let Some(entry_rva) = (index as u32).checked_mul(8).and_then(|step| at.checked_add(16).and_then(|base| base.checked_add(step))) else {
            lines.push("A resource entry offset overflowed.".into());
            break;
        };
        let Some(entry) = image.rva(entry_rva, 8) else {
            lines.push("A resource entry was outside the captured sections.".into());
            break;
        };
        let name = u32(bytes, entry).unwrap_or(0);
        let offset = u32(bytes, entry + 4).unwrap_or(0);
        let label = if name & 0x8000_0000 != 0 { format!("name {:#x}", name & 0x7fff_ffff) } else { format!("id {name}") };
        *left = left.saturating_sub(1);
        if offset & 0x8000_0000 != 0 {
            match root.checked_add(offset & 0x7fff_ffff) {
                Some(child) => {
                    lines.push(format!("resource {label} directory"));
                    walk_resources(image, bytes, root, child, depth + 1, lines, left);
                }
                None => lines.push(format!("resource {label} directory offset overflowed")),
            }
        } else if let Some(data_rva) = root.checked_add(offset) {
            if let Some(data) = image.rva(data_rva, 8) {
                let payload_rva = u32(bytes, data).unwrap_or(0);
                let data_size = data.checked_add(4).and_then(|at| u32(bytes, at)).unwrap_or(0);
                lines.push(format!("resource {label} data RVA {payload_rva:#x} size {data_size}"));
            } else {
                lines.push(format!("resource {label} data entry was not captured"));
            }
        } else {
            lines.push(format!("resource {label} data offset overflowed"));
        }
    }
    if entries > take {
        lines.push(format!("Additional resource entries were not listed. Shown {take} of {entries}."));
    }
}

pub(crate) fn resources(bytes: &[u8], max_entries: usize) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(2) else {
        return Some("Resource directory is not in the declared data directories.\n".into());
    };
    if rva == 0 || size < 16 {
        return Some("Resource directory is absent or shorter than its header.\n".into());
    }
    let mut lines = vec![format!("Resource directory RVA {rva:#x} size {size}.")];
    let mut left = max_entries.clamp(1, 65_536);
    walk_resources(&image, bytes, rva, rva, 0, &mut lines, &mut left);
    Some(lines.join("\n"))
}

pub(crate) fn security_cookie(field: &[u8], wide: bool) -> Option<String> {
    if wide {
        if field.len() < 8 {
            return None;
        }
        let value = u64::from_le_bytes(field[0..8].try_into().ok()?);
        Some(format!("security cookie VA 0x{value:x}. The cookie value was not read."))
    } else {
        if field.len() < 4 {
            return None;
        }
        let value = u32::from_le_bytes(field[0..4].try_into().ok()?);
        Some(format!("security cookie VA 0x{value:x}. The cookie value was not read."))
    }
}

pub(crate) fn tls(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(9) else {
        return Some("TLS directory is not in the declared data directories.\n".into());
    };
    if rva == 0 || size < 4 {
        return Some("TLS directory is absent.\n".into());
    }
    let need = if image.wide { 40u32 } else { 24 };
    if size < need {
        return Some("TLS directory is shorter than its record.\n".into());
    }
    let Some(off) = image.rva(rva, need) else {
        return Some("TLS directory is outside the captured sections.\n".into());
    };
    super::tls_directory::tls_directory(&bytes[off..off + need as usize], image.wide)
}

pub(crate) fn tls_callback_text(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(9) else {
        return Some("TLS directory is not in the declared data directories. The callback was not called.\n".into());
    };
    let need = if image.wide { 32u32 } else { 16 };
    if rva == 0 || size < need {
        return Some("TLS directory is absent or shorter than its callback field. The callback was not called.\n".into());
    }
    let Some(off) = image.rva(rva, need) else {
        return Some("TLS directory is outside the captured sections. The callback was not called.\n".into());
    };
    let base = if image.wide {
        match optional_u64(bytes, 24, "PE image base")? {
            Ok(value) => value,
            Err(text) => return Some(text),
        }
    } else {
        match optional_u32(bytes, 28, "PE image base")? {
            Ok(value) => u64::from(value),
            Err(text) => return Some(text),
        }
    };
    let callbacks = if image.wide {
        u64::from_le_bytes(bytes.get(off + 24..off + 32)?.try_into().ok()?)
    } else {
        u64::from(u32(bytes, off + 12)?)
    };
    if callbacks == 0 {
        return Some("No PE TLS callback was declared. The callback was not called.\n".into());
    }
    if callbacks < base {
        return Some("The PE TLS callback list is outside the captured sections. The callback was not called.\n".into());
    }
    let Ok(callback_rva) = u32::try_from(callbacks - base) else {
        return Some("The PE TLS callback list is outside the captured sections. The callback was not called.\n".into());
    };
    let word = if image.wide { 8 } else { 4 };
    let Some(slot) = image.rva(callback_rva, word) else {
        return Some("The PE TLS callback list is outside the captured sections. The callback was not called.\n".into());
    };
    let address = if image.wide {
        u64::from_le_bytes(bytes.get(slot..slot + 8)?.try_into().ok()?)
    } else {
        u64::from(u32(bytes, slot)?)
    };
    if address == 0 {
        return Some("No PE TLS callback was declared. The callback was not called.\n".into());
    }
    Some(super::pe_tls_callback::pe_tls_callback(address))
}

pub(crate) fn tls_index_text(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(9) else {
        return Some("TLS directory is not in the declared data directories. The index was not read.\n".into());
    };
    let need = if image.wide { 24u32 } else { 12 };
    if rva == 0 || size < need {
        return Some("TLS directory is absent or shorter than its index. The index was not read.\n".into());
    }
    let Some(off) = image.rva(rva, need) else {
        return Some("TLS directory is outside the captured sections. The index was not read.\n".into());
    };
    let address = if image.wide {
        u64::from_le_bytes(bytes.get(off + 16..off + 24)?.try_into().ok()?)
    } else {
        u64::from(u32(bytes, off + 8)?)
    };
    Some(super::pe_tls_index::pe_tls_index(address))
}

pub(crate) fn bound_imports(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(11) else {
        return Some("Bound-import directory is not in the declared data directories.\n".into());
    };
    if rva == 0 || size < 8 {
        return Some("Bound-import directory is absent.\n".into());
    }
    let need = size.min(4096);
    let Some(off) = image.rva(rva, need) else {
        return Some("Bound-import directory is outside the captured sections.\n".into());
    };
    let end = off + need as usize;
    Some(super::bound_import::bound_import(&bytes[off..end.min(bytes.len())]))
}

pub(crate) fn load_config(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(10) else {
        return Some("Load-config directory is not in the declared data directories.\n".into());
    };
    if rva == 0 || size < 4 {
        return Some("Load-config directory is absent.\n".into());
    }
    let Some(off) = image.rva(rva, 4) else {
        return Some("Load-config directory is outside the captured sections.\n".into());
    };
    let declared = u32(bytes, off).unwrap_or(0);
    let mut line = format!("Load-config RVA {rva:#x} directory bytes {size} structure size {declared}.");
    if declared >= 8 {
        if let Some(timestamp_rva) = rva.checked_add(4) {
            if let Some(at) = image.rva(timestamp_rva, 4) {
                if let Some(timestamp) = u32(bytes, at) {
                    line.push_str(&format!(" timestamp {timestamp:#x}."));
                }
            }
        }
    }
    let cookie_at = if image.wide { 96u32 } else { 60 };
    let cookie_width = if image.wide { 8u32 } else { 4 };
    if declared >= cookie_at + cookie_width && size >= cookie_at + cookie_width {
        if let Some(cookie_rva) = rva.checked_add(cookie_at) {
            if let Some(at) = image.rva(cookie_rva, cookie_width) {
                if let Some(cookie) = bytes_at(bytes, at, cookie_width as usize) {
                    if let Some(text) = security_cookie(cookie, image.wide) {
                        line.push(' ');
                        line.push_str(&text);
                    }
                }
            }
        }
    }
    let guard_at = if image.wide { 144u32 } else { 88 };
    if declared >= guard_at + 4 && size >= guard_at + 4 {
        if let Some(guard_rva) = rva.checked_add(guard_at) {
            if let Some(at) = image.rva(guard_rva, 4) {
                if let Some(flags) = u32(bytes, at) {
                    line.push_str(&format!(" guard flags {flags:#x}. The flag bits were not executed."));
                }
            }
        }
    }
    line.push_str(" TLS callbacks were not listed. The image was not executed.");
    Some(line)
}

pub(crate) fn beam_chunks(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 12 || &bytes[..4] != b"FOR1" || &bytes[8..12] != b"BEAM" {
        return None;
    }
    let mut lines = vec!["BEAM container. Bytecode was not executed.".to_string()];
    let mut at = 12usize;
    let mut seen = 0usize;
    while at + 8 <= bytes.len() && seen < 32 {
        let name = String::from_utf8_lossy(&bytes[at..at + 4]).into_owned();
        let size = u32::from_be_bytes(bytes[at + 4..at + 8].try_into().ok()?) as usize;
        lines.push(format!("chunk {name} {size} bytes"));
        seen += 1;
        at = at.saturating_add(8).saturating_add((size + 3) & !3);
    }
    Some(lines.join("\n"))
}

pub(crate) fn first_die(body: &[u8], version: u16) -> Option<String> {
    if !(2..=4).contains(&version) {
        return Some("This DWARF version was not used to read the first entry. Attributes were not decoded.".to_string());
    }
    if body.len() < 12 {
        return None;
    }
    let mut code: u64 = 0;
    let mut shift = 0u32;
    let mut finished = false;
    for index in 0..4 {
        let Some(&byte) = body.get(11 + index) else { break };
        code |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            finished = true;
            break;
        }
        shift += 7;
    }
    if !finished {
        return Some("The first DWARF abbreviation code did not finish within 4 bytes. Attributes were not decoded.".to_string());
    }
    if code == 0 {
        Some("The first DWARF entry is a null entry. Attributes were not decoded.".to_string())
    } else {
        Some(format!("The first DWARF entry uses abbreviation {code}. Attributes were not decoded."))
    }
}

pub(crate) fn first_attribute(body: &[u8]) -> Option<String> {
    fn read_uleb128(body: &[u8], offset: &mut usize) -> Option<u64> {
        let mut value = 0u64;
        let mut shift = 0u32;
        for _ in 0..4 {
            let byte = *body.get(*offset)?;
            *offset += 1;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Some(value);
            }
            shift += 7;
        }
        None
    }
    let mut offset = 0usize;
    let attribute = read_uleb128(body, &mut offset)?;
    let form = read_uleb128(body, &mut offset)?;
    if attribute == 0 && form == 0 {
        return Some("The first abbreviation has no attributes. Attribute values were not decoded.".to_string());
    }
    Some(format!("The first attribute is {attribute} form {form}. Later attributes and values were not decoded."))
}

pub(crate) fn first_abbrev(body: &[u8]) -> Option<String> {
    fn read_uleb128(body: &[u8], offset: &mut usize) -> Option<u64> {
        let mut value = 0u64;
        let mut shift = 0u32;
        for _ in 0..4 {
            let byte = *body.get(*offset)?;
            *offset += 1;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Some(value);
            }
            shift += 7;
        }
        None
    }
    let mut offset = 0usize;
    let code = read_uleb128(body, &mut offset)?;
    if code == 0 {
        return Some("The first abbreviation declaration is empty. Attribute forms were not decoded.".to_string());
    }
    let tag = read_uleb128(body, &mut offset)?;
    let children = *body.get(offset)?;
    let children_text = if children == 1 { "yes" } else { "no" };
    let mut text = format!("Abbreviation {code} tag {tag} children {children_text}.");
    if let Some(line) = first_attribute(&body[offset + 1..]) {
        text.push(' ');
        text.push_str(&line);
    } else {
        text.push_str(" Attribute forms were not decoded.");
    }
    Some(text)
}

pub(crate) fn dwarf_header(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
        return None;
    }
    if bytes[5] != 1 {
        return Some("ELF endian is not little-endian, so the DWARF header was not read. DIEs were not decoded.\n".into());
    }
    let info = match take_section(bytes, ".debug_info", "No .debug_info section was in the captured section headers. DIEs were not decoded.\n")? {
        Ok(span) => span,
        Err(text) => return Some(text),
    };
    let Some(body) = bytes.get(info.0..info.0.saturating_add(info.1)) else {
        return Some(".debug_info was declared outside the captured bytes. DIEs were not decoded.\n".into());
    };
    if body.len() < 11 {
        return Some(".debug_info is shorter than a compile-unit header. DIEs were not decoded.\n".into());
    }
    let _length = u32(body, 0).unwrap_or(0);
    let version = u16(body, 4).unwrap_or(0);
    if !(2..=5).contains(&version) {
        return Some(format!(".debug_info version {version} is outside DWARF 2 through 5. DIEs were not decoded.\n"));
    }
    let (abbrev, address) = if version >= 5 && body.len() >= 12 {
        (u32(body, 8).unwrap_or(0), body[11])
    } else {
        (u32(body, 6).unwrap_or(0), body.get(10).copied().unwrap_or(0))
    };
    let entry = first_die(body, version).unwrap_or_else(|| "The first DWARF entry was not captured. Attributes were not decoded.".to_string());
    let mut text = format!("DWARF compile unit version {version}; abbreviation offset {abbrev:#x}; address size {address}. {entry}");
    if let Some(Ok((off, size))) = take_section(bytes, ".debug_abbrev", "") {
        if let Some(abbrev_body) = bytes.get(off..off.saturating_add(size)) {
            if let Some(line) = first_abbrev(abbrev_body) {
                text.push(' ');
                text.push_str(&line);
            }
        }
    }
    text.push('\n');
    Some(text)
}

pub(crate) fn elf_symbols(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
        return None;
    }
    if bytes[5] != 1 {
        return Some("ELF endian is not little-endian, so dynamic symbols were not read.\n".into());
    }
    let class = bytes[4];
    let step = if class == 2 { 24 } else if class == 1 { 16 } else {
        return Some("ELF class is not 32 or 64, so symbols were not read.\n".into());
    };
    let mut lines = vec!["ELF symbols. These are declared names, not recovered procedures.".to_string()];
    let mut any = false;
    for (table_name, string_name, label) in [(".dynsym", ".dynstr", "dynamic"), (".symtab", ".strtab", "static")] {
        let sym = match section_by_name(bytes, table_name) {
            SectionHit::Found(off, size) => (off, size),
            SectionHit::Absent => continue,
            SectionHit::Incomplete(reason) => {
                lines.push(format!("partial: {reason}."));
                any = true;
                continue;
            }
        };
        let strs = match section_by_name(bytes, string_name) {
            SectionHit::Found(off, size) => (off, size),
            SectionHit::Absent => {
                lines.push(format!("{label} table {table_name} has no {string_name} section."));
                any = true;
                continue;
            }
            SectionHit::Incomplete(reason) => {
                lines.push(format!("partial: {reason}."));
                any = true;
                continue;
            }
        };
        let Some(table) = bytes.get(sym.0..sym.0.saturating_add(sym.1)) else {
            lines.push(format!("{table_name} was declared outside the captured bytes."));
            any = true;
            continue;
        };
        let Some(strings) = bytes.get(strs.0..strs.0.saturating_add(strs.1)) else {
            lines.push(format!("{string_name} was declared outside the captured bytes."));
            any = true;
            continue;
        };
        any = true;
        let mut shown = 0usize;
        let mut at = 0usize;
        while at.checked_add(step).is_some_and(|end| end <= table.len()) && shown < 64 {
            let name_off = u32(table, at).unwrap_or(0) as usize;
            let value = if class == 2 {
                u64::from_le_bytes(table.get(at + 8..at + 16).and_then(|raw| raw.try_into().ok()).unwrap_or([0; 8]))
            } else {
                at.checked_add(4).and_then(|field| u32(table, field)).unwrap_or(0) as u64
            };
            if name_off != 0 {
                lines.push(format!("{label} symbol {} value {value:#x}", c_text(strings, name_off)));
                shown += 1;
            }
            at += step;
        }
        if shown == 64 && at.checked_add(step).is_some_and(|end| end <= table.len()) {
            lines.push("partial: symbol budget 64 was exhausted".into());
        }
        if shown == 0 {
            lines.push(format!("No named {label} symbols were captured."));
        }
    }
    if !any {
        lines.push("No .dynsym or .symtab section was in the captured section headers.".into());
    }
    Some(lines.join("\n"))
}

enum SectionHit {
    Found(usize, usize),
    Absent,
    Incomplete(&'static str),
}

fn section_by_name(bytes: &[u8], wanted: &str) -> SectionHit {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return SectionHit::Absent;
    }
    let class = bytes[4];
    let (shoff_raw, shentsize, shnum, shstrndx) = if class == 2 {
        (u64::from_le_bytes(bytes.get(40..48).and_then(|raw| raw.try_into().ok()).unwrap_or([0; 8])), u16(bytes, 58).unwrap_or(0) as usize, u16(bytes, 60).unwrap_or(0) as usize, u16(bytes, 62).unwrap_or(0) as usize)
    } else if class == 1 {
        (u32(bytes, 32).unwrap_or(0) as u64, u16(bytes, 46).unwrap_or(0) as usize, u16(bytes, 48).unwrap_or(0) as usize, u16(bytes, 50).unwrap_or(0) as usize)
    } else {
        return SectionHit::Absent;
    };
    let minimum = if class == 2 { 40 } else { 24 };
    if shentsize < minimum {
        return SectionHit::Incomplete("ELF section entry is shorter than the file span fields");
    }
    if shnum == 0 || shstrndx >= shnum {
        return SectionHit::Absent;
    }
    let Some(shoff) = usize::try_from(shoff_raw).ok() else {
        return SectionHit::Incomplete("the section header offset does not fit");
    };
    let Some(name_header) = scaled(shoff, shstrndx, shentsize) else {
        return SectionHit::Incomplete("the section-name header offset does not fit");
    };
    let Some((str_off, str_size)) = section_span(bytes, name_header, class, shentsize) else {
        return SectionHit::Incomplete("the section-name table was not captured");
    };
    let Some(str_end) = str_off.checked_add(str_size) else {
        return SectionHit::Incomplete("the section-name table offset does not fit");
    };
    let Some(strings) = bytes.get(str_off..str_end.min(bytes.len())) else {
        return SectionHit::Incomplete("the section-name table was not captured");
    };
    if str_end > bytes.len() {
        return SectionHit::Incomplete("the section-name table extends past the captured bytes");
    }
    for index in 0..shnum {
        let Some(at) = scaled(shoff, index, shentsize) else {
            return SectionHit::Incomplete("a section header offset does not fit");
        };
        let Some(name_off) = u32(bytes, at) else {
            return SectionHit::Incomplete("a section header was not captured");
        };
        if c_text(strings, name_off as usize) == wanted {
            return match section_span(bytes, at, class, shentsize) {
                Some((off, size)) => SectionHit::Found(off, size),
                None => SectionHit::Incomplete("the named section extent was not captured"),
            };
        }
    }
    SectionHit::Absent
}

fn take_section(bytes: &[u8], wanted: &str, missing: &str) -> Option<Result<(usize, usize), String>> {
    if bytes.len() < 4 || &bytes[..4] != b"\x7fELF" {
        return None;
    }
    Some(match section_by_name(bytes, wanted) {
        SectionHit::Found(off, size) => Ok((off, size)),
        SectionHit::Absent => Err(missing.into()),
        SectionHit::Incomplete(reason) => Err(format!("partial: {reason}.\n")),
    })
}

pub(crate) fn gnu_symbol_versions(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
        return None;
    }
    let (off, size) = match take_section(bytes, ".gnu.version", "No .gnu.version section was in the captured section headers.\nSymbol versions were not resolved.\n")? {
        Ok(span) => span,
        Err(text) => return Some(text),
    };
    let Some(body) = bytes.get(off..off.saturating_add(size)) else {
        return Some(".gnu.version was declared outside the captured bytes.\nSymbol versions were not resolved.\n".into());
    };
    Some(super::symbol_versions::symbol_versions(body))
}

pub(crate) fn comment_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
        return None;
    }
    let (off, size) = match take_section(bytes, ".comment", "No .comment section was in the captured section headers.\nThe comment was not treated as a build identity.\n")? {
        Ok(span) => span,
        Err(text) => return Some(text),
    };
    let Some(body) = bytes.get(off..off.saturating_add(size)) else {
        return Some(".comment was declared outside the captured bytes.\nThe comment was not treated as a build identity.\n".into());
    };
    Some(super::comment_section::comment_section(body))
}

pub(crate) fn interpreter_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
        return None;
    }
    if bytes[5] != 1 {
        return Some("ELF endian is not little-endian, so the interpreter path was not read. The interpreter was not executed.\n".into());
    }
    let class = bytes[4];
    let (phoff_raw, phentsize, phnum) = if class == 2 {
        (u64::from_le_bytes(bytes.get(32..40)?.try_into().ok()?), u16(bytes, 54)? as usize, u16(bytes, 56)? as usize)
    } else if class == 1 {
        (u32(bytes, 28)? as u64, u16(bytes, 42)? as usize, u16(bytes, 44)? as usize)
    } else {
        return Some("ELF class is not 32 or 64, so the interpreter path was not read. The interpreter was not executed.\n".into());
    };
    let minimum = if class == 2 { 40 } else { 20 };
    if phentsize < minimum {
        return Some("ELF program header entry is shorter than the interpreter fields. The interpreter was not executed.\n".into());
    }
    let Some(phoff) = usize::try_from(phoff_raw).ok() else {
        return Some("partial: ELF program header offset does not fit. The interpreter was not executed.\n".into());
    };
    let mut examined = 0usize;
    for index in 0..phnum {
        let Some(at) = scaled(phoff, index, phentsize) else {
            return Some("partial: a program header offset does not fit. The interpreter was not executed.\n".into());
        };
        if bytes_at(bytes, at, phentsize).is_none() {
            return Some(format!("partial: program header {index} of {phnum} was not captured. The interpreter was not executed.\n"));
        }
        examined += 1;
        if u32(bytes, at).unwrap_or(0) != 3 {
            continue;
        }
        let (offset, size) = if class == 2 {
            let Some(offset_raw) = bytes_at(bytes, at.checked_add(8)?, 8) else {
                return Some("partial: the interpreter offset was not captured. The interpreter was not executed.\n".into());
            };
            let Some(size_raw) = bytes_at(bytes, at.checked_add(32)?, 8) else {
                return Some("partial: the interpreter size was not captured. The interpreter was not executed.\n".into());
            };
            (usize::try_from(u64::from_le_bytes(offset_raw.try_into().ok()?)).ok(), usize::try_from(u64::from_le_bytes(size_raw.try_into().ok()?)).ok())
        } else {
            (u32(bytes, at.checked_add(4)?).map(|value| value as usize), u32(bytes, at.checked_add(16)?).map(|value| value as usize))
        };
        let (Some(offset), Some(size)) = (offset, size) else {
            return Some("partial: the interpreter offset does not fit. The interpreter was not executed.\n".into());
        };
        let end = offset.saturating_add(size).min(bytes.len());
        let path = if offset < end {
            let raw = &bytes[offset..end];
            let stop = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
            String::from_utf8_lossy(&raw[..stop]).into_owned()
        } else {
            String::new()
        };
        return Some(super::interpreter::interpreter(&path));
    }
    if examined < phnum {
        return Some("partial: program headers were not fully examined. The interpreter was not executed.\n".into());
    }
    Some("No PT_INTERP program header was captured. The interpreter was not executed.\n".into())
}

pub(crate) fn rich_text(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let _ = image;
    let pe = u32(bytes, 0x3c)? as usize;
    let stub = &bytes[..pe.min(bytes.len())];
    Some(super::rich_header::rich_header(stub))
}

pub(crate) fn frame_header_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
        return None;
    }
    let (off, size) = match take_section(bytes, ".eh_frame_hdr", "No .eh_frame_hdr section was in the captured section headers. The frame table was not decoded.\n")? {
        Ok(span) => span,
        Err(text) => return Some(text),
    };
    let Some(body) = bytes.get(off..off.saturating_add(size)) else {
        return Some(".eh_frame_hdr was declared outside the captured bytes. The frame table was not decoded.\n".into());
    };
    Some(super::eh_frame_hdr::eh_frame_hdr(body))
}

pub(crate) fn coff_symbol_text(bytes: &[u8]) -> Option<String> {
    let _ = image(bytes)?;
    let pe = u32(bytes, 0x3c)? as usize;
    let pointer = u32(bytes, pe + 12)? as usize;
    let count = u32(bytes, pe + 16)? as usize;
    if pointer == 0 || count == 0 {
        return Some("No COFF symbol table was declared.\nThese are declared names, not recovered procedures.".into());
    }
    let shown = count.min(64);
    let bytes_needed = shown.saturating_mul(18);
    let Some(symbols) = bytes.get(pointer..pointer.saturating_add(bytes_needed).min(bytes.len())) else {
        return Some("The COFF symbol table is outside the captured bytes.\nThese are declared names, not recovered procedures.".into());
    };
    let string_at = pointer.saturating_add(count.saturating_mul(18));
    let strings = bytes.get(string_at..).unwrap_or(&[]);
    Some(super::coff_symbols::coff_symbols(symbols, strings))
}

pub(crate) fn clr_text(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(14) else {
        return Some("CLR directory is not in the declared data directories.\n".into());
    };
    if rva == 0 || size < 16 {
        return Some("CLR directory is absent or shorter than its header.\n".into());
    }
    let Some(off) = image.rva(rva, 16) else {
        return Some("CLR directory is outside the captured sections.\n".into());
    };
    super::com_descriptor::com_descriptor(&bytes[off..off + 16])
}

pub(crate) fn checksum_text(bytes: &[u8]) -> Option<String> {
    Some(match optional_u32(bytes, 64, "PE checksum")? {
        Ok(value) => super::pe_checksum::pe_checksum(value),
        Err(text) => text,
    })
}

pub(crate) fn elf_abi_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 16 || &bytes[..4] != b"\x7fELF" {
        return None;
    }
    Some(super::elf_abi::elf_abi(bytes[7], bytes[8]))
}

pub(crate) fn subsystem_text(bytes: &[u8]) -> Option<String> {
    Some(match optional_u16(bytes, 68, "PE subsystem")? {
        Ok(value) => super::pe_subsystem::pe_subsystem(value),
        Err(text) => text,
    })
}

pub(crate) fn elf_machine_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
        return None;
    }
    if bytes[5] != 1 {
        return Some("ELF endian is not little-endian, so the machine was not read. The entry was not called.\n".into());
    }
    let kind = u16(bytes, 16)?;
    let machine = u16(bytes, 18)?;
    let entry = if bytes[4] == 2 {
        u64::from_le_bytes(bytes.get(24..32)?.try_into().ok()?)
    } else if bytes[4] == 1 {
        u32(bytes, 24)? as u64
    } else {
        return Some("ELF class is not 32 or 64, so the machine was not read. The entry was not called.\n".into());
    };
    Some(super::elf_machine::elf_machine(kind, machine, entry))
}

pub(crate) fn rela_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some("No ELF64 RELA section was read. The relocation was not applied.\n".into()) } else { None };
    }
    let class = bytes[4];
    let (shoff_raw, shentsize, shnum) = if class == 2 {
        (u64::from_le_bytes(bytes.get(40..48)?.try_into().ok()?), u16(bytes, 58)? as usize, u16(bytes, 60)? as usize)
    } else if class == 1 {
        return Some("ELF32 RELA records were not read. The relocation was not applied.\n".into());
    } else {
        return Some("ELF class is not 64, so RELA records were not read. The relocation was not applied.\n".into());
    };
    if shentsize < 40 {
        return Some("ELF section entry is shorter than the relocation fields. The relocation was not applied.\n".into());
    }
    let Some(shoff) = usize::try_from(shoff_raw).ok() else {
        return Some("partial: ELF section offset does not fit. The relocation was not applied.\n".into());
    };
    for index in 0..shnum {
        let Some(at) = scaled(shoff, index, shentsize) else {
            return Some("partial: a section header offset does not fit. The relocation was not applied.\n".into());
        };
        if u32(bytes, at.checked_add(4)?) != Some(4) {
            continue;
        }
        let Some(offset_raw) = bytes_at(bytes, at.checked_add(24)?, 8) else {
            return Some("partial: a RELA section offset was not captured. The relocation was not applied.\n".into());
        };
        let Some(size_raw) = bytes_at(bytes, at.checked_add(32)?, 8) else {
            return Some("partial: a RELA section size was not captured. The relocation was not applied.\n".into());
        };
        let Ok(offset) = usize::try_from(u64::from_le_bytes(offset_raw.try_into().ok()?)) else {
            return Some("partial: a RELA section offset does not fit. The relocation was not applied.\n".into());
        };
        let Ok(size) = usize::try_from(u64::from_le_bytes(size_raw.try_into().ok()?)) else {
            return Some("partial: a RELA section size does not fit. The relocation was not applied.\n".into());
        };
        let shown = size.min(24);
        let Some(entry_end) = offset.checked_add(shown) else {
            return Some("partial: a RELA section offset does not fit. The relocation was not applied.\n".into());
        };
        let Some(entry) = bytes.get(offset..entry_end) else {
            return Some("The RELA section is outside the captured bytes. The relocation was not applied.\n".into());
        };
        return super::rela_addend::rela_addend(entry).or_else(|| Some("The RELA record is shorter than 24 bytes. The relocation was not applied.\n".into()));
    }
    if table_beyond_capture(bytes, shoff, shentsize, shnum) {
        return Some("The ELF section header table extends past the examined prefix, so the RELA section was not examined. It may be declared beyond the prefix. The relocation was not applied.\n".into());
    }
    Some("No RELA section was in the captured section headers. The relocation was not applied.\n".into())
}

pub(crate) fn gnu_stack_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some("ELF endian is not little-endian, so the GNU stack was not read. The stack permissions were not applied.\n".into()) } else { None };
    }
    let class = bytes[4];
    let (phoff_raw, phentsize, phnum, flags_at) = if class == 2 {
        (u64::from_le_bytes(bytes.get(32..40)?.try_into().ok()?), u16(bytes, 54)? as usize, u16(bytes, 56)? as usize, 4usize)
    } else if class == 1 {
        (u32(bytes, 28)? as u64, u16(bytes, 42)? as usize, u16(bytes, 44)? as usize, 24usize)
    } else {
        return Some("ELF class is not 32 or 64, so the GNU stack was not read. The stack permissions were not applied.\n".into());
    };
    if phentsize < flags_at + 4 {
        return Some("ELF program header entry is shorter than the stack flags. The stack permissions were not applied.\n".into());
    }
    let Some(phoff) = usize::try_from(phoff_raw).ok() else {
        return Some("partial: ELF program header offset does not fit. The stack permissions were not applied.\n".into());
    };
    for index in 0..phnum {
        let Some(at) = scaled(phoff, index, phentsize) else {
            return Some("partial: a program header offset does not fit. The stack permissions were not applied.\n".into());
        };
        if bytes_at(bytes, at, phentsize).is_none() {
            return Some("partial: a program header was not captured. The stack permissions were not applied.\n".into());
        }
        if u32(bytes, at) == Some(0x6474_e551) {
            let flags = at.checked_add(flags_at).and_then(|field| u32(bytes, field)).unwrap_or(0);
            return Some(super::gnu_stack::gnu_stack(flags));
        }
    }
    Some("No PT_GNU_STACK program header was captured. The stack permissions were not applied.\n".into())
}

pub(crate) fn coff_time_text(bytes: &[u8]) -> Option<String> {
    let _ = image(bytes)?;
    let pe = u32(bytes, 0x3c)? as usize;
    let value = u32(bytes, pe + 8)?;
    Some(super::coff_time::coff_time(value))
}

pub(crate) fn image_base_text(bytes: &[u8]) -> Option<String> {
    let wide = image(bytes)?.wide;
    let value = if wide {
        match optional_u64(bytes, 24, "PE image base")? {
            Ok(value) => value,
            Err(text) => return Some(text),
        }
    } else {
        match optional_u32(bytes, 28, "PE image base")? {
            Ok(value) => value as u64,
            Err(text) => return Some(text),
        }
    };
    Some(super::image_base::image_base(value, wide))
}

pub(crate) fn build_id_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
        return None;
    }
    let (off, size) = match take_section(bytes, ".note.gnu.build-id", "No .note.gnu.build-id section was in the captured section headers.\nThe build id was not used to fetch a file.\n")? {
        Ok(span) => span,
        Err(text) => return Some(text),
    };
    let Some(note) = bytes.get(off..off.saturating_add(size)) else {
        return Some(".note.gnu.build-id was declared outside the captured bytes.\nThe build id was not used to fetch a file.\n".into());
    };
    Some(super::build_id::build_id(note))
}

pub(crate) fn flags_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some("ELF endian is not little-endian, so DT_FLAGS_1 was not read. The flags were not applied.\n".into()) } else { None };
    }
    let class = bytes[4];
    let (phoff_raw, phentsize, phnum, step) = if class == 2 {
        (u64::from_le_bytes(bytes.get(32..40)?.try_into().ok()?), u16(bytes, 54)? as usize, u16(bytes, 56)? as usize, 16usize)
    } else if class == 1 {
        (u32(bytes, 28)? as u64, u16(bytes, 42)? as usize, u16(bytes, 44)? as usize, 8usize)
    } else {
        return Some("ELF class is not 32 or 64, so DT_FLAGS_1 was not read. The flags were not applied.\n".into());
    };
    let minimum = if class == 2 { 40 } else { 20 };
    if phentsize < minimum {
        return Some("ELF program header entry is shorter than the dynamic fields. The flags were not applied.\n".into());
    }
    let Some(phoff) = usize::try_from(phoff_raw).ok() else {
        return Some("partial: ELF program header offset does not fit. The flags were not applied.\n".into());
    };
    let mut dynamic = None;
    for index in 0..phnum {
        let Some(at) = scaled(phoff, index, phentsize) else {
            return Some("partial: a program header offset does not fit. The flags were not applied.\n".into());
        };
        if u32(bytes, at) != Some(2) {
            continue;
        }
        dynamic = Some(if class == 2 {
            let offset = usize::try_from(u64::from_le_bytes(bytes_at(bytes, at.checked_add(8)?, 8)?.try_into().ok()?)).ok();
            let size = usize::try_from(u64::from_le_bytes(bytes_at(bytes, at.checked_add(32)?, 8)?.try_into().ok()?)).ok();
            match (offset, size) {
                (Some(offset), Some(size)) => (offset, size),
                _ => return Some("partial: the dynamic segment offset does not fit. The flags were not applied.\n".into()),
            }
        } else {
            (u32(bytes, at.checked_add(4)?)? as usize, u32(bytes, at.checked_add(16)?)? as usize)
        });
    }
    let Some((offset, size)) = dynamic else {
        if table_beyond_capture(bytes, phoff, phentsize, phnum) {
            return Some("The ELF program header table extends past the examined prefix, so the dynamic program header was not examined. It may be declared beyond the prefix. The flags were not applied.\n".into());
        }
        return Some("No dynamic program header was captured. The flags were not applied.\n".into());
    };
    let Some(table) = bytes.get(offset..offset.saturating_add(size)) else {
        return Some("The dynamic segment is outside the captured bytes. The flags were not applied.\n".into());
    };
    let mut at = 0usize;
    while at.checked_add(step).is_some_and(|end| end <= table.len()) {
        let (tag, value) = if class == 2 {
            (i64::from_le_bytes(table.get(at..at + 8)?.try_into().ok()?), u64::from_le_bytes(table.get(at + 8..at + 16)?.try_into().ok()?))
        } else {
            (i64::from(i32::from_le_bytes(table.get(at..at + 4)?.try_into().ok()?)), u32(table, at + 4)? as u64)
        };
        if tag == 0 {
            break;
        }
        if tag == 0x6fff_fffb {
            return Some(super::dt_flags::dt_flags(value));
        }
        at += step;
    }
    Some("No DT_FLAGS_1 record was captured. The flags were not applied.\n".into())
}

pub(crate) fn file_chars_text(bytes: &[u8]) -> Option<String> {
    let _ = image(bytes)?;
    let pe = u32(bytes, 0x3c)? as usize;
    Some(super::pe_file_chars::pe_file_chars(u16(bytes, pe + 22)?))
}

pub(crate) fn section_count_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some("ELF endian is not little-endian, so the section count was not read. Section contents were not decoded from this count.\n".into()) } else { None };
    }
    let (count, names) = if bytes[4] == 2 {
        (u16(bytes, 60)?, u16(bytes, 62)?)
    } else if bytes[4] == 1 {
        (u16(bytes, 48)?, u16(bytes, 50)?)
    } else {
        return Some("ELF class is not 32 or 64, so the section count was not read. Section contents were not decoded from this count.\n".into());
    };
    Some(super::elf_sections::elf_sections(count, names))
}

pub(crate) fn export_base_text(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(0) else {
        return Some("Export directory is not in the declared data directories.\n".into());
    };
    if rva == 0 || size < 24 {
        return Some("Export directory is absent or shorter than its ordinal base.\n".into());
    }
    let Some(off) = image.rva(rva, 24) else {
        return Some("Export directory is outside the captured sections.\n".into());
    };
    Some(super::export_ordinal::export_ordinal(u32(bytes, off + 16)?, u32(bytes, off + 20)?))
}

fn optional_field<'a>(bytes: &'a [u8], field: usize, len: usize, what: &str) -> Option<Result<&'a [u8], String>> {
    let _ = image(bytes)?;
    let pe = u32(bytes, 0x3c)? as usize;
    let size = u16(bytes, pe.checked_add(20)?)? as usize;
    let optional = pe.checked_add(24)?;
    let Some(at) = optional.checked_add(field) else {
        return Some(Err(format!("{what} sits outside the declared optional header, so it was not read.\n")));
    };
    let Some(end) = at.checked_add(len) else {
        return Some(Err(format!("{what} sits outside the declared optional header, so it was not read.\n")));
    };
    if end > optional.saturating_add(size) {
        return Some(Err(format!("{what} sits outside the declared optional header, so it was not read.\n")));
    }
    match bytes.get(at..end) {
        Some(raw) => Some(Ok(raw)),
        None => Some(Err(format!("{what} was not captured.\n"))),
    }
}

fn optional_u16(bytes: &[u8], field: usize, what: &str) -> Option<Result<u16, String>> {
    Some(match optional_field(bytes, field, 2, what)? {
        Ok(raw) => Ok(u16::from_le_bytes([raw[0], raw[1]])),
        Err(text) => Err(text),
    })
}

fn optional_u32(bytes: &[u8], field: usize, what: &str) -> Option<Result<u32, String>> {
    Some(match optional_field(bytes, field, 4, what)? {
        Ok(raw) => Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])),
        Err(text) => Err(text),
    })
}

fn optional_u64(bytes: &[u8], field: usize, what: &str) -> Option<Result<u64, String>> {
    Some(match optional_field(bytes, field, 8, what)? {
        Ok(raw) => Ok(u64::from_le_bytes(raw.try_into().ok()?)),
        Err(text) => Err(text),
    })
}

pub(crate) fn dll_chars_text(bytes: &[u8]) -> Option<String> {
    Some(match optional_u16(bytes, 70, "PE DLL characteristics")? {
        Ok(flags) => super::pe_dll_chars::pe_dll_chars(flags),
        Err(text) => text,
    })
}

pub(crate) fn program_count_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some("ELF endian is not little-endian, so the program header count was not read. Program contents were not decoded from this count.\n".into()) } else { None };
    }
    let count = if bytes[4] == 2 {
        u16(bytes, 56)?
    } else if bytes[4] == 1 {
        u16(bytes, 44)?
    } else {
        return Some("ELF class is not 32 or 64, so the program header count was not read. Program contents were not decoded from this count.\n".into());
    };
    Some(super::elf_programs::elf_programs(count))
}

pub(crate) fn pe_section_count_text(bytes: &[u8]) -> Option<String> {
    let _ = image(bytes)?;
    let pe = u32(bytes, 0x3c)? as usize;
    Some(super::pe_sections::pe_sections(u16(bytes, pe + 6)?))
}

pub(crate) fn optional_magic_text(bytes: &[u8]) -> Option<String> {
    Some(match optional_u16(bytes, 0, "PE optional magic")? {
        Ok(value) => super::pe_magic::pe_magic(value),
        Err(text) => text,
    })
}

pub(crate) fn image_size_text(bytes: &[u8]) -> Option<String> {
    Some(match optional_u32(bytes, 56, "PE image size")? {
        Ok(value) => super::pe_image_size::pe_image_size(value),
        Err(text) => text,
    })
}

pub(crate) fn elf_class_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 16 || &bytes[..4] != b"\x7fELF" {
        return None;
    }
    Some(super::elf_class::elf_class(bytes[4], bytes[5]))
}

pub(crate) fn linker_text(bytes: &[u8]) -> Option<String> {
    let raw = match optional_field(bytes, 2, 2, "PE linker version")? {
        Ok(raw) => raw,
        Err(text) => return Some(text),
    };
    Some(super::pe_linker::pe_linker(raw[0], raw[1]))
}

pub(crate) fn alignment_text(bytes: &[u8]) -> Option<String> {
    let section = match optional_u32(bytes, 32, "PE section alignment")? {
        Ok(value) => value,
        Err(text) => return Some(text),
    };
    let file = match optional_u32(bytes, 36, "PE file alignment")? {
        Ok(value) => value,
        Err(text) => return Some(text),
    };
    Some(super::pe_alignment::pe_alignment(section, file))
}

pub(crate) fn elf_flag_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some("ELF endian is not little-endian, so the flags were not read. The flags were not interpreted.\n".into()) } else { None };
    }
    let at = if bytes[4] == 2 { 48 } else if bytes[4] == 1 { 36 } else {
        return Some("ELF class is not 32 or 64, so the flags were not read. The flags were not interpreted.\n".into());
    };
    Some(super::elf_flags::elf_flags(u32(bytes, at)?))
}

pub(crate) fn header_size_text(bytes: &[u8]) -> Option<String> {
    Some(match optional_u32(bytes, 60, "PE header size")? {
        Ok(value) => super::pe_headers::pe_headers(value),
        Err(text) => text,
    })
}

pub(crate) fn version_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 16 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some("ELF endian is not little-endian, so the version was not read. The version was not used to load the file.\n".into()) } else { None };
    }
    Some(super::elf_version::elf_version(u32(bytes, 6)?))
}

pub(crate) fn stack_text(bytes: &[u8]) -> Option<String> {
    let wide = image(bytes)?.wide;
    let (reserve, commit) = if wide {
        let reserve = match optional_u64(bytes, 72, "PE stack reserve")? { Ok(value) => value, Err(text) => return Some(text) };
        let commit = match optional_u64(bytes, 80, "PE stack commit")? { Ok(value) => value, Err(text) => return Some(text) };
        (reserve, commit)
    } else {
        let reserve = match optional_u32(bytes, 72, "PE stack reserve")? { Ok(value) => value as u64, Err(text) => return Some(text) };
        let commit = match optional_u32(bytes, 76, "PE stack commit")? { Ok(value) => value as u64, Err(text) => return Some(text) };
        (reserve, commit)
    };
    Some(super::pe_stack::pe_stack(reserve, commit))
}

pub(crate) fn heap_text(bytes: &[u8]) -> Option<String> {
    let wide = image(bytes)?.wide;
    let (reserve, commit) = if wide {
        let reserve = match optional_u64(bytes, 88, "PE heap reserve")? { Ok(value) => value, Err(text) => return Some(text) };
        let commit = match optional_u64(bytes, 96, "PE heap commit")? { Ok(value) => value, Err(text) => return Some(text) };
        (reserve, commit)
    } else {
        let reserve = match optional_u32(bytes, 80, "PE heap reserve")? { Ok(value) => value as u64, Err(text) => return Some(text) };
        let commit = match optional_u32(bytes, 84, "PE heap commit")? { Ok(value) => value as u64, Err(text) => return Some(text) };
        (reserve, commit)
    };
    Some(super::pe_heap::pe_heap(reserve, commit))
}

pub(crate) fn entry_text(bytes: &[u8]) -> Option<String> {
    Some(match optional_u32(bytes, 16, "PE entry")? {
        Ok(value) => super::pe_entry::pe_entry(value),
        Err(text) => text,
    })
}

pub(crate) fn elf_size_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some("ELF endian is not little-endian, so the header sizes were not read. The sizes were not used to walk past the captured records.\n".into()) } else { None };
    }
    let (header, program, section) = if bytes[4] == 2 {
        (u16(bytes, 52)?, u16(bytes, 54)?, u16(bytes, 58)?)
    } else if bytes[4] == 1 {
        (u16(bytes, 40)?, u16(bytes, 42)?, u16(bytes, 46)?)
    } else {
        return Some("ELF class is not 32 or 64, so the header sizes were not read. The sizes were not used to walk past the captured records.\n".into());
    };
    Some(super::elf_sizes::elf_sizes(header, program, section))
}

pub(crate) fn directory_count_text(bytes: &[u8]) -> Option<String> {
    let field = if image(bytes)?.wide { 108 } else { 92 };
    Some(match optional_u32(bytes, field, "PE directory count")? {
        Ok(value) => super::pe_directories::pe_directories(value),
        Err(text) => text,
    })
}

pub(crate) fn os_text(bytes: &[u8]) -> Option<String> {
    let major = match optional_u16(bytes, 40, "PE operating system version")? { Ok(value) => value, Err(text) => return Some(text) };
    let minor = match optional_u16(bytes, 42, "PE operating system version")? { Ok(value) => value, Err(text) => return Some(text) };
    Some(super::pe_os::pe_os(major, minor))
}

pub(crate) fn image_version_text(bytes: &[u8]) -> Option<String> {
    let major = match optional_u16(bytes, 44, "PE image version")? { Ok(value) => value, Err(text) => return Some(text) };
    let minor = match optional_u16(bytes, 46, "PE image version")? { Ok(value) => value, Err(text) => return Some(text) };
    Some(super::pe_image_version::pe_image_version(major, minor))
}

pub(crate) fn sub_version_text(bytes: &[u8]) -> Option<String> {
    let major = match optional_u16(bytes, 48, "PE subsystem version")? { Ok(value) => value, Err(text) => return Some(text) };
    let minor = match optional_u16(bytes, 50, "PE subsystem version")? { Ok(value) => value, Err(text) => return Some(text) };
    Some(super::pe_sub_version::pe_sub_version(major, minor))
}

pub(crate) fn code_base_text(bytes: &[u8]) -> Option<String> {
    Some(match optional_u32(bytes, 20, "PE code base")? {
        Ok(value) => super::pe_code_base::pe_code_base(value),
        Err(text) => text,
    })
}

pub(crate) fn code_size_text(bytes: &[u8]) -> Option<String> {
    Some(match optional_u32(bytes, 4, "PE code size")? {
        Ok(value) => super::pe_code_size::pe_code_size(value),
        Err(text) => text,
    })
}

pub(crate) fn loader_text(bytes: &[u8]) -> Option<String> {
    let field = if image(bytes)?.wide { 104 } else { 88 };
    Some(match optional_u32(bytes, field, "PE loader flags")? {
        Ok(value) => super::pe_loader::pe_loader(value),
        Err(text) => text,
    })
}

pub(crate) fn initialized_text(bytes: &[u8]) -> Option<String> {
    Some(match optional_u32(bytes, 8, "PE initialized data")? {
        Ok(value) => super::pe_initialized::pe_initialized(value),
        Err(text) => text,
    })
}

pub(crate) fn uninitialized_text(bytes: &[u8]) -> Option<String> {
    Some(match optional_u32(bytes, 12, "PE uninitialized data")? {
        Ok(value) => super::pe_uninitialized::pe_uninitialized(value),
        Err(text) => text,
    })
}

pub(crate) fn win32_text(bytes: &[u8]) -> Option<String> {
    Some(match optional_u32(bytes, 52, "PE Win32 version")? {
        Ok(value) => super::pe_win32::pe_win32(value),
        Err(text) => text,
    })
}

pub(crate) fn elf_offset_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some("ELF endian is not little-endian, so the header offsets were not read. The offsets were not used to walk past the captured records.\n".into()) } else { None };
    }
    let (program, section) = if bytes[4] == 2 {
        (
            u64::from_le_bytes(bytes.get(32..40)?.try_into().ok()?),
            u64::from_le_bytes(bytes.get(40..48)?.try_into().ok()?),
        )
    } else if bytes[4] == 1 {
        (u32(bytes, 28)? as u64, u32(bytes, 32)? as u64)
    } else {
        return Some("ELF class is not 32 or 64, so the header offsets were not read. The offsets were not used to walk past the captured records.\n".into());
    };
    Some(super::elf_offsets::elf_offsets(program, section))
}

pub(crate) fn machine_text(bytes: &[u8]) -> Option<String> {
    let _ = image(bytes)?;
    let pe = u32(bytes, 0x3c)? as usize;
    Some(super::coff_machine::coff_machine(u16(bytes, pe + 4)?))
}

pub(crate) fn base_data_text(bytes: &[u8]) -> Option<String> {
    if image(bytes)?.wide {
        return Some("PE32+ has no separate data base.\n".into());
    }
    Some(match optional_u32(bytes, 24, "PE data base")? {
        Ok(value) => super::pe_base_data::pe_base_data(value),
        Err(text) => text,
    })
}

pub(crate) fn dos_text(bytes: &[u8]) -> Option<String> {
    let _ = image(bytes)?;
    Some(super::dos_lfanew::dos_lfanew(u32(bytes, 0x3c)?))
}

fn first_section(bytes: &[u8]) -> Option<usize> {
    let _ = image(bytes)?;
    let pe = u32(bytes, 0x3c)? as usize;
    if u16(bytes, pe.checked_add(6)?)? == 0 {
        return None;
    }
    let optional = u16(bytes, pe.checked_add(20)?)? as usize;
    let at = pe.checked_add(24)?.checked_add(optional)?;
    at.checked_add(40)?;
    Some(at)
}

pub(crate) fn section_name_text(bytes: &[u8]) -> Option<String> {
    let Some(at) = first_section(bytes) else {
        return if image(bytes).is_some() { Some("No PE section was declared.\n".into()) } else { None };
    };
    let name = at.checked_add(8).and_then(|end| bytes.get(at..end)).unwrap_or(&[]);
    Some(super::pe_section_name::pe_section_name(name))
}

pub(crate) fn section_flag_text(bytes: &[u8]) -> Option<String> {
    let Some(at) = first_section(bytes) else {
        return if image(bytes).is_some() { Some("No PE section was declared.\n".into()) } else { None };
    };
    Some(super::pe_section_flags::pe_section_flags(u32(bytes, at + 36)?))
}

pub(crate) fn first_program_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some("ELF endian is not little-endian, so the first program header was not read. The program was not loaded.\n".into()) } else { None };
    }
    let (phoff, phnum) = if bytes[4] == 2 {
        (usize::try_from(u64::from_le_bytes(bytes.get(32..40)?.try_into().ok()?)).ok()?, u16(bytes, 56)?)
    } else if bytes[4] == 1 {
        (u32(bytes, 28)? as usize, u16(bytes, 44)?)
    } else {
        return Some("ELF class is not 32 or 64, so the first program header was not read. The program was not loaded.\n".into());
    };
    if phnum == 0 {
        return Some("No ELF program header was declared. The program was not loaded.\n".into());
    }
    Some(super::elf_program::elf_program(u32(bytes, phoff)?))
}

pub(crate) fn export_dir_text(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(0) else {
        return Some("Export directory is not in the declared data directories.\n".into());
    };
    if rva == 0 || size == 0 {
        return Some("Export directory is absent.\n".into());
    }
    Some(super::pe_export_dir::pe_export_dir(rva, size))
}

pub(crate) fn section_span_text(bytes: &[u8]) -> Option<String> {
    let Some(at) = first_section(bytes) else {
        return if image(bytes).is_some() { Some("No PE section was declared.\n".into()) } else { None };
    };
    Some(super::pe_section_span::pe_section_span(u32(bytes, at + 12)?, u32(bytes, at + 8)?, u32(bytes, at + 16)?))
}

pub(crate) fn elf_section_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some("ELF endian is not little-endian, so section 1 was not read. The section was not decoded.\n".into()) } else { None };
    }
    let (shoff_raw, shentsize, shnum) = if bytes[4] == 2 {
        (u64::from_le_bytes(bytes.get(40..48)?.try_into().ok()?), u16(bytes, 58)? as usize, u16(bytes, 60)?)
    } else if bytes[4] == 1 {
        (u32(bytes, 32)? as u64, u16(bytes, 46)? as usize, u16(bytes, 48)?)
    } else {
        return Some("ELF class is not 32 or 64, so section 1 was not read. The section was not decoded.\n".into());
    };
    if shnum < 2 {
        return Some("No ELF section 1 was declared. The section was not decoded.\n".into());
    }
    if shentsize < 8 {
        return Some("ELF section entry is shorter than the type field. The section was not decoded.\n".into());
    }
    let Some(shoff) = usize::try_from(shoff_raw).ok() else {
        return Some("partial: ELF section 1 offset does not fit. The section was not decoded.\n".into());
    };
    let Some(at) = shoff.checked_add(shentsize).and_then(|base| base.checked_add(4)) else {
        return Some("partial: ELF section 1 offset does not fit. The section was not decoded.\n".into());
    };
    let Some(kind) = u32(bytes, at) else {
        return Some("ELF section 1 was not captured. The section was not decoded.\n".into());
    };
    Some(super::elf_section::elf_section(kind))
}

pub(crate) fn import_dir_text(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(1) else {
        return Some("Import directory is not in the declared data directories.\n".into());
    };
    if rva == 0 || size == 0 {
        return Some("Import directory is absent.\n".into());
    }
    Some(super::pe_import_dir::pe_import_dir(rva, size))
}

pub(crate) fn reloc_dir_text(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(5) else {
        return Some("Relocation directory is not in the declared data directories.\n".into());
    };
    if rva == 0 || size == 0 {
        return Some("Relocation directory is absent.\n".into());
    }
    Some(super::pe_reloc_dir::pe_reloc_dir(rva, size))
}

pub(crate) fn reloc_block_text(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(5) else {
        return Some("Relocation directory is not in the declared data directories. Entries were not applied.\n".into());
    };
    if rva == 0 || size < 8 {
        return Some("Relocation directory is absent or shorter than one block. Entries were not applied.\n".into());
    }
    let Some(off) = image.rva(rva, 8) else {
        return Some("Relocation block is outside the captured sections. Entries were not applied.\n".into());
    };
    Some(super::pe_reloc_block::pe_reloc_block(u32(bytes, off)?, u32(bytes, off + 4)?))
}

pub(crate) fn reloc_entry_text(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(5) else {
        return Some("Relocation directory is not in the declared data directories. The entry was not applied.\n".into());
    };
    if rva == 0 || size < 10 {
        return Some("Relocation directory is absent or shorter than one entry. The entry was not applied.\n".into());
    }
    let Some(off) = image.rva(rva, 10) else {
        return Some("Relocation entry is outside the captured sections. The entry was not applied.\n".into());
    };
    let block = u32(bytes, off + 4)?;
    if block < 10 {
        return Some("The relocation block has no entry. The entry was not applied.\n".into());
    }
    let word = u16(bytes, off + 8)?;
    Some(super::pe_reloc_entry::pe_reloc_entry(word >> 12, word & 0x0fff))
}

pub(crate) fn export_name_text(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(0) else {
        return Some("Export directory is not in the declared data directories. The name was not loaded.\n".into());
    };
    if rva == 0 || size < 16 {
        return Some("Export directory is absent or shorter than its name. The name was not loaded.\n".into());
    }
    let Some(off) = image.rva(rva, 16) else {
        return Some("Export directory is outside the captured sections. The name was not loaded.\n".into());
    };
    let name_rva = u32(bytes, off + 12)?;
    let name = if name_rva == 0 { String::new() } else { image.name(name_rva).unwrap_or_default() };
    Some(super::pe_export_name::pe_export_name(&name))
}

pub(crate) fn import_meta_text(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(1) else {
        return Some("Import directory is not in the declared data directories. The import was not bound.\n".into());
    };
    if rva == 0 || size < 20 {
        return Some("Import directory is absent or shorter than one descriptor. The import was not bound.\n".into());
    }
    let Some(off) = image.rva(rva, 20) else {
        return Some("Import descriptor is outside the captured sections. The import was not bound.\n".into());
    };
    let oft = u32(bytes, off)?;
    let stamp = u32(bytes, off + 4)?;
    let forwarder = u32(bytes, off + 8)?;
    let name = u32(bytes, off + 12)?;
    let first = u32(bytes, off + 16)?;
    if oft == 0 && stamp == 0 && forwarder == 0 && name == 0 && first == 0 {
        return Some("No PE import was declared. The import was not bound.\n".into());
    }
    Some(super::pe_import_meta::pe_import_meta(stamp, forwarder))
}

pub(crate) fn import_lookup_text(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(1) else {
        return Some("Import directory is not in the declared data directories. The import was not loaded.\n".into());
    };
    if rva == 0 || size < 20 {
        return Some("Import directory is absent or shorter than one descriptor. The import was not loaded.\n".into());
    }
    let Some(off) = image.rva(rva, 20) else {
        return Some("Import descriptor is outside the captured sections. The import was not loaded.\n".into());
    };
    let oft = u32(bytes, off)?;
    let name = u32(bytes, off + 12)?;
    let first = u32(bytes, off + 16)?;
    if oft == 0 && name == 0 && first == 0 {
        return Some("No PE import was declared. The import was not loaded.\n".into());
    }
    let table = if oft != 0 { oft } else { first };
    if table == 0 {
        return Some("The PE import lookup was not captured. The import was not loaded.\n".into());
    }
    let word = if image.wide { 8 } else { 4 };
    let Some(slot) = image.rva(table, word) else {
        return Some("The PE import lookup is outside the captured sections. The import was not loaded.\n".into());
    };
    let value = if image.wide {
        u64::from_le_bytes(bytes.get(slot..slot + 8)?.try_into().ok()?)
    } else {
        u64::from(u32(bytes, slot)?)
    };
    let ordinal_bit = if image.wide { 0x8000_0000_0000_0000 } else { 0x8000_0000 };
    if value & ordinal_bit != 0 {
        return Some(super::pe_import_lookup::pe_import_lookup(true, (value & 0xffff) as u16, ""));
    }
    if value == 0 {
        return Some("The PE import lookup is empty. The import was not loaded.\n".into());
    }
    let Ok(name_rva) = u32::try_from(value) else {
        return Some("The PE import name is outside the captured sections. The import was not loaded.\n".into());
    };
    let Some(hint_at) = image.rva(name_rva, 2) else {
        return Some("The PE import name is outside the captured sections. The import was not loaded.\n".into());
    };
    let hint = u16(bytes, hint_at)?;
    let imported = image.name(name_rva.saturating_add(2)).unwrap_or_default();
    Some(super::pe_import_lookup::pe_import_lookup(false, hint, &imported))
}

pub(crate) fn bound_stamp_text(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(11) else {
        return Some("Bound-import directory is not in the declared data directories. The import was not loaded.\n".into());
    };
    if rva == 0 || size < 8 {
        return Some("Bound-import directory is absent or shorter than one descriptor. The import was not loaded.\n".into());
    }
    let Some(off) = image.rva(rva, 8) else {
        return Some("Bound-import descriptor is outside the captured sections. The import was not loaded.\n".into());
    };
    let stamp = u32(bytes, off)?;
    let name_off = u16(bytes, off + 4)?;
    let forwarders = u16(bytes, off + 6)?;
    if stamp == 0 && name_off == 0 && forwarders == 0 {
        return Some("No PE bound import was declared. The import was not loaded.\n".into());
    }
    Some(super::pe_bound_stamp::pe_bound_stamp(stamp, forwarders))
}

pub(crate) fn export_slot_text(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(0) else {
        return Some("Export directory is not in the declared data directories. The slot was not called.\n".into());
    };
    if rva == 0 || size < 32 {
        return Some("Export directory is absent or shorter than its function table. The slot was not called.\n".into());
    }
    let Some(off) = image.rva(rva, 32) else {
        return Some("Export directory is outside the captured sections. The slot was not called.\n".into());
    };
    let count = u32(bytes, off + 20)?;
    let table = u32(bytes, off + 28)?;
    if count == 0 || table == 0 {
        return Some("No PE export slot was declared. The slot was not called.\n".into());
    }
    let Some(slot) = image.rva(table, 4) else {
        return Some("The PE export slot is outside the captured sections. The slot was not called.\n".into());
    };
    Some(super::pe_export_slot::pe_export_slot(u32(bytes, slot)?))
}

pub(crate) fn export_func_text(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(0) else {
        return Some("Export directory is not in the declared data directories. The function was not called.\n".into());
    };
    if rva == 0 || size < 36 {
        return Some("Export directory is absent or shorter than its name table. The function was not called.\n".into());
    }
    let Some(off) = image.rva(rva, 36) else {
        return Some("Export directory is outside the captured sections. The function was not called.\n".into());
    };
    let count = u32(bytes, off + 24)?;
    let table = u32(bytes, off + 32)?;
    if count == 0 || table == 0 {
        return Some("No PE export function name was declared. The function was not called.\n".into());
    }
    let Some(slot) = image.rva(table, 4) else {
        return Some("The PE export name table is outside the captured sections. The function was not called.\n".into());
    };
    let name_rva = u32(bytes, slot)?;
    let name = if name_rva == 0 { String::new() } else { image.name(name_rva).unwrap_or_default() };
    Some(super::pe_export_func::pe_export_func(&name))
}

pub(crate) fn name_ordinal_text(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(0) else {
        return Some("Export directory is not in the declared data directories. The function was not called.\n".into());
    };
    if rva == 0 || size < 40 {
        return Some("Export directory is absent or shorter than its ordinal table. The function was not called.\n".into());
    }
    let Some(off) = image.rva(rva, 40) else {
        return Some("Export directory is outside the captured sections. The function was not called.\n".into());
    };
    let base = u32(bytes, off + 16)?;
    let count = u32(bytes, off + 24)?;
    let table = u32(bytes, off + 36)?;
    if count == 0 || table == 0 {
        return Some("No PE export name ordinal was declared. The function was not called.\n".into());
    }
    let Some(slot) = image.rva(table, 2) else {
        return Some("The PE export ordinal table is outside the captured sections. The function was not called.\n".into());
    };
    let index = u32::from(u16(bytes, slot)?);
    Some(super::pe_name_ordinal::pe_name_ordinal(base.saturating_add(index)))
}

pub(crate) fn resource_entry_text(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(2) else {
        return Some("Resource directory is not in the declared data directories. The entry was not decoded.\n".into());
    };
    if rva == 0 || size < 24 {
        return Some("Resource directory is absent or shorter than one entry. The entry was not decoded.\n".into());
    }
    let Some(off) = image.rva(rva, 24) else {
        return Some("Resource entry is outside the captured sections. The entry was not decoded.\n".into());
    };
    let named = u16(bytes, off + 12)?;
    let ids = u16(bytes, off + 14)?;
    if named == 0 && ids == 0 {
        return Some("No PE resource entry was declared. The entry was not decoded.\n".into());
    }
    Some(super::pe_resource_entry::pe_resource_entry(u32(bytes, off + 16)?, u32(bytes, off + 20)?))
}

pub(crate) fn resource_data_text(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(2) else {
        return Some("Resource directory is not in the declared data directories. The data was not decoded.\n".into());
    };
    if rva == 0 || size < 24 {
        return Some("Resource directory is absent or shorter than one entry. The data was not decoded.\n".into());
    }
    let Some(off) = image.rva(rva, 24) else {
        return Some("Resource entry is outside the captured sections. The data was not decoded.\n".into());
    };
    let named = u16(bytes, off + 12)?;
    let ids = u16(bytes, off + 14)?;
    if named == 0 && ids == 0 {
        return Some("No PE resource entry was declared. The data was not decoded.\n".into());
    }
    let entry = u32(bytes, off + 20)?;
    if entry & 0x8000_0000 != 0 {
        return Some("The first PE resource entry is a subdirectory. The data was not decoded.\n".into());
    }
    let data_at = off.saturating_add((entry & 0x7fff_ffff) as usize);
    if data_at.saturating_add(16) > bytes.len() {
        return Some("The PE resource data entry is outside the captured bytes. The data was not decoded.\n".into());
    }
    Some(super::pe_resource_data::pe_resource_data(u32(bytes, data_at)?, u32(bytes, data_at + 4)?, u32(bytes, data_at + 8)?))
}

pub(crate) fn resource_string_text(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(2) else {
        return Some("Resource directory is not in the declared data directories. The name was not loaded.\n".into());
    };
    if rva == 0 || size < 24 {
        return Some("Resource directory is absent or shorter than one entry. The name was not loaded.\n".into());
    }
    let Some(off) = image.rva(rva, 24) else {
        return Some("Resource entry is outside the captured sections. The name was not loaded.\n".into());
    };
    let named = u16(bytes, off + 12)?;
    let ids = u16(bytes, off + 14)?;
    if named == 0 && ids == 0 {
        return Some("No PE resource entry was declared. The name was not loaded.\n".into());
    }
    let entry = u32(bytes, off + 16)?;
    if entry & 0x8000_0000 == 0 {
        return Some("The first PE resource entry is an integer id. The name was not loaded.\n".into());
    }
    let name_at = off.saturating_add((entry & 0x7fff_ffff) as usize);
    let Some(chars) = u16(bytes, name_at) else {
        return Some("The PE resource name is outside the captured bytes. The name was not loaded.\n".into());
    };
    let chars = usize::from(chars).min(64);
    let raw_end = name_at.saturating_add(2).saturating_add(chars.saturating_mul(2));
    if raw_end > bytes.len() {
        return Some("The PE resource name is outside the captured bytes. The name was not loaded.\n".into());
    }
    let mut units = Vec::with_capacity(chars);
    for index in 0..chars {
        let at = name_at + 2 + index * 2;
        units.push(u16(bytes, at)?);
    }
    Some(super::pe_resource_string::pe_resource_string(&String::from_utf16_lossy(&units)))
}

pub(crate) fn resource_dir_text(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(2) else {
        return Some("Resource directory is not in the declared data directories.\n".into());
    };
    if rva == 0 || size == 0 {
        return Some("Resource directory is absent.\n".into());
    }
    Some(super::pe_resource_dir::pe_resource_dir(rva, size))
}

pub(crate) fn exception_dir_text(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(3) else {
        return Some("Exception directory is not in the declared data directories.\n".into());
    };
    if rva == 0 || size == 0 {
        return Some("Exception directory is absent.\n".into());
    }
    Some(super::pe_exception_dir::pe_exception_dir(rva, size))
}

pub(crate) fn unwind_record_text(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(3) else {
        return Some("Exception directory is not in the declared data directories. The unwind was not decoded.\n".into());
    };
    if rva == 0 || size < 12 {
        return Some("Exception directory is absent or shorter than one unwind record. The unwind was not decoded.\n".into());
    }
    let Some(off) = image.rva(rva, 12) else {
        return Some("The PE unwind record is outside the captured sections. The unwind was not decoded.\n".into());
    };
    Some(super::pe_unwind::pe_unwind(u32(bytes, off)?, u32(bytes, off + 4)?, u32(bytes, off + 8)?))
}

pub(crate) fn security_dir_text(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((offset, size)) = image.directory(4) else {
        return Some("Certificate directory is not in the declared data directories.\n".into());
    };
    if offset == 0 || size == 0 {
        return Some("Certificate directory is absent.\n".into());
    }
    Some(super::pe_security_dir::pe_security_dir(offset, size))
}

pub(crate) fn cert_text(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((offset, size)) = image.directory(4) else {
        return Some("Certificate directory is not in the declared data directories. The certificate was not checked.\n".into());
    };
    if offset == 0 || size < 8 {
        return Some("Certificate directory is absent or shorter than its header. The certificate was not checked.\n".into());
    }
    let at = offset as usize;
    if at.saturating_add(8) > bytes.len() {
        return Some("The PE certificate header is outside the captured bytes. The certificate was not checked.\n".into());
    }
    Some(super::pe_cert::pe_cert(u32(bytes, at)?, u16(bytes, at + 4)?, u16(bytes, at + 6)?))
}

pub(crate) fn elf_section_address_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some("ELF endian is not little-endian, so section 1 was not read. The section was not decoded.\n".into()) } else { None };
    }
    let (header, wide) = if bytes[4] == 2 {
        let shoff = usize::try_from(u64::from_le_bytes(bytes.get(40..48)?.try_into().ok()?)).ok();
        let Some(header) = shoff.and_then(|base| base.checked_add(u16(bytes, 58)? as usize)) else {
            return Some("partial: ELF section 1 offset does not fit. The section was not decoded.\n".into());
        };
        (header, true)
    } else if bytes[4] == 1 {
        let Some(header) = (u32(bytes, 32)? as usize).checked_add(u16(bytes, 46)? as usize) else {
            return Some("partial: ELF section 1 offset does not fit. The section was not decoded.\n".into());
        };
        (header, false)
    } else {
        return Some("ELF class is not 32 or 64, so section 1 was not read. The section was not decoded.\n".into());
    };
    let count = if wide { u16(bytes, 60)? } else { u16(bytes, 48)? };
    if count < 2 {
        return Some("No ELF section 1 was declared. The section was not decoded.\n".into());
    }
    let (address, size) = if wide {
        (u64::from_le_bytes(view(bytes, header, 16, 8)?.try_into().ok()?), u64::from_le_bytes(view(bytes, header, 32, 8)?.try_into().ok()?))
    } else {
        (header.checked_add(12).and_then(|field| u32(bytes, field))? as u64, header.checked_add(20).and_then(|field| u32(bytes, field))? as u64)
    };
    Some(super::elf_section_span::elf_section_span(address, size))
}

fn located_directory(bytes: &[u8], index: usize, missing: &str, absent: &str) -> Option<Result<(u32, u32), String>> {
    let image = image(bytes)?;
    Some(match image.directory(index) {
        None => Err(missing.into()),
        Some((0, _)) | Some((_, 0)) => Err(absent.into()),
        Some(pair) => Ok(pair),
    })
}

pub(crate) fn iat_dir_text(bytes: &[u8]) -> Option<String> {
    match located_directory(bytes, 12, "Import address table is not in the declared data directories.\n", "Import address table is absent.\n")? {
        Ok((rva, size)) => Some(super::pe_iat_dir::pe_iat_dir(rva, size)),
        Err(text) => Some(text),
    }
}

pub(crate) fn delay_dir_text(bytes: &[u8]) -> Option<String> {
    match located_directory(bytes, 13, "Delay-import directory is not in the declared data directories.\n", "Delay-import directory is absent.\n")? {
        Ok((rva, size)) => Some(super::pe_delay_dir::pe_delay_dir(rva, size)),
        Err(text) => Some(text),
    }
}

pub(crate) fn tls_dir_text(bytes: &[u8]) -> Option<String> {
    match located_directory(bytes, 9, "TLS directory is not in the declared data directories.\n", "TLS directory is absent.\n")? {
        Ok((rva, size)) => Some(super::pe_tls_dir::pe_tls_dir(rva, size)),
        Err(text) => Some(text),
    }
}

pub(crate) fn elf_program_address_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some("ELF endian is not little-endian, so program 0 was not read. The program was not loaded.\n".into()) } else { None };
    }
    let (phoff, phnum, wide) = if bytes[4] == 2 {
        (usize::try_from(u64::from_le_bytes(bytes.get(32..40)?.try_into().ok()?)).ok()?, u16(bytes, 56)?, true)
    } else if bytes[4] == 1 {
        (u32(bytes, 28)? as usize, u16(bytes, 44)?, false)
    } else {
        return Some("ELF class is not 32 or 64, so program 0 was not read. The program was not loaded.\n".into());
    };
    if phnum == 0 {
        return Some("No ELF program header was declared. The program was not loaded.\n".into());
    }
    let (offset, address, size) = if wide {
        (
            u64::from_le_bytes(view(bytes, phoff, 8, 8)?.try_into().ok()?),
            u64::from_le_bytes(view(bytes, phoff, 16, 8)?.try_into().ok()?),
            u64::from_le_bytes(view(bytes, phoff, 32, 8)?.try_into().ok()?),
        )
    } else {
        (phoff.checked_add(4).and_then(|field| u32(bytes, field))? as u64, phoff.checked_add(8).and_then(|field| u32(bytes, field))? as u64, phoff.checked_add(16).and_then(|field| u32(bytes, field))? as u64)
    };
    Some(super::elf_program_span::elf_program_span(offset, address, size))
}

pub(crate) fn arch_dir_text(bytes: &[u8]) -> Option<String> {
    match located_directory(bytes, 7, "Architecture directory is not in the declared data directories.\n", "Architecture directory is absent.\n")? {
        Ok((rva, size)) => Some(super::pe_arch_dir::pe_arch_dir(rva, size)),
        Err(text) => Some(text),
    }
}

pub(crate) fn gp_dir_text(bytes: &[u8]) -> Option<String> {
    match located_directory(bytes, 8, "Global pointer is not in the declared data directories.\n", "Global pointer is absent.\n")? {
        Ok((rva, size)) => Some(super::pe_gp_dir::pe_gp_dir(rva, size)),
        Err(text) => Some(text),
    }
}

pub(crate) fn config_dir_text(bytes: &[u8]) -> Option<String> {
    match located_directory(bytes, 10, "Load-config directory is not in the declared data directories.\n", "Load-config directory is absent.\n")? {
        Ok((rva, size)) => Some(super::pe_config_dir::pe_config_dir(rva, size)),
        Err(text) => Some(text),
    }
}

pub(crate) fn bound_dir_text(bytes: &[u8]) -> Option<String> {
    match located_directory(bytes, 11, "Bound-import directory is not in the declared data directories.\n", "Bound-import directory is absent.\n")? {
        Ok((rva, size)) => Some(super::pe_bound_dir::pe_bound_dir(rva, size)),
        Err(text) => Some(text),
    }
}

pub(crate) fn raw_ptr_text(bytes: &[u8]) -> Option<String> {
    let Some(at) = first_section(bytes) else {
        return if image(bytes).is_some() { Some("No PE section was declared.\n".into()) } else { None };
    };
    Some(super::pe_raw_ptr::pe_raw_ptr(u32(bytes, at + 20)?))
}

pub(crate) fn line_number_text(bytes: &[u8]) -> Option<String> {
    let Some(at) = first_section(bytes) else {
        return if image(bytes).is_some() { Some("No PE section was declared.\n".into()) } else { None };
    };
    Some(super::pe_lines::pe_lines(u32(bytes, at + 28)?, u16(bytes, at + 34)?))
}

pub(crate) fn line_entry_text(bytes: &[u8]) -> Option<String> {
    let Some(at) = first_section(bytes) else {
        return if image(bytes).is_some() { Some("No PE section was declared. The line was not decoded.\n".into()) } else { None };
    };
    let pointer = u32(bytes, at + 28)?;
    let count = u16(bytes, at + 34)?;
    if count == 0 {
        return Some("No PE line record was declared. The line was not decoded.\n".into());
    }
    let start = pointer as usize;
    if pointer == 0 || start.saturating_add(6) > bytes.len() {
        return Some("The PE line record is outside the captured bytes. The line was not decoded.\n".into());
    }
    Some(super::pe_line_entry::pe_line_entry(u32(bytes, start)?, u16(bytes, start + 4)?))
}

pub(crate) fn elf_program_flag_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some("ELF endian is not little-endian, so program 0 flags were not read. The flags were not used to map the program.\n".into()) } else { None };
    }
    let (phoff, phnum, flags_at) = if bytes[4] == 2 {
        (usize::try_from(u64::from_le_bytes(bytes.get(32..40)?.try_into().ok()?)).ok()?, u16(bytes, 56)?, 4usize)
    } else if bytes[4] == 1 {
        (u32(bytes, 28)? as usize, u16(bytes, 44)?, 24usize)
    } else {
        return Some("ELF class is not 32 or 64, so program 0 flags were not read. The flags were not used to map the program.\n".into());
    };
    if phnum == 0 {
        return Some("No ELF program header was declared. The flags were not used to map the program.\n".into());
    }
    Some(super::elf_program_flags::elf_program_flags(phoff.checked_add(flags_at).and_then(|field| u32(bytes, field))?))
}

pub(crate) fn elf_section_flag_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some("ELF endian is not little-endian, so section 1 flags were not read. The flags were not used to map the section.\n".into()) } else { None };
    }
    let (header, wide) = if bytes[4] == 2 {
        let shoff = usize::try_from(u64::from_le_bytes(bytes.get(40..48)?.try_into().ok()?)).ok();
        let Some(header) = shoff.and_then(|base| base.checked_add(u16(bytes, 58)? as usize)) else {
            return Some("partial: ELF section 1 offset does not fit. The flags were not used to map the section.\n".into());
        };
        (header, true)
    } else if bytes[4] == 1 {
        let Some(header) = (u32(bytes, 32)? as usize).checked_add(u16(bytes, 46)? as usize) else {
            return Some("partial: ELF section 1 offset does not fit. The flags were not used to map the section.\n".into());
        };
        (header, false)
    } else {
        return Some("ELF class is not 32 or 64, so section 1 flags were not read. The flags were not used to map the section.\n".into());
    };
    let count = if wide { u16(bytes, 60)? } else { u16(bytes, 48)? };
    if count < 2 {
        return Some("No ELF section 1 was declared. The flags were not used to map the section.\n".into());
    }
    let flags = if wide {
        u64::from_le_bytes(view(bytes, header, 8, 8)?.try_into().ok()?)
    } else {
        header.checked_add(8).and_then(|field| u32(bytes, field))? as u64
    };
    Some(super::elf_section_flags::elf_section_flags(flags))
}

fn elf_section1(bytes: &[u8], unread: &str) -> Option<Result<(usize, bool), String>> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some(Err(format!("ELF endian is not little-endian, so section 1 was not read. {unread}"))) } else { None };
    }
    let (shoff_raw, shentsize, wide) = if bytes[4] == 2 {
        (u64::from_le_bytes(bytes.get(40..48)?.try_into().ok()?), u16(bytes, 58)? as usize, true)
    } else if bytes[4] == 1 {
        (u32(bytes, 32)? as u64, u16(bytes, 46)? as usize, false)
    } else {
        return Some(Err(format!("ELF class is not 32 or 64, so section 1 was not read. {unread}")));
    };
    let count = if wide { u16(bytes, 60)? } else { u16(bytes, 48)? };
    if count < 2 {
        return Some(Err(format!("No ELF section 1 was declared. {unread}")));
    }
    let minimum = if wide { 64 } else { 40 };
    if shentsize < minimum {
        return Some(Err(format!("ELF section entry is shorter than the section fields. {unread}")));
    }
    let Some(shoff) = usize::try_from(shoff_raw).ok() else {
        return Some(Err(format!("partial: ELF section 1 offset does not fit. {unread}")));
    };
    let Some(header) = shoff.checked_add(shentsize) else {
        return Some(Err(format!("partial: ELF section 1 offset does not fit. {unread}")));
    };
    if header.checked_add(minimum).is_none() {
        return Some(Err(format!("partial: ELF section 1 offset does not fit. {unread}")));
    }
    Some(Ok((header, wide)))
}

pub(crate) fn reloc_ptr_text(bytes: &[u8]) -> Option<String> {
    let Some(at) = first_section(bytes) else {
        return if image(bytes).is_some() { Some("No PE section was declared.\n".into()) } else { None };
    };
    Some(super::pe_reloc_ptr::pe_reloc_ptr(u32(bytes, at + 24)?, u16(bytes, at + 32)?))
}

pub(crate) fn coff_reloc_text(bytes: &[u8]) -> Option<String> {
    let Some(at) = first_section(bytes) else {
        return if image(bytes).is_some() { Some("No PE section was declared. The relocation was not applied.\n".into()) } else { None };
    };
    let offset = u32(bytes, at + 24)?;
    let count = u16(bytes, at + 32)?;
    if count == 0 {
        return Some("No PE relocation was declared. The relocation was not applied.\n".into());
    }
    let start = offset as usize;
    if offset == 0 || start.saturating_add(10) > bytes.len() {
        return Some("The PE relocation record is outside the captured bytes. The relocation was not applied.\n".into());
    }
    Some(super::pe_coff_reloc::pe_coff_reloc(u32(bytes, start)?, u32(bytes, start + 4)?, u16(bytes, start + 8)?))
}

pub(crate) fn elf_program_align_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some("ELF endian is not little-endian, so program 0 alignment was not read. The alignment was not used to map the program.\n".into()) } else { None };
    }
    let (phoff, phnum, wide) = if bytes[4] == 2 {
        (usize::try_from(u64::from_le_bytes(bytes.get(32..40)?.try_into().ok()?)).ok()?, u16(bytes, 56)?, true)
    } else if bytes[4] == 1 {
        (u32(bytes, 28)? as usize, u16(bytes, 44)?, false)
    } else {
        return Some("ELF class is not 32 or 64, so program 0 alignment was not read. The alignment was not used to map the program.\n".into());
    };
    if phnum == 0 {
        return Some("No ELF program header was declared. The alignment was not used to map the program.\n".into());
    }
    let align = if wide {
        u64::from_le_bytes(view(bytes, phoff, 48, 8)?.try_into().ok()?)
    } else {
        phoff.checked_add(28).and_then(|field| u32(bytes, field))? as u64
    };
    Some(super::elf_program_align::elf_program_align(align))
}

pub(crate) fn elf_section_align_text(bytes: &[u8]) -> Option<String> {
    match elf_section1(bytes, "The alignment was not used to map the section.\n")? {
        Err(text) => Some(text),
        Ok((header, wide)) => {
            let align = if wide {
                u64::from_le_bytes(view(bytes, header, 48, 8)?.try_into().ok()?)
            } else {
                header.checked_add(32).and_then(|field| u32(bytes, field))? as u64
            };
            Some(super::elf_section_align::elf_section_align(align))
        }
    }
}

pub(crate) fn elf_section_link_text(bytes: &[u8]) -> Option<String> {
    match elf_section1(bytes, "The link was not followed.\n")? {
        Err(text) => Some(text),
        Ok((header, wide)) => {
            let (link_at, info_at) = if wide { (40, 44) } else { (24, 28) };
            Some(super::elf_section_link::elf_section_link(
                header.checked_add(link_at).and_then(|field| u32(bytes, field))?,
                header.checked_add(info_at).and_then(|field| u32(bytes, field))?,
            ))
        }
    }
}

pub(crate) fn elf_section_offset_text(bytes: &[u8]) -> Option<String> {
    match elf_section1(bytes, "The offset was not used to read the section.\n")? {
        Err(text) => Some(text),
        Ok((header, wide)) => {
            let offset = if wide {
                u64::from_le_bytes(view(bytes, header, 24, 8)?.try_into().ok()?)
            } else {
                header.checked_add(16).and_then(|field| u32(bytes, field))? as u64
            };
            Some(super::elf_section_offset::elf_section_offset(offset))
        }
    }
}

pub(crate) fn elf_entry_size_text(bytes: &[u8]) -> Option<String> {
    match elf_section1(bytes, "Entries were not decoded.\n")? {
        Err(text) => Some(text),
        Ok((header, wide)) => {
            let size = if wide {
                u64::from_le_bytes(view(bytes, header, 56, 8)?.try_into().ok()?)
            } else {
                header.checked_add(36).and_then(|field| u32(bytes, field))? as u64
            };
            Some(super::elf_entry_size::elf_entry_size(size))
        }
    }
}

pub(crate) fn elf_program_mem_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some("ELF endian is not little-endian, so program 0 memory size was not read. The memory size was not used to map the program.\n".into()) } else { None };
    }
    let (phoff, phnum, wide) = if bytes[4] == 2 {
        (usize::try_from(u64::from_le_bytes(bytes.get(32..40)?.try_into().ok()?)).ok()?, u16(bytes, 56)?, true)
    } else if bytes[4] == 1 {
        (u32(bytes, 28)? as usize, u16(bytes, 44)?, false)
    } else {
        return Some("ELF class is not 32 or 64, so program 0 memory size was not read. The memory size was not used to map the program.\n".into());
    };
    if phnum == 0 {
        return Some("No ELF program header was declared. The memory size was not used to map the program.\n".into());
    }
    let mem = if wide {
        u64::from_le_bytes(view(bytes, phoff, 40, 8)?.try_into().ok()?)
    } else {
        phoff.checked_add(20).and_then(|field| u32(bytes, field))? as u64
    };
    Some(super::elf_program_mem::elf_program_mem(mem))
}

pub(crate) fn elf_paddr_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some("ELF endian is not little-endian, so program 0 physical address was not read. The address was not used to map the program.\n".into()) } else { None };
    }
    let (phoff, phnum, wide) = if bytes[4] == 2 {
        (usize::try_from(u64::from_le_bytes(bytes.get(32..40)?.try_into().ok()?)).ok()?, u16(bytes, 56)?, true)
    } else if bytes[4] == 1 {
        (u32(bytes, 28)? as usize, u16(bytes, 44)?, false)
    } else {
        return Some("ELF class is not 32 or 64, so program 0 physical address was not read. The address was not used to map the program.\n".into());
    };
    if phnum == 0 {
        return Some("No ELF program header was declared. The address was not used to map the program.\n".into());
    }
    let address = if wide {
        u64::from_le_bytes(view(bytes, phoff, 24, 8)?.try_into().ok()?)
    } else {
        phoff.checked_add(12).and_then(|field| u32(bytes, field))? as u64
    };
    Some(super::elf_paddr::elf_paddr(address))
}

pub(crate) fn elf_sh_name_text(bytes: &[u8]) -> Option<String> {
    match elf_section1(bytes, "The name was not resolved.\n")? {
        Err(text) => Some(text),
        Ok((header, _)) => Some(super::elf_sh_name::elf_sh_name(u32(bytes, header)?)),
    }
}

pub(crate) fn elf_sym_info_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some("ELF endian is not little-endian, so the dynamic symbol was not read. The symbol was not called.\n".into()) } else { None };
    }
    let wide = if bytes[4] == 2 {
        true
    } else if bytes[4] == 1 {
        false
    } else {
        return Some("ELF class is not 32 or 64, so the dynamic symbol was not read. The symbol was not called.\n".into());
    };
    let (shoff, shentsize, shnum) = if wide {
        (usize::try_from(u64::from_le_bytes(bytes.get(40..48)?.try_into().ok()?)).ok()?, u16(bytes, 58)? as usize, u16(bytes, 60)? as usize)
    } else {
        (u32(bytes, 32)? as usize, u16(bytes, 46)? as usize, u16(bytes, 48)? as usize)
    };
    let minimum = if wide { 64 } else { 40 };
    if shentsize < minimum {
        return Some("The ELF section header is shorter than a dynamic symbol table. The symbol was not called.\n".into());
    }
    let mut found = None;
    for index in 0..shnum {
        let header = shoff.saturating_add(index.saturating_mul(shentsize));
        if header.saturating_add(shentsize) > bytes.len() {
            break;
        }
        if header.checked_add(4).and_then(|field| u32(bytes, field))? == 11 {
            let (offset, size) = if wide {
                (u64::from_le_bytes(view(bytes, header, 24, 8)?.try_into().ok()?) as usize, u64::from_le_bytes(view(bytes, header, 32, 8)?.try_into().ok()?) as usize)
            } else {
                (header.checked_add(16).and_then(|field| u32(bytes, field))? as usize, header.checked_add(20).and_then(|field| u32(bytes, field))? as usize)
            };
            found = Some((offset, size));
            break;
        }
    }
    let Some((offset, size)) = found else {
        if table_beyond_capture(bytes, shoff, shentsize, shnum) {
            return Some("The ELF section header table extends past the examined prefix, so the dynamic symbol section was not examined. It may be declared beyond the prefix. The symbol was not called.\n".into());
        }
        return Some("No ELF dynamic symbol section was declared. The symbol was not called.\n".into());
    };
    let need = if wide { 24 } else { 16 };
    if size < need || offset.saturating_add(need) > bytes.len() {
        return Some("The ELF dynamic symbol record is outside the captured bytes. The symbol was not called.\n".into());
    }
    if wide {
        let info = *bytes.get(offset + 4)?;
        let section = u16(bytes, offset + 6)?;
        let value = u64::from_le_bytes(bytes.get(offset + 8..offset + 16)?.try_into().ok()?);
        let sym_size = u64::from_le_bytes(bytes.get(offset + 16..offset + 24)?.try_into().ok()?);
        Some(super::elf_sym_info::elf_sym_info(info >> 4, info & 0xf, section, value, sym_size))
    } else {
        let value = u64::from(u32(bytes, offset + 4)?);
        let sym_size = u64::from(u32(bytes, offset + 8)?);
        let info = *bytes.get(offset + 12)?;
        let section = u16(bytes, offset + 14)?;
        Some(super::elf_sym_info::elf_sym_info(info >> 4, info & 0xf, section, value, sym_size))
    }
}

pub(crate) fn elf_rel_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some("ELF endian is not little-endian, so the relocation was not read. The relocation was not applied.\n".into()) } else { None };
    }
    let wide = if bytes[4] == 2 {
        true
    } else if bytes[4] == 1 {
        false
    } else {
        return Some("ELF class is not 32 or 64, so the relocation was not read. The relocation was not applied.\n".into());
    };
    let (shoff, shentsize, shnum) = if wide {
        (usize::try_from(u64::from_le_bytes(bytes.get(40..48)?.try_into().ok()?)).ok()?, u16(bytes, 58)? as usize, u16(bytes, 60)? as usize)
    } else {
        (u32(bytes, 32)? as usize, u16(bytes, 46)? as usize, u16(bytes, 48)? as usize)
    };
    let minimum = if wide { 64 } else { 40 };
    if shentsize < minimum {
        return Some("The ELF section header is shorter than a relocation table. The relocation was not applied.\n".into());
    }
    let mut found = None;
    for index in 0..shnum {
        let header = shoff.saturating_add(index.saturating_mul(shentsize));
        if header.saturating_add(shentsize) > bytes.len() {
            break;
        }
        if header.checked_add(4).and_then(|field| u32(bytes, field))? == 9 {
            let (offset, size) = if wide {
                (u64::from_le_bytes(view(bytes, header, 24, 8)?.try_into().ok()?) as usize, u64::from_le_bytes(view(bytes, header, 32, 8)?.try_into().ok()?) as usize)
            } else {
                (header.checked_add(16).and_then(|field| u32(bytes, field))? as usize, header.checked_add(20).and_then(|field| u32(bytes, field))? as usize)
            };
            found = Some((offset, size));
            break;
        }
    }
    let Some((offset, size)) = found else {
        if table_beyond_capture(bytes, shoff, shentsize, shnum) {
            return Some("The ELF section header table extends past the examined prefix, so the relocation section was not examined. It may be declared beyond the prefix. The relocation was not applied.\n".into());
        }
        return Some("No ELF relocation section was declared. The relocation was not applied.\n".into());
    };
    let need = if wide { 16 } else { 8 };
    if size < need || offset.saturating_add(need) > bytes.len() {
        return Some("The ELF relocation record is outside the captured bytes. The relocation was not applied.\n".into());
    }
    if wide {
        let place = u64::from_le_bytes(bytes.get(offset..offset + 8)?.try_into().ok()?);
        let info = u64::from_le_bytes(bytes.get(offset + 8..offset + 16)?.try_into().ok()?);
        Some(super::elf_rel::elf_rel(place, (info >> 32) as u32, info as u32))
    } else {
        let place = u64::from(u32(bytes, offset)?);
        let info = u32(bytes, offset + 4)?;
        Some(super::elf_rel::elf_rel(place, info >> 8, info & 0xff))
    }
}

pub(crate) fn elf_sym_name_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some("ELF endian is not little-endian, so the symbol name was not read. The name was not resolved.\n".into()) } else { None };
    }
    let wide = if bytes[4] == 2 {
        true
    } else if bytes[4] == 1 {
        false
    } else {
        return Some("ELF class is not 32 or 64, so the symbol name was not read. The name was not resolved.\n".into());
    };
    let (shoff, shentsize, shnum) = if wide {
        (usize::try_from(u64::from_le_bytes(bytes.get(40..48)?.try_into().ok()?)).ok()?, u16(bytes, 58)? as usize, u16(bytes, 60)? as usize)
    } else {
        (u32(bytes, 32)? as usize, u16(bytes, 46)? as usize, u16(bytes, 48)? as usize)
    };
    let minimum = if wide { 64 } else { 40 };
    if shentsize < minimum {
        return Some("The ELF section header is shorter than a dynamic symbol table. The name was not resolved.\n".into());
    }
    let mut found = None;
    for index in 0..shnum {
        let header = shoff.saturating_add(index.saturating_mul(shentsize));
        if header.saturating_add(shentsize) > bytes.len() {
            break;
        }
        if header.checked_add(4).and_then(|field| u32(bytes, field))? == 11 {
            let (offset, size) = if wide {
                (u64::from_le_bytes(view(bytes, header, 24, 8)?.try_into().ok()?) as usize, u64::from_le_bytes(view(bytes, header, 32, 8)?.try_into().ok()?) as usize)
            } else {
                (header.checked_add(16).and_then(|field| u32(bytes, field))? as usize, header.checked_add(20).and_then(|field| u32(bytes, field))? as usize)
            };
            found = Some((offset, size));
            break;
        }
    }
    let Some((offset, size)) = found else {
        if table_beyond_capture(bytes, shoff, shentsize, shnum) {
            return Some("The ELF section header table extends past the examined prefix, so the dynamic symbol section was not examined. It may be declared beyond the prefix. The name was not resolved.\n".into());
        }
        return Some("No ELF dynamic symbol section was declared. The name was not resolved.\n".into());
    };
    if size < 4 || offset.saturating_add(4) > bytes.len() {
        return Some("The ELF symbol name is outside the captured bytes. The name was not resolved.\n".into());
    }
    Some(super::elf_sym_name::elf_sym_name(u32(bytes, offset)?))
}

pub(crate) fn elf_note_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some("ELF endian is not little-endian, so the note was not read. The note was not decoded.\n".into()) } else { None };
    }
    let wide = if bytes[4] == 2 {
        true
    } else if bytes[4] == 1 {
        false
    } else {
        return Some("ELF class is not 32 or 64, so the note was not read. The note was not decoded.\n".into());
    };
    let (shoff, shentsize, shnum) = if wide {
        (usize::try_from(u64::from_le_bytes(bytes.get(40..48)?.try_into().ok()?)).ok()?, u16(bytes, 58)? as usize, u16(bytes, 60)? as usize)
    } else {
        (u32(bytes, 32)? as usize, u16(bytes, 46)? as usize, u16(bytes, 48)? as usize)
    };
    let minimum = if wide { 64 } else { 40 };
    if shentsize < minimum {
        return Some("The ELF section header is shorter than a note. The note was not decoded.\n".into());
    }
    let mut found = None;
    for index in 0..shnum {
        let header = shoff.saturating_add(index.saturating_mul(shentsize));
        if header.saturating_add(shentsize) > bytes.len() {
            break;
        }
        if header.checked_add(4).and_then(|field| u32(bytes, field))? == 7 {
            let (offset, size) = if wide {
                (u64::from_le_bytes(view(bytes, header, 24, 8)?.try_into().ok()?) as usize, u64::from_le_bytes(view(bytes, header, 32, 8)?.try_into().ok()?) as usize)
            } else {
                (header.checked_add(16).and_then(|field| u32(bytes, field))? as usize, header.checked_add(20).and_then(|field| u32(bytes, field))? as usize)
            };
            found = Some((offset, size));
            break;
        }
    }
    let Some((offset, size)) = found else {
        if table_beyond_capture(bytes, shoff, shentsize, shnum) {
            return Some("The ELF section header table extends past the examined prefix, so the note section was not examined. It may be declared beyond the prefix. The note was not decoded.\n".into());
        }
        return Some("No ELF note section was declared. The note was not decoded.\n".into());
    };
    if size < 12 || offset.saturating_add(12) > bytes.len() {
        return Some("The ELF note header is outside the captured bytes. The note was not decoded.\n".into());
    }
    let machine = u16(bytes, 18)?;
    let section = offset.saturating_add(size).min(bytes.len());
    let mut at = offset;
    let mut reports: Vec<String> = Vec::new();
    while at.saturating_add(12) <= section {
        let namesz = u32(bytes, at)? as usize;
        let descsz = u32(bytes, at + 4)?;
        let kind = u32(bytes, at + 8)?;
        let name_at = at + 12;
        if namesz > 64 || name_at.saturating_add(namesz) > bytes.len() {
            reports.push("An ELF note name is outside the captured bytes. The note was not decoded.".into());
            break;
        }
        let raw = &bytes[name_at..name_at + namesz];
        let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
        let name = String::from_utf8_lossy(&raw[..end]).into_owned();
        // The note name and the note description each start on a 4-byte boundary.
        let description_at = (name_at + namesz + 3) & !3;
        if description_at > bytes.len() {
            reports.push("An ELF note description is outside the captured bytes. The note was not decoded.".into());
            break;
        }
        let declared = usize::try_from(descsz).unwrap_or(usize::MAX);
        let held = description_at.saturating_add(declared).min(section).min(bytes.len());
        let descriptor = &bytes[description_at..held];
        reports.push(super::elf_note::elf_note(&name, kind, descsz, machine, descriptor));
        let next = (held + 3) & !3;
        if next <= at {
            break;
        }
        at = next;
    }
    if reports.is_empty() {
        return Some("The ELF note section holds no complete note. The note was not decoded.\n".into());
    }
    Some(format!("{}\n", reports.join("\n")))
}

fn bounded_name(bytes: &[u8], at: usize, room: usize) -> String {
    let take = room.min(128);
    let raw = bytes.get(at..at.saturating_add(take).min(bytes.len())).unwrap_or(&[]);
    let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

pub(crate) fn elf_dyn_name_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some("ELF endian is not little-endian, so the symbol name was not read. The symbol was not called.\n".into()) } else { None };
    }
    let wide = if bytes[4] == 2 {
        true
    } else if bytes[4] == 1 {
        false
    } else {
        return Some("ELF class is not 32 or 64, so the symbol name was not read. The symbol was not called.\n".into());
    };
    let (shoff, shentsize, shnum) = if wide {
        (usize::try_from(u64::from_le_bytes(bytes.get(40..48)?.try_into().ok()?)).ok()?, u16(bytes, 58)? as usize, u16(bytes, 60)? as usize)
    } else {
        (u32(bytes, 32)? as usize, u16(bytes, 46)? as usize, u16(bytes, 48)? as usize)
    };
    let minimum = if wide { 64 } else { 40 };
    if shentsize < minimum {
        return Some("The ELF section header is shorter than a dynamic symbol table. The symbol was not called.\n".into());
    }
    let mut dynsym = None;
    for index in 0..shnum {
        let header = shoff.saturating_add(index.saturating_mul(shentsize));
        if header.saturating_add(shentsize) > bytes.len() {
            break;
        }
        if header.checked_add(4).and_then(|field| u32(bytes, field))? == 11 {
            let (offset, size, link) = if wide {
                (u64::from_le_bytes(view(bytes, header, 24, 8)?.try_into().ok()?) as usize, u64::from_le_bytes(view(bytes, header, 32, 8)?.try_into().ok()?) as usize, header.checked_add(40).and_then(|field| u32(bytes, field))? as usize)
            } else {
                (header.checked_add(16).and_then(|field| u32(bytes, field))? as usize, header.checked_add(20).and_then(|field| u32(bytes, field))? as usize, header.checked_add(24).and_then(|field| u32(bytes, field))? as usize)
            };
            dynsym = Some((offset, size, link));
            break;
        }
    }
    let Some((offset, size, link)) = dynsym else {
        if table_beyond_capture(bytes, shoff, shentsize, shnum) {
            return Some("The ELF section header table extends past the examined prefix, so the dynamic symbol section was not examined. It may be declared beyond the prefix. The symbol was not called.\n".into());
        }
        return Some("No ELF dynamic symbol section was declared. The symbol was not called.\n".into());
    };
    if link == 0 || link >= shnum as usize {
        return Some("The ELF string table was not declared. The symbol was not called.\n".into());
    }
    let header = shoff.saturating_add(link.saturating_mul(shentsize));
    if header.saturating_add(shentsize) > bytes.len() {
        return Some("The ELF string table is outside the captured bytes. The symbol was not called.\n".into());
    }
    let (str_off, str_size) = if wide {
        (u64::from_le_bytes(view(bytes, header, 24, 8)?.try_into().ok()?) as usize, u64::from_le_bytes(view(bytes, header, 32, 8)?.try_into().ok()?) as usize)
    } else {
        (header.checked_add(16).and_then(|field| u32(bytes, field))? as usize, header.checked_add(20).and_then(|field| u32(bytes, field))? as usize)
    };
    let stride = if wide { 24 } else { 16 };
    let count = size / stride;
    let limit = count.min(32);
    for index in 0..limit {
        let at = offset + index * stride;
        if at.saturating_add(4) > bytes.len() {
            return Some("The ELF symbol name is outside the captured bytes. The symbol was not called.\n".into());
        }
        let name_index = u32(bytes, at)? as usize;
        if name_index == 0 {
            continue;
        }
        if name_index >= str_size || str_off.saturating_add(name_index) >= bytes.len() {
            return Some("The ELF symbol name is outside the captured bytes. The symbol was not called.\n".into());
        }
        return Some(super::elf_dyn_name::elf_dyn_name(&bounded_name(bytes, str_off + name_index, str_size - name_index)));
    }
    Some("No named ELF dynamic symbol was declared. The symbol was not called.\n".into())
}

pub(crate) fn elf_needed_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some("ELF endian is not little-endian, so the needed library was not read. The library was not loaded.\n".into()) } else { None };
    }
    let wide = if bytes[4] == 2 {
        true
    } else if bytes[4] == 1 {
        false
    } else {
        return Some("ELF class is not 32 or 64, so the needed library was not read. The library was not loaded.\n".into());
    };
    let (shoff, shentsize, shnum) = if wide {
        (usize::try_from(u64::from_le_bytes(bytes.get(40..48)?.try_into().ok()?)).ok()?, u16(bytes, 58)? as usize, u16(bytes, 60)? as usize)
    } else {
        (u32(bytes, 32)? as usize, u16(bytes, 46)? as usize, u16(bytes, 48)? as usize)
    };
    let minimum = if wide { 64 } else { 40 };
    if shentsize < minimum {
        return Some("The ELF section header is shorter than a dynamic table. The library was not loaded.\n".into());
    }
    let mut dynamic = None;
    for index in 0..shnum {
        let header = shoff.saturating_add(index.saturating_mul(shentsize));
        if header.saturating_add(shentsize) > bytes.len() {
            break;
        }
        if header.checked_add(4).and_then(|field| u32(bytes, field))? == 6 {
            let (offset, size, link) = if wide {
                (u64::from_le_bytes(view(bytes, header, 24, 8)?.try_into().ok()?) as usize, u64::from_le_bytes(view(bytes, header, 32, 8)?.try_into().ok()?) as usize, header.checked_add(40).and_then(|field| u32(bytes, field))? as usize)
            } else {
                (header.checked_add(16).and_then(|field| u32(bytes, field))? as usize, header.checked_add(20).and_then(|field| u32(bytes, field))? as usize, header.checked_add(24).and_then(|field| u32(bytes, field))? as usize)
            };
            dynamic = Some((offset, size, link));
            break;
        }
    }
    let Some((offset, size, link)) = dynamic else {
        if table_beyond_capture(bytes, shoff, shentsize, shnum) {
            return Some("The ELF section header table extends past the examined prefix, so the dynamic section was not examined. It may be declared beyond the prefix. The library was not loaded.\n".into());
        }
        return Some("No ELF dynamic section was declared. The library was not loaded.\n".into());
    };
    if link == 0 || link >= shnum as usize {
        return Some("The ELF string table was not declared. The library was not loaded.\n".into());
    }
    let header = shoff.saturating_add(link.saturating_mul(shentsize));
    if header.saturating_add(shentsize) > bytes.len() {
        return Some("The ELF string table is outside the captured bytes. The library was not loaded.\n".into());
    }
    let (str_off, str_size) = if wide {
        (u64::from_le_bytes(view(bytes, header, 24, 8)?.try_into().ok()?) as usize, u64::from_le_bytes(view(bytes, header, 32, 8)?.try_into().ok()?) as usize)
    } else {
        (header.checked_add(16).and_then(|field| u32(bytes, field))? as usize, header.checked_add(20).and_then(|field| u32(bytes, field))? as usize)
    };
    let stride = if wide { 16 } else { 8 };
    let limit = (size / stride).min(64);
    for index in 0..limit {
        let at = offset + index * stride;
        if at.saturating_add(stride) > bytes.len() {
            return Some("The ELF dynamic entry is outside the captured bytes. The library was not loaded.\n".into());
        }
        let (tag, value) = if wide {
            (u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?), u64::from_le_bytes(bytes.get(at + 8..at + 16)?.try_into().ok()?))
        } else {
            (u64::from(u32(bytes, at)?), u64::from(u32(bytes, at + 4)?))
        };
        if tag == 0 {
            break;
        }
        if tag != 1 {
            continue;
        }
        let name_index = value as usize;
        if name_index >= str_size || str_off.saturating_add(name_index) >= bytes.len() {
            return Some("The ELF needed library name is outside the captured bytes. The library was not loaded.\n".into());
        }
        return Some(super::elf_needed::elf_needed(&bounded_name(bytes, str_off + name_index, str_size - name_index)));
    }
    Some("No ELF needed library was declared. The library was not loaded.\n".into())
}

fn elf_dyn_string(bytes: &[u8], tags: &[u64], unread: &str) -> Option<Result<String, String>> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some(Err(format!("ELF endian is not little-endian, so the dynamic string was not read. {unread}"))) } else { None };
    }
    let wide = if bytes[4] == 2 {
        true
    } else if bytes[4] == 1 {
        false
    } else {
        return Some(Err(format!("ELF class is not 32 or 64, so the dynamic string was not read. {unread}")));
    };
    let (shoff, shentsize, shnum) = if wide {
        (usize::try_from(u64::from_le_bytes(bytes.get(40..48)?.try_into().ok()?)).ok()?, u16(bytes, 58)? as usize, u16(bytes, 60)? as usize)
    } else {
        (u32(bytes, 32)? as usize, u16(bytes, 46)? as usize, u16(bytes, 48)? as usize)
    };
    let minimum = if wide { 64 } else { 40 };
    if shentsize < minimum {
        return Some(Err(format!("The ELF section header is shorter than a dynamic table. {unread}")));
    }
    let mut dynamic = None;
    for index in 0..shnum {
        let header = shoff.saturating_add(index.saturating_mul(shentsize));
        if header.saturating_add(shentsize) > bytes.len() {
            break;
        }
        if header.checked_add(4).and_then(|field| u32(bytes, field))? == 6 {
            let (offset, size, link) = if wide {
                (u64::from_le_bytes(view(bytes, header, 24, 8)?.try_into().ok()?) as usize, u64::from_le_bytes(view(bytes, header, 32, 8)?.try_into().ok()?) as usize, header.checked_add(40).and_then(|field| u32(bytes, field))? as usize)
            } else {
                (header.checked_add(16).and_then(|field| u32(bytes, field))? as usize, header.checked_add(20).and_then(|field| u32(bytes, field))? as usize, header.checked_add(24).and_then(|field| u32(bytes, field))? as usize)
            };
            dynamic = Some((offset, size, link));
            break;
        }
    }
    let Some((offset, size, link)) = dynamic else {
        if table_beyond_capture(bytes, shoff, shentsize, shnum) {
            return Some(Err(format!("The ELF section header table extends past the examined prefix, so the dynamic section was not examined. It may be declared beyond the prefix. {unread}")));
        }
        return Some(Err(format!("No ELF dynamic section was declared. {unread}")));
    };
    if link == 0 || link >= shnum as usize {
        return Some(Err(format!("The ELF string table was not declared. {unread}")));
    }
    let header = shoff.saturating_add(link.saturating_mul(shentsize));
    if header.saturating_add(shentsize) > bytes.len() {
        return Some(Err(format!("The ELF string table is outside the captured bytes. {unread}")));
    }
    let (str_off, str_size) = if wide {
        (u64::from_le_bytes(view(bytes, header, 24, 8)?.try_into().ok()?) as usize, u64::from_le_bytes(view(bytes, header, 32, 8)?.try_into().ok()?) as usize)
    } else {
        (header.checked_add(16).and_then(|field| u32(bytes, field))? as usize, header.checked_add(20).and_then(|field| u32(bytes, field))? as usize)
    };
    let stride = if wide { 16 } else { 8 };
    let limit = (size / stride).min(64);
    let mut hits = [None; 4];
    for index in 0..limit {
        let at = offset + index * stride;
        if at.saturating_add(stride) > bytes.len() {
            return Some(Err(format!("The ELF dynamic entry is outside the captured bytes. {unread}")));
        }
        let (tag, value) = if wide {
            (u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?), u64::from_le_bytes(bytes.get(at + 8..at + 16)?.try_into().ok()?))
        } else {
            (u64::from(u32(bytes, at)?), u64::from(u32(bytes, at + 4)?))
        };
        if tag == 0 {
            break;
        }
        if let Some(slot) = tags.iter().position(|wanted| *wanted == tag) {
            if slot < hits.len() && hits[slot].is_none() {
                hits[slot] = Some(value as usize);
            }
        }
    }
    let Some(name_index) = tags.iter().enumerate().find_map(|(slot, _)| hits.get(slot).copied().flatten()) else {
        return Some(Err(format!("No matching ELF dynamic string was declared. {unread}")));
    };
    if name_index >= str_size || str_off.saturating_add(name_index) >= bytes.len() {
        return Some(Err(format!("The ELF dynamic string is outside the captured bytes. {unread}")));
    }
    Some(Ok(bounded_name(bytes, str_off + name_index, str_size - name_index)))
}

pub(crate) fn elf_soname_text(bytes: &[u8]) -> Option<String> {
    match elf_dyn_string(bytes, &[14], "The name was not loaded.\n")? {
        Ok(name) => Some(super::elf_soname::elf_soname(&name)),
        Err(text) => Some(text),
    }
}

pub(crate) fn elf_runpath_text(bytes: &[u8]) -> Option<String> {
    let unread = "The path was not searched.\n";
    match elf_dyn_string(bytes, &[29], unread)? {
        Ok(path) => Some(super::elf_runpath::elf_runpath(true, &path)),
        Err(text) if text.starts_with("No matching") => match elf_dyn_string(bytes, &[15], unread)? {
            Ok(path) => Some(super::elf_runpath::elf_runpath(false, &path)),
            Err(text) => Some(text),
        },
        Err(text) => Some(text),
    }
}

fn elf_dyn_address(bytes: &[u8], wanted: u64, unread: &str) -> Option<Result<u64, String>> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" { Some(Err(format!("ELF endian is not little-endian, so the dynamic address was not read. {unread}"))) } else { None };
    }
    let wide = if bytes[4] == 2 {
        true
    } else if bytes[4] == 1 {
        false
    } else {
        return Some(Err(format!("ELF class is not 32 or 64, so the dynamic address was not read. {unread}")));
    };
    let (shoff, shentsize, shnum) = if wide {
        (usize::try_from(u64::from_le_bytes(bytes.get(40..48)?.try_into().ok()?)).ok()?, u16(bytes, 58)? as usize, u16(bytes, 60)? as usize)
    } else {
        (u32(bytes, 32)? as usize, u16(bytes, 46)? as usize, u16(bytes, 48)? as usize)
    };
    let minimum = if wide { 64 } else { 40 };
    if shentsize < minimum {
        return Some(Err(format!("The ELF section header is shorter than a dynamic table. {unread}")));
    }
    let mut dynamic = None;
    for index in 0..shnum {
        let header = shoff.saturating_add(index.saturating_mul(shentsize));
        if header.saturating_add(shentsize) > bytes.len() {
            break;
        }
        if header.checked_add(4).and_then(|field| u32(bytes, field))? == 6 {
            let (offset, size) = if wide {
                (u64::from_le_bytes(view(bytes, header, 24, 8)?.try_into().ok()?) as usize, u64::from_le_bytes(view(bytes, header, 32, 8)?.try_into().ok()?) as usize)
            } else {
                (header.checked_add(16).and_then(|field| u32(bytes, field))? as usize, header.checked_add(20).and_then(|field| u32(bytes, field))? as usize)
            };
            dynamic = Some((offset, size));
            break;
        }
    }
    let Some((offset, size)) = dynamic else {
        if table_beyond_capture(bytes, shoff, shentsize, shnum) {
            return Some(Err(format!("The ELF section header table extends past the examined prefix, so the dynamic section was not examined. It may be declared beyond the prefix. {unread}")));
        }
        return Some(Err(format!("No ELF dynamic section was declared. {unread}")));
    };
    let stride = if wide { 16 } else { 8 };
    let limit = (size / stride).min(64);
    for index in 0..limit {
        let at = offset + index * stride;
        if at.saturating_add(stride) > bytes.len() {
            return Some(Err(format!("The ELF dynamic entry is outside the captured bytes. {unread}")));
        }
        let (tag, value) = if wide {
            (u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?), u64::from_le_bytes(bytes.get(at + 8..at + 16)?.try_into().ok()?))
        } else {
            (u64::from(u32(bytes, at)?), u64::from(u32(bytes, at + 4)?))
        };
        if tag == 0 {
            break;
        }
        if tag == wanted {
            return Some(Ok(value));
        }
    }
    Some(Err(format!("No matching ELF dynamic address was declared. {unread}")))
}

pub(crate) fn elf_init_text(bytes: &[u8]) -> Option<String> {
    match elf_dyn_address(bytes, 12, "The address was not called.\n")? {
        Ok(address) => Some(super::elf_init::elf_init(address)),
        Err(text) => Some(text),
    }
}

pub(crate) fn elf_fini_text(bytes: &[u8]) -> Option<String> {
    match elf_dyn_address(bytes, 13, "The address was not called.\n")? {
        Ok(address) => Some(super::elf_fini::elf_fini(address)),
        Err(text) => Some(text),
    }
}

pub(crate) fn pe_debug(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(6) else {
        return Some("Debug directory is not in the declared data directories.\n".into());
    };
    if rva == 0 || size < 28 {
        return Some("Debug directory is absent or shorter than one record.\n".into());
    }
    let Some(off) = image.rva(rva, 28) else {
        return Some("Debug directory is outside the captured sections.\n".into());
    };
    let mut line = super::debug_stamp::debug_stamp(&bytes[off..off + 28])
        .unwrap_or_else(|| format!("Debug directory type {} size {} file {:#x}.", u32(bytes, off + 12).unwrap_or(0), u32(bytes, off + 16).unwrap_or(0), u32(bytes, off + 24).unwrap_or(0)));
    let kind = u32(bytes, off + 12).unwrap_or(0);
    let data_size = u32(bytes, off + 16).unwrap_or(0) as usize;
    let pointer = u32(bytes, off + 24).unwrap_or(0) as usize;
    if kind == 2 {
        match bytes.get(pointer..pointer.saturating_add(data_size)) {
            Some(raw) if raw.starts_with(b"RSDS") && raw.len() >= 24 => {
                let end = raw[24..].iter().position(|byte| *byte == 0).unwrap_or(raw.len() - 24);
                let path = String::from_utf8_lossy(&raw[24..24 + end]);
                line.push_str(&format!(" CodeView RSDS path {path}. The PDB was not opened."));
            }
            Some(raw) if raw.starts_with(b"NB10") => line.push_str(" CodeView NB10. The path was not decoded and the PDB was not opened."),
            Some(_) => line.push_str(" CodeView bytes were not an RSDS record. The PDB was not opened."),
            None => line.push_str(" The debug data was outside the captured bytes."),
        }
    } else {
        line.push_str(" This debug type was not decoded.");
    }
    Some(line)
}

pub(crate) fn pe_exceptions(bytes: &[u8]) -> Option<String> {
    let image = image(bytes)?;
    let Some((rva, size)) = image.directory(3) else {
        return Some("Exception directory is not in the declared data directories.\n".into());
    };
    if rva == 0 || size < 12 {
        return Some("Exception directory is absent or shorter than one runtime function.\n".into());
    }
    let mut lines = vec!["PE runtime function entries. These are declared unwind ranges, not recovered procedures.".to_string()];
    let count = (size as usize / 12).min(64);
    for index in 0..count {
        let at = rva.saturating_add(index as u32 * 12);
        let Some(off) = image.rva(at, 12) else {
            lines.push("A runtime function entry was outside the captured sections.".into());
            break;
        };
        let begin = u32(bytes, off).unwrap_or(0);
        let end = u32(bytes, off + 4).unwrap_or(0);
        let unwind = u32(bytes, off + 8).unwrap_or(0);
        lines.push(format!("entry {index} begin {begin:#x} end {end:#x} unwind {unwind:#x}"));
    }
    if size as usize % 12 != 0 {
        lines.push("The exception directory size is not a multiple of 12. The trailing bytes were not read.".into());
    }
    Some(lines.join("\n"))
}

pub(crate) fn init_arrays(bytes: &[u8]) -> Option<String> {
    const FINAL_SENTENCE: &str = "These are declared initializer addresses, not recovered procedures.";
    if bytes.get(0..4) != Some(b"\x7fELF") {
        return None;
    }
    if bytes.len() < 6 || bytes[5] != 1 {
        return Some(format!("The endian is not little-endian and initializer pointers were not read.\n{FINAL_SENTENCE}"));
    }
    let class = bytes[4];
    if class != 1 && class != 2 {
        return Some(format!("The ELF class is neither ELF32 nor ELF64; initializer pointers were not read.\n{FINAL_SENTENCE}"));
    }
    let read_u16 = |offset: usize| -> Option<u16> { u16(bytes, offset) };
    let read_u32 = |offset: usize| -> Option<u32> { u32(bytes, offset) };
    let read_u64 = |offset: usize| -> Option<u64> {
        Some(u64::from_le_bytes(bytes_at(bytes, offset, 8)?.try_into().ok()?))
    };
    let (section_header_offset, section_header_size, section_count) = if class == 1 {
        (read_u32(32)? as usize, read_u16(46)? as usize, read_u16(48)? as usize)
    } else {
        (read_u64(40)? as usize, read_u16(58)? as usize, read_u16(60)? as usize)
    };
    let entry_size = if class == 1 { 4 } else { 8 };
    let mut report = String::new();
    let mut found = false;
    let mut unread = false;
    for index in 0..section_count {
        let Some(header) = scaled(section_header_offset, index, section_header_size) else {
            unread = true;
            break;
        };
        let Some(kind) = header.checked_add(4).and_then(read_u32) else { continue };
        let label = match kind {
            14 => "INIT_ARRAY",
            15 => "FINI_ARRAY",
            16 => "PREINIT_ARRAY",
            _ => continue,
        };
        let (data_offset, data_size) = if class == 1 {
            let Some(data_offset) = header.checked_add(16).and_then(read_u32) else { continue };
            let Some(data_size) = header.checked_add(20).and_then(read_u32) else { continue };
            (data_offset as usize, data_size as usize)
        } else {
            let Some(data_offset) = header.checked_add(24).and_then(read_u64) else { continue };
            let Some(data_size) = header.checked_add(32).and_then(read_u64) else { continue };
            match (usize::try_from(data_offset), usize::try_from(data_size)) {
                (Ok(data_offset), Ok(data_size)) => (data_offset, data_size),
                _ => continue,
            }
        };
        found = true;
        let shown = (data_size / entry_size).min(32);
        report.push_str(label);
        report.push_str(": ");
        if shown == 0 {
            report.push_str("(empty)\n");
            continue;
        }
        for entry in 0..shown {
            let Some(at) = scaled(data_offset, entry, entry_size) else { break };
            let address = if class == 1 { read_u32(at)? as u64 } else { read_u64(at)? };
            if entry != 0 {
                report.push_str(", ");
            }
            report.push_str(&format!("{address:#x}"));
        }
        if data_size / entry_size > 32 {
            report.push_str(" partial: further initializer pointers were not listed");
        }
        report.push('\n');
    }
    if unread {
        report.push_str("partial: section headers were not fully examined\n");
    }
    if !found {
        report.push_str("No initializer arrays were found.\n");
    }
    report.push_str(FINAL_SENTENCE);
    Some(report)
}

pub(crate) fn eh_frame(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
        return None;
    }
    if bytes[5] != 1 {
        return Some("ELF endian is not little-endian, so .eh_frame was not read.\n".into());
    }
    let section = match take_section(bytes, ".eh_frame", "No .eh_frame section was in the captured section headers.\n")? {
        Ok(span) => span,
        Err(text) => return Some(text),
    };
    let Some(body) = bytes.get(section.0..section.0.saturating_add(section.1)) else {
        return Some(".eh_frame was declared outside the captured bytes.\n".into());
    };
    let mut lines = vec!["ELF .eh_frame records. These are declared unwind ranges, not recovered procedures.".to_string()];
    let mut at = 0usize;
    let mut encoding = 0xffu8;
    let mut seen = 0usize;
    while at.checked_add(8).is_some_and(|end| end <= body.len()) && seen < 32 {
        let length = u32(body, at).unwrap_or(0) as usize;
        if length == 0 {
            lines.push("terminator".into());
            break;
        }
        let Some(record_end) = at.checked_add(4).and_then(|base| base.checked_add(length)) else {
            lines.push("partial: a record length does not fit.".into());
            break;
        };
        if length == 0xffff_ffff || record_end > body.len() {
            lines.push("A record continues past the captured section.".into());
            break;
        }
        let id = u32(body, at + 4).unwrap_or(1);
        if id == 0 {
            let version = body.get(at + 8).copied().unwrap_or(0);
            let aug_at = at + 9;
            let aug_end = body[aug_at..(record_end).min(body.len())].iter().position(|byte| *byte == 0).map(|n| aug_at + n).unwrap_or(aug_at);
            let augmentation = String::from_utf8_lossy(&body[aug_at..aug_end]).into_owned();
            encoding = if augmentation.is_empty() {
                0xff
            } else if augmentation == "zR" {
                let cursor = aug_end + 1;
                let readable = cursor + 4 <= record_end && body[cursor] < 128 && body[cursor + 1] < 128 && body[cursor + 2] < 128 && body[cursor + 3] == 1;
                if readable {
                    body[cursor + 4]
                } else {
                    0
                }
            } else {
                0
            };
            let label = if augmentation.is_empty() { "empty".to_string() } else { augmentation };
            lines.push(format!("CIE version {version} augmentation {label}"));
        } else if encoding == 0xff && length >= 20 {
            let loc = u64::from_le_bytes(body[at + 8..at + 16].try_into().unwrap_or([0; 8]));
            let range = u64::from_le_bytes(body[at + 16..at + 24].try_into().unwrap_or([0; 8]));
            lines.push(format!("FDE initial {loc:#x} range {range:#x}"));
        } else if matches!(encoding, 0x1b | 0x03 | 0x04) {
            let width = if encoding == 0x04 { 8 } else { 4 };
            let cursor = at + 8;
            let captured = body.get(cursor).is_some_and(|lead| *lead < 128)
                && cursor.checked_add(1)
                    .and_then(|next| next.checked_add(body[cursor] as usize))
                    .and_then(|next| next.checked_add(width * 2))
                    .is_some_and(|end| end <= record_end);
            if captured {
                let start = cursor + 1 + body[cursor] as usize;
                let read = |offset: usize| -> u64 {
                    if width == 8 {
                        u64::from_le_bytes(body[offset..offset + 8].try_into().unwrap_or([0; 8]))
                    } else {
                        u32::from_le_bytes(body[offset..offset + 4].try_into().unwrap_or([0; 4])) as u64
                    }
                };
                let initial = read(start);
                let range = read(start + width);
                if encoding == 0x1b {
                    lines.push(format!("FDE pc-relative initial delta {initial:#x} range {range:#x}"));
                } else {
                    lines.push(format!("FDE absolute initial {initial:#x} range {range:#x}"));
                }
            } else {
                lines.push(format!("FDE cie-pointer {id}. The encoded fields were not captured."));
            }
        } else {
            lines.push(format!("FDE cie-pointer {id}. Address fields were not decoded."));
        }
        seen += 1;
        at += 4 + length;
    }
    if seen == 0 {
        lines.push("No .eh_frame records were captured.".into());
    }
    Some(lines.join("\n"))
}

pub(crate) fn line_header(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
        return None;
    }
    if bytes[5] != 1 {
        return Some("ELF endian is not little-endian, so the line header was not read. The line program was not run.\n".into());
    }
    let section = match take_section(bytes, ".debug_line", "No .debug_line section was in the captured section headers. The line program was not run.\n")? {
        Ok(span) => span,
        Err(text) => return Some(text),
    };
    let Some(body) = bytes.get(section.0..section.0.saturating_add(section.1)) else {
        return Some(".debug_line was declared outside the captured bytes. The line program was not run.\n".into());
    };
    if body.len() < 16 {
        return Some(".debug_line is shorter than a version 4 header. The line program was not run.\n".into());
    }
    let version = u16(body, 4).unwrap_or(0);
    if version != 4 {
        return Some(format!(".debug_line version {version} is not version 4. The line program was not run.\n"));
    }
    let opcode_base = body[15] as usize;
    if opcode_base == 0 {
        return Some(".debug_line opcode base is zero. The line program was not run.\n".into());
    }
    let mut at = 16 + opcode_base.saturating_sub(1);
    while at < body.len() {
        if body[at] == 0 {
            at += 1;
            break;
        }
        while at < body.len() && body[at] != 0 {
            at += 1;
        }
        if at < body.len() {
            at += 1;
        }
    }
    let mut files = Vec::new();
    while at < body.len() && files.len() < 16 {
        if body[at] == 0 {
            break;
        }
        let start = at;
        while at < body.len() && body[at] != 0 {
            at += 1;
        }
        let name = String::from_utf8_lossy(&body[start..at.min(body.len())]).into_owned();
        if at < body.len() {
            at += 1;
        }
        let mut short = true;
        for _ in 0..3 {
            if at >= body.len() || body[at] >= 128 {
                short = false;
                break;
            }
            at += 1;
        }
        if short {
            files.push(name);
        } else {
            files.push(format!("{name} (numeric fields were not single bytes)"));
            break;
        }
    }
    let listed = if files.is_empty() { "no file names".into() } else { files.join(", ") };
    if at < body.len() && body[at] == 0 {
        at += 1;
    }
    let program = run_line_program(body, at, opcode_base, &files);
    Some(format!("DWARF line header version 4; minimum instruction length {}. Files: {listed}. {program}\n", body[10]))
}

fn run_line_program(body: &[u8], mut at: usize, opcode_base: usize, files: &[String]) -> String {
    if body.len() < 16 || opcode_base < 2 {
        return "The line program was not run.".into();
    }
    let min_inst = body[10] as u64;
    let max_ops = (body[11] as u64).max(1);
    let line_base = body[13] as i8 as i64;
    let line_range = body[14] as u64;
    let mut address = 0u64;
    let mut line = 1i64;
    let mut file = 1usize;
    let mut rows = Vec::new();
    let mut ended = false;
    let emit = |rows: &mut Vec<String>, files: &[String], file: usize, line: i64, address: u64| {
        if rows.len() >= 32 {
            return;
        }
        let name = files.get(file.saturating_sub(1)).map(|value| value.as_str()).unwrap_or("unknown file");
        rows.push(format!("row {name} line {line} address {address:#x}"));
    };
    while at < body.len() && rows.len() < 32 {
        let op = body[at] as usize;
        at += 1;
        if op == 0 {
            if at >= body.len() || body[at] >= 128 {
                break;
            }
            let len = body[at] as usize;
            at += 1;
            if len == 0 || at + len > body.len() {
                break;
            }
            let sub = body[at];
            let operand = &body[at + 1..at + len];
            at += len;
            if sub == 1 {
                emit(&mut rows, files, file, line, address);
                ended = true;
                address = 0;
                line = 1;
                file = 1;
            } else if sub == 2 {
                address = operand.iter().rev().fold(0u64, |acc, byte| (acc << 8) | *byte as u64);
            } else {
                break;
            }
        } else if op == 1 {
            emit(&mut rows, files, file, line, address);
        } else if op == 2 {
            if at >= body.len() || body[at] >= 128 {
                break;
            }
            address = address.saturating_add(body[at] as u64 * min_inst * max_ops);
            at += 1;
        } else if op == 3 {
            if at >= body.len() || body[at] >= 128 {
                break;
            }
            line += body[at] as i8 as i64;
            at += 1;
        } else if op == 4 {
            if at >= body.len() || body[at] >= 128 {
                break;
            }
            file = body[at] as usize;
            at += 1;
        } else if op >= opcode_base {
            if line_range == 0 {
                break;
            }
            let adjusted = (op - opcode_base) as u64;
            address = address.saturating_add(adjusted / line_range * min_inst * max_ops);
            line += line_base + (adjusted % line_range) as i64;
            emit(&mut rows, files, file, line, address);
        } else {
            break;
        }
    }
    if rows.is_empty() {
        "The line program stopped before end_sequence.".into()
    } else if ended {
        format!("{}. The line program reached end_sequence.", rows.join("; "))
    } else {
        format!("{}. The line program stopped before end_sequence.", rows.join("; "))
    }
}

pub(crate) fn elf_relocations(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
        return None;
    }
    if bytes[5] != 1 {
        return Some("ELF endian is not little-endian, so relocations were not read.\n".into());
    }
    let class = bytes[4];
    let (shoff, shentsize, shnum, shstrndx) = if class == 2 {
        (usize::try_from(u64::from_le_bytes(bytes.get(40..48)?.try_into().ok()?)).ok()?, u16(bytes, 58)? as usize, u16(bytes, 60)? as usize, u16(bytes, 62)? as usize)
    } else if class == 1 {
        (u32(bytes, 32)? as usize, u16(bytes, 46)? as usize, u16(bytes, 48)? as usize, u16(bytes, 50)? as usize)
    } else {
        return Some("ELF class is not 32 or 64, so relocations were not read.\n".into());
    };
    let mut lines = vec!["ELF relocation sections. Targets were not rewritten.".to_string()];
    let minimum = if class == 2 { 40 } else { 24 };
    if shentsize < minimum {
        return Some("ELF section entry is shorter than the relocation fields. Targets were not rewritten.\n".into());
    }
    let strings = scaled(shoff, shstrndx, shentsize)
        .and_then(|header| section_span(bytes, header, class, shentsize))
        .and_then(|(off, size)| off.checked_add(size).and_then(|end| bytes.get(off..end.min(bytes.len()))));
    let mut shown = 0usize;
    let mut unread = false;
    for index in 0..shnum {
        let Some(at) = scaled(shoff, index, shentsize) else {
            unread = true;
            break;
        };
        let Some(kind) = at.checked_add(4).and_then(|field| u32(bytes, field)) else { continue };
        if kind != 4 && kind != 9 {
            continue;
        }
        let Some((off, size)) = section_span(bytes, at, class, shentsize) else {
            lines.push(format!("section {index} extent was not captured"));
            continue;
        };
        let name_off = u32(bytes, at).unwrap_or(0) as usize;
        let name = strings.map(|table| c_text(table, name_off)).filter(|text| !text.is_empty()).unwrap_or_else(|| format!("section {index}"));
        let step = if class == 2 { if kind == 4 { 24 } else { 16 } } else if kind == 4 { 12 } else { 8 };
        let Some(body) = bytes.get(off..off.saturating_add(size)) else {
            lines.push(format!("{name} was declared outside the captured bytes"));
            continue;
        };
        lines.push(format!("{name} {}", if kind == 4 { "RELA" } else { "REL" }));
        let mut cursor = 0usize;
        while cursor + step <= body.len() && shown < 32 {
            let (place, info) = if class == 2 {
                (
                    u64::from_le_bytes(body[cursor..cursor + 8].try_into().unwrap_or([0; 8])),
                    u64::from_le_bytes(body[cursor + 8..cursor + 16].try_into().unwrap_or([0; 8])),
                )
            } else {
                (u32(body, cursor).unwrap_or(0) as u64, u32(body, cursor + 4).unwrap_or(0) as u64)
            };
            let (symbol, reloc_type) = if class == 2 { (info >> 32, (info & 0xffff_ffff) as u32) } else { (info >> 8, (info & 0xff) as u32) };
            let addend = if kind == 4 {
                if class == 2 {
                    i64::from_le_bytes(body[cursor + 16..cursor + 24].try_into().unwrap_or([0; 8]))
                } else {
                    i32::from_le_bytes(body.get(cursor + 8..cursor + 12).and_then(|raw| raw.try_into().ok()).unwrap_or([0; 4])) as i64
                }
            } else {
                0
            };
            lines.push(format!("offset {place:#x} type {reloc_type} symbol {symbol} addend {addend}"));
            shown += 1;
            cursor += step;
        }
        if shown >= 32 && cursor.checked_add(step).is_some_and(|end| end <= body.len()) {
            lines.push("partial: relocation entry budget 32 was exhausted".into());
        }
    }
    if unread {
        lines.push("partial: section headers were not fully examined".into());
    }
    if shown == 0 {
        lines.push("No relocation entries were captured.".into());
    }
    Some(lines.join("\n"))
}
