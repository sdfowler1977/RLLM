#[derive(Clone)]
pub struct JavaDebugFile {
    pub version: u32,
    pub records: Vec<JavaDebugRecord>,
}

#[derive(Clone)]
pub struct JavaDebugRecord {
    pub type_code: u32,
    pub type_name: String,
    pub flags: u8,
    pub crc32: Option<u32>,
    pub payload: Vec<u8>,
}

const HEADER_SIZE: usize = 32;
const RECORD_HEADER_SIZE: usize = 8;
const FLAG_CRC: u8 = 4;

pub fn is_java_debug(bytes: &[u8]) -> bool {
    bytes.starts_with(b"JDB2")
}

pub fn parse(bytes: &[u8]) -> Result<JavaDebugFile, String> {
    if !is_java_debug(bytes) {
        return Err("The input does not have the JDB2 file marker".into());
    }
    if bytes.len() < HEADER_SIZE {
        return Err("The JDB2 file header is truncated".into());
    }

    let version = read_u32_le(bytes, 4)?;
    let mut offset = HEADER_SIZE;
    let mut records = Vec::new();
    while offset < bytes.len() {
        let header_end = offset.checked_add(RECORD_HEADER_SIZE)
            .ok_or("JDB2 record header offset overflowed")?;
        if header_end > bytes.len() {
            return Err(format!("JDB2 record header at offset 0x{offset:x} is truncated"));
        }

        let type_code = u32::from(bytes[offset])
            | (u32::from(bytes[offset + 1]) << 8)
            | (u32::from(bytes[offset + 2]) << 16);
        let flags = bytes[offset + 3];
        let payload_size = usize::try_from(read_u32_le(bytes, offset + 4)?)
            .map_err(|_| "JDB2 record payload is too large")?;
        let crc32 = if flags & FLAG_CRC != 0 {
            Some(read_u32_le(bytes, header_end)?)
        } else {
            None
        };
        let payload_start = header_end.checked_add(if crc32.is_some() { 4 } else { 0 })
            .ok_or("JDB2 record payload offset overflowed")?;
        let payload_end = payload_start.checked_add(payload_size)
            .ok_or("JDB2 record payload range overflowed")?;
        if payload_end > bytes.len() {
            return Err(format!("JDB2 record at offset 0x{offset:x} exceeds the file"));
        }
        let payload = bytes[payload_start..payload_end].to_vec();
        if crc32.is_some_and(|expected| crc32_ieee(&payload) != expected) {
            return Err(format!("JDB2 record at offset 0x{offset:x} failed its CRC32 check"));
        }
        let type_name = record_type_name(type_code, &bytes[offset..offset + 3]);
        records.push(JavaDebugRecord {
            type_code,
            type_name,
            flags,
            crc32,
            payload,
        });
        offset = payload_end;
    }
    if records.is_empty() {
        return Err("The JDB2 file contains no records".into());
    }
    Ok(JavaDebugFile { version, records })
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, String> {
    let end = offset.checked_add(4).ok_or("JDB2 integer offset overflowed")?;
    let value = bytes.get(offset..end).ok_or("JDB2 integer is truncated")?;
    Ok(u32::from_le_bytes(value.try_into().map_err(|_| "JDB2 integer has an invalid size")?))
}

fn record_type_name(type_code: u32, bytes: &[u8]) -> String {
    let value = bytes.iter().copied().map(char::from).collect::<String>();
    if value.chars().all(|character| character.is_ascii_graphic()) {
        value
    } else {
        format!("0x{type_code:06x}")
    }
}
