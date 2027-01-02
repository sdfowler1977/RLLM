use super::*;
use std::collections::HashSet;

const BUNDLE_MAGIC: &[u8] = b"__CLANG_OFFLOAD_BUNDLE__";
const OFFLOAD_BINARY_MAGIC: &[u8] = &[0xad, 0x10, 0xff, 0x10];
const MAX_BUNDLE_ENTRIES: usize = 4096;
const MAX_BUNDLES: usize = 256;

#[derive(Clone)]
pub(super) struct Entry {
    pub(super) id: String,
    pub(super) offset: usize,
    pub(super) size: usize,
    pub(super) metadata_offset: usize,
    pub(super) metadata_size: usize,
    pub(super) image_kind: u16,
}

#[derive(Clone)]
pub(super) struct Bundle {
    pub(super) offset: usize,
    pub(super) size: usize,
    pub(super) metadata_size: usize,
    pub(super) kind: &'static str,
    pub(super) entries: Vec<Entry>,
}

pub(super) struct Scan {
    pub(super) found: bool,
    pub(super) complete: bool,
    pub(super) bundles: Vec<Bundle>,
    pub(super) problems: Vec<String>,
}

fn parse_bundle(bytes: &[u8], start: usize, maximum_entries: usize) -> Result<Bundle, String> {
    let header_end = start.checked_add(32).ok_or("Offload bundle header overflows")?;
    if bytes.get(start..start + BUNDLE_MAGIC.len()) != Some(BUNDLE_MAGIC) || header_end > bytes.len() {
        return Err("Clang offload bundle header is truncated or malformed".into());
    }
    let count = usize::try_from(read_u64(bytes, start + 24, true).ok_or("Offload bundle entry count is truncated")?)
        .map_err(|_| "Offload bundle entry count exceeds the address space")?;
    if count > maximum_entries || count > MAX_BUNDLE_ENTRIES {
        return Err("Offload bundle entry count exceeds the bounded scan limit".into());
    }
    let mut cursor = header_end;
    let mut entries = Vec::with_capacity(count.min(256));
    let mut ids = HashSet::new();
    for _ in 0..count {
        let metadata_offset = cursor.checked_sub(start).ok_or("Offload bundle entry address underflows")?;
        let record_end = cursor.checked_add(24).ok_or("Offload bundle entry header overflows")?;
        if record_end > bytes.len() { return Err("Offload bundle entry table is truncated".into()); }
        let relative_offset = usize::try_from(read_u64(bytes, cursor, true).ok_or("Offload bundle object offset is truncated")?)
            .map_err(|_| "Offload bundle object offset exceeds the address space")?;
        let size = usize::try_from(read_u64(bytes, cursor + 8, true).ok_or("Offload bundle object size is truncated")?)
            .map_err(|_| "Offload bundle object size exceeds the address space")?;
        let id_size = usize::try_from(read_u64(bytes, cursor + 16, true).ok_or("Offload bundle ID length is truncated")?)
            .map_err(|_| "Offload bundle ID length exceeds the address space")?;
        if id_size == 0 || id_size > 4096 { return Err("Offload bundle ID length is outside the supported range".into()); }
        let id_end = record_end.checked_add(id_size).ok_or("Offload bundle ID extent overflows")?;
        let id_bytes = bytes.get(record_end..id_end).ok_or("Offload bundle ID is truncated")?;
        let id = std::str::from_utf8(id_bytes).map_err(|_| "Offload bundle ID is not valid UTF-8")?.to_string();
        if id.bytes().any(|byte| byte == 0 || byte.is_ascii_control()) { return Err("Offload bundle ID contains a control byte".into()); }
        if !ids.insert(id.clone()) { return Err("Offload bundle contains a duplicate entry ID".into()); }
        cursor = id_end;
        entries.push(Entry { id, offset: relative_offset, size, metadata_offset, metadata_size: 24 + id_size, image_kind: 0 });
    }
    let table_size = cursor.checked_sub(start).ok_or("Offload bundle table extent underflows")?;
    let mut ranges = Vec::with_capacity(entries.len());
    let mut extent = table_size;
    for entry in &entries {
        if entry.offset < table_size { return Err("Offload bundle object overlaps its entry table".into()); }
        let end = entry.offset.checked_add(entry.size).ok_or("Offload bundle object extent overflows")?;
        let absolute_end = start.checked_add(end).ok_or("Offload bundle object address overflows")?;
        if absolute_end > bytes.len() { return Err("Offload bundle object exceeds its containing section".into()); }
        ranges.push((entry.offset, end));
        extent = extent.max(end);
    }
    ranges.sort_unstable();
    if ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) { return Err("Offload bundle objects overlap".into()); }
    let kind=if entries.iter().any(|entry|entry.id.starts_with("hip-")||entry.id.starts_with("hipv4-")){"hip-bundle"}else{"llvm-offload-bundle"};
    Ok(Bundle { offset: start, size: extent, metadata_size: table_size, kind, entries })
}

fn offload_string(bytes:&[u8],binary_start:usize,binary_size:usize,offset:u64)->Result<String,String>{
    let offset=usize::try_from(offset).map_err(|_|"Offload metadata string offset exceeds the address space")?;
    if offset>=binary_size{return Err("Offload metadata string offset exceeds its binary".into());}
    let start=binary_start.checked_add(offset).ok_or("Offload metadata string address overflows")?;
    let end=binary_start.checked_add(binary_size).ok_or("Offload binary end overflows")?;
    let tail=bytes.get(start..end).ok_or("Offload metadata string exceeds its containing section")?;
    let length=tail.iter().position(|byte|*byte==0).ok_or("Offload metadata string is not terminated")?;
    if length>4096{return Err("Offload metadata string exceeds 4096 bytes".into());}
    let value=std::str::from_utf8(&tail[..length]).map_err(|_|"Offload metadata string is not valid UTF-8")?;
    if value.bytes().any(|byte|byte.is_ascii_control()){return Err("Offload metadata string contains a control byte".into());}
    Ok(value.to_string())
}

fn parse_offload_binary(bytes:&[u8],start:usize,maximum_entries:usize)->Result<Bundle,String>{
    let header_end=start.checked_add(32).ok_or("LLVM offload binary header overflows")?;
    if bytes.get(start..start+4)!=Some(OFFLOAD_BINARY_MAGIC)||header_end>bytes.len(){return Err("LLVM offload binary header is truncated or malformed".into());}
    let version=read_u32(bytes,start+4,true).ok_or("LLVM offload binary version is truncated")?;
    if version!=1{return Err(format!("LLVM offload binary version {version} is not supported"));}
    let size=usize::try_from(read_u64(bytes,start+8,true).ok_or("LLVM offload binary size is truncated")?)
        .map_err(|_|"LLVM offload binary size exceeds the address space")?;
    let end=start.checked_add(size).ok_or("LLVM offload binary extent overflows")?;
    if size<32||end>bytes.len(){return Err("LLVM offload binary exceeds its containing section".into());}
    let entry_offset=usize::try_from(read_u64(bytes,start+16,true).ok_or("LLVM offload entry offset is truncated")?)
        .map_err(|_|"LLVM offload entry offset exceeds the address space")?;
    let entry_bytes=usize::try_from(read_u64(bytes,start+24,true).ok_or("LLVM offload entry table size is truncated")?)
        .map_err(|_|"LLVM offload entry table size exceeds the address space")?;
    if entry_offset<32||entry_bytes%40!=0{return Err("LLVM offload entry table offset or size is invalid".into());}
    let count=entry_bytes/40;if count>maximum_entries||count>MAX_BUNDLE_ENTRIES{return Err("LLVM offload entry count exceeds the bounded scan limit".into());}
    let table_end=entry_offset.checked_add(entry_bytes).ok_or("LLVM offload entry table extent overflows")?;
    if table_end>size{return Err("LLVM offload entry table exceeds its binary".into());}
    let mut entries=Vec::with_capacity(count.min(256));let mut ranges=Vec::with_capacity(count);
    for index in 0..count{
        let record_relative=entry_offset.checked_add(index.checked_mul(40).ok_or("LLVM offload entry index overflows")?)
            .ok_or("LLVM offload entry address overflows")?;
        let record=start.checked_add(record_relative).ok_or("LLVM offload entry address overflows")?;
        let image_kind=read_u16(bytes,record,true).ok_or("LLVM offload image kind is truncated")?;
        let producer=read_u16(bytes,record+2,true).ok_or("LLVM offload producer kind is truncated")?;
        let string_offset=read_u64(bytes,record+8,true).ok_or("LLVM offload string table offset is truncated")?;
        let string_count=usize::try_from(read_u64(bytes,record+16,true).ok_or("LLVM offload string count is truncated")?)
            .map_err(|_|"LLVM offload string count exceeds the address space")?;
        let image_offset=usize::try_from(read_u64(bytes,record+24,true).ok_or("LLVM offload image offset is truncated")?)
            .map_err(|_|"LLVM offload image offset exceeds the address space")?;
        let image_size=usize::try_from(read_u64(bytes,record+32,true).ok_or("LLVM offload image size is truncated")?)
            .map_err(|_|"LLVM offload image size exceeds the address space")?;
        if string_count>256{return Err("LLVM offload string table exceeds 256 key-value entries".into());}
        let string_table=usize::try_from(string_offset).map_err(|_|"LLVM offload string table offset exceeds the address space")?;
        let strings_bytes=string_count.checked_mul(16).ok_or("LLVM offload string table size overflows")?;
        let strings_end=string_table.checked_add(strings_bytes).ok_or("LLVM offload string table extent overflows")?;
        if strings_end>size{return Err("LLVM offload string table exceeds its binary".into());}
        let mut metadata=BTreeMap::new();
        for string_index in 0..string_count{
            let pair_at=start.checked_add(string_table).and_then(|value|value.checked_add(string_index*16)).ok_or("LLVM offload string table address overflows")?;
            let key_offset=read_u64(bytes,pair_at,true).ok_or("LLVM offload metadata key offset is truncated")?;
            let value_offset=read_u64(bytes,pair_at+8,true).ok_or("LLVM offload metadata value offset is truncated")?;
            let key=offload_string(bytes,start,size,key_offset)?;let value=offload_string(bytes,start,size,value_offset)?;
            if key.is_empty()||metadata.insert(key,value).is_some(){return Err("LLVM offload metadata contains an empty or duplicate key".into());}
        }
        let image_end=image_offset.checked_add(image_size).ok_or("LLVM offload image extent overflows")?;
        if image_offset<table_end||image_end>size{return Err("LLVM offload image range overlaps metadata or exceeds its binary".into());}
        ranges.push((image_offset,image_end));
        let producer=match producer{1=>"openmp",2=>"cuda",3=>"hip",4=>"sycl",_=>"unknown"};
        let triple=metadata.get("triple").map(String::as_str).unwrap_or("unknown-target");
        let arch=metadata.get("arch").map(String::as_str).unwrap_or("");
        let id=if arch.is_empty(){format!("{producer}-{triple}")}else{format!("{producer}-{triple}--{arch}")};
        entries.push(Entry{id,offset:image_offset,size:image_size,metadata_offset:record_relative,metadata_size:40,image_kind});
    }
    ranges.sort_unstable();if ranges.windows(2).any(|pair|pair[0].1>pair[1].0){return Err("LLVM offload image ranges overlap".into());}
    Ok(Bundle{offset:start,size,metadata_size:table_end,kind:"llvm-offload-bundle",entries})
}

pub(super) fn scan(bytes: &[u8], maximum_entries: usize) -> Scan {
    let mut scan = Scan { found: false, complete: true, bundles: Vec::new(), problems: Vec::new() };
    let mut cursor = 0usize;
    let mut total_entries = 0usize;
    while cursor < bytes.len() {
        let Some(relative) = bytes.get(cursor..).and_then(|tail| tail.windows(BUNDLE_MAGIC.len()).position(|window| window == BUNDLE_MAGIC)) else {
            if scan.found && bytes[cursor..].iter().any(|byte| *byte != 0) {
                scan.complete = false;
                scan.problems.push("Nonzero bytes follow the last recognized Clang offload bundle; additional entries are unknown.".into());
            }
            break;
        };
        let start = cursor.saturating_add(relative);
        scan.found = true;
        if start > cursor && bytes[cursor..start].iter().any(|byte| *byte != 0) {
            scan.complete = false;
            scan.problems.push("Unrecognized bytes occur between Clang offload bundles.".into());
        }
        if scan.bundles.len() >= MAX_BUNDLES {
            scan.complete = false;
            scan.problems.push("Clang offload bundle scan reached its container limit.".into());
            break;
        }
        let remaining_entries = maximum_entries.saturating_sub(total_entries);
        match parse_bundle(bytes, start, remaining_entries) {
            Ok(bundle) => {
                total_entries = total_entries.saturating_add(bundle.entries.len());
                let next = start.saturating_add(bundle.size);
                if next <= start { scan.complete = false; scan.problems.push("Clang offload bundle extent is empty or overflowed.".into()); break; }
                scan.bundles.push(bundle);
                cursor = next;
            }
            Err(error) => {
                scan.complete = false;
                scan.problems.push(error);
                cursor = start.saturating_add(BUNDLE_MAGIC.len());
            }
        }
    }
    if scan.found && scan.bundles.is_empty() { scan.complete = false; }
    scan
}

pub(super) fn scan_offload_binary(bytes:&[u8],maximum_entries:usize)->Scan{
    let mut scan=Scan{found:false,complete:true,bundles:Vec::new(),problems:Vec::new()};let mut cursor=0usize;let mut total_entries=0usize;
    while cursor<bytes.len(){
        let Some(relative)=bytes.get(cursor..).and_then(|tail|tail.windows(OFFLOAD_BINARY_MAGIC.len()).position(|window|window==OFFLOAD_BINARY_MAGIC))else{
            if scan.found&&bytes[cursor..].iter().any(|byte|*byte!=0){scan.complete=false;scan.problems.push("Nonzero bytes follow the last recognized LLVM offload binary.".into());}break;
        };
        let start=cursor.saturating_add(relative);scan.found=true;
        if start>cursor&&bytes[cursor..start].iter().any(|byte|*byte!=0){scan.complete=false;scan.problems.push("Unrecognized bytes occur between LLVM offload binaries.".into());}
        if scan.bundles.len()>=MAX_BUNDLES{scan.complete=false;scan.problems.push("LLVM offload scan reached its container limit.".into());break;}
        let remaining=maximum_entries.saturating_sub(total_entries);
        match parse_offload_binary(bytes,start,remaining){
            Ok(bundle)=>{total_entries=total_entries.saturating_add(bundle.entries.len());let next=start.saturating_add(bundle.size);if next<=start{scan.complete=false;scan.problems.push("LLVM offload binary extent is empty or overflowed.".into());break;}scan.bundles.push(bundle);cursor=next;}
            Err(error)=>{scan.complete=false;scan.problems.push(error);cursor=start.saturating_add(OFFLOAD_BINARY_MAGIC.len());}
        }
    }
    if scan.found&&scan.bundles.is_empty(){scan.complete=false;}scan
}
