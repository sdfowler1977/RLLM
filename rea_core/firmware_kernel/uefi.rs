use super::*;

const AMD_ZLIB_HEADER_BYTES: usize = 0x100;

#[derive(Clone)]
struct SectionInfo {
    offset: usize,
    header: usize,
    length: usize,
    declared: u64,
    kind: u8,
    body: usize,
    parent: String,
    logical: String,
    compression: Json,
    compressed: bool,
    malformed: bool,
    truncated: bool,
    source_stream: Option<String>,
    decoded_stream: Option<String>,
    decoded: Option<std::sync::Arc<Vec<u8>>>,
    scope: std::sync::Arc<Vec<u8>>,
    carrier_range: Option<Json>,
    decoder: Option<String>,
    sub_volumes: Vec<Json>,
    nested_files: Vec<FileInfo>,
}

#[derive(Clone)]
struct FileInfo {
    scope: std::sync::Arc<Vec<u8>>,
    offset: usize,
    header: usize,
    length: usize,
    declared: u64,
    guid: Option<String>,
    kind: u8,
    attrs: u8,
    alignment: u64,
    state: u8,
    state_flags: Vec<String>,
    checksum: &'static str,
    ui: Option<String>,
    source_stream: Option<String>,
    logical: String,
    sections: Vec<SectionInfo>,
}

fn undo_x86_branch_filter(bytes:&mut [u8]){
    let last=bytes.len().saturating_sub(5);let mut position=0usize;let mut prior=0u32;
    while position<=last{
        let search_start=position;while position<=last&&(bytes[position]&0xfe)!=0xe8{position+=1;}
        if position>last{break;}
        let distance=position-search_start;prior=if distance>2{0}else{prior>>distance};
        let sign=|value:u8|value==0||value==0xff;
        if (prior!=0&&(prior>4||prior==3||sign(bytes[position+(prior>>1) as usize+1])))||!sign(bytes[position+4]){
            prior=(prior>>1)|4;position+=1;continue;
        }
        let next=(position+5) as u32;let mut displacement=u32::from_le_bytes(bytes[position+1..position+5].try_into().unwrap()).wrapping_sub(next);
        if prior!=0{let shift=(prior&6)<<2;if sign((displacement>>shift) as u8){displacement=(displacement^((0x100u32<<shift)-1)).wrapping_sub(next);}prior=0;}
        let sign_extension=0u32.wrapping_sub((displacement>>24)&1)<<24;
        bytes[position+1..position+5].copy_from_slice(&((displacement&0x00ff_ffff)|sign_extension).to_le_bytes());position+=5;
    }
}

fn decode_lzma_alone(payload:&[u8],maximum:usize,x86_filter:bool)->Result<(Vec<u8>,usize),String>{
    if maximum==0||maximum>512*1024*1024{return Err("LZMA output limit is outside the decoder budget".into());}
    let(mut output,consumed)=crate::artifact_formats::compression::decode_alone(payload,maximum)?;
    if x86_filter{undo_x86_branch_filter(&mut output);}
    if consumed>payload.len()||consumed<18{return Err("LZMA decoder returned an invalid consumed extent".into());}
    Ok((output,consumed))
}

fn parser() -> Json {
    jobj(vec![("name", jstr("rea-uefi")), ("version", jstr("1.0.0"))])
}

fn align(value: usize, boundary: usize) -> Option<usize> {
    value.checked_add(boundary - 1).map(|n| n & !(boundary - 1))
}

fn sum8(bytes: &[u8], skipped: &[usize]) -> u8 {
    bytes.iter().enumerate().filter(|(i, _)| !skipped.contains(i))
        .fold(0u8, |sum, (_, b)| sum.wrapping_add(*b))
}

fn ffs_name(kind: u8) -> &'static str {
    match kind {
        0x01 => "raw", 0x02 => "freeform", 0x03 => "security-core", 0x04 => "pei-core",
        0x05 => "dxe-core", 0x06 => "peim", 0x07 => "driver", 0x08 => "combined-peim-driver",
        0x09 => "application", 0x0a => "smm", 0x0b => "firmware-volume-image",
        0x0c => "combined-smm-dxe", 0x0d => "smm-core", 0x0e => "mm-standalone",
        0x0f => "mm-core-standalone", 0xf0 => "pad", _ => "unknown",
    }
}

fn section_name(kind: u8) -> &'static str {
    match kind {
        0x01 => "compression", 0x02 => "guid-defined", 0x03 => "disposable", 0x10 => "pe32",
        0x11 => "pic", 0x12 => "te", 0x13 => "dxe-depex", 0x14 => "version",
        0x15 => "user-interface", 0x16 => "compatibility16", 0x17 => "firmware-volume-image",
        0x18 => "freeform-subtype-guid", 0x19 => "raw", 0x1b => "pei-depex", 0x1c => "mm-depex",
        _ => "unknown",
    }
}

fn alignment(attrs: u8) -> u64 {
    const VALUES: [u64; 16] = [1,16,128,512,1024,4096,32768,65536,131072,262144,524288,1048576,2097152,4194304,8388608,16777216];
    VALUES[((attrs >> 3) & 0x0f) as usize]
}

fn state_flags(raw: u8, erase_polarity: bool) -> Vec<String> {
    let normalized = if erase_polarity { !raw } else { raw };
    let bits = [(0x01,"header-construction"),(0x02,"header-valid"),(0x04,"data-valid"),
        (0x08,"marked-for-update"),(0x10,"deleted"),(0x20,"header-invalid")];
    bits.iter().filter(|(bit, _)| normalized & bit != 0).map(|(_, name)| (*name).to_string()).collect()
}

fn compression(bytes: &[u8], section_offset: usize, body: usize, end: usize, kind: u8) -> (Json, bool) {
    if kind == 0x01 {
        if end.saturating_sub(body) < 5 {
            return (jobj(vec![("kind",jstr("efi-standard")),("guid",Null),("data_offset",jnum(body as u64)),("attributes",Null)]), true);
        }
        let mode = bytes[body + 4];
        if mode == 0 { return (jobj(vec![("kind",jstr("none"))]), false); }
        let name = if mode == 1 { "efi-standard" } else { "unknown-compression" };
        return (jobj(vec![("kind",jstr(name)),("guid",Null),("data_offset",jnum((body+5) as u64)),("attributes",Null)]), true);
    }
    if kind == 0x02 {
        if end.saturating_sub(body) < 20 {
            return (jobj(vec![("kind",jstr("unknown-guid")),("guid",Null),("data_offset",jnum(body as u64)),("attributes",Null)]), true);
        }
        let guid = guid_le(&bytes[body..body+16]);
        let data_relative = read_u16(bytes,body+16,true).unwrap_or(0) as usize;
        let attrs = read_u16(bytes,body+18,true).map(|x|x as u64);
        let data_at = section_offset.saturating_add(data_relative);
        let kind = match guid.as_deref() {
            Some("fc1bcdb0-7d31-49aa-936a-a4600d9dd083") => "crc32-guided",
            Some("ee4e5898-3914-4259-9d6e-dc7bd79403cf") => "lzma-custom",
            Some("d42ae6bd-1352-4bfb-909a-ca72a6eae889") => "lzmaf86",
            Some("1d301fe9-be79-4353-91c2-d23bc959ae0c") => "amd-zlib",
            _ => "unknown-guid",
        };
        return (jobj(vec![("kind",jstr(kind)),("guid",guid.map(jstr).unwrap_or(Null)),
            ("data_offset",jnum(data_at as u64)),("attributes",attrs.map(jnum).unwrap_or(Null))]), true);
    }
    (jobj(vec![("kind",jstr("none"))]), false)
}

fn has_section_frame(bytes:&[u8],start:usize,end:usize)->bool{
    let Some(short)=read_u24(bytes,start).map(|n|n as usize)else{return false};let header=if short==0x00ff_ffff{8}else{4};
    if start.checked_add(header).map_or(true,|value|value>end){return false;}
    let declared=if header==8{read_u64(bytes,start+4,true).and_then(|n|usize::try_from(n).ok())}else{Some(short)};
    declared.is_some_and(|length|length>=header&&start.checked_add(length).is_some_and(|value|value<=end))
}

fn parse_sections(scope:std::sync::Arc<Vec<u8>>,mut cursor:usize,end:usize,file_path:&str,source_stream:Option<String>,
    max_depth:usize,max_files:usize,recursive_depth:usize,records:&mut usize,decoded_total:&mut usize,
    integrity:&mut Vec<Json>,partial:&mut bool)->Vec<SectionInfo>{
    let bytes=scope.as_slice();let mut out=Vec::new();let mut chain_count=0usize;
    while cursor<end&&recursive_depth<max_depth&&*records<100_000{
        if bytes.get(cursor..end).is_some_and(|tail|tail.iter().all(|b|*b==0xff||*b==0)){break;}
        if cursor.checked_add(4).map_or(true,|value|value>end){
            *partial=true;integrity.push(jobj(vec![("kind",jstr("size-truncation")),("logical_path",jstr(format!("{file_path}/section@{cursor:x}"))),
                ("source_stream",source_stream.clone().map(jstr).unwrap_or(Null)),("range",jobj(vec![("offset",jnum(cursor as u64)),("length",jnum(end.saturating_sub(cursor) as u64))])),
                ("detail",jstr("A section header is truncated at the end of its FFS file."))]));break;
        }
        chain_count+=1;*records+=1;let short=read_u24(bytes,cursor).unwrap_or(0) as usize;let kind=bytes[cursor+3];
        let(header,declared)=if short==0x00ff_ffff{
            match cursor.checked_add(8).filter(|value|*value<=end).and_then(|_|read_u64(bytes,cursor+4,true)){
                Some(value)=>(8usize,value),None=>{*partial=true;break;}
            }
        }else{(4usize,short as u64)};
        let length=usize::try_from(declared).unwrap_or(usize::MAX);
        if length<header||cursor.checked_add(length).map_or(true,|value|value>end){
            *partial=true;let available=end-cursor;integrity.push(jobj(vec![("kind",jstr("size-truncation")),("logical_path",jstr(format!("{file_path}/section@{cursor:x}"))),
                ("source_stream",source_stream.clone().map(jstr).unwrap_or(Null)),("range",jobj(vec![("offset",jnum(cursor as u64)),("length",jnum(available as u64))])),
                ("detail",jstr(format!("Section declares {declared} bytes but only {available} remain.")))]));break;
        }
        let section_end=cursor+length;let body=cursor+header;let(mut comp,mut compressed)=compression(bytes,cursor,body,section_end,kind);
        let logical=format!("{file_path}/section@{cursor:x}");let mut decoded=None;let mut decoded_stream=None;let mut carrier_range=None;let mut decoder=None;
        let mut child_data:Option<std::sync::Arc<Vec<u8>>>=None;let mut child_start=0usize;let mut child_source=source_stream.clone();
        let comp_kind=comp.get("kind").ok().and_then(|value|value.text().ok()).unwrap_or("none").to_string();
        let guided_data=comp.get("data_offset").ok().and_then(|value|if let Num(raw)=value{raw.parse::<u64>().ok()}else{None}).and_then(|value|usize::try_from(value).ok());
        if kind==0x01&&comp_kind=="none"{
            child_data=Some(scope.clone());child_start=body.saturating_add(5);compressed=false;
        }else if kind==0x03{
            child_data=Some(scope.clone());child_start=body;compressed=false;
        }else if kind==0x17{
            child_data=Some(scope.clone());child_start=body;compressed=false;
        }else if kind==0x02&&comp_kind=="crc32-guided"&&comp.get("attributes").ok().and_then(|value|if let Num(raw)=value{raw.parse::<u64>().ok()}else{None}).unwrap_or(1)&1==0{
            if let Some(start)=guided_data.filter(|value|*value<=section_end&&has_section_frame(bytes,*value,section_end)){
                child_data=Some(scope.clone());child_start=start;compressed=false;
            }
        }else if kind==0x02&&matches!(comp_kind.as_str(),"lzma-custom"|"lzmaf86"|"amd-zlib"){
            if let Some(start)=guided_data.filter(|value|*value<=section_end){
                let payload=&bytes[start..section_end];
                let decoded_result:std::result::Result<(Vec<u8>,usize,usize),String>=if comp_kind=="amd-zlib"{
                    if let Obj(mut fields)=comp.clone(){fields.insert("amd_zlib_header_bytes".into(),jnum(AMD_ZLIB_HEADER_BYTES as u64));comp=Obj(fields);}
                    if payload.len()<AMD_ZLIB_HEADER_BYTES{
                        Err("AMD zlib section is shorter than its 0x100-byte wrapper header".into())
                    }else{
                        let declared=super::read_u32(payload,0x14,true).unwrap_or(0) as usize;
                        if let Obj(mut fields)=comp.clone(){fields.insert("declared_compressed_size".into(),jnum(declared as u64));comp=Obj(fields);}
                        let stream=&payload[AMD_ZLIB_HEADER_BYTES..];
                        if declared!=stream.len(){Err(format!("AMD zlib declared compressed size {declared} does not match the following stream length {}",stream.len()))}
                        else{super::kernel_config::decompress_zlib_stream(stream,64*1024*1024).map(|raw|(raw,stream.len(),AMD_ZLIB_HEADER_BYTES))}
                    }
                }else{decode_lzma_alone(payload,64*1024*1024,comp_kind=="lzmaf86").map(|(raw,consumed)|(raw,consumed,0))};
                match decoded_result{
                    Ok((raw,consumed,prefix)) if raw.len()<=128*1024*1024usize-*decoded_total=>{
                        *decoded_total+=raw.len();let raw=std::sync::Arc::new(raw);let stream=logical.clone();
                        let stream_consumed=consumed;let stream_length=payload.len().saturating_sub(prefix);let unused=stream_length.saturating_sub(stream_consumed);if unused>0{*partial=true;}
                        carrier_range=Some(jobj(vec![("offset",jnum(start.saturating_add(prefix) as u64)),("length",jnum(stream_consumed as u64))]));decoder=Some(comp_kind.clone());
                        comp=match comp{Obj(mut fields)=>{fields.insert("decode_status".into(),jstr("decoded"));fields.insert("decoded_bytes".into(),jnum(raw.len() as u64));fields.insert("decoded_sha256".into(),jstr(sha256_hex(raw.as_slice())));fields.insert("consumed_bytes".into(),jnum(stream_consumed as u64));fields.insert("stream_id".into(),jstr(&stream));fields.insert("unused_bytes".into(),jnum(unused as u64));Obj(fields)},other=>other};
                        decoded=Some(raw.clone());decoded_stream=Some(stream.clone());child_source=Some(stream);child_data=Some(raw);child_start=0;compressed=false;
                    }
                    Ok((_raw,_,_))=>{*partial=true;comp=match comp{Obj(mut fields)=>{fields.insert("decode_status".into(),jstr("output-limit"));Obj(fields)},other=>other};}
                    Err(error)=>{*partial=true;comp=match comp{Obj(mut fields)=>{fields.insert("decode_status".into(),jstr("malformed-or-unavailable"));fields.insert("decode_error".into(),jstr(error));Obj(fields)},other=>other};}
                }
            }
        }
        if compressed{*partial=true;}
        let mut section=SectionInfo{offset:cursor,header,length,declared,kind,body,parent:file_path.to_string(),logical:logical.clone(),compression:comp,
            compressed,malformed:false,truncated:false,source_stream:source_stream.clone(),decoded_stream:decoded_stream.clone(),decoded,scope:scope.clone(),carrier_range,decoder,sub_volumes:Vec::new(),nested_files:Vec::new()};
        let had_children=child_data.is_some();
        if let Some(child_scope)=child_data{
            let child_end=if decoded_stream.is_some(){child_scope.len()}else{section_end};
            if child_start<child_end{
                let window=&child_scope[child_start..child_end];let (mut nested_volumes,nested_integrity,nested_limits,nested_partial)=super::find_firmware_volumes(window,128);*partial|=nested_partial;
                if !nested_limits.is_empty()&& !nested_volumes.is_empty(){*partial=true;}
                for item in nested_integrity{integrity.push(item);}
                let nested_source=if decoded_stream.is_some(){decoded_stream.clone()}else{child_source.clone()};
                if !nested_volumes.is_empty(){
                    for (nested_index,volume) in nested_volumes.iter_mut().enumerate(){
                        volume.offset=volume.offset.saturating_add(child_start);let nested_path=format!("{logical}/fv-{nested_index}@{:x}",volume.offset);
                        let files=parse_files(&child_scope,volume,&nested_path,max_files,max_depth.saturating_sub(recursive_depth+1),nested_source.clone(),records,decoded_total,integrity,partial);
                        if nested_source.is_some(){section.nested_files.extend(files.iter().cloned());}
                        let mut blocks=Vec::new();for (count,size) in &volume.blocks{blocks.push(jobj(vec![("num_blocks",jnum(*count as u64)),("length",jnum(*size as u64))]));}
                        let volume_end=volume.offset.saturating_add(volume.length).min(child_scope.len());
                        section.sub_volumes.push(jobj(vec![("source_stream",nested_source.clone().map(jstr).unwrap_or(Null)),("parent_logical_path",jstr(&logical)),("logical_path",jstr(nested_path)),
                            ("offset",jnum(volume.offset as u64)),("length",jnum(volume.length as u64)),("declared_length",jnum(volume.declared)),("depth",jnum((recursive_depth+1) as u64)),("parent_offset",jnum(section.offset as u64)),
                            ("sha256",jstr(sha256_hex(&child_scope[volume.offset..volume_end]))),("file_system_guid",volume.fs_guid.clone().map(jstr).unwrap_or(Null)),("signature",jstr("_FVH")),
                            ("header_length",jnum(volume.header as u64)),("attributes",jnum(volume.attrs as u64)),("revision",jnum(volume.revision as u64)),("ext_header_offset",volume.ext.map(|x|jnum(x as u64)).unwrap_or(Null)),
                            ("block_map",Arr(blocks)),("ffs_files",Arr(files.iter().map(|file|file_json(child_scope.as_slice(),file,volume.offset)).collect()))]));
                    }
                    out.push(section.clone());
                }else if recursive_depth+1<max_depth&&has_section_frame(child_scope.as_slice(),child_start,child_end){
                    let children=parse_sections(child_scope,child_start,child_end,&logical,child_source,max_depth,max_files,recursive_depth+1,records,decoded_total,integrity,partial);
                    out.push(section.clone());out.extend(children);
                }else{if kind==0x17{*partial=true;}out.push(section.clone());}
            }else{*partial|=kind==0x17;out.push(section.clone());}
        }
        if !had_children{out.push(section);}
        cursor=match align(section_end,4){Some(value)=>value.min(end),None=>end};
    }
    if *records>=100_000&&cursor<end{*partial=true;}
    if chain_count>0&&recursive_depth>=max_depth&&cursor<end{*partial=true;}
    out
}

fn parse_files(scope:&std::sync::Arc<Vec<u8>>,volume:&Fv,volume_path:&str,max_files:usize,max_depth:usize,
    source_stream:Option<String>,records:&mut usize,decoded_total:&mut usize,integrity:&mut Vec<Json>,partial:&mut bool)->Vec<FileInfo>{
    let bytes=scope.as_slice();
    let mut files=Vec::new();
    let erase=volume.attrs & 0x800 != 0;
    let mut cursor=match align(volume.offset.saturating_add(volume.header),8){Some(v)=>v,None=>return files};
    let end=volume.offset.saturating_add(volume.length).min(bytes.len());
    while cursor.saturating_add(24)<=end {
        if files.len()>=max_files { *partial=true; break; }
        if bytes[cursor..end].iter().all(|b|*b==0xff || *b==0) {break;}
        if bytes[cursor..cursor+4].iter().all(|b|*b==0xff || *b==0) {
            cursor=match align(cursor+1,8){Some(v)=>v,None=>break}; continue;
        }
        let guid=guid_le(&bytes[cursor..cursor+16]);
        let kind=bytes[cursor+18]; let attrs=bytes[cursor+19];
        let short=read_u24(bytes,cursor+20).unwrap_or(0) as usize;
        let state=bytes[cursor+23];
        let (header,declared)=if short==0x00ff_ffff && attrs&1!=0 {
            if cursor+32>end { *partial=true; break; }
            (32usize,read_u64(bytes,cursor+24,true).unwrap_or(0))
        } else {(24usize,short as u64)};
        let length=usize::try_from(declared).unwrap_or(usize::MAX);
        if length<header || cursor.checked_add(length).map_or(true,|x|x>end) {
            *partial=true;
            let available=end-cursor;
            integrity.push(jobj(vec![("kind",jstr("size-truncation")),("logical_path",jstr(format!("{volume_path}/ffs@{cursor:x}"))),
                ("source_stream",Null),("range",jobj(vec![("offset",jnum(cursor as u64)),("length",jnum(available as u64))])),
                ("detail",jstr(format!("FFS file declares {declared} bytes but only {available} remain.")))]));
            break;
        }
        let file_end=cursor+length;
        let header_bytes=&bytes[cursor..cursor+header];
        let header_valid=sum8(header_bytes,&[16,17,23])==0;
        if kind!=0xf0 && !header_valid {
            integrity.push(jobj(vec![("kind",jstr("ffs-header-checksum-mismatch")),("logical_path",jstr(format!("{volume_path}/ffs@{cursor:x}"))),
                ("source_stream",Null),("range",jobj(vec![("offset",jnum(cursor as u64)),("length",jnum(header as u64))])),
                ("detail",jstr("The FFS header checksum does not match the declared header bytes."))]));
        }
        let data=&bytes[cursor+header..file_end];
        let declared_check=bytes[cursor+17];
        let checksum=if kind==0xf0 {"pad-file-unchecked"} else if attrs&0x40!=0 {
            if data.iter().fold(0u8,|s,b|s.wrapping_add(*b))==0 {"valid"} else {"invalid"}
        } else if declared_check==0xaa {"valid"} else {"invalid"};
        if checksum=="invalid" {
            integrity.push(jobj(vec![("kind",jstr("ffs-file-checksum-mismatch")),("logical_path",jstr(format!("{volume_path}/ffs@{cursor:x}"))),
                ("source_stream",Null),("range",jobj(vec![("offset",jnum((cursor+header) as u64)),("length",jnum(data.len() as u64))])),
                ("detail",jstr("The FFS file checksum does not match its declared checksum mode."))]));
        }
        let logical=format!("{volume_path}/ffs@{cursor:x}");
        let sections=parse_sections(scope.clone(),cursor+header,file_end,&logical,source_stream.clone(),max_depth,max_files,0,records,decoded_total,integrity,partial);
        let ui=sections.iter().find(|s|s.kind==0x15).and_then(|s| {
            let raw=s.scope.get(s.body..s.offset+s.length)?;
            let units=raw.chunks_exact(2).take_while(|u|u[0]!=0||u[1]!=0)
                .map(|u|u16::from_le_bytes([u[0],u[1]])).collect::<Vec<_>>();
            if units.is_empty(){None}else{String::from_utf16(&units).ok()}
        });
        files.push(FileInfo {scope:scope.clone(),offset:cursor,header,length,declared,guid,kind,attrs,alignment:alignment(attrs),state,
            state_flags:state_flags(state,erase),checksum,ui,source_stream:source_stream.clone(),logical,sections});
        cursor=match align(file_end,8){Some(v)=>v.min(end),None=>break};
    }
    files
}

fn section_json(s:&SectionInfo)->Json{
    jobj(vec![("logical_path",jstr(&s.logical)),("parent_logical_path",jstr(&s.parent)),("source_stream",s.source_stream.clone().map(jstr).unwrap_or(Null)),
        ("declared_length",jnum(s.declared)),("truncated",jbool(s.truncated)),("malformed",jbool(s.malformed)),
        ("offset",jnum(s.offset as u64)),("header_length",jnum(s.header as u64)),("length",jnum(s.length as u64)),
        ("type_code",jnum(s.kind as u64)),("type_name",jstr(section_name(s.kind))),
        ("sha256",jstr(sha256_hex(&s.scope[s.offset..s.offset+s.length]))),("compression",s.compression.clone()),("sub_volumes",Arr(s.sub_volumes.clone()))])
}

fn file_json(bytes: &[u8], file: &FileInfo, volume_offset: usize) -> Json {
    jobj(vec![("source_stream",file.source_stream.clone().map(jstr).unwrap_or(Null)),("declared_length",jnum(file.declared)),("offset",jnum(file.offset as u64)),
        ("header_length",jnum(file.header as u64)),("length",jnum(file.length as u64)),("guid",file.guid.clone().map(jstr).unwrap_or(Null)),
        ("type_code",jnum(file.kind as u64)),("type_name",jstr(ffs_name(file.kind))),("attributes",jnum(file.attrs as u64)),
        ("alignment",jstr(file.alignment.to_string())),("state",jnum(file.state as u64)),
        ("state_flags",Arr(file.state_flags.iter().cloned().map(Str).collect())),("checksum",jstr(file.checksum)),
        ("ui_string",file.ui.clone().map(jstr).unwrap_or(Null)),("logical_path",jstr(&file.logical)),
        ("volume_offset",jnum(volume_offset as u64)),("sha256",jstr(sha256_hex(&bytes[file.offset..file.offset+file.length]))),
        ("sections",Arr(file.sections.iter().map(section_json).collect()))])
}

fn contains(outer: &Fv, inner: &Fv) -> bool {
    inner.offset >= outer.offset && inner.offset.saturating_add(inner.length) <= outer.offset.saturating_add(outer.length)
        && (inner.offset != outer.offset || inner.length != outer.length)
}

fn psp_directory_checksum(bytes:&[u8],start:usize,end:usize)->Option<u32>{
    if start>end||end>bytes.len()||(end-start)%2!=0{return None;}
    let(mut low,mut high)=(0xffffu32,0xffffu32);
    for at in (start..end).step_by(2){
        low=low.checked_add(read_u16(bytes,at,true)? as u32)?;
        low=(low&0xffff)+(low>>16);
        high=high.checked_add(low)?;
        high=(high&0xffff)+(high>>16);
    }
    Some((high<<16)|low)
}

fn scan_psp_directories(bytes:&[u8])->(Vec<Json>,Vec<Json>,bool){
    const HEADER:usize=16;const ENTRY:usize=16;const MAX_ENTRIES:usize=0xff;const FUSE_CHAIN:u8=0x0b;
    let mut tables=Vec::new();let mut candidates=Vec::new();let mut complete=true;let mut cursor=0usize;let mut seen=0usize;
    while cursor.saturating_add(4)<=bytes.len(){
        let Some(relative)=bytes[cursor..].windows(4).position(|w|w==b"$PSP"||w==b"$PL2")else{break};
        let offset=cursor+relative;let magic_text=latin1(&bytes[offset..offset+4]);seen+=1;
        let reject=|reason:&str|jobj(vec![("offset",jnum(offset as u64)),("magic",jstr(&magic_text)),("reason",jstr(reason))]);
        if seen>100_000{complete=false;break;}
        if offset.checked_add(HEADER).map_or(true,|end|end>bytes.len()){candidates.push(reject("truncated-header"));cursor=offset+4;continue;}
        let count=read_u32(bytes,offset+8,true).unwrap_or(0) as usize;
        if count==0||count>MAX_ENTRIES{candidates.push(reject("implausible-entry-count"));cursor=offset+4;continue;}
        let Some(length)=count.checked_mul(ENTRY).and_then(|value|value.checked_add(HEADER))else{candidates.push(reject("truncated-entries"));cursor=offset+4;continue;};
        let Some(end)=offset.checked_add(length)else{candidates.push(reject("truncated-entries"));cursor=offset+4;continue;};
        if end>bytes.len(){candidates.push(reject("truncated-entries"));cursor=offset+4;continue;}
        if psp_directory_checksum(bytes,offset+8,end)!=read_u32(bytes,offset+4,true){candidates.push(reject("checksum-mismatch"));cursor=offset+4;continue;}
        let mut entries=Vec::with_capacity(count);
        for index in 0..count{
            let at=offset+HEADER+index*ENTRY;let kind=bytes[at];let raw=read_u64(bytes,at+8,true).unwrap_or(0);let location=raw&((1u64<<62)-1);
            entries.push(jobj(vec![("type",jnum(kind as u64)),("declared_location",if kind!=FUSE_CHAIN&&location<=9_007_199_254_740_991{jnum(location)}else{Null}),
                ("declared_location_raw",jstr(format!("0x{raw:016x}"))),("address_mode",jnum(raw>>62)),("declared_size",jnum(read_u32(bytes,at+4,true).unwrap_or(0) as u64)),
                ("image_offset",Null),("sha256",Null),("location_basis",jstr("declared-unverified"))]));
        }
        tables.push(jobj(vec![("offset",jnum(offset as u64)),("length",jnum(length as u64)),("table_magic",jstr(magic_text)),
            ("total_entries",jnum(count as u64)),("entries",Arr(entries)),("entry_stride_basis",jstr("psp-16"))]));
        cursor=end;
    }
    (tables,candidates,complete)
}

pub(super) fn inspect(args: &Json) -> Result<Json,String> {
    strict_keys(args,&["path","max_depth","max_volumes","max_files"])?;
    let path=required_text(args,"path")?;
    let max_depth=optional_u64(args,"max_depth",3,1,5)? as usize;
    let max_volumes=optional_u64(args,"max_volumes",512,1,1024)? as usize;
    let max_files=optional_u64(args,"max_files",20_000,1,100_000)? as usize;
    let bytes=read_bounded(&path,UEFI_MAX_BYTES)?;
    let image_scope=std::sync::Arc::new(bytes.clone());let mut section_records=0usize;let mut decoded_total=0usize;
    let digest=sha256_hex(&bytes);
    let (volumes,mut integrity,mut limitations,mut partial)=find_firmware_volumes(&bytes,max_volumes);
    let paths=volumes.iter().enumerate().map(|(i,v)|format!("/fv-{i}@{:x}",v.offset)).collect::<Vec<_>>();
    let mut file_sets=Vec::new();
    let mut total_files=0usize;
    for (i,v) in volumes.iter().enumerate() {
        let files=parse_files(&image_scope,v,&paths[i],max_files.saturating_sub(total_files),max_depth,None,&mut section_records,&mut decoded_total,&mut integrity,&mut partial);
        total_files=total_files.saturating_add(files.len());
        file_sets.push(files);
    }
    let mut rows=Vec::new();
    for (i,v) in volumes.iter().enumerate() {
        let parent=volumes.iter().enumerate().filter(|(j,p)|*j!=i&&contains(p,v))
            .min_by_key(|(_,p)|p.length).map(|(j,_)|j);
        let depth=volumes.iter().filter(|p|contains(p,v)).count();
        if depth>=max_depth { partial=true; }
        let mut block_rows=Vec::new();
        for (count,size) in &v.blocks {block_rows.push(jobj(vec![("num_blocks",jnum(*count as u64)),("length",jnum(*size as u64))]));}
        let header_end=v.offset.saturating_add(v.header).min(bytes.len());
        if header_end.saturating_sub(v.offset)>=56 {
            let header=&bytes[v.offset..header_end];
            let sum=header.chunks_exact(2).fold(0u16,|acc,p|acc.wrapping_add(u16::from_le_bytes([p[0],p[1]])));
            if sum!=0 { integrity.push(jobj(vec![("kind",jstr("fv-checksum-mismatch")),("logical_path",jstr(paths[i].clone())),
                ("source_stream",Null),("range",jobj(vec![("offset",jnum(v.offset as u64)),("length",jnum(v.header as u64))])),
                ("detail",jstr("The firmware-volume header checksum does not sum to zero."))])); }
        }
        rows.push(jobj(vec![("source_stream",Null),("parent_logical_path",parent.map(|j|jstr(paths[j].clone())).unwrap_or(Null)),
            ("logical_path",jstr(paths[i].clone())),("offset",jnum(v.offset as u64)),("length",jnum(v.length as u64)),
            ("declared_length",jnum(v.declared)),("depth",jnum(depth as u64)),("parent_offset",parent.map(|j|jnum(volumes[j].offset as u64)).unwrap_or(Null)),
            ("sha256",jstr(sha256_hex(&bytes[v.offset..v.offset+v.length]))),("file_system_guid",v.fs_guid.clone().map(jstr).unwrap_or(Null)),
            ("signature",jstr("_FVH")),("header_length",jnum(v.header as u64)),("attributes",jnum(v.attrs as u64)),
            ("revision",jnum(v.revision as u64)),("ext_header_offset",v.ext.map(|x|jnum(x as u64)).unwrap_or(Null)),
            ("block_map",Arr(block_rows)),("ffs_files",Arr(file_sets[i].iter().map(|f|file_json(&bytes,f,v.offset)).collect()))]));
    }
    let mut unknown=Vec::new();
    let mut ranges=volumes.iter().map(|v|(v.offset,v.offset.saturating_add(v.length))).collect::<Vec<_>>();
    ranges.sort_by_key(|r|r.0);
    let mut cursor=0usize;
    for (start,end) in ranges { if start>cursor { unknown.push(unknown_range(&bytes,cursor,start-cursor)); } cursor=cursor.max(end); }
    if cursor<bytes.len(){unknown.push(unknown_range(&bytes,cursor,bytes.len()-cursor));}
    let (psp_tables,candidates,psp_complete)=scan_psp_directories(&bytes);
    if !psp_complete{limitations.push("PSP directory scan reached its structural candidate limit.".into());partial=true;}
    if total_files>=max_files {limitations.push(format!("Stopped after {max_files} FFS files; additional records may remain."));partial=true;}
    if volumes.is_empty(){limitations.retain(|s|s!="No valid firmware volume header was found in the selected image.");limitations.push(format!("Unparsed region under flash at 0x0, {} bytes.",bytes.len()));}
    if !integrity.is_empty(){partial=true;}
    let basis=if volumes.first().is_some_and(|v|v.offset==0){"fv-at-zero"}else if volumes.is_empty(){"unknown"}else{"scanned"};
    let coverage=if volumes.is_empty(){"partial"}else if partial||!limitations.is_empty(){"partial"}else{"complete"};
    let result=jobj(vec![("parser",parser()),("input_size",jnum(bytes.len() as u64)),
        ("flash_image",jobj(vec![("sha256",jstr(&digest)),("size",jnum(bytes.len() as u64)),("entry_basis",jstr(basis))])),
        ("firmware_volumes",Arr(rows)),("psp_tables",Arr(psp_tables)),("psp_candidates",Arr(candidates)),
        ("unknown_regions",Arr(unknown)),("integrity",Arr(integrity)),("coverage",jstr(coverage)),
        ("limitations",Arr(limitations.iter().cloned().map(Str).collect()))]);
    let mut evidence_limitations=limitations.clone();evidence_limitations.push("Static cartography only; no executable code is loaded or emulated.".into());
    Ok(evidence("inspect_uefi_firmware",&path,&digest,"file",result,args.clone(),evidence_limitations,
        vec![jobj(vec![("kind",jstr("artifact-path")),("path",jstr(&path))])]))
}

#[derive(Clone)]
struct Publish {
    relative: String,
    bytes: Vec<u8>,
    source_range: Json,
    source_stream: Option<String>,
    child_stream: Option<String>,
    handler: Option<String>,
    origin: &'static str,
    parent: Option<String>,
}

fn stream_path_prefix(stream:Option<&str>)->String{
    stream.map(|value|{let digest=sha256_hex(value.as_bytes());format!("stream-{}/",&digest[..12])}).unwrap_or_default()
}

fn add_section_output(file:&FileInfo,s:&SectionInfo,out:&mut Vec<Publish>,gaps:&mut Vec<Json>,include_compressed:bool){
    if s.truncated||s.malformed{return;}
    let bytes=s.scope.as_slice();let end=s.offset.saturating_add(s.length).min(bytes.len());
    let guided_crc=s.compression.get("kind").ok().and_then(|v|v.text().ok())==Some("crc32-guided");
    let compressed=s.compressed&&!guided_crc;
    let prefix=stream_path_prefix(s.source_stream.as_deref());
    if let Some(decoded)=&s.decoded{
        let relative=format!("{prefix}ffs-{}/section-{}-{:02x}-decoded.bin",file.offset,s.offset,s.kind);
        out.push(Publish{relative,bytes:decoded.as_ref().clone(),source_range:s.carrier_range.clone().unwrap_or_else(||jobj(vec![("offset",jnum(s.offset as u64)),("length",jnum(s.length as u64))])),
            source_stream:s.source_stream.clone(),child_stream:s.decoded_stream.clone(),handler:s.decoder.clone(),origin:"decoded-section",parent:Some(file.logical.clone())});
    }
    let payload_start=if s.kind==0x01{s.body.saturating_add(5)}else if s.kind==0x02{
        s.compression.get("data_offset").ok().and_then(|value|if let Num(raw)=value{raw.parse::<usize>().ok()}else{None}).unwrap_or(s.body)
    }else{s.body};
    let payload_start=payload_start.min(end);
    let payload=&bytes[payload_start..end];
    if compressed&&!include_compressed&&s.decoded.is_none(){
        gaps.push(jobj(vec![("kind",jstr("unsupported-compression")),("logical_path",jstr(&s.logical)),("source_stream",s.source_stream.clone().map(jstr).unwrap_or(Null)),
            ("range",jobj(vec![("offset",jnum(payload_start as u64)),("length",jnum(payload.len() as u64))])),
            ("detail",jstr("The compressed section could not be decoded and compressed passthrough was disabled."))]));
    }
    if !payload.is_empty()&&(!compressed||include_compressed){
        let rel=format!("{prefix}ffs-{}/section-{}-{:02x}.bin",file.offset,s.offset,s.kind);
        out.push(Publish{relative:rel,bytes:payload.to_vec(),source_range:jobj(vec![("offset",jnum(payload_start as u64)),("length",jnum(payload.len() as u64))]),
            source_stream:s.source_stream.clone(),child_stream:None,handler:None,origin:if compressed{"compressed-passthrough"}else{"raw-section"},parent:Some(file.logical.clone())});
    }
}

fn add_file_output(_bytes:&[u8],file:&FileInfo,out:&mut Vec<Publish>,gaps:&mut Vec<Json>,include_compressed:bool){
    let bytes=file.scope.as_slice();let prefix=stream_path_prefix(file.source_stream.as_deref());
    let start=file.offset.saturating_add(file.header);let end=file.offset.saturating_add(file.length).min(bytes.len());
    if start<end{
        let payload=&bytes[start..end];
        out.push(Publish{relative:format!("{prefix}ffs-{}/body.bin",file.offset),bytes:payload.to_vec(),
            source_range:jobj(vec![("offset",jnum(start as u64)),("length",jnum(payload.len() as u64))]),source_stream:file.source_stream.clone(),child_stream:None,handler:None,origin:"uncompressed-payload",parent:None});
    }
    for s in &file.sections{add_section_output(file,s,out,gaps,include_compressed);for nested in &s.nested_files{add_file_output(bytes,nested,out,gaps,include_compressed);}}
}

fn collect_files<'a>(files:&'a [FileInfo],out:&mut Vec<&'a FileInfo>){for file in files{out.push(file);for section in &file.sections{collect_files(&section.nested_files,out);}}}
fn collect_sections<'a>(files:&'a [FileInfo],out:&mut Vec<(&'a FileInfo,&'a SectionInfo)>){for file in files{for section in &file.sections{out.push((file,section));collect_sections(&section.nested_files,out);}}}
fn collect_sub_volumes<'a>(files:&'a [FileInfo],out:&mut Vec<&'a Json>){for file in files{for section in &file.sections{for volume in &section.sub_volumes{out.push(volume);}collect_sub_volumes(&section.nested_files,out);}}}

pub(super) fn extract(args: &Json) -> Result<Json,String> {
    strict_keys(args,&["path","output_directory","target","max_depth","max_volumes","max_files","max_output_bytes","max_output_files","include_compressed"])?;
    let path=required_text(args,"path")?; let output=required_text(args,"output_directory")?;require_absolute(&output,"output_directory")?;
    let max_bytes=optional_u64(args,"max_output_bytes",256*1024*1024,1,256*1024*1024)?;
    let max_outputs=optional_u64(args,"max_output_files",10_000,1,10_000)? as usize;
    let max_depth=optional_u64(args,"max_depth",3,1,5)? as usize;
    let max_volumes=optional_u64(args,"max_volumes",512,1,1024)? as usize;
    let max_files=optional_u64(args,"max_files",20_000,1,100_000)? as usize;
    let include_compressed=optional_bool(args,"include_compressed",true)?;
    let image=read_bounded(&path,UEFI_MAX_BYTES)?;let image_scope=std::sync::Arc::new(image.clone());let digest=sha256_hex(&image);let mut section_records=0usize;let mut decoded_total=0usize;
    let target=fields(args)?.get("target").cloned().unwrap_or_else(||jobj(vec![("kind",jstr("whole-image"))]));
    let t=fields(&target)?;let kind=t.get("kind").ok_or("Missing kind")?.text()?;
    let mut files_out=Vec::new();let mut gaps=Vec::new();let mut limitations=Vec::new();let mut selected_offset=0usize;let mut selected_length=image.len();let mut selected_stream:Option<String>=None;
    let (volumes,mut integrity,mut scan_limits,mut partial)=find_firmware_volumes(&image,max_volumes);
    limitations.append(&mut scan_limits);
    let paths=volumes.iter().enumerate().map(|(i,v)|format!("/fv-{i}@{:x}",v.offset)).collect::<Vec<_>>();
    let mut file_sets=Vec::new();let mut total=0usize;
    for (i,v) in volumes.iter().enumerate() {let fs=parse_files(&image_scope,v,&paths[i],max_files.saturating_sub(total),max_depth,None,&mut section_records,&mut decoded_total,&mut integrity,&mut partial);total+=fs.len();file_sets.push(fs);}
    let mut all_files=Vec::new();for files in &file_sets{collect_files(files,&mut all_files);}let mut all_sections=Vec::new();for files in &file_sets{collect_sections(files,&mut all_sections);}let mut nested_volumes=Vec::new();for files in &file_sets{collect_sub_volumes(files,&mut nested_volumes);}
    match kind {
        "whole-image"=>{
            strict_keys(&target,&["kind"])?;
            for file in file_sets.iter().flatten(){add_file_output(&image,file,&mut files_out,&mut gaps,include_compressed);}
            let mut mapped=volumes.iter().map(|v|(v.offset,v.offset.saturating_add(v.length).min(image.len()))).collect::<Vec<_>>();
            mapped.sort_by_key(|r|r.0);let mut cursor=0usize;
            for (start,end) in mapped{
                if start>cursor{
                    let unknown=&image[cursor..start];
                    if !unknown.iter().all(|b|*b==0||*b==0xff){
                        gaps.push(jobj(vec![("kind",jstr("unparsed-region")),("logical_path",jstr("flash")),("source_stream",Null),
                            ("range",jobj(vec![("offset",jnum(cursor as u64)),("length",jnum(unknown.len() as u64))])),
                            ("detail",jstr(format!("Unparsed region under flash at 0x{cursor:x}, {} bytes.",unknown.len())))]));
                    }
                }
                cursor=cursor.max(end);
            }
            if cursor<image.len(){
                let unknown=&image[cursor..];
                if !unknown.iter().all(|b|*b==0||*b==0xff){
                    gaps.push(jobj(vec![("kind",jstr("unparsed-region")),("logical_path",jstr("flash")),("source_stream",Null),
                        ("range",jobj(vec![("offset",jnum(cursor as u64)),("length",jnum(unknown.len() as u64))])),
                        ("detail",jstr(format!("Unparsed region under flash at 0x{cursor:x}, {} bytes.",unknown.len())))]));
                }
            }
            if volumes.is_empty()&&gaps.is_empty(){gaps.push(jobj(vec![("kind",jstr("unparsed-region")),("logical_path",jstr("flash")),("source_stream",Null),
                ("range",jobj(vec![("offset",jnum(0)),("length",jnum(image.len() as u64))])),("detail",jstr("No firmware volumes were mapped in the input image."))]));}
        }
        "volume"|"ffs-file"|"section"=>{
            strict_keys(&target,&["kind","offset","source_stream"])?;
            let requested_stream=optional_nullable_text(&target,"source_stream")?;
            let offset=usize::try_from(as_u64(&target,"offset")?).map_err(|_|"offset too large")?;
            match kind {
                "volume"=>{
                    if let Some(stream)=requested_stream.as_deref(){
                        let row=nested_volumes.iter().copied().find(|row|row.get("offset").ok().and_then(|value|if let Num(raw)=value{raw.parse::<usize>().ok()}else{None})==Some(offset)&&row.get("source_stream").ok().and_then(|value|value.text().ok())==Some(stream)).ok_or("No nested firmware volume exists at the selected source stream and offset")?;
                        let volume_path=required_text(row,"logical_path")?;selected_offset=offset;selected_length=usize::try_from(as_u64(row,"length")?).map_err(|_|"volume length too large")?;selected_stream=Some(stream.to_string());
                        for file in &all_files{if file.logical.starts_with(&format!("{volume_path}/ffs@")){add_file_output(&image,file,&mut files_out,&mut gaps,include_compressed);}}
                    }else{
                        let (index,v)=volumes.iter().enumerate().find(|(_,v)|v.offset==offset).ok_or("No firmware volume exists at the selected offset")?;
                        selected_offset=v.offset;selected_length=v.length;for f in &file_sets[index]{add_file_output(&image,f,&mut files_out,&mut gaps,include_compressed);}
                    }
                }
                "ffs-file"=>{
                    let found=all_files.iter().copied().find(|file|file.offset==offset&&file.source_stream==requested_stream).ok_or("No FFS file exists at the selected source stream and offset")?;
                    selected_offset=found.offset;selected_length=found.length;selected_stream=found.source_stream.clone();add_file_output(&image,found,&mut files_out,&mut gaps,include_compressed);
                }
                _=>{
                    let found=all_sections.iter().copied().find(|(_,section)|section.offset==offset&&section.source_stream==requested_stream).ok_or("No FFS section exists at the selected offset and source stream")?;
                    let (file,section)=found;selected_offset=section.offset;selected_length=section.length;selected_stream=section.source_stream.clone();
                    add_section_output(file,section,&mut files_out,&mut gaps,include_compressed);
                }
            }
        }
        _=>return Err("Invalid target kind".into()),
    }
    for integrity_item in integrity {
        gaps.push(jobj(vec![("kind",jstr("size-truncated")),("logical_path",integrity_item.get("logical_path").ok().cloned().unwrap_or(Null)),
            ("source_stream",Null),("range",integrity_item.get("range").ok().cloned().unwrap_or(Null)),
            ("detail",integrity_item.get("detail").ok().cloned().unwrap_or_else(||jstr("Malformed firmware structure.")))]));
    }
    if files_out.len()>max_outputs{return Err(format!("Output file limit {max_outputs} would be exceeded."));}
    let total_bytes=files_out.iter().try_fold(0u64,|sum,f|sum.checked_add(f.bytes.len() as u64)).ok_or("Output byte count overflow")?;
    if total_bytes>max_bytes{return Err(format!("Output byte limit {max_bytes} would be exceeded."));}
    let out=PathBuf::from(&output);let parent=out.parent().filter(|p|!p.as_os_str().is_empty()).ok_or("output directory parent must exist")?;
    if !parent.is_dir(){return Err("output directory parent must exist".into());}if out.exists(){return Err("output directory must be absent".into());}
    fs::create_dir(&out).map_err(|e|format!("Could not create output directory: {e}"))?;
    let mut published=Vec::new();let mut derivations=Vec::new();
    for f in &files_out {
        let child=out.join(&f.relative);let dir=child.parent().ok_or("invalid output path")?;fs::create_dir_all(dir).map_err(|e|format!("Could not create output subdirectory: {e}"))?;
        let mut handle=OpenOptions::new().write(true).create_new(true).open(&child).map_err(|e|format!("Could not create output file: {e}"))?;
        handle.write_all(&f.bytes).map_err(|e|format!("Could not publish output file: {e}"))?;handle.sync_all().map_err(|e|format!("Could not flush output file: {e}"))?;
        let full=child.to_string_lossy().into_owned();
        published.push(jobj(vec![("relative_path",jstr(&f.relative)),("path",jstr(full)),("size",jnum(f.bytes.len() as u64)),
            ("sha256",jstr(sha256_hex(&f.bytes)),),("original_file_range",f.source_range.clone()),("source_stream",f.source_stream.clone().map(jstr).unwrap_or(Null)),
            ("source_range",f.source_range.clone()),("runtime_address",Null),("media_type",jstr("application/octet-stream")),
            ("source",jstr(f.origin)),("parent_logical_path",f.parent.clone().map(jstr).unwrap_or(Null))]));
        if f.origin=="compressed-passthrough"||f.origin=="decoded-section" {
            derivations.push(jobj(vec![("parent_path",f.parent.clone().map(jstr).unwrap_or(Null)),("child_path",jstr(f.relative.clone())),("child_stream",f.child_stream.clone().map(jstr).unwrap_or(Null)),
                ("parent_file_range",Null),("parent_stream",f.source_stream.clone().map(jstr).unwrap_or(Null)),("parent_stream_range",f.source_range.clone()),("handler",f.handler.clone().map(jstr).unwrap_or_else(||jstr("passthrough")))]));
        }
    }
    if partial { limitations.push("One or more firmware structures were truncated or exceeded a caller-selected scan limit.".into()); }
    if volumes.is_empty(){
        limitations.retain(|s|s!="No valid firmware volume header was found in the selected image.");
        for item in &gaps{if let Some(detail)=item.get("detail").ok().and_then(|v|v.text().ok()){if !limitations.iter().any(|s|s==detail){limitations.push(detail.to_string());}}}
    }
    let coverage=if partial||!gaps.is_empty(){"partial"}else{"complete"};
    let published_count=published.len();
    let result=jobj(vec![("parser",parser()),("selection",jobj(vec![("offset",jnum(selected_offset as u64)),
        ("length",jnum(selected_length as u64)),("source_stream",selected_stream.map(jstr).unwrap_or(Null)),("target_kind",jstr(kind))])),
        ("output_directory",jstr(&output)),("coverage",jstr(coverage)),("files",Arr(published)),
        ("derivations",Arr(derivations.clone())),("extraction_gaps",Arr(gaps.clone())),("diagnostics",jstr(format!("{} volumes mapped; {} stream derivation(s), {} gap(s); wrote {} file(s).",volumes.len(),derivations.len(),gaps.len(),published_count))),
        ("published_bytes",jnum(total_bytes))]);
    Ok(evidence("extract_uefi_firmware",&path,&digest,"file",result,args.clone(),limitations,
        vec![jobj(vec![("kind",jstr("artifact-path")),("path",jstr(&path))])]))
}

fn read_u24(bytes: &[u8], at: usize) -> Option<u32> {
    let b=bytes.get(at..at.checked_add(3)?)?;
    Some(u32::from(b[0])|(u32::from(b[1])<<8)|(u32::from(b[2])<<16))
}
