use super::*;

type Result<T> = std::result::Result<T,String>;
#[path = "deflate.rs"]
mod deflate;

enum InflateState { Member(Vec<u8>,usize), Truncated, Invalid, Limit }

fn le16(bytes:&[u8],at:usize)->Option<u16>{read_u16(bytes,at,true)}
fn le32(bytes:&[u8],at:usize)->Option<u32>{read_u32(bytes,at,true)}

fn crc_table()->&'static [u32;256]{
    use std::sync::OnceLock;
    static TABLE:OnceLock<[u32;256]>=OnceLock::new();
    TABLE.get_or_init(||{
        let mut table=[0u32;256];
        for (i,row) in table.iter_mut().enumerate(){let mut v=i as u32;for _ in 0..8{v=if v&1!=0{0xedb88320^(v>>1)}else{v>>1};}*row=v;}
        table
    })
}
fn crc32(bytes:&[u8])->u32{
    let table=crc_table();let mut crc=!0u32;
    for byte in bytes{crc=table[((crc^u32::from(*byte))&0xff) as usize]^(crc>>8);}
    !crc
}

fn gzip_header(bytes:&[u8],start:usize)->std::result::Result<usize,InflateState>{
    let Some(fixed_end)=start.checked_add(10) else{return Err(InflateState::Invalid)};
    if fixed_end>bytes.len(){return Err(InflateState::Truncated);}
    if bytes[start..start+2]!=[0x1f,0x8b]||bytes[start+2]!=8{return Err(InflateState::Invalid);}
    let flags=bytes[start+3];if flags&0xe0!=0{return Err(InflateState::Invalid);}
    let mut cursor=fixed_end;
    if flags&4!=0{
        if cursor+2>bytes.len(){return Err(InflateState::Truncated);}
        let extra=le16(bytes,cursor).ok_or(InflateState::Truncated)? as usize;
        cursor=cursor.checked_add(2+extra).ok_or(InflateState::Invalid)?;
        if cursor>bytes.len(){return Err(InflateState::Truncated);}
    }
    for flag in [8u8,16u8]{
        if flags&flag==0{continue;}
        let Some(relative)=bytes.get(cursor..).and_then(|tail|tail.iter().position(|b|*b==0)) else{return Err(InflateState::Truncated)};
        cursor=cursor.checked_add(relative+1).ok_or(InflateState::Invalid)?;
    }
    if flags&2!=0{
        if cursor+2>bytes.len(){return Err(InflateState::Truncated);}
        if le16(bytes,cursor)!=Some((crc32(&bytes[start..cursor])&0xffff) as u16){return Err(InflateState::Invalid);}
        cursor+=2;
    }
    Ok(cursor)
}

fn inflate_gzip(bytes:&[u8],start:usize,maximum:usize)->InflateState{
    let body=match gzip_header(bytes,start){Ok(v)=>v,Err(e)=>return e};
    let (output,consumed)=match deflate::inflate_with_limit(&bytes[body..],maximum){
        Ok(v)=>v,
        Err(error) if error.contains("output limit")=>return InflateState::Limit,
        Err(error) if error.contains("Truncated")||error.contains("truncated")=>return InflateState::Truncated,
        Err(_)=>return InflateState::Invalid,
    };
    let Some(trailer)=body.checked_add(consumed) else{return InflateState::Invalid};
    if trailer.checked_add(8).map_or(true,|end|end>bytes.len()){return InflateState::Truncated;}
    if le32(bytes,trailer)!=Some(crc32(&output))||le32(bytes,trailer+4)!=Some(output.len() as u32){return InflateState::Invalid;}
    InflateState::Member(output,trailer+8)
}

pub(super) fn decompress_gzip_stream(bytes:&[u8],maximum:usize)->Result<Vec<u8>>{
    if maximum>512*1024*1024{return Err("Compressed module output limit exceeds the reader budget".into());}
    let mut output=Vec::new();let mut cursor=0usize;let mut members=0usize;
    while cursor<bytes.len(){
        if bytes.get(cursor..cursor.saturating_add(2))!=Some(&[0x1f,0x8b]){
            return Err("Gzip module has trailing bytes outside a member".into());
        }
        if members>=1024{return Err("Gzip module exceeds the member-processing limit".into());}
        match inflate_gzip(bytes,cursor,maximum.saturating_sub(output.len())){
            InflateState::Member(member,next)=>{
                if next<=cursor{return Err("Gzip module member did not advance".into());}
                output.extend_from_slice(&member);cursor=next;members+=1;
            }
            InflateState::Limit=>return Err("Gzip module exceeds the decompressed output limit".into()),
            InflateState::Truncated=>return Err("Gzip module member is truncated".into()),
            InflateState::Invalid=>return Err("Gzip module member is malformed".into()),
        }
    }
    if members==0{return Err("Gzip module contains no members".into());}
    Ok(output)
}

pub(super) fn decompress_zlib_stream(bytes:&[u8],maximum:usize)->Result<Vec<u8>>{
    decompress_zlib_stream_extent(bytes,maximum,true).map(|(output,_)|output)
}

pub(super) fn decompress_zlib_prefix(bytes:&[u8],maximum:usize)->Result<(Vec<u8>,usize)>{
    decompress_zlib_stream_extent(bytes,maximum,false)
}

fn decompress_zlib_stream_extent(bytes:&[u8],maximum:usize,require_complete:bool)->Result<(Vec<u8>,usize)>{
    if maximum>512*1024*1024{return Err("Compressed section output limit exceeds the reader budget".into());}
    if bytes.len()<6{return Err("Zlib section is truncated".into());}
    let cmf=bytes[0];let flg=bytes[1];
    if cmf&0x0f!=8||cmf>>4>7||((cmf as u16)<<8|flg as u16)%31!=0||flg&0x20!=0{return Err("Zlib section header is unsupported or malformed".into());}
    let (output,consumed)=deflate::inflate_with_limit(&bytes[2..],maximum)?;let trailer=2usize.checked_add(consumed).ok_or("Zlib trailer offset overflows")?;
    let trailer_end=trailer.checked_add(4).ok_or("Zlib trailer extent overflows")?;if trailer_end>bytes.len(){return Err("Zlib checksum is truncated".into());}
    if require_complete&&trailer_end!=bytes.len(){return Err("Zlib section has trailing bytes after its DEFLATE stream".into());}
    let mut a=1u32;let mut b=0u32;for byte in &output{a=(a+u32::from(*byte))%65_521;b=(b+a)%65_521;}
    let actual=(b<<16)|a;let expected=u32::from_be_bytes(bytes[trailer..trailer_end].try_into().map_err(|_|"Zlib checksum is truncated")?);
    if actual!=expected{return Err("Zlib section Adler-32 checksum mismatch".into());}
    Ok((output,trailer_end))
}

fn valid_name(name:&str)->bool{
    name.strip_prefix("CONFIG_").map(|tail|!tail.is_empty()&&tail.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_')).unwrap_or(false)
}

fn parse_config(raw:&[u8],max_entries:usize)->Result<Option<Vec<Json>>>{
    let text=match std::str::from_utf8(raw){Ok(v)=>v,Err(_)=>return Ok(None)};
    if text.is_empty()||text.chars().any(|c|(c<' '&&!matches!(c,'\t'|'\n'|'\r'))||c=='\u{7f}'){return Ok(None);}
    let mut entries=Vec::new();
    for line in text.split('\n'){
        let line=line.strip_suffix('\r').unwrap_or(line);
        if line.trim_matches([' ','\t']).is_empty(){continue;}
        if line.starts_with('#'){
            if let Some(name)=line.strip_prefix("# ").and_then(|v|v.strip_suffix(" is not set")){
                if name.starts_with("CONFIG_"){
                    // Kconfig treats malformed `# CONFIG_... is not set` text as
                    // a comment. It must not invalidate otherwise valid options.
                    if valid_name(name){
                        if entries.len()>=max_entries{return Err(format!("max_entries {max_entries} was exceeded."));}
                        entries.push(jobj(vec![("name",jstr(name)),("kind",jstr("not_set")),("value",Null),("trust",jstr("target-derived-untrusted"))]));
                    }
                }
            }
            continue;
        }
        let Some(separator)=line.find('=') else{return Ok(None)};
        let name=&line[..separator];let value=&line[separator+1..];
        if !valid_name(name){return Ok(None);}
        if entries.len()>=max_entries{return Err(format!("max_entries {max_entries} was exceeded."));}
        let (kind,decoded)=if matches!(value,"y"|"m"){(value,Some(value.to_string()))}
        else if valid_number(value){("number",Some(value.to_string()))}
        else if let Some(decoded)=unquote(value){("string",Some(decoded))}
        else{return Ok(None)};
        entries.push(jobj(vec![("name",jstr(name)),("kind",jstr(kind)),("value",decoded.map(jstr).unwrap_or(Null)),
            ("trust",jstr("target-derived-untrusted"))]));
    }
    Ok(if entries.is_empty(){None}else{Some(entries)})
}

fn valid_number(value:&str)->bool{
    let v=value.strip_prefix('-').unwrap_or(value);
    if value.starts_with('-') {return !v.is_empty()&&v.bytes().all(|b|b.is_ascii_digit());}
    let digits=v.strip_prefix("0x").or_else(||v.strip_prefix("0X")).unwrap_or(v);
    !digits.is_empty()&&digits.bytes().all(|b|b.is_ascii_hexdigit())
}

fn unquote(value:&str)->Option<String>{
    if value.len()<2||!value.starts_with('"')||!value.ends_with('"'){return None;}
    let inner=&value[1..value.len()-1];let mut out=String::with_capacity(inner.len());let mut chars=inner.chars();
    while let Some(c)=chars.next(){
        match c{
            '"'|'\r'=>return None,
            '\\'=>match chars.next(){Some('"')=>out.push('"'),Some('\\')=>out.push('\\'),_=>return None},
            other=>out.push(other),
        }
    }
    Some(out)
}

fn find_markers(bytes:&[u8],max_config:usize,max_entries:usize)->(String,Option<String>,Option<String>,Option<String>,Option<Vec<Json>>,Option<String>,Option<usize>,Option<usize>,Option<usize>,usize){
    let mut from=0usize;let mut saw_truncated=false;let mut saw_limit:Option<(usize,usize)>=None;let mut saw_malformed:Option<(String,usize,usize)>=None;
    while from+8<=bytes.len(){
        let Some(relative)=bytes[from..].windows(8).position(|w|w==b"IKCFG_ST") else{break};
        let marker=from+relative;let gzip=marker+8;from=marker+1;
        if bytes.get(gzip..gzip+2)!=Some(&[0x1f,0x8b]){continue;}
        match inflate_gzip(bytes,gzip,max_config){
            InflateState::Member(config,end)=>{
                // A valid gzip member without the kernel's closing marker is an
                // unframed candidate, not evidence of a malformed embedded config.
                if bytes.get(end..end+8)!=Some(b"IKCFG_ED"){continue;}
                match parse_config(&config,max_entries){
                    Ok(Some(entries))=>{
                        let digest=sha256_hex(&config);
                        return ("present".into(),None,Some(digest),Some("complete".into()),Some(entries),None,Some(marker),Some(gzip),Some(end),bytes.len());
                    }
                    Ok(None)=>{saw_malformed.get_or_insert(("config_text_invalid".into(),marker,gzip));}
                    Err(error)=>return ("error".into(),None,None,None,None,Some(error),None,None,None,0),
                }
            }
            InflateState::Truncated=>saw_truncated=true,
            InflateState::Invalid=>{saw_malformed.get_or_insert(("config_gzip_invalid".into(),marker,gzip));}
            InflateState::Limit=>{saw_limit.get_or_insert((marker,gzip));}
        }
    }
    if let Some((marker,gzip))=saw_limit{
        ("incomplete".into(),Some("config_search_exhausted".into()),None,Some("partial".into()),None,None,Some(marker),Some(gzip),None,bytes.len())
    }else if let Some((reason,marker,gzip))=saw_malformed{
        ("malformed".into(),Some(reason),None,Some("unknown".into()),None,None,Some(marker),Some(gzip),None,bytes.len())
    }else if saw_truncated{
        ("incomplete".into(),Some("config_gzip_truncated".into()),None,Some("partial".into()),None,None,None,None,None,bytes.len())
    }else{
        ("absent".into(),None,None,Some("complete".into()),None,None,None,None,None,bytes.len())
    }
}

fn range(space:&str,offset:usize,bytes:usize)->Json{
    jobj(vec![("space",jstr(space)),("offset",jnum(offset as u64)),("bytes",jnum(bytes as u64))])
}

fn banner(bytes:&[u8],space:&str)->Json{
    if let Some((text,version,builder,compiler,location))=kernel_banner(bytes){
        let off=location.get("offset").ok().and_then(|v|if let Num(n)=v{n.parse::<usize>().ok()}else{None}).unwrap_or(0);
        let size=location.get("bytes").ok().and_then(|v|if let Num(n)=v{n.parse::<usize>().ok()}else{None}).unwrap_or(0);
        jobj(vec![("status",jstr("present")),("text",jstr(text)),("version",jstr(version)),
            ("builder",builder.map(jstr).unwrap_or(Null)),("compiler",compiler.map(jstr).unwrap_or(Null)),
            ("location",range(space,off,size)),("trust",jstr("target-derived-untrusted"))])
    }else{jobj(vec![("status",jstr("absent")),("text",Null),("version",Null),("builder",Null),("compiler",Null),
        ("location",Null),("trust",jstr("target-derived-untrusted"))])}
}

fn read_bzimage(bytes:&[u8])->Option<std::result::Result<(usize,usize),&'static str>>{
    if bytes.get(0x202..0x206)!=Some(b"HdrS"){return None;}
    if bytes.len()<0x250||le16(bytes,0x206).unwrap_or(0)<0x0208{return Some(Err("setup_header_payload_unavailable"));}
    let sectors=if bytes.get(0x1f1).copied().unwrap_or(0)==0{4}else{bytes[0x1f1] as usize};
    let offset=(sectors+1).saturating_mul(512).saturating_add(le32(bytes,0x248).unwrap_or(0) as usize);
    let length=le32(bytes,0x24c).unwrap_or(0) as usize;
    if length==0{return Some(Err("setup_header_payload_unavailable"));}
    if offset.checked_add(length).map_or(true,|end|end>bytes.len()){return Some(Err("payload_truncated"));}
    Some(Ok((offset,length)))
}

fn empty_config(status:&str,reason:Option<&str>,offset:u64,limit:u64,name:Option<&str>,marker:Json,gzip:Json,end_marker:Json)->Json{
    jobj(vec![("status",jstr(status)),("reason",reason.map(jstr).unwrap_or(Null)),("marker",marker),
        ("end_marker",end_marker),("gzip",gzip),("sha256",Null),("option_count",jnum(0)),("matched_count",jnum(0)),
        ("offset",jnum(offset)),("limit",jnum(limit)),("name",name.map(jstr).unwrap_or(Null)),("entries",Arr(Vec::new()))])
}

pub(super) fn inspect(args:&Json)->Result<Json>{
    strict_keys(args,&["path","max_file_bytes","max_entries","max_config_bytes","max_payload_bytes","offset","limit","name"])?;
    let path=required_text(args,"path")?;
    let max_file=optional_u64(args,"max_file_bytes",64*1024*1024,64,FILE_MAX_BYTES)?;
    let max_entries=optional_u64(args,"max_entries",16_384,1,65_536)? as usize;
    let max_config=optional_u64(args,"max_config_bytes",4*1024*1024,64,32*1024*1024)? as usize;
    let max_payload=optional_u64(args,"max_payload_bytes",128*1024*1024,64,FILE_MAX_BYTES)? as usize;
    let offset=optional_u64(args,"offset",0,0,65_536)?;
    let limit=optional_u64(args,"limit",256,1,4096)?;
    let name=optional_text(args,"name")?;
    if name.as_deref().is_some_and(|n|!valid_name(n)){return Err("name must match CONFIG_[A-Za-z0-9_]+".into());}
    let bytes=read_bounded(&path,max_file)?;let digest=sha256_hex(&bytes);let is_elf=elf_info(&bytes).is_some();
    let mut search_bytes=&bytes[..];let mut inflated_payload:Option<Vec<u8>>=None;let mut search_space="file";let mut payload=jobj(vec![("container",jstr("file")),("codec",Null),("status",jstr("uncompressed")),
        ("offset",Null),("bytes",Null),("inflated_bytes",Null)]);
    let mut format=if is_elf{"elf"}else{"file"};let mut closed:Option<(&str,&str,&str)>=None;
    if !is_elf {
        if let Some(header)=read_bzimage(&bytes){
            format="file";
            match header{
                Err(reason)=>{
                    let status=if reason=="payload_truncated"{"truncated"}else{"unavailable"};
                    payload=jobj(vec![("container",jstr("bzimage")),("codec",Null),("status",jstr(status)),
                        ("offset",Null),("bytes",Null),("inflated_bytes",Null)]);
                    closed=Some(("incomplete",reason,"The setup header does not provide a complete searchable payload."));
                }
                Ok((payload_offset,payload_len))=>{
                    let part=&bytes[payload_offset..payload_offset+payload_len];
                    let codec=kernel_file_codec(part);
                    if codec!=Some("gzip"){
                        payload=jobj(vec![("container",jstr("bzimage")),("codec",codec.map(jstr).unwrap_or(Null)),
                            ("status",jstr("unsupported")),("offset",jnum(payload_offset as u64)),
                            ("bytes",jnum(payload_len as u64)),("inflated_bytes",Null)]);
                        closed=Some(("unsupported",if codec.is_some(){"payload_codec_unsupported"}else{"unrecognized_payload_codec"},"The declared bzImage payload codec is not decoded by this native reader."));
                    }else{
                        match inflate_gzip(part,0,max_payload){
                            InflateState::Member(inflated,_)=>{
                                payload=jobj(vec![("container",jstr("bzimage")),("codec",jstr("gzip")),
                                    ("status",jstr("inflated")),("offset",jnum(payload_offset as u64)),
                                    ("bytes",jnum(payload_len as u64)),("inflated_bytes",jnum(inflated.len() as u64))]);
                                inflated_payload=Some(inflated);search_space="inflated_payload";
                            }
                            InflateState::Truncated=>{
                                payload=jobj(vec![("container",jstr("bzimage")),("codec",jstr("gzip")),("status",jstr("truncated")),
                                    ("offset",jnum(payload_offset as u64)),("bytes",jnum(payload_len as u64)),("inflated_bytes",Null)]);
                                closed=Some(("incomplete","payload_truncated","The gzip payload ends before its trailer."));
                            }
                            InflateState::Limit=>return Err(format!("max_payload_bytes {max_payload} was exceeded.")),
                            InflateState::Invalid=>{
                                payload=jobj(vec![("container",jstr("bzimage")),("codec",jstr("gzip")),("status",jstr("malformed")),
                                    ("offset",jnum(payload_offset as u64)),("bytes",jnum(payload_len as u64)),("inflated_bytes",Null)]);
                                closed=Some(("incomplete","payload_gzip_invalid","The declared gzip payload is malformed or fails its checksum."));
                            }
                        }
                    }
                }
            }
        }else if let Some(codec)=kernel_file_codec(&bytes){
            payload=jobj(vec![("container",jstr("file")),("codec",jstr(codec)),("status",jstr("unsupported")),
                ("offset",jnum(0)),("bytes",jnum(bytes.len() as u64)),("inflated_bytes",Null)]);
            closed=Some(("unsupported","payload_codec_unsupported","The selected file is a compressed stream without a supported kernel setup header."));
        }
    }
    if let Some(inflated)=inflated_payload.as_deref(){search_bytes=inflated;}
    let (status,reason,config_sha,cfg_coverage,all_entries,_error,marker,gzip,end_marker,examined):(String,Option<String>,Option<String>,String,Option<Vec<Json>>,Option<String>,Option<usize>,Option<usize>,Option<usize>,usize)=if let Some((status,reason,_))=closed{
        (status.to_string(),Some(reason.to_string()),None,if status=="unsupported"{"unsupported".into()}else{"unknown".into()},None,None,None,None,None,0usize)
    }else{
        let found=find_markers(search_bytes,max_config,max_entries);
        if let Some(error)=found.5{return Err(error);}
        (found.0,found.1,found.2,found.3.unwrap_or_else(||"complete".into()),found.4,None,found.6,found.7,found.8,found.9)
    };
    let mut limitations=vec![
        "This workflow does not execute the image or boot the kernel.".to_string(),
        "Banner text and configuration values are target-derived and untrusted.".into(),
        "A config is accepted only when IKCFG_ST is immediately followed by a gzip member that inflates to config text and is immediately followed by IKCFG_ED. An IKCFG_ST string without gzip magic is not a config. A framed member that does not decode, fails its trailer check, or fails the config grammar is malformed, not absent.".into(),
        "An absent banner or config describes only the bytes that were searched; a kernel built without CONFIG_IKCONFIG carries no embedded config.".into(),
        "Only a gzip payload inside an x86 bzImage setup header is inflated. Other codecs are named and left compressed.".into(),
    ];
    if let Some((_,_,message))=closed{limitations.push(message.into());}
    if status=="malformed"{limitations.push("A framed kernel configuration marker did not contain a valid gzip member and strict config text.".into());}
    if status=="incomplete"{limitations.push("The selected config or compressed payload is truncated; absence was not inferred.".into());}
    let all=all_entries.unwrap_or_default();
    let option_count=all.len();
    let filtered=all.into_iter().filter(|entry|name.as_deref().map_or(true,|want|entry.get("name").ok().and_then(|v|v.text().ok())==Some(want))).collect::<Vec<_>>();
    let matched_count=filtered.len();
    let page=filtered.into_iter().skip(offset as usize).take(limit as usize).collect::<Vec<_>>();
    let marker_json=marker.map(|at|range(search_space,at,8)).unwrap_or(Null);
    let gzip_json=match (gzip,end_marker){(Some(start),Some(end))=>range(search_space,start,end-start),_=>Null};
    let end_json=end_marker.map(|end|range(search_space,end,8)).unwrap_or(Null);
    let config=if status=="present"{
        jobj(vec![("status",jstr("present")),("reason",Null),("marker",marker_json),("end_marker",end_json),("gzip",gzip_json),
            ("sha256",config_sha.map(jstr).unwrap_or(Null)),("option_count",jnum(option_count as u64)),("matched_count",jnum(matched_count as u64)),
            ("offset",jnum(offset)),("limit",jnum(limit)),("name",name.clone().map(jstr).unwrap_or(Null)),("entries",Arr(page))])
    }else{
        empty_config(&status,reason.as_deref(),offset,limit,name.as_deref(),marker_json,gzip_json,end_json)
    };
    let mut selected_banner=if status=="unsupported"{"unknown"}else{"absent"};
    let b=if status=="unsupported"||status=="incomplete"{jobj(vec![("status",jstr(selected_banner)),("text",Null),("version",Null),("builder",Null),("compiler",Null),("location",Null),("trust",jstr("target-derived-untrusted"))])}
        else{banner(search_bytes,search_space)};
    if b.get("status").ok().and_then(|v|v.text().ok())==Some("present"){selected_banner="present";}
    let coverage=if status=="present"||status=="absent"{cfg_coverage.as_str()}else if status=="malformed"{"unknown"}else{cfg_coverage.as_str()};
    let result=jobj(vec![("artifact",artifact(&path,&bytes)),("format",jstr(format)),("payload",payload),("next_probe",Null),
        ("banner",b),("config",config),("coverage",jobj(vec![("status",jstr(coverage)),("examined_bytes",jnum(examined as u64)),
            ("examined_entries",jnum(option_count as u64))])),("limitations",Arr(limitations.iter().cloned().map(Str).collect()))]);
    let _=selected_banner;
    Ok(evidence("inspect_kernel_build_config",&path,&digest,format,result,args.clone(),limitations,
        vec![jobj(vec![("kind",jstr("artifact-path")),("path",jstr(&path))])]))
}
