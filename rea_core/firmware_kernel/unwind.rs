use super::*;
use std::collections::{HashMap, HashSet};

#[derive(Clone)]
struct Encoded { value:u64, next:usize, indirect:bool }

fn uleb(bytes:&[u8],mut at:usize,end:usize)->Option<(u64,usize)>{
    let mut value=0u64;let mut shift=0u32;
    for _ in 0..10{
        let byte=*bytes.get(at).filter(|_|at<end)?;at+=1;
        let low=(byte&0x7f) as u64;
        if shift>=64&&low!=0{return None;}
        if shift<64{value|=low.checked_shl(shift)?;}
        if byte&0x80==0{return Some((value,at));}
        shift=shift.checked_add(7)?;
    }
    None
}
fn sleb(bytes:&[u8],mut at:usize,end:usize)->Option<(i64,usize)>{
    let mut value=0i128;let mut shift=0u32;
    for _ in 0..10{
        let byte=*bytes.get(at).filter(|_|at<end)?;at+=1;value|=((byte&0x7f) as i128)<<shift;shift+=7;
        if byte&0x80==0{
            if byte&0x40!=0{value|=(!0i128)<<shift;}
            return Some((i64::try_from(value).ok()?,at));
        }
    }
    None
}
fn signed_width(bytes:&[u8],at:usize,width:usize,little:bool)->Option<i64>{
    match width{2=>read_u16(bytes,at,little).map(|v|v as i16 as i64),4=>read_u32(bytes,at,little).map(|v|v as i32 as i64),8=>read_u64(bytes,at,little).map(|v|v as i64),_=>None}
}
fn field_va(section:&ElfSection,at:usize)->Option<u64>{
    let delta=at.checked_sub(usize::try_from(section.offset).ok()?)?;section.address.checked_add(delta as u64)
}
fn executable_base(elf:&ElfInfo,programs:&[Program])->Option<u64>{
    elf.sections.iter().find(|s|s.flags&4!=0).map(|s|s.address).or_else(||programs.iter().find(|p|p.kind==1&&p.flags&1!=0).map(|p|p.vaddr))
}
fn dereference_pointer(bytes:&[u8],elf:&ElfInfo,programs:&[Program],address:u64,width:usize)->Option<(u64,u64)>{
    let mut found=None;
    for p in programs.iter().filter(|p|p.kind==1&&address>=p.vaddr){
        let displacement=address-p.vaddr;if displacement.checked_add(width as u64).map_or(true,|end|end>p.file_size){continue;}
        let file_offset=p.offset.checked_add(displacement)?;let start=usize::try_from(file_offset).ok()?;let value=if width==8{read_u64(bytes,start,elf.little)?}else if width==4{read_u32(bytes,start,elf.little)? as u64}else{return None};
        match found{Some((old,old_value))if old!=file_offset||old_value!=value=>return None,_=>found=Some((file_offset,value))}
    }
    found.map(|(offset,value)|(value,offset))
}
fn decode_encoded(bytes:&[u8],at:usize,end:usize,raw:u8,address_size:usize,little:bool,section:&ElfSection,
    elf_kind:u16,datarel:Option<u64>,funcrel:Option<u64>,textrel:Option<u64>,length_only:bool)->Option<Encoded>{
    if raw==0xff{return None;}
    let fmt=raw&0x0f;let app=raw&0x70;
    let value_at=if !length_only&&app==0x50 {
        if fmt!=0||address_size==0{return None;}
        let va=field_va(section,at)?;
        let align=address_size as u64;
        at.checked_add(((align-va%align)%align) as usize)?
    }else{at};
    let (signed,value,next)=match fmt{
        0=>{let v=if address_size==8{read_u64(bytes,value_at,little)?}else{read_u32(bytes,value_at,little)? as u64};(false,v as i128,value_at.checked_add(address_size)?)}
        1=>{let(v,n)=uleb(bytes,value_at,end)?;(false,v as i128,n)}
        2=>{let v=read_u16(bytes,value_at,little)?;(false,v as i128,value_at.checked_add(2)?)}
        3=>{let v=read_u32(bytes,value_at,little)?;(false,v as i128,value_at.checked_add(4)?)}
        4=>{let v=read_u64(bytes,value_at,little)?;(false,v as i128,value_at.checked_add(8)?)}
        9=>{let(v,n)=sleb(bytes,value_at,end)?;(true,v as i128,n)}
        10=>{let v=signed_width(bytes,value_at,2,little)?;(true,v as i128,value_at.checked_add(2)?)}
        11=>{let v=signed_width(bytes,value_at,4,little)?;(true,v as i128,value_at.checked_add(4)?)}
        12=>{let v=signed_width(bytes,value_at,8,little)?;(true,v as i128,value_at.checked_add(8)?)}
        _=>return None,
    };
    if next>end{return None;}
    if length_only{return Some(Encoded{value:u64::try_from(value).ok()?,next,indirect:false});}
    let mut address=value;
    if value!=0{
        match app{
            0=>(),
            0x10=>{if elf_kind==1{return None;}let base=field_va(section,at)? as i128;address=address.checked_add(base)?;}
            0x20=>{address=address.checked_add(textrel? as i128)?;}
            0x30=>{address=address.checked_add(datarel? as i128)?;}
            0x40=>{address=address.checked_add(funcrel? as i128)?;}
            0x50=>(),
            _=>return None,
        }
    }
    let _=signed;
    let masked=(address as u64)&if address_size==4{0xffff_ffff}else{u64::MAX};
    Some(Encoded{value:masked,next,indirect:raw&0x80!=0})
}
fn enc_json(raw:u8)->Json{jobj(vec![("raw",jnum(raw as u64)),("name",jstr(pointer_encoding_name(raw)))])}
fn hex(v:u64)->String{format!("0x{v:x}")}
fn range(offset:u64,bytes:u64)->Json{jobj(vec![("offset",jnum(offset)),("bytes",jnum(bytes))])}

fn eh_frame_extent(bytes:&[u8],start:usize,available:usize,little:bool)->Option<usize>{
    let end=start.checked_add(available)?;let mut cursor=start;
    while cursor.checked_add(4)?<=end{
        let initial=read_u32(bytes,cursor,little)?;cursor+=4;if initial==0{return Some(cursor-start);}
        let (length,id_width)=if initial==u32::MAX{let value=read_u64(bytes,cursor,little)?;cursor=cursor.checked_add(8)?;(usize::try_from(value).ok()?,8usize)}else{(initial as usize,4usize)};
        if length<id_width{return None;}cursor=cursor.checked_add(length).filter(|next|*next<=end)?;
    }
    None
}
fn decompress_debug_frame(bytes:&[u8],section:&ElfSection,elf:&ElfInfo,max_output:usize)->Result<Option<Vec<u8>>,String>{
    let Some(raw)=section_data(bytes,section)else{return Err("Compressed .debug_frame bytes are not fully file-backed".into());};
    let (compressed,stream,expected)=if section.flags&0x800!=0{
        let header=if elf.class==2{24usize}else{12usize};if raw.len()<header{return Err("ELF compression header is truncated".into());}
        let kind=read_u32(raw,0,elf.little).ok_or("ELF compression type is truncated")?;
        let (size,stream_at)=if elf.class==2{if read_u32(raw,4,elf.little)!=Some(0){return Err("ELF compression reserved field is nonzero".into());}(read_u64(raw,8,elf.little).ok_or("ELF compressed size is truncated")?,header)}else{(read_u32(raw,4,elf.little).ok_or("ELF compressed size is truncated")? as u64,header)};
        if kind!=1{return Err(format!("ELF compression type {kind} is not supported for .debug_frame"));}
        (true,&raw[stream_at..],Some(size))
    }else if section.name==".zdebug_frame"{
        if raw.len()<12||raw.get(..4)!=Some(b"ZLIB"){return Err("GNU .zdebug_frame header is malformed".into());}
        (true,&raw[12..],Some(u64::from_be_bytes(raw[4..12].try_into().unwrap())))
    }else{(false,&[][..],None)};
    if !compressed{return Ok(None);}
    let Some(expected)=expected else{return Err("Compressed .debug_frame has no declared size".into());};
    if expected>max_output as u64{return Err("Compressed .debug_frame exceeds max_file_bytes".into());}
    let output=kernel_config::decompress_zlib_stream(stream,max_output)?;
    if output.len() as u64!=expected{return Err("Compressed .debug_frame size does not match its header".into());}
    Ok(Some(output))
}

#[derive(Clone)]
struct Cie { index:usize, raw:u8, has_z:bool, lsda:Option<u8>, personality:Json, json:Json, address_size:usize }
struct Fde { start:u64,end:u64,size:u64,cie:usize,file_offset:u64,lsda:Json,personality:Json,location:Json,section:Json,symbol:Json,source:&'static str,location_scope:&'static str }

fn parse_cie(bytes:&[u8],record_start:usize,record_end:usize,body:usize,id_width:usize,index:usize,
    elf:&ElfInfo,section:&ElfSection,address_size:usize,datarel:Option<u64>,programs:&[Program],text_base:Option<u64>,location_scope:&'static str)->Result<Cie,String>{
    let body=body.checked_add(id_width).ok_or("A CIE body offset overflows")?;
    let version=*bytes.get(body).filter(|_|body<record_end).ok_or("A CIE record is truncated")?;
    if version!=1&&version!=3&&version!=4{return Err(format!("CIE version {version} is not decoded"));}
    let string_end=bytes.get(body+1..record_end).and_then(|tail|tail.iter().position(|b|*b==0)).map(|n|body+1+n).ok_or("A CIE augmentation string is unterminated")?;
    let aug_bytes=&bytes[body+1..string_end];let augmentation=latin1(aug_bytes);let mut cursor=string_end+1;let mut cie_address_size=address_size;
    if version==4{
        cie_address_size=*bytes.get(cursor).filter(|_|cursor<record_end).ok_or("A version-4 CIE address size is truncated")? as usize;cursor+=1;
        let segment_size=*bytes.get(cursor).filter(|_|cursor<record_end).ok_or("A version-4 CIE segment size is truncated")?;cursor+=1;
        if !matches!(cie_address_size,4|8)||segment_size!=0{return Err("A version-4 CIE address or segment size is unsupported".into());}
    }
    let(code,next)=uleb(bytes,cursor,record_end).ok_or("A CIE code alignment is truncated")?;cursor=next;
    let(data,next)=sleb(bytes,cursor,record_end).ok_or("A CIE data alignment is truncated")?;cursor=next;
    let ra=if version==1{let value=*bytes.get(cursor).filter(|_|cursor<record_end).ok_or("A CIE return-address register is truncated")? as u64;cursor+=1;value}
        else{let(value,next)=uleb(bytes,cursor,record_end).ok_or("A CIE return-address register is truncated")?;cursor=next;value};
    if code>u32::MAX as u64||ra>u32::MAX as u64{return Err("A CIE integer does not fit its result field".into());}
    let has_z=aug_bytes.first()==Some(&b'z');let mut aug_end=record_end;
    if has_z{let(len,next)=uleb(bytes,cursor,record_end).ok_or("A CIE augmentation length is truncated")?;cursor=next;aug_end=cursor.checked_add(usize::try_from(len).map_err(|_|"A CIE augmentation length is too large")?).filter(|v|*v<=record_end).ok_or("A CIE augmentation length is truncated")?;}
    let mut raw=0u8;let mut lsda=None;let mut personality=Null;let letters=if has_z{&aug_bytes[1..]}else{aug_bytes};let mut unknown=false;
    for letter in letters{
        match *letter{
            b'L'=>{lsda=Some(*bytes.get(cursor).filter(|_|cursor<if has_z{aug_end}else{record_end}).ok_or("A CIE LSDA encoding is truncated")?);cursor+=1;}
            b'P'=>{let encoding=*bytes.get(cursor).filter(|_|cursor<if has_z{aug_end}else{record_end}).ok_or("A CIE personality encoding is truncated")?;
                let encoded=decode_encoded(bytes,cursor+1,if has_z{aug_end}else{record_end},encoding,address_size,elf.little,section,elf.kind,datarel,None,text_base,false).ok_or("A CIE personality pointer could not be decoded")?;
                let (address,indirect_location)=if encoded.indirect{let(value,location)=dereference_pointer(bytes,elf,programs,encoded.value,address_size).ok_or("An indirect CIE personality pointer could not be resolved from file-backed PT_LOAD bytes")?;(value,Some(location))}else{(encoded.value,None)};
                personality=jobj(vec![("address",jstr(hex(address))),("encoding",enc_json(encoding)),("indirect",jbool(encoded.indirect)),("indirect_location",indirect_location.map(|v|range(v,address_size as u64)).unwrap_or(Null))]);cursor=encoded.next;}
            b'R'=>{raw=*bytes.get(cursor).filter(|_|cursor<if has_z{aug_end}else{record_end}).ok_or("A CIE pointer encoding is truncated")?;cursor+=1;}
            b'S'|b'B'=>(),
            _=>{unknown=true;break;}
        }
    }
    if unknown{return Err("A CIE augmentation has an unrecognized letter; its FDEs were not decoded".into());}
    let instruction_start=if has_z{aug_end}else{cursor};if instruction_start>record_end{return Err("A CIE augmentation is truncated".into());}
    let mut signal=false;let mut b_key=false;for letter in letters{if *letter==b'S'{signal=true;}if *letter==b'B'{b_key=true;}}
    let json=jobj(vec![("index",jnum(index as u64)),("version",jnum(version as u64)),("augmentation",jobj(vec![("text",jstr(augmentation)),("trust",jstr("untrusted"))])),
        ("code_alignment",jnum(code)),("data_alignment",jint(data)),("return_address_register",jnum(ra)),("pointer_encoding",enc_json(raw)),
        ("lsda_encoding",lsda.map(enc_json).unwrap_or(Null)),("personality",personality.clone()),("signal_frame",jbool(signal)),("b_key",jbool(b_key)),
        ("instruction_bytes",jnum((record_end-instruction_start) as u64)),("location",range(record_start as u64,(record_end-record_start) as u64)),("location_scope",jstr(location_scope))]);
    Ok(Cie{index,raw,has_z,lsda,personality,json,address_size:cie_address_size})
}

fn decode_fde(bytes:&[u8],record_start:usize,record_end:usize,body:usize,id_width:usize,cie:&Cie,elf:&ElfInfo,section:&ElfSection,
    datarel:Option<u64>,symbol_map:&HashMap<u64,String>,source:&'static str,programs:&[Program],text_base:Option<u64>,location_scope:&'static str)->Result<Option<Fde>,String>{
    let body=body.checked_add(id_width).ok_or("An FDE body offset overflows")?;
    let address_size=cie.address_size;
    let start=decode_encoded(bytes,body,record_end,cie.raw,address_size,elf.little,section,elf.kind,datarel,None,text_base,false).ok_or("An FDE initial location could not be decoded")?;
    let start_address=if start.indirect{dereference_pointer(bytes,elf,programs,start.value,address_size).map(|v|v.0).ok_or("An indirect FDE initial location could not be resolved from file-backed PT_LOAD bytes")?}else{start.value};
    let length=decode_encoded(bytes,start.next,record_end,cie.raw&0x0f,address_size,elf.little,section,elf.kind,datarel,None,text_base,true).ok_or("An FDE address range could not be decoded")?;
    if length.value==0{return Ok(None);}
    let mut cursor=length.next;let mut lsda=Null;
    if cie.has_z{let(len,next)=uleb(bytes,cursor,record_end).ok_or("An FDE augmentation length is truncated")?;cursor=next;let aug_end=cursor.checked_add(usize::try_from(len).map_err(|_|"An FDE augmentation length is too large")?).filter(|v|*v<=record_end).ok_or("An FDE augmentation length is truncated")?;
        if let Some(encoding)=cie.lsda.filter(|v|*v!=0xff){let pointer=decode_encoded(bytes,cursor,aug_end,encoding,address_size,elf.little,section,elf.kind,datarel,Some(start_address),text_base,false).ok_or("An FDE LSDA pointer could not be decoded")?;
            if pointer.value!=0{let address=if pointer.indirect{dereference_pointer(bytes,elf,programs,pointer.value,address_size).map(|v|v.0).ok_or("An indirect FDE LSDA pointer could not be resolved from file-backed PT_LOAD bytes")?}else{pointer.value};lsda=jobj(vec![("address",jstr(hex(address))),("indirect",jbool(pointer.indirect))]);}}
        cursor=aug_end;
    }
    if cursor>record_end{return Err("An FDE record is truncated".into());}
    let end=start_address.wrapping_add(length.value)&if address_size==4{0xffff_ffff}else{u64::MAX};
    let section_name=elf.sections.iter().find(|s|s.flags&4!=0&&start_address>=s.address&&start_address<s.address.saturating_add(s.size)).map(|s|jobj(vec![("text",jstr(&s.name)),("trust",jstr("untrusted"))])).unwrap_or(Null);
    let symbol=symbol_map.get(&start_address).map(|name|jobj(vec![("text",jstr(name)),("trust",jstr("untrusted"))])).unwrap_or(Null);
    let personality=if cie.personality==Null{Null}else{jobj(vec![("address",cie.personality.get("address").ok().cloned().unwrap_or(Null)),("indirect",cie.personality.get("indirect").ok().cloned().unwrap_or(Null))])};
    Ok(Some(Fde{start:start_address,end,size:length.value,cie:cie.index,file_offset:record_start as u64,lsda,personality,location:range(record_start as u64,(record_end-record_start) as u64),section:section_name,symbol,source,location_scope}))
}

fn scan_symbols(bytes:&[u8],elf:&ElfInfo,limitations:&mut Vec<String>)->HashMap<u64,String>{
    let mut found=HashMap::new();let mut scanned=0usize;let mut text_bytes=0usize;
    for table in elf.sections.iter().filter(|s|s.kind==2||s.kind==11){
        let Some(raw)=section_data(bytes,table)else{limitations.push("A symbol table is not fully file-backed; symbol coverage is partial.".into());continue;};
        let width=if elf.class==2{24usize}else{16usize};let stride=usize::try_from(table.entry_size).ok().filter(|n|*n>=width).unwrap_or(width);
        let Some(strings_section)=elf.sections.get(table.link as usize)else{limitations.push("A symbol table has no linked string table.".into());continue;};
        let Some(strings)=section_data(bytes,strings_section)else{limitations.push("A symbol string table is not fully file-backed.".into());continue;};
        for(index,row)in raw.chunks_exact(stride).enumerate(){if scanned>=65_536{limitations.push("Symbol scan stopped at 65536 entries; names coverage is partial.".into());return found;}scanned+=1;
            let(name_off,kind,shndx,value)=if elf.class==2{(read_u32(row,0,elf.little).unwrap_or(u32::MAX) as usize,row.get(4).copied().unwrap_or(0)&0x0f,read_u16(row,6,elf.little).unwrap_or(0),read_u64(row,8,elf.little).unwrap_or(0))}
                else{(read_u32(row,0,elf.little).unwrap_or(u32::MAX) as usize,row.get(12).copied().unwrap_or(0)&0x0f,read_u16(row,14,elf.little).unwrap_or(0),read_u32(row,4,elf.little).unwrap_or(0) as u64)};
            if shndx==0||!matches!(kind,2|10)||name_off>=strings.len(){continue;}
            let Some(name)=c_string(strings,name_off)else{limitations.push("A symbol name is unterminated in its string table.".into());continue;};
            text_bytes=text_bytes.saturating_add(name.len());if text_bytes>16*1024*1024{limitations.push("Symbol-name text exceeded the 16 MiB scan budget.".into());return found;}
            if !name.is_empty(){found.entry(value).or_insert(name);}
            let _=index;
        }
        if raw.len()%stride!=0{limitations.push("A symbol table has a truncated final entry.".into());}
    }
    found
}

pub(super) fn inspect(args:&Json)->Result<Json,String>{
    strict_keys(args,&["path","max_file_bytes","max_ranges","offset","limit"])?;
    let path=required_text(args,"path")?;let max_file=optional_u64(args,"max_file_bytes",64*1024*1024,64,512*1024*1024)?;
    let max_ranges=optional_u64(args,"max_ranges",8192,1,65536)? as usize;let page_offset=optional_u64(args,"offset",0,0,u32::MAX as u64)?;let page_limit=optional_u64(args,"limit",256,1,4096)? as usize;
    let bytes=read_bounded(&path,max_file)?;let digest=sha256_hex(&bytes);let elf=elf_info(&bytes).ok_or("Selected input is not a supported ELF image")?;
    let find=|name:&str|elf.sections.iter().find(|s|s.name==name);
    let section_frame=find(".eh_frame");let section_header=find(".eh_frame_hdr");let debug=find(".debug_frame").or_else(||find(".zdebug_frame"));let names_known=elf.sections.iter().any(|s|!s.name.is_empty());
    let programs=elf_programs(&bytes,&elf);let program_rows=programs.as_deref().unwrap_or(&[]);let text_base=executable_base(&elf,program_rows);let mut header_program=None;
    if let Some(rows)=programs.as_ref(){if let Some(program)=rows.iter().find(|p|p.kind==0x6474_e550){header_program=Some(ElfSection{name:".eh_frame_hdr".into(),name_known:true,kind:1,flags:0,address:program.vaddr,offset:program.offset,size:program.file_size,link:0,info:0,align:1,entry_size:0,header_offset:program.offset});}}
    let header=section_header.or(header_program.as_ref());
    let (header_json,header_entries,header_pointer,header_count)=decode_header(&bytes,&elf,header,program_rows,text_base);
    let mut fallback_frame=None;
    if section_frame.is_none(){
        if let (Some(pointer),Some(rows))=(header_pointer,programs.as_ref()){
            if let Some(program)=rows.iter().find(|p|p.kind==1&&pointer>=p.vaddr&&pointer<p.vaddr.saturating_add(p.file_size)){
                let displacement=pointer-program.vaddr;
                if let Some(offset)=program.offset.checked_add(displacement).and_then(|v|usize::try_from(v).ok()){
                    let available=usize::try_from(program.file_size.saturating_sub(displacement)).unwrap_or(0);
                    let size=eh_frame_extent(&bytes,offset,available,elf.little).unwrap_or(available);
                    fallback_frame=Some(ElfSection{name:".eh_frame".into(),name_known:true,kind:1,flags:0,address:pointer,offset:offset as u64,size:size as u64,link:0,info:0,align:1,entry_size:0,header_offset:offset as u64});
                }
            }
        }
    }
    let frame=section_frame.or(fallback_frame.as_ref());let names_known=names_known||section_frame.is_some();
    let frame_status=match frame{Some(s)if section_data(&bytes,s).is_some()=>"present",Some(_)=>"incomplete",None=>if header_pointer.is_some(){"incomplete"}else if names_known{"absent"}else{"unknown"}};
    let eh_frame=jobj(vec![("status",jstr(frame_status)),("source",if section_frame.is_some(){jstr("section")}else if fallback_frame.is_some(){jstr("PT_GNU_EH_FRAME-to-PT_LOAD")}else{Null}),
        ("location",frame.map(|s|range_at(s.offset,s.size)).unwrap_or(Null))]);
    let header_status=match header{Some(s)if section_data(&bytes,s).is_some()=>"present",Some(_)=>"incomplete",None=>if names_known{"absent"}else{"unknown"}};
    let debug_status=match debug{Some(s)if section_data(&bytes,s).is_some()=>"present",Some(_)=>"incomplete",None=>if names_known{"absent"}else{"unknown"}};
    let mut debug_frame=jobj(vec![("status",jstr(debug_status)),("location",debug.map(|s|range_at(s.offset,s.size)).unwrap_or(Null)),("compression",Null)]);
    let mut limitations=vec!["CFA instructions are counted but not evaluated.".to_string(),"Symbol names, section names, and augmentation strings are target-derived and untrusted.".into()];
    let mut partial=false;let mut examined=0usize;let mut cies=Vec::<Cie>::new();let mut cie_at=HashMap::<usize,Cie>::new();let mut rejected=HashSet::<usize>::new();let mut ranges=Vec::<Fde>::new();
    let mut debug_decoded=None;let mut debug_decode_failed=false;let mut debug_compression=Null;
    if let Some(debug_sec)=debug.filter(|section|section.flags&0x800!=0||section.name==".zdebug_frame"){
        match decompress_debug_frame(&bytes,debug_sec,&elf,max_file.min(FILE_MAX_BYTES) as usize){
            Ok(Some(decoded))=>{debug_compression=jobj(vec![("codec",jstr(if debug_sec.flags&0x800!=0{"elf-zlib"}else{"gnu-zdebug-zlib"})),("status",jstr("decompressed")),("decoded_bytes",jnum(decoded.len() as u64))]);debug_decoded=Some(decoded);},
            Ok(None)=>(),
            Err(error)=>{debug_decode_failed=true;partial=true;debug_compression=jobj(vec![("codec",jstr(if debug_sec.flags&0x800!=0{"elf-compressed"}else{"gnu-zdebug"})),("status",jstr(if error.contains("not supported")||error.contains("unsupported"){"unsupported"}else{"malformed"})),("reason",jstr(error.clone()))]);limitations.push(format!("Compressed .debug_frame could not be decoded: {error}"));}
        }
    }
    let debug_input=debug_decoded.as_deref().unwrap_or(&bytes);let debug_key_base=bytes.len().checked_add(1).ok_or("Debug frame index base overflows")?;let mut debug_section_storage=None;
    if let (Some(section),Some(decoded))=(debug,debug_decoded.as_ref()){
        debug_section_storage=Some(ElfSection{name:section.name.clone(),name_known:section.name_known,kind:section.kind,flags:section.flags&!0x800,address:section.address,offset:0,size:decoded.len() as u64,link:section.link,info:section.info,align:section.align,entry_size:section.entry_size,header_offset:section.header_offset});
    }
    let debug_parse_section=debug_section_storage.as_ref().or(debug);let debug_location_scope=if debug_decoded.is_some(){"decompressed-section"}else{"artifact-file"};
    if debug.is_some(){debug_frame=jobj(vec![("status",jstr(if debug_decode_failed{"incomplete"}else{debug_status})),("location",debug.map(|s|range_at(s.offset,s.size)).unwrap_or(Null)),("compression",debug_compression.clone())]);}
    let symbol_map=scan_symbols(&bytes,&elf,&mut limitations);
    if let Some(frame_sec)=frame{
      if frame_sec.flags&0x800!=0{partial=true;limitations.push("A compressed .eh_frame section was not decompressed.".into());}
      else if let Some(data)=section_data(&bytes,frame_sec){
        let frame_start=frame_sec.offset as usize;let frame_end=frame_start.checked_add(data.len()).ok_or(".eh_frame extent overflows")?;let address_size=if elf.class==2{8}else{4};let mut cursor=frame_start;
        let mut cie_count=0usize;let mut fde_count=0usize;let mut terminated=false;
        while cursor<frame_end{
            let record_start=cursor;
            let Some(initial)=read_u32(&bytes,cursor,elf.little)else{partial=true;limitations.push(".eh_frame ended inside a length field; later records are unknown.".into());break;};cursor+=4;
            if initial==0{examined+=1;terminated=true;if bytes[cursor..frame_end].iter().any(|b|*b!=0){partial=true;limitations.push("Nonzero bytes follow the .eh_frame terminator; trailing records are unknown.".into());}break;}
            let (body,length,id_width)=if initial==u32::MAX{
                let Some(ext)=read_u64(&bytes,cursor,elf.little)else{partial=true;limitations.push(".eh_frame ended inside an extended length; later records are unknown.".into());break;};
                cursor+=8;let Ok(length)=usize::try_from(ext)else{partial=true;limitations.push("An .eh_frame record length exceeds the address space.".into());break;};(cursor,length,4usize)
            }else{(cursor,initial as usize,4usize)};
            let Some(record_end)=body.checked_add(length).filter(|x|*x<=frame_end)else{partial=true;limitations.push(".eh_frame ended inside a record; later records are unknown.".into());break;};
            if length<id_width{partial=true;limitations.push("An .eh_frame record is shorter than its CIE pointer field.".into());cursor=record_end;continue;}
            let id=if id_width==8{read_u64(&bytes,body,elf.little)}else{read_u32(&bytes,body,elf.little).map(u64::from)};
            let Some(id)=id else{partial=true;limitations.push("An .eh_frame record identifier is truncated.".into());cursor=record_end;continue;};
            let id_at=body;let is_cie=id==0;examined+=1;
            if is_cie{
                cie_count+=1;if cie_count>max_ranges{partial=true;limitations.push(format!("CIE scan stopped at max_ranges {max_ranges}; later records are unknown."));break;}
                let index=cies.len();match parse_cie(&bytes,record_start,record_end,body,id_width,index,&elf,frame_sec,address_size,None,program_rows,text_base,"artifact-file"){
                    Ok(cie)=>{cie_at.insert(record_start,cie.clone());cies.push(cie);},
                    Err(error)=>{partial=true;limitations.push(error);rejected.insert(record_start);}
                }
            }else{
                fde_count+=1;if fde_count>max_ranges{partial=true;limitations.push(format!("FDE scan stopped at max_ranges {max_ranges}; later records are unknown."));break;}
                let cie_offset=usize::try_from(id).ok().and_then(|back|id_at.checked_sub(back));
                if let Some(cie_offset)=cie_offset{
                    if let Some(cie)=cie_at.get(&cie_offset){
                        match decode_fde(&bytes,record_start,record_end,body,id_width,cie,&elf,frame_sec,None,&symbol_map,"eh_frame",program_rows,text_base,"artifact-file"){
                            Ok(Some(fde))=>ranges.push(fde),
                            Ok(None)=>(),
                            Err(error)=>{partial=true;limitations.push(error);}
                        }
                    }else{
                        partial=true;
                        if rejected.contains(&cie_offset){limitations.push("An FDE uses a CIE whose augmentation could not be decoded.".into());}
                        else{limitations.push("An FDE referenced a CIE that was not decoded.".into());}
                    }
                }else{partial=true;limitations.push("An FDE CIE pointer precedes the start of the image.".into());}
            }
            cursor=record_end;
        }
        if !terminated&&cursor>=frame_end{partial=true;limitations.push(".eh_frame ended without a zero terminator; trailing record coverage is unknown.".into());}
      }else{partial=true;limitations.push(".eh_frame is declared but its bytes are not in the file; it was not decoded.".into());}
    }else if frame_status=="unknown"{partial=true;limitations.push("Section names are unknown; .eh_frame presence could not be established.".into());}
    let eh_range_count=ranges.len();
    if debug.is_some()&&!debug_decode_failed{
      if let Some(debug_sec)=debug_parse_section{
        if let Some(data)=section_data(debug_input,debug_sec){
            let debug_start=debug_sec.offset as usize;let debug_end=debug_start.checked_add(data.len()).ok_or(".debug_frame extent overflows")?;let mut cursor=debug_start;
            while cursor<debug_end{
                let record_start=cursor;let Some(initial)=read_u32(debug_input,cursor,elf.little)else{partial=true;limitations.push(".debug_frame ended inside a length field; later records are unknown.".into());break;};cursor+=4;
                if initial==0{examined+=1;if debug_input[cursor..debug_end].iter().any(|b|*b!=0){partial=true;limitations.push("Nonzero bytes follow the .debug_frame terminator; trailing records are unknown.".into());}break;}
                let (body,length,id_width)=if initial==u32::MAX{
                    let Some(ext)=read_u64(debug_input,cursor,elf.little)else{partial=true;limitations.push(".debug_frame ended inside an extended length.".into());break;};cursor+=8;
                    let Ok(length)=usize::try_from(ext)else{partial=true;limitations.push("A .debug_frame record length exceeds the address space.".into());break;};(cursor,length,8usize)
                }else{(cursor,initial as usize,4usize)};
                let Some(record_end)=body.checked_add(length).filter(|end|*end<=debug_end)else{partial=true;limitations.push(".debug_frame ended inside a record; later records are unknown.".into());break;};
                if length<id_width{partial=true;limitations.push("A .debug_frame record is shorter than its CIE pointer field.".into());cursor=record_end;continue;}
                let id=if id_width==8{read_u64(debug_input,body,elf.little)}else{read_u32(debug_input,body,elf.little).map(u64::from)};
                let Some(id)=id else{partial=true;limitations.push("A .debug_frame record identifier is truncated.".into());cursor=record_end;continue;};
                examined+=1;let cie_marker=if id_width==8{u64::MAX}else{u32::MAX as u64};
                if id==cie_marker{
                    if cies.len()>=max_ranges{partial=true;limitations.push(format!("CIE scan stopped at max_ranges {max_ranges}; later .debug_frame records are unknown."));break;}
                    let index=cies.len();let cie_key=debug_key_base.checked_add(record_start).ok_or("Debug CIE index overflows")?;match parse_cie(debug_input,record_start,record_end,body,id_width,index,&elf,debug_sec,if elf.class==2{8}else{4},None,program_rows,text_base,debug_location_scope){
                        Ok(cie)=>{cie_at.insert(cie_key,cie.clone());cies.push(cie);},
                        Err(error)=>{partial=true;limitations.push(error);rejected.insert(cie_key);}
                    }
                }else{
                    if ranges.len()>=max_ranges{partial=true;limitations.push(format!("FDE scan stopped at max_ranges {max_ranges}; later .debug_frame records are unknown."));break;}
                    let cie_offset=usize::try_from(id).ok().and_then(|relative|debug_start.checked_add(relative)).and_then(|relative|debug_key_base.checked_add(relative));
                    if let Some(cie_offset)=cie_offset{
                        if let Some(cie)=cie_at.get(&cie_offset){
                            match decode_fde(debug_input,record_start,record_end,body,id_width,cie,&elf,debug_sec,None,&symbol_map,"debug_frame",program_rows,text_base,debug_location_scope){
                                Ok(Some(fde))=>ranges.push(fde),Ok(None)=>(),Err(error)=>{partial=true;limitations.push(error);}
                            }
                        }else{partial=true;if rejected.contains(&cie_offset){limitations.push("A .debug_frame FDE uses a CIE whose augmentation could not be decoded.".into());}else{limitations.push("A .debug_frame FDE references a CIE that was not decoded.".into());}}
                    }else{partial=true;limitations.push("A .debug_frame CIE reference overflows the section address.".into());}
                }
                cursor=record_end;
            }
        }else{partial=true;limitations.push(".debug_frame is declared but its bytes are not in the file; it was not decoded.".into());}
      }
    }
    if debug_status=="absent"{limitations.push(".debug_frame is absent; only .eh_frame was examined.".into());}
    if debug_status=="unknown"{limitations.push(".debug_frame presence is unknown.".into());}
    if header_status=="absent"{limitations.push("No .eh_frame_hdr section or PT_GNU_EH_FRAME segment was declared.".into());}
    if frame_status=="absent"{limitations.push(if debug_status=="present"{"No .eh_frame section or PT_GNU_EH_FRAME segment was declared; .debug_frame supplied the decoded ranges.".into()}else{"No .eh_frame section or PT_GNU_EH_FRAME segment was declared.".into()});}
    if header_status=="incomplete"{partial=true;limitations.push(".eh_frame_hdr is declared but its bytes are not in the file; it was not decoded.".into());}
    let agreement=if header_json.get("status").ok().and_then(|v|v.text().ok())!=Some("present"){"unavailable"}else if let (Some(ptr),Some(frame_sec))=(header_pointer,frame){if ptr!=frame_sec.address{"disagree"}else if let Some(rows)=header_entries.as_ref(){
        let matches=rows.len()==header_count.unwrap_or(0) as usize&&rows.iter().all(|(start,fde_va)|ranges.iter().take(eh_range_count).any(|r|r.start==*start&&frame_sec.address.saturating_add(r.file_offset.saturating_sub(frame_sec.offset))==*fde_va));
        if matches{"agree"}else{"disagree"}
    }else{"unavailable"}}else{"unavailable"};
    if agreement=="disagree"{partial=true;limitations.push("The .eh_frame_hdr binary search table does not match the decoded FDEs.".into());}
    if header_status=="present"&&header_count.is_none(){partial=true;}
    if header_status=="present"&&frame.is_none(){partial=true;limitations.push("The .eh_frame_hdr references unwind data without a decodable .eh_frame section.".into());}
    let total=ranges.len();let from=(page_offset as usize).min(total);let to=from.saturating_add(page_limit).min(total);let page_ranges=&ranges[from..to];
    let with_symbols=ranges.iter().filter(|r|r.symbol!=Null).count();let without_symbols=total-with_symbols;
    let needed=page_ranges.iter().map(|r|r.cie).collect::<HashSet<_>>();let page_cies=cies.iter().filter(|c|needed.contains(&c.index)).map(|c|c.json.clone()).collect::<Vec<_>>();
    let range_rows=page_ranges.iter().enumerate().map(|(page_index,r)|jobj(vec![("index",jnum((from+page_index) as u64)),("start",jstr(hex(r.start))),("end",jstr(hex(r.end))),
        ("size",jstr(r.size.to_string())),("source",jstr(r.source)),("section",r.section.clone()),("symbol",r.symbol.clone()),("cie_index",jnum(r.cie as u64)),("lsda",r.lsda.clone()),
        ("personality",r.personality.clone()),("location",r.location.clone())])).collect::<Vec<_>>();
    let page=jobj(vec![("offset",jnum(page_offset)),("limit",jnum(page_limit as u64)),("returned",jnum(page_ranges.len() as u64)),("total",jnum(total as u64)),
        ("next_offset",if to<total{jnum(to as u64)}else{Null})]);
    let status=if frame_status=="unknown"&&ranges.is_empty(){"unknown"}else if partial{"partial"}else{"complete"};
    let coverage=jobj(vec![("status",jstr(status)),("total_ranges",jnum(total as u64)),("total_cies",jnum(cies.len() as u64)),("ranges_with_symbols",jnum(with_symbols as u64)),
        ("ranges_without_symbols",jnum(without_symbols as u64)),("eh_frame_hdr_agreement",jstr(agreement)),("examined_records",jnum(examined as u64))]);
    let result=jobj(vec![("artifact",artifact(&path,&bytes)),("format",jstr(if elf.class==2{"elf64"}else{"elf32"})),("byte_order",jstr(if elf.little{"little"}else{"big"})),
        ("machine",jnum(elf.machine as u64)),("type",jnum(elf.kind as u64)),("type_name",jstr(elf_type_name(elf.kind))),("eh_frame",eh_frame),("eh_frame_hdr",header_json),
        ("debug_frame",debug_frame),("cies",Arr(page_cies)),("ranges",Arr(range_rows)),("page",page),("coverage",coverage),("limitations",Arr(limitations.iter().cloned().map(Str).collect()))]);
    let _=max_ranges;
    Ok(evidence("inspect_elf_unwind_ranges",&path,&digest,if elf.class==2{"elf64"}else{"elf32"},result,args.clone(),limitations,
        vec![jobj(vec![("kind",jstr("artifact-path")),("path",jstr(&path))])]))
}

fn decode_header(bytes:&[u8],elf:&ElfInfo,section:Option<&ElfSection>,programs:&[Program],text_base:Option<u64>)->(Json,Option<Vec<(u64,u64)>>,Option<u64>,Option<u64>){
    let Some(section)=section else{return(jobj(vec![("status",jstr(if elf.sections.iter().any(|s|s.name.is_empty()){"unknown"}else{"absent"})),("location",Null),("version",Null),
        ("eh_frame_pointer_encoding",Null),("fde_count_encoding",Null),("table_encoding",Null),("eh_frame_pointer",Null),("fde_count",Null),("table_entries",jnum(0))]),None,None,None);};
    let Some(bytes_hdr)=section_data(bytes,section)else{return(jobj(vec![("status",jstr("incomplete")),("location",Null),("version",Null),("eh_frame_pointer_encoding",Null),
        ("fde_count_encoding",Null),("table_encoding",Null),("eh_frame_pointer",Null),("fde_count",Null),("table_entries",jnum(0))]),None,None,None);};
    let location=range_at(section.offset,section.size);let version=bytes_hdr.first().copied();let ptr_enc=bytes_hdr.get(1).copied();let count_enc=bytes_hdr.get(2).copied();let table_enc=bytes_hdr.get(3).copied();
    let mut status="present";let mut pointer=None;let mut pointer_indirect_location=None;let mut count=None;let mut rows=None;let mut table_entries=0usize;
    if version!=Some(1)||ptr_enc.is_none()||count_enc.is_none()||table_enc.is_none(){status="incomplete";}else{
        let datarel=Some(section.address);let end=section.offset as usize+bytes_hdr.len();let cursor=section.offset as usize+4;let addr=if elf.class==2{8}else{4};
        if let Some(decoded)=decode_encoded(bytes,cursor,end,ptr_enc.unwrap(),addr,elf.little,section,elf.kind,datarel,None,text_base,false){
            let decoded_pointer=if decoded.indirect{dereference_pointer(bytes,elf,programs,decoded.value,addr).map(|(value,location)|{pointer_indirect_location=Some(location);value})}else{Some(decoded.value)};
            if let Some(decoded_pointer)=decoded_pointer{
                pointer=Some(decoded_pointer);
                let ce=count_enc.unwrap();
                if ce==0xff{count=None;}else if ce&0xf0!=0{status="incomplete";}else if let Some(cv)=decode_encoded(bytes,decoded.next,end,ce,addr,elf.little,section,elf.kind,None,None,text_base,true){
                    if cv.value>u32::MAX as u64{status="incomplete";}else{count=Some(cv.value);
                        let te=table_enc.unwrap();if te!=0xff{
                            let mut at=cv.next;let mut values=Vec::new();let wanted=(cv.value as usize).min(65536);
                            for _ in 0..wanted{
                                let Some(start)=decode_encoded(bytes,at,end,te,addr,elf.little,section,elf.kind,datarel,None,text_base,false)else{status="incomplete";break;};
                                let Some(fde)=decode_encoded(bytes,start.next,end,te,addr,elf.little,section,elf.kind,datarel,None,text_base,false)else{status="incomplete";break;};
                                let start_value=if start.indirect{dereference_pointer(bytes,elf,programs,start.value,addr).map(|v|v.0)}else{Some(start.value)};
                                let fde_value=if fde.indirect{dereference_pointer(bytes,elf,programs,fde.value,addr).map(|v|v.0)}else{Some(fde.value)};
                                if let (Some(start_value),Some(fde_value))=(start_value,fde_value){values.push((start_value,fde_value));}else{status="incomplete";break;}
                                at=fde.next;table_entries+=1;
                            }
                            if wanted<cv.value as usize{status="incomplete";}
                            rows=Some(values);
                        }
                    }
                }else{status="incomplete";}
            }else{status="incomplete";}
        }else{status="incomplete";}
    }
    let enc=|raw:Option<u8>|raw.map(enc_json).unwrap_or(Null);
    let json=jobj(vec![("status",jstr(status)),("location",location),("version",version.map(|v|jnum(v as u64)).unwrap_or(Null)),
        ("eh_frame_pointer_encoding",enc(ptr_enc)),("eh_frame_pointer_indirect_location",pointer_indirect_location.map(|v|range(v,if elf.class==2{8}else{4})).unwrap_or(Null)),("fde_count_encoding",enc(count_enc)),("table_encoding",enc(table_enc)),
        ("eh_frame_pointer",pointer.map(|v|jstr(hex(v))).unwrap_or(Null)),("fde_count",count.map(jnum).unwrap_or(Null)),("table_entries",jnum(table_entries as u64))]);
    (json,rows,pointer,count)
}

