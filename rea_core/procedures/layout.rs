use crate::application::incremental_digest::Digest;
use crate::Json;
use crate::Json::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const DEFAULT_INPUT: u64 = 33_554_432;

#[derive(Clone)]
struct Section {
    name: String,
    kind: u32,
    flags: u64,
    address: u64,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
    alignment: u64,
    entry_size: u64,
}

#[derive(Clone)]
struct Segment {
    kind: u32,
    flags: u32,
    offset: u64,
    address: u64,
    file_size: u64,
    memory_size: u64,
    alignment: u64,
}

#[derive(Clone)]
struct Symbol {
    name: String,
    value: u64,
    size: u64,
    binding: u8,
    kind: u8,
    section: u16,
    table: usize,
}

#[derive(Clone)]
struct Relocation {
    offset: u64,
    kind: u32,
    symbol: Option<String>,
    addend: Option<i64>,
    section: String,
}

struct OtherImage {
    format: &'static str,
    architecture: String,
    class: u64,
    endianness: &'static str,
    entry: u64,
    sections: Vec<Section>,
    segments: Vec<Segment>,
    symbols: Vec<Symbol>,
    relocations: Vec<Relocation>,
    imports: Vec<String>,
    exports: Vec<String>,
    linkage_complete: bool,
    mitigations: Json,
    limitations: Vec<String>,
}

pub fn inspect(args: &Json) -> Result<Json, String> {
    let fields = as_object(args)?;
    reject_unknown(fields, &["path", "pwntools_timeout_ms", "producer_limits", "detail"])?;
    let path = fields.get("path").ok_or("Missing path")?.text()?;
    if path.is_empty() || path.contains('\0') { return Err("path must be at least 1 character and contain no null byte".into()); }
    let detail = match fields.get("detail") { None => "complete", Some(value) => value.text()? };
    if !matches!(detail,"complete"|"summary") { return Err("detail must be complete or summary".into()); }
    let timeout_ms=optional_u64(fields.get("pwntools_timeout_ms"),"pwntools_timeout_ms")?;
    let producer=match fields.get("producer_limits"){Some(value)=>as_object(value)?,None=>{static EMPTY: std::sync::OnceLock<BTreeMap<String,Json>>=std::sync::OnceLock::new();EMPTY.get_or_init(BTreeMap::new)}};
    reject_unknown(producer,&["input_bytes","output_bytes","diagnostic_bytes","address_space_bytes","file_bytes","cpu_seconds"])?;
    let setting_cap=super::settings::current_value("pwntools.max_input_bytes").unwrap_or(DEFAULT_INPUT);
    let input_cap=setting_cap.min(optional_u64(producer.get("input_bytes"),"producer_limits.input_bytes")?.unwrap_or(setting_cap)).min(optional_u64(producer.get("file_bytes"),"producer_limits.file_bytes")?.unwrap_or(setting_cap));
    let mut deadline=timeout_ms.map(|ms|Instant::now()+Duration::from_millis(ms));
    if let Some(seconds)=optional_u64(producer.get("cpu_seconds"),"producer_limits.cpu_seconds")?{deadline=Some(deadline.map_or_else(||Instant::now()+Duration::from_secs(seconds),|current|current.min(Instant::now()+Duration::from_secs(seconds))))}
    let file_path=PathBuf::from(path);
    let meta=fs::metadata(&file_path).map_err(|error|format!("{path}: {error}"))?;
    if !meta.is_file(){return Err(format!("{path} is not a regular file"))}
    if meta.len()>input_cap{return Err(format!("{path} exceeds the requested {input_cap}-byte producer input limit"))}
    let bytes=fs::read(&file_path).map_err(|error|format!("{path}: {error}"))?;
    if bytes.len() as u64>input_cap{return Err(format!("{path} exceeds the requested {input_cap}-byte producer input limit"))}
    let mut digest=Digest::new();digest.update(&bytes)?;let digest=digest.finish();
    let output_limit=optional_u64(producer.get("output_bytes"),"producer_limits.output_bytes")?;
    let output=if bytes.starts_with(b"\x7fELF"){
        let elf=parse_elf(&bytes,deadline)?;
        render(&elf,&digest,path,detail=="summary",output_limit)
    }else if bytes.starts_with(b"MZ"){
        let image=parse_pe(&bytes,deadline)?;
        render_other(&image,&digest,path,detail=="summary",output_limit)
    }else if is_macho(&bytes){
        let image=parse_macho(&bytes,deadline)?;
        render_other(&image,&digest,path,detail=="summary",output_limit)
    }else{return Err("The input is not a supported executable image".into())};
    Ok(output)
}

struct ElfImage {
    wide: bool,
    little: bool,
    elf_type: u16,
    machine: u16,
    entry: u64,
    sections: Vec<Section>,
    segments: Vec<Segment>,
    symbols: Vec<Symbol>,
    relocations: Vec<Relocation>,
    limitations: Vec<String>,
}

#[derive(Clone)]
struct PeSectionRaw { name:String, rva:u32, virtual_size:u32, raw_offset:u32, raw_size:u32, characteristics:u32 }

fn parse_pe(bytes:&[u8],deadline:Option<Instant>)->Result<OtherImage,String>{
    if bytes.len()<64||!bytes.starts_with(b"MZ"){return Err("The input is not a supported PE image".into())}
    let pe_offset=r32(bytes,0x3c,true)? as u64;
    if file_bytes(bytes,pe_offset,24).is_none()||file_bytes(bytes,pe_offset,4)!=Some(b"PE\0\0".as_slice()){return Err("PE signature is missing or truncated".into())}
    let coff=usize_of(pe_offset.checked_add(4).ok_or("PE header offset overflow")?)?;
    let machine=r16(bytes,coff,true)?;let section_count=u64::from(r16(bytes,coff+2,true)?);
    let symbol_offset=u64::from(r32(bytes,coff+8,true)?);let symbol_count=u64::from(r32(bytes,coff+12,true)?);
    let optional_size=u64::from(r16(bytes,coff+16,true)?);let optional=pe_offset+24;
    let optional_bytes=file_bytes(bytes,optional,optional_size).ok_or("PE optional header is truncated")?;
    let magic=r16(optional_bytes,0,true)?;let wide=match magic{0x10b=>false,0x20b=>true,_=>return Err("PE optional-header kind is unsupported".into())};
    let class=if wide{64}else{32};let entry_rva=u64::from(r32(optional_bytes,16,true)?);
    let image_base=if wide{r64(optional_bytes,24,true)?}else{u64::from(r32(optional_bytes,28,true)?)};
    let section_alignment=u64::from(r32(optional_bytes,32,true)?);let file_alignment=u64::from(r32(optional_bytes,36,true)?);
    let size_headers=u64::from(r32(optional_bytes,60,true)?);let dll_characteristics=r16(optional_bytes,70,true)?;
    let directory_count_offset:usize=if wide{108}else{92};let directory_offset:usize=if wide{112}else{96};
    let directory_count=if optional_bytes.len()>=directory_count_offset+4{r32(optional_bytes,directory_count_offset,true)? as usize}else{0};
    let directory=|index:usize|->Option<(u32,u32)>{if index>=directory_count{return None}let at=directory_offset.checked_add(index.checked_mul(8)?)?;if at+8>optional_bytes.len(){return None}Some((r32(optional_bytes,at,true).ok()?,r32(optional_bytes,at+4,true).ok()?))};
    let section_table=optional+optional_size;let mut raw_sections=Vec::new();let mut sections=Vec::new();let mut segments=Vec::new();
    for index in 0..section_count{
        if deadline.is_some_and(|end|Instant::now()>=end){return Err("The PE layout operation reached its requested CPU deadline".into())}
        let at=usize_of(table_at(section_table,index,40)?)?;let header=bytes.get(at..at+40).ok_or("PE section table is truncated")?;
        let name=fixed_name(&header[..8]);let virtual_size=r32(header,8,true)?;let rva=r32(header,12,true)?;let raw_size=r32(header,16,true)?;let raw_offset=r32(header,20,true)?;let characteristics=r32(header,36,true)?;
        if raw_size>0&&u64::from(raw_offset).saturating_add(u64::from(raw_size))>bytes.len() as u64{return Err(format!("PE section {name} exceeds the file"))}
        let mut flags=0u64;if characteristics&0x2000_0000!=0{flags|=1}if characteristics&0x8000_0000!=0{flags|=2}if characteristics&0x4000_0000!=0{flags|=4}
        let address=u64::from(rva);let memory_size=u64::from(virtual_size.max(raw_size));let file_size=u64::from(raw_size);let alignment=if section_alignment==0{0}else{section_alignment};
        sections.push(Section{name:name.clone(),kind:0,flags:u64::from(characteristics),address:image_base.saturating_add(address),offset:u64::from(raw_offset),size:memory_size,link:0,info:0,alignment,entry_size:0});
        segments.push(Segment{kind:index as u32+1,flags:flags as u32,offset:u64::from(raw_offset),address:image_base.saturating_add(address),file_size,memory_size,alignment});
        raw_sections.push(PeSectionRaw{name,rva,virtual_size,raw_offset,raw_size,characteristics});
    }
    let mut limitations=Vec::new();let mut symbols=Vec::new();let mut import_names=BTreeSet::new();let mut export_names=BTreeSet::new();
    let mut imports=Vec::new();let mut exports=Vec::new();
    if let Some((export_rva,export_size))=directory(0).filter(|(rva,size)|*rva!=0&&*size>=40){
        if let Some(row)=pe_rva_slice(bytes,&raw_sections,size_headers,export_rva,40){
            let ordinal_base=r32(row,16,true)?;let function_count=r32(row,20,true)? as u64;let name_count=r32(row,24,true)? as u64;
            let functions=r32(row,28,true)?;let names=r32(row,32,true)?;let ordinals=r32(row,36,true)?;
            for index in 0..name_count{
                if deadline.is_some_and(|end|Instant::now()>=end){return Err("The PE layout operation reached its requested CPU deadline".into())}
                let Some(name_raw)=pe_rva_slice(bytes,&raw_sections,size_headers,names.saturating_add(index as u32*4),4)else{limitations.push("The PE export-name table is truncated.".into());break};
                let name_rva=r32(name_raw,0,true)?;let Some(name)=pe_rva_string(bytes,&raw_sections,size_headers,name_rva)else{continue};
                let Some(ord_raw)=pe_rva_slice(bytes,&raw_sections,size_headers,ordinals.saturating_add(index as u32*2),2)else{limitations.push("The PE export-ordinal table is truncated.".into());break};
                let function_index=u64::from(r16(ord_raw,0,true)?);if function_index>=function_count{limitations.push("A PE export ordinal exceeds the function table.".into());continue}
                let Some(function_raw)=pe_rva_slice(bytes,&raw_sections,size_headers,functions.saturating_add(function_index as u32*4),4)else{limitations.push("The PE export-function table is truncated.".into());break};
                let target_rva=r32(function_raw,0,true)?;let target=image_base.saturating_add(u64::from(target_rva));let section=raw_sections.iter().position(|section|target_rva>=section.rva&&u64::from(target_rva-section.rva)<u64::from(section.virtual_size.max(section.raw_size))).map(|index|index as u16+1).unwrap_or(0);
                exports.push(name.clone());export_names.insert(name.clone());symbols.push(Symbol{name,value:target,size:0,binding:1,kind:2,section,table:usize::MAX});
                let _=ordinal_base;
            }
            if name_count>function_count{limitations.push("The PE export-name table contains more rows than the function table.".into())}
        }else{limitations.push("The PE export directory points outside file-backed image data.".into())}
        let _=export_size;
    }
    if let Some((import_rva,import_size))=directory(1).filter(|(rva,size)|*rva!=0&&*size>=20){
        let mut descriptor=0u64;let descriptor_limit=u64::from(import_size)/20;
        while descriptor<descriptor_limit{
            if deadline.is_some_and(|end|Instant::now()>=end){return Err("The PE layout operation reached its requested CPU deadline".into())}
            let address=u64::from(import_rva).saturating_add(descriptor*20);let Some(row)=pe_rva_slice(bytes,&raw_sections,size_headers,address as u32,20)else{limitations.push("The PE import-descriptor table is truncated.".into());break};
            let original=r32(row,0,true)?;let name_rva=r32(row,12,true)?;let first_thunk=r32(row,16,true)?;
            if original==0&&name_rva==0&&first_thunk==0{break}
            let dll=pe_rva_string(bytes,&raw_sections,size_headers,name_rva).unwrap_or_else(||format!("module_{descriptor}"));
            let table_rva=if original==0{first_thunk}else{original};let width=if wide{8u64}else{4u64};let ordinal_mask=if wide{1u64<<63}else{1u64<<31};let mut index=0u64;
            loop{
                let thunk_rva=u64::from(table_rva).saturating_add(index.saturating_mul(width));let Some(thunk)=pe_rva_slice(bytes,&raw_sections,size_headers,thunk_rva as u32,width as u32)else{break};
                let value=if wide{r64(thunk,0,true)?}else{u64::from(r32(thunk,0,true)?)};if value==0{break}
                let symbol_name=if value&ordinal_mask!=0{format!("{}!#{}",dll,value&0xffff)}else{let name_rva=value as u32;let name=pe_rva_slice(bytes,&raw_sections,size_headers,name_rva,2).and_then(|_|name_rva.checked_add(2)).and_then(|rva|pe_rva_string(bytes,&raw_sections,size_headers,rva));name.map(|name|format!("{dll}!{name}")).unwrap_or_else(||format!("{dll}!import_{index}"))};
                import_names.insert(symbol_name.clone());imports.push(symbol_name.clone());symbols.push(Symbol{name:symbol_name,value:image_base.saturating_add(u64::from(first_thunk)).saturating_add(index*width),size:0,binding:1,kind:0,section:0,table:usize::MAX});index+=1;
                if index>1_000_000{limitations.push("The PE import thunk scan reached its safety bound.".into());break}
            }
            descriptor+=1;
        }
    }
    if symbol_offset>0&&symbol_count>0{
        let stride=18u64;let table_size=symbol_count.checked_mul(stride).ok_or("PE COFF symbol table size overflow")?;
        let string_table_offset=symbol_offset.saturating_add(table_size);let strings=if let Some(length)=file_bytes(bytes,string_table_offset,4){let size=u64::from(r32(length,0,true)?);file_bytes(bytes,string_table_offset,size).unwrap_or(&[])}else{&[]};
        let mut index=0u64;while index<symbol_count{
            if deadline.is_some_and(|end|Instant::now()>=end){return Err("The PE layout operation reached its requested CPU deadline".into())}
            let at=usize_of(symbol_offset+index*stride)?;let row=bytes.get(at..at+18).ok_or("PE COFF symbol table is truncated")?;
            let name=if row[..4]==[0,0,0,0]{let offset=r32(row,4,true)? as usize;cstr(strings,offset).unwrap_or_default()}else{fixed_name(&row[..8])};
            let value=u64::from(r32(row,8,true)?);let section_number=r16(row,12,true)? as i16;let type_value=r16(row,14,true)?;let storage=row[16];let aux=row[17];
            if !name.is_empty(){let section=if section_number>0{raw_sections.get(section_number as usize-1)}else{None};let address=section.map(|section|image_base.saturating_add(u64::from(section.rva)).saturating_add(value)).unwrap_or(value);let kind=if type_value&0x20!=0{2}else{1};symbols.push(Symbol{name:name.clone(),value:address,size:0,binding:if storage==2{1}else{0},kind,section:section_number.max(0) as u16,table:0});}
            index=index.saturating_add(1+u64::from(aux));
        }
    }
    let mut relocations=Vec::new();
    if let Some((reloc_rva,reloc_size))=directory(5).filter(|(rva,size)|*rva!=0&&*size>=8){
        let mut cursor=0u64;while cursor+8<=u64::from(reloc_size){if deadline.is_some_and(|end|Instant::now()>=end){return Err("The PE layout operation reached its requested CPU deadline".into())}let Some(header)=pe_rva_slice(bytes,&raw_sections,size_headers,u64::from(reloc_rva).saturating_add(cursor) as u32,8)else{limitations.push("The PE base-relocation blocks are truncated.".into());break};let page=r32(header,0,true)?;let block=u64::from(r32(header,4,true)?);if block<8||cursor.saturating_add(block)>u64::from(reloc_size){limitations.push("A PE base-relocation block has an invalid size.".into());break}for offset in (8..block).step_by(2){let Some(entry)=pe_rva_slice(bytes,&raw_sections,size_headers,u64::from(reloc_rva).saturating_add(cursor).saturating_add(offset) as u32,2)else{break};let value=r16(entry,0,true)?;let kind=u32::from(value>>12);if kind!=0{relocations.push(Relocation{offset:image_base.saturating_add(u64::from(page)).saturating_add(u64::from(value&0x0fff)),kind,symbol:None,addend:None,section:"base-relocations".into()});}}cursor+=block;}
    }
    let mut guard_flags=None;
    if let Some((load_rva,load_size))=directory(10).filter(|(rva,size)|*rva!=0&&*size>=4){let flags_offset=if wide{144}else{88};if load_size as usize>flags_offset+4{guard_flags=pe_rva_slice(bytes,&raw_sections,size_headers,load_rva.saturating_add(flags_offset as u32),4).map(|data|r32(data,0,true)).transpose()?}}
    let imported=import_names.iter().any(|name|name.to_ascii_lowercase().contains("security_check_cookie"));let stack_canary=imported||symbols.iter().any(|symbol|symbol.name.contains("security_check_cookie"));
    let dynamic_base=dll_characteristics&0x0040!=0;let nx=dll_characteristics&0x0100!=0;let cfg=guard_flags.is_some_and(|flags|flags&0x100!=0);let high_entropy=dll_characteristics&0x0020!=0;
    let mitigations=object(vec![("pie",Bool(dynamic_base)),("aslr",Bool(dynamic_base)),("high_entropy_va",Bool(high_entropy)),("nx",Bool(nx)),("dep",Bool(nx)),("cfg",if guard_flags.is_some(){Bool(cfg)}else{Null}),("guard_cf",if guard_flags.is_some(){Bool(cfg)}else{Null}),("xfg",guard_flags.map(|flags|Bool(flags&0x0080_0000!=0)).unwrap_or(Null)),("stack_canary",Bool(stack_canary)),("no_seh",Bool(dll_characteristics&0x0400!=0)),("force_integrity",Bool(dll_characteristics&0x0080!=0)),("cet_compat",Null),("classification_source",Str("PE optional header and load configuration".into()))]);
    if guard_flags.is_none(){limitations.push("The PE load-configuration directory does not expose GuardFlags; control-flow protection is unknown.".into())}
    if symbol_count==0{limitations.push("The PE COFF symbol table is absent; exports and imports provide the available names.".into())}
    let mut unique_imports=import_names.into_iter().collect::<Vec<_>>();unique_imports.sort();unique_imports.dedup();let mut unique_exports=export_names.into_iter().collect::<Vec<_>>();unique_exports.sort();unique_exports.dedup();
    let architecture=match machine{0x14c=>"i386",0x8664=>"x86_64",0xaa64=>"aarch64",0x1c0|0x1c4=>"arm",_=>"unknown"}.to_string();
    let _=(file_alignment,entry_rva);
    Ok(OtherImage{format:"pe",architecture,class,endianness:"little",entry:image_base.saturating_add(entry_rva),sections,segments,symbols,relocations,imports:unique_imports,exports:unique_exports,linkage_complete:directory(1).is_none_or(|(_,size)|size==0)||!imports.is_empty(),mitigations,limitations})
}

fn pe_rva_slice<'a>(bytes:&'a[u8],sections:&[PeSectionRaw],headers_size:u64,rva:u32,length:u32)->Option<&'a[u8]>{
    let rva64=u64::from(rva);let length64=u64::from(length);
    if rva64<headers_size&&rva64.checked_add(length64)?<=headers_size{return file_bytes(bytes,rva64,length64)}
    let section=sections.iter().find(|section|{let Some(delta)=rva.checked_sub(section.rva)else{return false};u64::from(delta).checked_add(length64).is_some_and(|end|end<=u64::from(section.raw_size))})?;
    let offset=u64::from(section.raw_offset).checked_add(u64::from(rva-section.rva))?;file_bytes(bytes,offset,length64)
}

fn pe_rva_string(bytes:&[u8],sections:&[PeSectionRaw],headers_size:u64,rva:u32)->Option<String>{
    let address=u64::from(rva);
    let (offset,available)=if address<headers_size{(address,headers_size-address)}else{
        let section=sections.iter().find(|section|rva.checked_sub(section.rva).is_some_and(|delta|u64::from(delta)<u64::from(section.raw_size)))?;
        let delta=u64::from(rva-section.rva);
        (u64::from(section.raw_offset).checked_add(delta)?,u64::from(section.raw_size)-delta)
    };
    cstr(file_bytes(bytes,offset,available)?,0)
}

fn fixed_name(bytes:&[u8])->String{let end=bytes.iter().position(|byte|*byte==0).unwrap_or(bytes.len());String::from_utf8_lossy(&bytes[..end]).into_owned()}

fn macho_format(bytes:&[u8])->Option<(bool,bool)>{match bytes.get(..4)?{[0xce,0xfa,0xed,0xfe]=>Some((false,true)),[0xcf,0xfa,0xed,0xfe]=>Some((true,true)),[0xfe,0xed,0xfa,0xce]=>Some((false,false)),[0xfe,0xed,0xfa,0xcf]=>Some((true,false)),_=>None}}
fn is_macho(bytes:&[u8])->bool{macho_format(bytes).is_some()||matches!(bytes.get(..4),Some([0xca,0xfe,0xba,0xbe]|[0xbe,0xba,0xfe,0xca]|[0xca,0xfe,0xba,0xbf]|[0xbf,0xba,0xfe,0xca]))}

#[derive(Clone)]
struct MachSectionRaw{section:Section,segment:String,name:String,reloff:u32,nreloc:u32,flags:u32}

fn parse_macho(bytes:&[u8],deadline:Option<Instant>)->Result<OtherImage,String>{
    let (slice,universal)=macho_slice(bytes)?;
    let mut image=parse_macho_thin(slice,deadline)?;
    if universal{image.limitations.push("The input is a universal Mach-O container; layout describes its first supported slice.".into())}
    Ok(image)
}

fn macho_slice(bytes:&[u8])->Result<(&[u8],bool),String>{
    if macho_format(bytes).is_some(){return Ok((bytes,false))}
    let magic=bytes.get(..4).ok_or("Mach-O header is truncated")?;
    let (little,wide)=match magic{[0xca,0xfe,0xba,0xbe]=> (false,false),[0xbe,0xba,0xfe,0xca]=> (true,false),[0xca,0xfe,0xba,0xbf]=> (false,true),[0xbf,0xba,0xfe,0xca]=> (true,true),_=>return Err("The input is not a supported Mach-O image".into())};
    let count=r32(bytes,4,little)? as u64;let stride=if wide{32u64}else{20u64};let mut candidates=Vec::new();
    for index in 0..count{let at=8u64.checked_add(index.checked_mul(stride).ok_or("Universal Mach-O table overflow")?).ok_or("Universal Mach-O table overflow")?;let offset=if wide{r64(bytes,usize_of(at+8)?,little)?}else{u64::from(r32(bytes,usize_of(at+8)?,little)?)};let size=if wide{r64(bytes,usize_of(at+16)?,little)?}else{u64::from(r32(bytes,usize_of(at+12)?,little)?)};let cpu=r32(bytes,usize_of(at)?,little)?;if file_bytes(bytes,offset,size).is_some(){candidates.push((cpu,offset,size));}}
    if candidates.is_empty(){return Err("The universal Mach-O container has no complete architecture slice".into())}
    candidates.sort_by_key(|(cpu,_,_)|match *cpu{0x0100_000c=>0,0x0100_0007=>1,12=>2,7=>3,_=>4});
    let (_,offset,size)=candidates[0];let slice=file_bytes(bytes,offset,size).ok_or("The selected Mach-O slice is truncated")?;Ok((slice,true))
}

fn parse_macho_thin(bytes:&[u8],deadline:Option<Instant>)->Result<OtherImage,String>{
    let (wide,little)=macho_format(bytes).ok_or("Mach-O header is invalid")?;let header=if wide{32usize}else{28usize};if bytes.len()<header{return Err("Mach-O header is truncated".into())}
    let cpu=r32(bytes,4,little)?;let file_type=r32(bytes,12,little)?;let command_count=u64::from(r32(bytes,16,little)?);let command_bytes=u64::from(r32(bytes,20,little)?);let flags=r32(bytes,24,little)?;
    let command_end=(header as u64).checked_add(command_bytes).ok_or("Mach-O load-command range overflow")?;if command_end>bytes.len() as u64{return Err("Mach-O load commands exceed the file".into())}
    let mut cursor=header as u64;let mut sections=Vec::new();let mut raw_sections=Vec::new();let mut segments=Vec::new();let mut symtab=None;let mut entryoff=None;let mut code_signature=None;let mut dyld_info=None;let mut chained_fixups=None;let mut dylibs=Vec::new();let mut limitations=Vec::new();let mut code_encrypted=false;
    for _ in 0..command_count{
        if deadline.is_some_and(|end|Instant::now()>=end){return Err("The Mach-O layout operation reached its requested CPU deadline".into())}
        let at=usize_of(cursor)?;if cursor+8>command_end{return Err("Mach-O load command is truncated".into())}let raw_command=r32(bytes,at,little)?;let command=raw_command&0x7fff_ffff;let size=u64::from(r32(bytes,at+4,little)?);if size<8||cursor.saturating_add(size)>command_end{return Err("Mach-O load-command size exceeds its command area".into())}
        let wide_segment=command==0x19;
        if wide_segment||command==0x1{
            let segment_header=if wide_segment{72usize}else{56usize};let section_size=if wide_segment{80usize}else{68usize};if size<(segment_header as u64){return Err("Mach-O segment command is truncated".into())}
            let segment_name=fixed_name(bytes.get(at+8..at+24).ok_or("Mach-O segment name is truncated")?);
            let (vmaddr,vmsize,fileoff,filesize,initprot,section_count)=if wide_segment{(r64(bytes,at+24,little)?,r64(bytes,at+32,little)?,r64(bytes,at+40,little)?,r64(bytes,at+48,little)?,r32(bytes,at+60,little)?,u64::from(r32(bytes,at+64,little)?))}else{(u64::from(r32(bytes,at+24,little)?),u64::from(r32(bytes,at+28,little)?),u64::from(r32(bytes,at+32,little)?),u64::from(r32(bytes,at+36,little)?),r32(bytes,at+44,little)?,u64::from(r32(bytes,at+48,little)?))};
            if fileoff.saturating_add(filesize)>bytes.len() as u64{limitations.push(format!("Mach-O segment {segment_name} extends beyond the file-backed bytes."))}
            let mut protection=0u32;if initprot&4!=0{protection|=1}if initprot&2!=0{protection|=2}if initprot&1!=0{protection|=4}
            segments.push(Segment{kind:command,flags:protection,offset:fileoff,address:vmaddr,file_size:filesize,memory_size:vmsize,alignment:0});
            let section_table_end=(segment_header as u64).checked_add(section_count.checked_mul(section_size as u64).ok_or("Mach-O section table size overflow")?).ok_or("Mach-O section table size overflow")?;if section_table_end>size{return Err("Mach-O section table exceeds its segment command".into())}
            for index in 0..section_count{
                let section_at=at+segment_header+index as usize*section_size;let name=fixed_name(bytes.get(section_at..section_at+16).ok_or("Mach-O section name is truncated")?);let section_segment=fixed_name(bytes.get(section_at+16..section_at+32).ok_or("Mach-O section segment name is truncated")?);
                let (address,size_bytes,offset,reloff,nreloc,section_flags)=if wide_segment{(r64(bytes,section_at+32,little)?,r64(bytes,section_at+40,little)?,u64::from(r32(bytes,section_at+48,little)?),r32(bytes,section_at+56,little)?,r32(bytes,section_at+60,little)?,r32(bytes,section_at+64,little)?)}else{(u64::from(r32(bytes,section_at+32,little)?),u64::from(r32(bytes,section_at+36,little)?),u64::from(r32(bytes,section_at+40,little)?),r32(bytes,section_at+48,little)?,r32(bytes,section_at+52,little)?,r32(bytes,section_at+56,little)?)};
                let section_kind=section_flags&0xff;let instruction=section_flags&0x8000_0000!=0||section_flags&0x400!=0||name=="__text";
                let mut section_bits=section_flags as u64;if instruction{section_bits|=1<<32}
                let section_name=if section_segment.is_empty(){name.clone()}else{format!("{section_segment},{name}")};
                let normalized=Section{name:section_name.clone(),kind:section_kind,flags:section_bits,address,offset,size:size_bytes,link:0,info:0,alignment:1u64.checked_shl(r32(bytes,section_at+if wide_segment{52}else{44},little)?).unwrap_or(0),entry_size:0};
                sections.push(normalized.clone());raw_sections.push(MachSectionRaw{section:normalized,segment:section_segment,name,reloff,nreloc,flags:section_flags});
            }
        }else{match command{
            0x2=>{if size<24{return Err("Mach-O symbol-table command is truncated".into())}symtab=Some((r32(bytes,at+8,little)?,r32(bytes,at+12,little)?,r32(bytes,at+16,little)?,r32(bytes,at+20,little)?));},
            0x8000_0028=>{if size>=24{entryoff=Some(r64(bytes,at+8,little)?);}},
            0x1d=>{if size>=16{code_signature=Some((r32(bytes,at+8,little)?,r32(bytes,at+12,little)?));}},
            0x22|0x8000_0022=>{if size>=48{dyld_info=Some((r32(bytes,at+16,little)?,r32(bytes,at+20,little)?,r32(bytes,at+40,little)?,r32(bytes,at+44,little)?));}},
            0x34=>{if size>=16{chained_fixups=Some((r32(bytes,at+8,little)?,r32(bytes,at+12,little)?));}},
            0x21|0x2c=>{if size>=20{code_encrypted=r32(bytes,at+16,little)?!=0;}},
            0xc|0xd|0x18|0x1f|0x20=>{if size>=12{let name_offset=r32(bytes,at+8,little)? as usize;if name_offset<size as usize{if let Some(name)=cstr(bytes,at+name_offset){dylibs.push(name);}}}},
            0x1c=>{},
            _=>{}
        }}
        cursor=cursor.checked_add(size).ok_or("Mach-O command cursor overflow")?;
    }
    let image_base=segments.iter().filter(|segment|segment.file_size>0).map(|segment|segment.address).min().unwrap_or(0);
    let entry=entryoff.and_then(|offset|segments.iter().find_map(|segment|{let delta=offset.checked_sub(segment.offset)?;(delta<segment.file_size).then_some(segment.address.saturating_add(delta))})).unwrap_or(0);
    let mut symbols=Vec::new();let mut imports=BTreeSet::new();let mut exports=BTreeSet::new();let mut symbol_rows=Vec::new();
    if let Some((symbol_offset,count,string_offset,string_size))=symtab{
        let stride=if wide{16u64}else{12u64};if file_bytes(bytes,u64::from(symbol_offset),u64::from(count).saturating_mul(stride)).is_none(){limitations.push("The Mach-O symbol table exceeds the file.".into())}else if let Some(strings)=file_bytes(bytes,u64::from(string_offset),u64::from(string_size)){
            for index in 0..u64::from(count){if deadline.is_some_and(|end|Instant::now()>=end){return Err("The Mach-O layout operation reached its requested CPU deadline".into())}let at=usize_of(u64::from(symbol_offset)+index*stride)?;let name_offset=r32(bytes,at,little)? as usize;let n_type=*bytes.get(at+4).ok_or("Mach-O symbol row is truncated")?;let section=*bytes.get(at+5).ok_or("Mach-O symbol row is truncated")?;let description=r16(bytes,at+6,little)?;let value=if wide{r64(bytes,at+8,little)?}else{u64::from(r32(bytes,at+8,little)?)};let Some(name)=cstr(strings,name_offset)else{continue};if name.is_empty(){continue}
                let basic=n_type&0x0e;let external=n_type&1!=0;let undefined=basic==0;let defined=!undefined&&basic!=0;let function=raw_sections.get(section.saturating_sub(1) as usize).is_some_and(|section|section.name=="__text"||section.segment=="__TEXT");let kind=if function{2}else{1};
                let row=Symbol{name:name.clone(),value,size:0,binding:if external{1}else{0},kind,section:u16::from(section),table:0};if undefined&&external{imports.insert(name.clone());symbol_rows.push(Symbol{name:name.clone(),value:0,size:0,binding:1,kind:0,section:0,table:usize::MAX});}else if defined{if external{exports.insert(name.clone());}symbol_rows.push(row.clone());}symbols.push(row);
                let _=description;
            }
        }else{limitations.push("The Mach-O string table exceeds the file.".into())}
    }
    let mut relocations=Vec::new();
    for section in &raw_sections{let count=section.nreloc as u64;if count==0{continue}if file_bytes(bytes,u64::from(section.reloff),count.saturating_mul(8)).is_none(){limitations.push(format!("Relocations for {} exceed the file.",section.section.name));continue}for index in 0..count{let at=usize_of(u64::from(section.reloff)+index*8)?;let address_offset=r32(bytes,at,little)? as i32;let info=r32(bytes,at+4,little)?;let symbol_index=(info&0x00ff_ffff) as usize;let external=info&(1<<27)!=0;let kind=info>>28;let symbol=if external{symbol_rows.iter().filter(|symbol|symbol.section==0).nth(symbol_index).map(|symbol|symbol.name.clone())}else{None};let relocation_address=if address_offset>=0{section.section.address.saturating_add(address_offset as u64)}else{section.section.address.saturating_sub(address_offset.unsigned_abs() as u64)};relocations.push(Relocation{offset:relocation_address,kind,symbol,addend:None,section:section.section.name.clone()});}}
    let mut dyld_imports=Vec::new();let mut dyld_exports=Vec::new();let mut unsupported_dynamic=false;
    if let Some((bind_offset,bind_size,exports_offset,exports_size))=dyld_info{
        if bind_size>0{if let Some(stream)=file_bytes(bytes,u64::from(bind_offset),u64::from(bind_size)){dyld_imports.extend(macho_bind_names(stream));}else{limitations.push("The Mach-O bind stream exceeds the file.".into());unsupported_dynamic=true}}
        if exports_size>0{if let Some(trie)=file_bytes(bytes,u64::from(exports_offset),u64::from(exports_size)){dyld_exports.extend(macho_export_trie(trie,image_base,deadline)?);}else{limitations.push("The Mach-O export trie exceeds the file.".into());unsupported_dynamic=true}}
    }
    for name in dyld_imports{imports.insert(name.clone());if !symbol_rows.iter().any(|symbol|symbol.name==name){symbol_rows.push(Symbol{name,value:0,size:0,binding:1,kind:0,section:0,table:usize::MAX});}}
    for(name,value)in dyld_exports{exports.insert(name.clone());if !symbol_rows.iter().any(|symbol|symbol.name==name){symbol_rows.push(Symbol{name:name.clone(),value,size:0,binding:1,kind:2,section:raw_sections.iter().position(|section|value>=section.section.address&&value<section.section.address.saturating_add(section.section.size)).map(|index|index as u16+1).unwrap_or(0),table:usize::MAX});}}
    let codesigned=code_signature.is_some();let hardened=code_signature.and_then(|(offset,size)|macho_code_directory_flags(bytes,offset,size)).map(|flags|flags&0x0001_0000!=0);
    let pie=flags&0x0020_0000!=0;let executable_stack=flags&0x0002_0000!=0;let canary=imports.iter().any(|name|name.contains("stack_chk_fail")||name.contains("stack_chk_guard"));let has_unwind=raw_sections.iter().any(|section|section.name=="__eh_frame"||section.name=="__compact_unwind");
    let mitigations=object(vec![("pie",Bool(pie)),("aslr",Bool(pie)),("nx",Bool(!executable_stack)),("executable_stack",Bool(executable_stack)),("stack_canary",Bool(canary)),("code_signature",Bool(codesigned)),("hardened_runtime",hardened.map(Bool).unwrap_or(Null)),("encrypted",Bool(code_encrypted)),("unwind_metadata",Bool(has_unwind)),("classification_source",Str("Mach-O load commands, symbol table, and code signature".into()))]);
    if codesigned&&hardened.is_none(){limitations.push("The code signature is present but its runtime flags could not be read.".into())}
    if chained_fixups.is_some(){limitations.push("The Mach-O chained-fixup stream is present; chained pointer targets are not included in the relocation list.".into());unsupported_dynamic=true}
    if entry==0{limitations.push("No file-backed Mach-O entry address was decoded.".into())}
    if imports.is_empty()&&!dylibs.is_empty(){for name in &dylibs{imports.insert(name.clone());}}
    let architecture=match cpu{7=>"i386",0x0100_0007=>"x86_64",12=>"arm",0x0100_000c=>"aarch64",_=>"unknown"}.to_string();let mut import_list=imports.into_iter().collect::<Vec<_>>();import_list.sort();let mut export_list=exports.into_iter().collect::<Vec<_>>();export_list.sort();
    let _=(file_type,symbols,dylibs);
    Ok(OtherImage{format:"macho",architecture,class:if wide{64}else{32},endianness:if little{"little"}else{"big"},entry,sections,segments,symbols:symbol_rows,relocations,imports:import_list,exports:export_list,linkage_complete:!unsupported_dynamic,mitigations,limitations})
}

fn macho_bind_names(stream:&[u8])->Vec<String>{
    let mut output=Vec::new();let mut cursor=0usize;let mut current=String::new();
    while let Some(byte)=stream.get(cursor).copied(){cursor+=1;let opcode=byte&0xf0;let immediate=byte&0x0f;match opcode{
        0x00=>break,0x10|0x20|0x30|0x50|0x60|0x70=>{},
        0x40=>{let tail=&stream[cursor..];let length=tail.iter().position(|byte|*byte==0).unwrap_or(tail.len());current=String::from_utf8_lossy(&tail[..length]).into_owned();cursor=cursor.saturating_add(length).saturating_add(usize::from(length<tail.len()));},
        0x80|0xa0|0xc0=>{let _=read_uleb(stream,&mut cursor);if opcode==0xc0{let _=read_uleb(stream,&mut cursor);}},
        0x90|0xb0=>{if !current.is_empty(){output.push(current.clone())}if opcode==0xb0{let _=immediate;}},
        _=>{}
    }}output
}

fn macho_export_trie(bytes:&[u8],image_base:u64,deadline:Option<Instant>)->Result<Vec<(String,u64)>,String>{
    fn walk(bytes:&[u8],offset:usize,prefix:String,depth:usize,visited:&mut BTreeSet<(usize,String)>,output:&mut Vec<(String,u64)>,image_base:u64,deadline:Option<Instant>)->Result<(),String>{
        if depth>128||offset>=bytes.len()||!visited.insert((offset,prefix.clone())){return Ok(())}if deadline.is_some_and(|end|Instant::now()>=end){return Err("The Mach-O export-trie scan reached its requested CPU deadline".into())}
        let mut cursor=offset;let terminal_size=read_uleb(bytes,&mut cursor)? as usize;let terminal_end=cursor.checked_add(terminal_size).ok_or("Mach-O export terminal overflows")?;if terminal_end>bytes.len(){return Err("Mach-O export terminal exceeds its trie".into())}
        if terminal_size>0{let flags=read_uleb(bytes,&mut cursor)?;if flags&0x08==0{let value=read_uleb(bytes,&mut cursor)?;output.push((prefix.clone(),image_base.saturating_add(value)));}}
        cursor=terminal_end;let children=*bytes.get(cursor).ok_or("Mach-O export trie is truncated")? as usize;cursor+=1;
        for _ in 0..children{let tail=bytes.get(cursor..).ok_or("Mach-O export trie child is truncated")?;let length=tail.iter().position(|byte|*byte==0).ok_or("Mach-O export trie edge is unterminated")?;let edge=String::from_utf8_lossy(&tail[..length]).into_owned();cursor+=length+1;let child=read_uleb(bytes,&mut cursor)? as usize;walk(bytes,child,prefix.clone()+&edge,depth+1,visited,output,image_base,deadline)?;}
        Ok(())
    }
    let mut result=Vec::new();walk(bytes,0,String::new(),0,&mut BTreeSet::new(),&mut result,image_base,deadline)?;Ok(result)
}

fn read_uleb(bytes:&[u8],cursor:&mut usize)->Result<u64,String>{let mut value=0u64;let mut shift=0u32;loop{let byte=*bytes.get(*cursor).ok_or("Truncated unsigned LEB128 value")?;*cursor+=1;if shift>=64&&byte&0x7f!=0{return Err("Unsigned LEB128 value overflows".into())}value|=u64::from(byte&0x7f).checked_shl(shift).ok_or("Unsigned LEB128 value overflows")?;if byte&0x80==0{return Ok(value)}shift+=7;if shift>70{return Err("Unsigned LEB128 value is too wide".into())}}}

fn macho_code_directory_flags(bytes:&[u8],offset:u32,size:u32)->Option<u32>{
    let blob=file_bytes(bytes,u64::from(offset),u64::from(size))?;if blob.len()<12{return None}let magic=u32::from_be_bytes(blob.get(..4)?.try_into().ok()?);if magic==0xfade0c02{return Some(u32::from_be_bytes(blob.get(12..16)?.try_into().ok()?))}if magic!=0xfade0cc0{return None}let count=u32::from_be_bytes(blob.get(8..12)?.try_into().ok()?);for index in 0..count{let at=12usize.checked_add(index as usize*8)?;let kind=u32::from_be_bytes(blob.get(at..at+4)?.try_into().ok()?);let child=u32::from_be_bytes(blob.get(at+4..at+8)?.try_into().ok()?) as usize;if kind==0&&u32::from_be_bytes(blob.get(child..child+4)?.try_into().ok()?)==0xfade0c02{return Some(u32::from_be_bytes(blob.get(child+12..child+16)?.try_into().ok()?))}}None
}

fn parse_elf(bytes:&[u8],deadline:Option<Instant>)->Result<ElfImage,String>{
    if bytes.len()<52||!bytes.starts_with(b"\x7fELF"){return Err("The input is not a supported ELF image".into())}
    let wide=match bytes[4]{1=>false,2=>true,_=>return Err("ELF class is invalid".into())};
    let little=match bytes[5]{1=>true,2=>false,_=>return Err("ELF byte order is invalid".into())};
    let required=if wide{64}else{52};if bytes.len()<required{return Err("ELF header is truncated".into())}
    let elf_type=r16(bytes,16,little)?;let machine=r16(bytes,18,little)?;
    if !matches!(machine,3|8|40|62|183){return Err(format!("ELF machine {machine} is outside the supported layout set"))}
    let entry=rw(bytes,24,if wide{8}else{4},little)?;
    let phoff=rw(bytes,if wide{32}else{28},if wide{8}else{4},little)?;
    let shoff=rw(bytes,if wide{40}else{32},if wide{8}else{4},little)?;
    let phentsize=u64::from(r16(bytes,if wide{54}else{42},little)?);let phnum=u64::from(r16(bytes,if wide{56}else{44},little)?);
    let shentsize=u64::from(r16(bytes,if wide{58}else{46},little)?);let mut shnum=u64::from(r16(bytes,if wide{60}else{48},little)?);let mut shstrndx=u64::from(r16(bytes,if wide{62}else{50},little)?);
    if phnum>0&&phentsize<if wide{56}else{32}{return Err("ELF program header entry size is shorter than the standard width".into())}
    if shoff>0&&shentsize<if wide{64}else{40}{return Err("ELF section header entry size is shorter than the standard width".into())}
    if shoff>0&&(shnum==0||shstrndx==u16::MAX as u64){let section=read_section(bytes,shoff,shentsize,wide,little)?;if shnum==0{shnum=section.size}if shstrndx==u16::MAX as u64{shstrndx=section.link as u64}}
    let mut limitations=Vec::new();let mut segments=Vec::new();
    for index in 0..phnum{
        if deadline.is_some_and(|deadline|Instant::now()>=deadline){return Err("The ELF layout operation reached its requested CPU deadline".into())}
        let at=table_at(phoff,index,phentsize)?;let kind=r32(bytes,usize_of(at)?,little)?;
        let (flags,offset,address,file_size,memory_size,alignment)=if wide{(r32(bytes,usize_of(at+4)?,little)?,r64(bytes,usize_of(at+8)?,little)?,r64(bytes,usize_of(at+16)?,little)?,r64(bytes,usize_of(at+32)?,little)?,r64(bytes,usize_of(at+40)?,little)?,r64(bytes,usize_of(at+48)?,little)?)}else{(r32(bytes,usize_of(at+24)?,little)?,u64::from(r32(bytes,usize_of(at+4)?,little)?),u64::from(r32(bytes,usize_of(at+8)?,little)?),u64::from(r32(bytes,usize_of(at+16)?,little)?),u64::from(r32(bytes,usize_of(at+20)?,little)?),u64::from(r32(bytes,usize_of(at+28)?,little)?))};
        if offset.checked_add(file_size).map_or(true,|end|end>bytes.len() as u64){limitations.push(format!("Program segment {index} extends beyond the file bytes."));continue}
        segments.push(Segment{kind,flags,offset,address,file_size,memory_size,alignment});
    }
    let mut raw_sections=Vec::new();
    for index in 0..shnum{
        if deadline.is_some_and(|deadline|Instant::now()>=deadline){return Err("The ELF layout operation reached its requested CPU deadline".into())}
        let header=read_section(bytes,table_at(shoff,index,shentsize)?,shentsize,wide,little)?;
        raw_sections.push(header);
    }
    let names=if shstrndx<raw_sections.len() as u64{let section=&raw_sections[shstrndx as usize];file_bytes(bytes,section.offset,section.size).unwrap_or(&[])}else{&[]};
    let sections=raw_sections.iter().map(|section|Section{name:cstr(names,section.name as usize).unwrap_or_default(),kind:section.kind,flags:section.flags,address:section.address,offset:section.offset,size:section.size,link:section.link,info:section.info,alignment:section.alignment,entry_size:section.entry_size}).collect::<Vec<_>>();
    let (symbols,symbol_tables)=parse_symbols(bytes,&sections,wide,little,deadline,&mut limitations)?;
    let relocations=parse_relocations(bytes,&sections,&symbols,&symbol_tables,wide,little,deadline,&mut limitations)?;
    Ok(ElfImage{wide,little,elf_type,machine,entry,sections,segments,symbols,relocations,limitations})
}

#[derive(Clone,Copy)]
struct SectionHeader{name:u32,kind:u32,flags:u64,address:u64,offset:u64,size:u64,link:u32,info:u32,alignment:u64,entry_size:u64}

fn read_section(bytes:&[u8],at:u64,stride:u64,wide:bool,little:bool)->Result<SectionHeader,String>{
    if stride<if wide{64}else{40}{return Err("ELF section header is shorter than its standard layout".into())}
    let at=usize_of(at)?;
    if wide{Ok(SectionHeader{name:r32(bytes,at,little)?,kind:r32(bytes,at+4,little)?,flags:r64(bytes,at+8,little)?,address:r64(bytes,at+16,little)?,offset:r64(bytes,at+24,little)?,size:r64(bytes,at+32,little)?,link:r32(bytes,at+40,little)?,info:r32(bytes,at+44,little)?,alignment:r64(bytes,at+48,little)?,entry_size:r64(bytes,at+56,little)?})}
    else{Ok(SectionHeader{name:r32(bytes,at,little)?,kind:r32(bytes,at+4,little)?,flags:u64::from(r32(bytes,at+8,little)?),address:u64::from(r32(bytes,at+12,little)?),offset:u64::from(r32(bytes,at+16,little)?),size:u64::from(r32(bytes,at+20,little)?),link:r32(bytes,at+24,little)?,info:r32(bytes,at+28,little)?,alignment:u64::from(r32(bytes,at+32,little)?),entry_size:u64::from(r32(bytes,at+36,little)?)})}
}

fn parse_symbols(bytes:&[u8],sections:&[Section],wide:bool,little:bool,deadline:Option<Instant>,limitations:&mut Vec<String>)->Result<(Vec<Symbol>,BTreeMap<usize,Vec<Symbol>>),String>{
    let expected=if wide{24u64}else{16};let mut all=Vec::new();let mut tables=BTreeMap::new();
    for (table_index,table) in sections.iter().enumerate().filter(|(_,section)|matches!(section.kind,2|11)){
        if deadline.is_some_and(|deadline|Instant::now()>=deadline){return Err("The ELF layout operation reached its requested CPU deadline".into())}
        let Some(strings_section)=sections.get(table.link as usize)else{limitations.push(format!("Symbol table section {} has an invalid string-table link.",table_index));continue};
        let Some(strings)=file_bytes(bytes,strings_section.offset,strings_section.size)else{limitations.push(format!("Symbol table section {} references string bytes outside the file.",table_index));continue};
        let stride=if table.entry_size==0{expected}else{table.entry_size};
        if stride<expected||table.size%stride!=0{limitations.push(format!("Symbol table section {} has an incompatible entry width.",table_index));continue}
        let mut local=Vec::new();let count=table.size/stride;
        for index in 0..count{
            if deadline.is_some_and(|deadline|Instant::now()>=deadline){return Err("The ELF layout operation reached its requested CPU deadline".into())}
            let at=usize_of(table.offset.checked_add(index.checked_mul(stride).ok_or("ELF symbol table offset overflow")?).ok_or("ELF symbol table offset overflow")?)?;
            let name_offset=r32(bytes,at,little)? as usize;
            let (info,section,value,size)=if wide{(bytes.get(at+4).copied().ok_or("ELF symbol row is truncated")?,r16(bytes,at+6,little)?,r64(bytes,at+8,little)?,r64(bytes,at+16,little)?)}else{(bytes.get(at+12).copied().ok_or("ELF symbol row is truncated")?,r16(bytes,at+14,little)?,u64::from(r32(bytes,at+4,little)?),u64::from(r32(bytes,at+8,little)?))};
            let name=cstr(strings,name_offset).unwrap_or_default();
            local.push(Symbol{name,value,size,binding:info>>4,kind:info&0xf,section,table:table_index});
        }
        all.extend(local.iter().cloned());tables.insert(table_index,local);
    }
    Ok((all,tables))
}

fn parse_relocations(bytes:&[u8],sections:&[Section],symbols:&[Symbol],tables:&BTreeMap<usize,Vec<Symbol>>,wide:bool,little:bool,deadline:Option<Instant>,limitations:&mut Vec<String>)->Result<Vec<Relocation>,String>{
    let mut output=Vec::new();
    for section in sections.iter().filter(|section|matches!(section.kind,4|9)){
        if deadline.is_some_and(|deadline|Instant::now()>=deadline){return Err("The ELF layout operation reached its requested CPU deadline".into())}
        let rela=section.kind==4;let expected=match(wide,rela){(true,true)=>24,(true,false)=>16,(false,true)=>12,(false,false)=>8};
        let stride=if section.entry_size==0{expected}else{section.entry_size};
        if stride<expected||section.size%stride!=0{limitations.push(format!("Relocation section {} has an incompatible entry width.",section.name));continue}
        let target_symbols=tables.get(&(section.link as usize));
        let count=section.size/stride;
        for index in 0..count{
            let at=usize_of(section.offset.checked_add(index.checked_mul(stride).ok_or("ELF relocation offset overflow")?).ok_or("ELF relocation offset overflow")?)?;
            let (offset,info,addend)=if wide{
                let offset=r64(bytes,at,little)?;let info=r64(bytes,at+8,little)?;let addend=if rela{Some(r64(bytes,at+16,little)? as i64)}else{None};(offset,info,addend)
            }else{
                let offset=u64::from(r32(bytes,at,little)?);let info=u64::from(r32(bytes,at+4,little)?);let addend=if rela{Some(r32(bytes,at+8,little)? as i32 as i64)}else{None};(offset,info,addend)
            };
            let (symbol_index,kind)=if wide{((info>>32) as usize,info as u32)}else{((info>>8) as usize,(info&0xff) as u32)};
            let symbol=target_symbols.and_then(|items|items.get(symbol_index)).filter(|symbol|!symbol.name.is_empty()).map(|symbol|symbol.name.clone());
            let _=symbols;
            output.push(Relocation{offset,kind,symbol,addend,section:section.name.clone()});
        }
    }
    Ok(output)
}

fn render(image:&ElfImage,digest:&str,path:&str,summary:bool,output_limit:Option<u64>)->Json{
    let architecture=match image.machine{3=>"i386",8=>"mips",40=>"arm",62=>"x86_64",183=>"aarch64",_=>"unknown"};
    let sections=image.sections.iter().enumerate().map(|(index,section)|object(vec![
        ("index",number(index as u64)),("name",Str(section.name.clone())),("type",number(u64::from(section.kind))),("flags",Str(format!("0x{:x}",section.flags))),
        ("address",Str(format!("0x{:x}",section.address))),("offset",number(section.offset)),("size",number(section.size)),
        ("link",number(u64::from(section.link))),("info",number(u64::from(section.info))),("alignment",number(section.alignment)),("entry_size",number(section.entry_size)),
    ])).collect::<Vec<_>>();
    let segments=image.segments.iter().enumerate().map(|(index,segment)|object(vec![
        ("index",number(index as u64)),("type",number(u64::from(segment.kind))),("flags",Str(format!("0x{:x}",segment.flags))),
        ("offset",number(segment.offset)),("address",Str(format!("0x{:x}",segment.address))),
        ("file_size",number(segment.file_size)),("memory_size",number(segment.memory_size)),("alignment",number(segment.alignment)),
        ("readable",Bool(segment.flags&4!=0)),("writable",Bool(segment.flags&2!=0)),("executable",Bool(segment.flags&1!=0)),
    ])).collect::<Vec<_>>();
    let symbol_rows=image.symbols.iter().map(|symbol|object(vec![
        ("name",Str(symbol.name.clone())),("value",Str(format!("0x{:x}",symbol.value))),("size",number(symbol.size)),
        ("binding",Str(binding_name(symbol.binding).into())),("type",Str(symbol_type_name(symbol.kind).into())),
        ("section_index",number(u64::from(symbol.section))),("defined",Bool(symbol.section!=0)),("dynamic",Bool(image.sections.get(symbol.table).is_some_and(|section|section.kind==11))),
    ])).collect::<Vec<_>>();
    let imports=image.symbols.iter().filter(|symbol|symbol.section==0&&!symbol.name.is_empty()).map(|symbol|symbol.name.clone()).collect::<BTreeSet<_>>().into_iter().map(Str).collect::<Vec<_>>();
    let exports=image.symbols.iter().filter(|symbol|symbol.section!=0&&symbol.binding!=0&& !symbol.name.is_empty()&&image.sections.get(symbol.table).is_some_and(|section|section.kind==11)).map(|symbol|symbol.name.clone()).collect::<BTreeSet<_>>().into_iter().map(Str).collect::<Vec<_>>();
    let relocation_rows=image.relocations.iter().map(|relocation|object(vec![
        ("address",Str(format!("0x{:x}",relocation.offset))),("type",number(u64::from(relocation.kind))),
        ("symbol",relocation.symbol.clone().map(Str).unwrap_or(Null)),("addend",relocation.addend.map(|value|Num(value.to_string())).unwrap_or(Null)),("section",Str(relocation.section.clone())),
    ])).collect::<Vec<_>>();
    let got=image.sections.iter().filter(|section|section.name.contains("got")).map(|section|object(vec![("name",Str(section.name.clone())),("address",Str(format!("0x{:x}",section.address))),("size",number(section.size))])).collect::<Vec<_>>();
    let plt=image.sections.iter().filter(|section|section.name.contains("plt")).map(|section|object(vec![("name",Str(section.name.clone())),("address",Str(format!("0x{:x}",section.address))),("size",number(section.size))])).collect::<Vec<_>>();
    let stack_segment=image.segments.iter().find(|segment|segment.kind==0x6474_e551);
    let has_relro=image.segments.iter().any(|segment|segment.kind==0x6474_e552);
    let bind_now=image.sections.iter().any(|section|section.name==".dynamic")&&image.relocations.iter().any(|relocation|relocation.section.contains("plt"));
    let stack_canary=image.symbols.iter().any(|symbol|matches!(symbol.name.as_str(),"__stack_chk_fail"|"__stack_chk_guard"));
    let pie=image.elf_type==3;
    let mitigations=object(vec![
        ("pie",Bool(pie)),("nx",Bool(stack_segment.is_some_and(|segment|segment.flags&1==0))),
        ("relro",Bool(has_relro)),("bind_now",Bool(bind_now)),("stack_canary",Bool(stack_canary)),
    ]);
    let mut limitations=image.limitations.clone();
    if image.sections.is_empty(){limitations.push("The file does not expose a section table.".into())}
    if image.symbols.is_empty(){limitations.push("No symbol table entries were decoded.".into())}
    if !image.relocations.is_empty()&&got.is_empty()&&plt.is_empty(){limitations.push("Relocations were listed without a recognized GOT or PLT section map.".into())}
    limitations.sort();limitations.dedup();
    let mut result=object(vec![
        ("path",Str(path.into())),("sha256",Str(digest.into())),("format",Str("elf".into())),
        ("architecture",Str(architecture.into())),("class",number(if image.wide{64}else{32})),("endianness",Str(if image.little{"little"}else{"big"}.into())),
        ("entry_point",Str(format!("0x{:x}",image.entry))),("sections",Arr(sections)),("segments",Arr(segments)),
        ("symbols",Arr(symbol_rows)),("imports",Arr(imports)),("exports",Arr(exports)),("relocations",Arr(relocation_rows)),
        ("linkage",object(vec![("got",Arr(got)),("plt",Arr(plt)),("relocation_count",number(image.relocations.len() as u64)),("complete",Bool(false))])),
        ("mitigations",mitigations.clone()),("limitations",strings(&limitations)),
    ]);
    if summary{
        result=object(vec![
            ("kind",Str("summary".into())),("sha256",Str(digest.into())),("path",Str(path.into())),
            ("format",Str("elf".into())),("architecture",Str(architecture.into())),
            ("counts",object(vec![("sections",number(image.sections.len() as u64)),("segments",number(image.segments.len() as u64)),("symbols",number(image.symbols.len() as u64)),("imports",number(imports_len(image))), ("relocations",number(image.relocations.len() as u64))])),
            ("mitigations",mitigations),("limitations",strings(&limitations)),
        ]);
    }
    if let Some(limit)=output_limit{let rendered=result.string();if rendered.len() as u64>limit{return object(vec![("path",Str(path.into())),("sha256",Str(digest.into())),("format",Str("elf".into())),("architecture",Str(architecture.into())),("summary",Bool(true)),("output_bytes",number(rendered.len() as u64)),("output_limit",number(limit)),("counts",object(vec![("sections",number(image.sections.len() as u64)),("segments",number(image.segments.len() as u64)),("symbols",number(image.symbols.len() as u64)),("relocations",number(image.relocations.len() as u64))])),("limitations",strings(&limitations))])}}
    result
}

fn render_other(image:&OtherImage,digest:&str,path:&str,summary:bool,output_limit:Option<u64>)->Json{
    let sections=image.sections.iter().enumerate().map(|(index,section)|object(vec![("index",number(index as u64)),("name",Str(section.name.clone())),("type",number(u64::from(section.kind))),("flags",Str(format!("0x{:x}",section.flags))),("address",Str(format!("0x{:x}",section.address))),("offset",number(section.offset)),("size",number(section.size)),("link",number(u64::from(section.link))),("info",number(u64::from(section.info))),("alignment",number(section.alignment)),("entry_size",number(section.entry_size))])).collect::<Vec<_>>();
    let segments=image.segments.iter().enumerate().map(|(index,segment)|object(vec![("index",number(index as u64)),("type",number(u64::from(segment.kind))),("flags",Str(format!("0x{:x}",segment.flags))),("offset",number(segment.offset)),("address",Str(format!("0x{:x}",segment.address))),("file_size",number(segment.file_size)),("memory_size",number(segment.memory_size)),("alignment",number(segment.alignment)),("readable",Bool(segment.flags&4!=0)),("writable",Bool(segment.flags&2!=0)),("executable",Bool(segment.flags&1!=0))])).collect::<Vec<_>>();
    let symbol_rows=image.symbols.iter().map(|symbol|object(vec![("name",Str(symbol.name.clone())),("value",Str(format!("0x{:x}",symbol.value))),("size",number(symbol.size)),("binding",Str(binding_name(symbol.binding).into())),("type",Str(symbol_type_name(symbol.kind).into())),("section_index",number(u64::from(symbol.section))),("defined",Bool(symbol.section!=0)),("dynamic",Bool(symbol.table==usize::MAX))])).collect::<Vec<_>>();
    let import_rows=image.imports.iter().cloned().map(Str).collect::<Vec<_>>();let export_rows=image.exports.iter().cloned().map(Str).collect::<Vec<_>>();
    let relocation_rows=image.relocations.iter().map(|relocation|object(vec![("address",Str(format!("0x{:x}",relocation.offset))),("type",number(u64::from(relocation.kind))),("symbol",relocation.symbol.clone().map(Str).unwrap_or(Null)),("addend",relocation.addend.map(|value|Num(value.to_string())).unwrap_or(Null)),("section",Str(relocation.section.clone()))])).collect::<Vec<_>>();
    let got=image.sections.iter().filter(|section|{let name=section.name.to_ascii_lowercase();name.contains("got")||name.contains("iat")||name.contains("la_symbol_ptr")||name.contains("nl_symbol_ptr")}).map(|section|object(vec![("name",Str(section.name.clone())),("address",Str(format!("0x{:x}",section.address))),("size",number(section.size))])).collect::<Vec<_>>();
    let plt=image.sections.iter().filter(|section|{let name=section.name.to_ascii_lowercase();name.contains("plt")||name.contains("__stubs")}).map(|section|object(vec![("name",Str(section.name.clone())),("address",Str(format!("0x{:x}",section.address))),("size",number(section.size))])).collect::<Vec<_>>();
    let mut limitations=image.limitations.clone();if image.sections.is_empty(){limitations.push("The image does not expose section metadata.".into())}if image.symbols.is_empty(){limitations.push("No static or dynamic symbol records were decoded.".into())}limitations.sort();limitations.dedup();
    let counts=object(vec![("sections",number(image.sections.len() as u64)),("segments",number(image.segments.len() as u64)),("symbols",number(image.symbols.len() as u64)),("imports",number(image.imports.len() as u64)),("exports",number(image.exports.len() as u64)),("relocations",number(image.relocations.len() as u64))]);
    let mut result=if summary{object(vec![("kind",Str("summary".into())),("sha256",Str(digest.into())),("path",Str(path.into())),("format",Str(image.format.into())),("architecture",Str(image.architecture.clone())),("counts",counts.clone()),("mitigations",image.mitigations.clone()),("limitations",strings(&limitations))])}else{object(vec![("path",Str(path.into())),("sha256",Str(digest.into())),("format",Str(image.format.into())),("architecture",Str(image.architecture.clone())),("class",number(image.class)),("endianness",Str(image.endianness.into())),("entry_point",Str(format!("0x{:x}",image.entry))),("sections",Arr(sections)),("segments",Arr(segments)),("symbols",Arr(symbol_rows)),("imports",Arr(import_rows)),("exports",Arr(export_rows)),("relocations",Arr(relocation_rows)),("linkage",object(vec![("got",Arr(got)),("plt",Arr(plt)),("relocation_count",number(image.relocations.len() as u64)),("complete",Bool(image.linkage_complete))])),("mitigations",image.mitigations.clone()),("limitations",strings(&limitations))])};
    if let Some(limit)=output_limit{let rendered=result.string();if rendered.len() as u64>limit{result=object(vec![("path",Str(path.into())),("sha256",Str(digest.into())),("format",Str(image.format.into())),("architecture",Str(image.architecture.clone())),("summary",Bool(true)),("output_bytes",number(rendered.len() as u64)),("output_limit",number(limit)),("counts",counts),("mitigations",image.mitigations.clone()),("limitations",strings(&limitations))])}}
    result
}

fn imports_len(image:&ElfImage)->u64{image.symbols.iter().filter(|symbol|symbol.section==0&&!symbol.name.is_empty()).map(|symbol|symbol.name.clone()).collect::<BTreeSet<_>>().len() as u64}
fn binding_name(binding:u8)->&'static str{match binding{0=>"local",1=>"global",2=>"weak",10=>"gnu-unique",_=>"other"}}
fn symbol_type_name(kind:u8)->&'static str{match kind{0=>"no-type",1=>"object",2=>"function",3=>"section",4=>"file",5=>"common",6=>"tls",10=>"gnu-ifunc",_=>"other"}}
fn object(fields:Vec<(&str,Json)>)->Json{Obj(fields.into_iter().map(|(key,value)|(key.into(),value)).collect())}
fn number(value:u64)->Json{Num(value.to_string())}
fn strings(values:&[String])->Json{Arr(values.iter().cloned().map(Str).collect())}
fn as_object(value:&Json)->Result<&BTreeMap<String,Json>,String>{match value{Obj(fields)=>Ok(fields),_=>Err("Expected object".into())}}
fn reject_unknown(fields:&BTreeMap<String,Json>,allowed:&[&str])->Result<(),String>{if let Some(name)=fields.keys().find(|name|!allowed.contains(&name.as_str())){Err(format!("Unexpected argument {name}"))}else{Ok(())}}
fn optional_u64(value:Option<&Json>,name:&str)->Result<Option<u64>,String>{match value{None=>Ok(None),Some(Num(raw))=>Ok(Some(raw.parse().map_err(|_|format!("{name} must be an integer"))?)),Some(_)=>Err(format!("{name} must be an integer"))}}
fn table_at(offset:u64,index:u64,stride:u64)->Result<u64,String>{offset.checked_add(index.checked_mul(stride).ok_or("table offset overflow")?).ok_or("table offset overflow".into())}
fn usize_of(value:u64)->Result<usize,String>{usize::try_from(value).map_err(|_|"file offset does not fit this host".into())}
fn file_bytes(bytes:&[u8],offset:u64,size:u64)->Option<&[u8]>{let start=usize::try_from(offset).ok()?;let len=usize::try_from(size).ok()?;bytes.get(start..start.checked_add(len)?)}
fn cstr(bytes:&[u8],offset:usize)->Option<String>{let tail=bytes.get(offset..)?;let end=tail.iter().position(|byte|*byte==0).unwrap_or(tail.len());if end==0{None}else{Some(String::from_utf8_lossy(&tail[..end]).into_owned())}}
fn r16(bytes:&[u8],at:usize,little:bool)->Result<u16,String>{let row=bytes.get(at..at.checked_add(2).ok_or("field offset overflow")?).ok_or("truncated integer field")?;Ok(if little{u16::from_le_bytes(row.try_into().unwrap())}else{u16::from_be_bytes(row.try_into().unwrap())})}
fn r32(bytes:&[u8],at:usize,little:bool)->Result<u32,String>{let row=bytes.get(at..at.checked_add(4).ok_or("field offset overflow")?).ok_or("truncated integer field")?;Ok(if little{u32::from_le_bytes(row.try_into().unwrap())}else{u32::from_be_bytes(row.try_into().unwrap())})}
fn r64(bytes:&[u8],at:usize,little:bool)->Result<u64,String>{let row=bytes.get(at..at.checked_add(8).ok_or("field offset overflow")?).ok_or("truncated integer field")?;Ok(if little{u64::from_le_bytes(row.try_into().unwrap())}else{u64::from_be_bytes(row.try_into().unwrap())})}
fn rw(bytes:&[u8],at:usize,width:usize,little:bool)->Result<u64,String>{if width==8{r64(bytes,at,little)}else{r32(bytes,at,little).map(u64::from)}}
