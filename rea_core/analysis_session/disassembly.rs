use super::{binary::{self,Image},*};
use crate::Json;
use std::time::{Duration,Instant};

pub(super) fn inspect(args:&Json)->Result<Json,String>{
    let allowed=["path","operation","follow_debug_links","command_timeout_ms","max_output_bytes","detail","symbol"];
    let fields=match args{Json::Obj(m)=>m,_=>return Err("Expected object".into())};
    if let Some(key)=fields.keys().find(|k|!allowed.contains(&k.as_str())){return Err(format!("Unexpected argument {key}"));}
    let operation=text(args,"operation").ok_or("operation is required")?;
    if !["file_headers","section_headers","symbols","relocations","dwarf","disassemble_all","disassemble","architectures"].contains(&operation){return Err(format!("operation must be file_headers, section_headers, symbols, relocations, dwarf, disassemble_all, disassemble, or architectures; received {operation}"));}
    let path=text(args,"path");
    if field(args,"path").is_some()&&path.is_none(){return Err("path must be text".into());}
    if path.is_some_and(super::has_nul){return Err("path cannot contain NUL bytes".into());}
    if operation!="architectures"&&path.is_none(){return Err("path is required for this operation".into());}
    if operation=="architectures"&&path.is_some(){return Err("path is not accepted for architectures".into());}
    if field(args,"symbol").is_some()&&text(args,"symbol").is_none(){return Err("symbol must be text".into());}
    if let Some(sym)=text(args,"symbol"){if sym.is_empty()||super::has_nul(sym){return Err("symbol must be a non-empty string without NUL bytes".into());}if operation!="disassemble"{return Err("symbol is only accepted for disassemble".into());}}
    if field(args,"detail").is_some()&&text(args,"detail").is_none(){return Err("detail must be text".into());}
    let detail=text(args,"detail").unwrap_or("complete");if detail!="complete"&&detail!="summary"{return Err(format!("detail must be complete or summary; received {detail}"));}
    if field(args,"max_output_bytes").is_some()&&integer(args,"max_output_bytes").is_none(){return Err("max_output_bytes must be an integer".into());}
    let max_output=integer(args,"max_output_bytes").unwrap_or(16*1024*1024);if max_output==0||max_output>44_651_859{return Err("max_output_bytes must be between 1 and 44651859".into());}
    if field(args,"command_timeout_ms").is_some()&&integer(args,"command_timeout_ms").is_none(){return Err("command_timeout_ms must be an integer".into());}
    let timeout=integer(args,"command_timeout_ms").unwrap_or(120_000);if timeout==0||timeout>2_147_483_647{return Err("command_timeout_ms must be between 1 and 2147483647".into());}
    if let Some(Json::Bool(_))=field(args,"follow_debug_links"){}else if field(args,"follow_debug_links").is_some(){return Err("follow_debug_links must be a boolean".into());}
    let started=Instant::now();
    let deadline=started+Duration::from_millis(timeout);
    let image=if operation=="architectures"{None}else{Some(binary::read(path.unwrap())?)};
    let (output,stderr,exit_code)=if let Some(image)=image.as_ref(){match run_operation(image,operation,text(args,"symbol"),boolean(args,"follow_debug_links").unwrap_or(false),max_output as usize,deadline){Ok(output)=>(output,String::new(),0),Err(error)=>(String::new(),format!("{error}\n"),1)}}else{(architecture_output(),String::new(),0)};
    let timed_out=started.elapsed().as_millis()>=timeout as u128;
    let truncated=output.as_bytes().len().saturating_add(stderr.as_bytes().len())>max_output as usize||timed_out;
    let output_bytes=output.len();
    let (stdout,stderr)=if output_bytes>max_output as usize{(truncate_utf8(&output,max_output as usize),String::new())}else{(output,truncate_utf8(&stderr,max_output as usize-output_bytes))};
    let operation_command=match operation{"file_headers"=>"-f".to_string(),"section_headers"=>"-h".to_string(),"symbols"=>"-t".to_string(),"relocations"=>"-r".to_string(),"dwarf"=>if boolean(args,"follow_debug_links")==Some(true){"-W -WK".to_string()}else{"-W -WN".to_string()},"disassemble_all"=>"-D".to_string(),"disassemble"=>text(args,"symbol").map(|symbol|format!("--disassemble={symbol}")).unwrap_or_else(||"-d".to_string()),"architectures"=>"-i".to_string(),_=>operation.to_string()};
    let normalized=object(vec![("kind",s("command-observation")),("operation",s("inspect_with_objdump")),("command",s(&operation_command)),
        ("stdout",s(&stdout)),("stderr",s(&stderr)),("exit_code",n(exit_code)),("completion_status",s(if truncated{"unknown"}else{"complete"})),
        ("output_truncated",b(truncated)),("artifact_sha256_before",image.as_ref().map(|x|s(x.digest())).unwrap_or(Json::Null)),
        ("artifact_sha256_after",image.as_ref().map(|x|s(x.digest())).unwrap_or(Json::Null)),("artifact_changed",if image.is_some(){b(false)}else{Json::Null})]);
    let raw=object(vec![("stdout",s(&stdout)),("stderr",s(&stderr)),("exit_code",n(exit_code)),("elapsed_ms",n(started.elapsed().as_millis())),
        ("artifact_sha256",image.as_ref().map(|x|s(x.digest())).unwrap_or(Json::Null))]);
    let limitations=if operation=="architectures"{vec!["Architecture output lists the formats and instruction sets implemented by the in-process reader; it does not assert that any artifact supports them.".into()]}else{let mut l=vec!["Inspection is performed by the in-process image reader and decoders.".into()];if operation=="disassemble"&&text(args,"symbol").is_some(){l.push("Disassembly is scoped to the caller-selected symbol name; a missing match does not establish artifact-wide absence.".into());}if operation=="dwarf"{if boolean(args,"follow_debug_links")==Some(true){l.push("DWARF output may include local debug-link files whose identities are not bound to Evidence.".into());}if let Some(image)=image.as_ref(){l.extend(dwarf_zstd_limits(image,boolean(args,"follow_debug_links")==Some(true)));}}if truncated{l.push(if timed_out{"Command timeout expired; retained output may be incomplete and completion is unknown.".into()}else{"Captured output reached max_output_bytes; retained text is a prefix and completion is unknown.".into()});}l};
    let provider=object(vec![("id",s("objdump")),("name",s("objdump")),("version",Json::Null)]);
    let complete=if let Some(image)=image {file_evidence(&image,"inspect_with_objdump",args.clone(),provider,normalized,raw,limitations)}
    else {unbound_evidence("inspect_with_objdump",args.clone(),provider,normalized,raw,limitations)};
    Ok(if detail=="summary"{summary_evidence(complete)}else{complete})
}

fn run_operation(image:&Image,operation:&str,symbol:Option<&str>,follow_links:bool,max_output:usize,deadline:Instant)->Result<String,String>{
    match operation{
        "file_headers"=>Ok(file_headers(image)),
        "section_headers"=>Ok(section_headers(image)),
        "symbols"=>Ok(symbols(image)),
        "relocations"=>Ok(relocations(image)),
        "dwarf"=>super::dwarf::inspect(image,follow_links,max_output,deadline),
        "disassemble_all"=>disassemble(image,None,true,max_output,deadline),
        "disassemble"=>disassemble(image,symbol,false,max_output,deadline),
        _=>Err(format!("unsupported object inspection operation {operation}")),
    }
}
fn file_headers(i:&Image)->String{
    let format=match (i.format.as_str(),i.bits){("elf",64)=>format!("elf64-{}",i.architecture),("elf",32)=>format!("elf32-{}",i.architecture),("pe",64)=>format!("pei-{}",i.architecture),("pe",32)=>format!("pei-{}",i.architecture),("mach-o",_)=>format!("mach-o-{}",i.architecture),_=>"binary".into()};
    format!("{}:     file format {}\narchitecture: {}, flags 0x0:\nstart address 0x{:x}",i.path.display(),format,i.architecture_description(),i.entry)
}
fn section_headers(i:&Image)->String{
    let mut out=String::from("Sections:\nIdx Name          Size      VMA               LMA               File off  Algn\n");
    for (n,section) in i.sections.iter().enumerate(){out.push_str(&format!("{:>3} {:<13} {:08x}  {:016x}  {:016x}  {:08x}  2**{}\n",n,section.name,section.virtual_size,section.address,section.address,section.offset,section.entry_size.max(1).trailing_zeros()));
        let flags=if section.executable{"CONTENTS, ALLOC, LOAD, READONLY, CODE"}else{"CONTENTS, ALLOC, LOAD, DATA"};out.push_str(&format!("                  {flags}\n"));}
    out
}
fn symbols(i:&Image)->String{
    // Sort by address without cloning the table; the index order keeps the
    // original row order for equal addresses, as the clone did.
    let mut order:Vec<usize>=(0..i.symbols.len()).collect();
    order.sort_by_key(|index|i.symbols[*index].address);
    let mut out=String::from("SYMBOL TABLE:\n");
    // Each row carries the symbol binding (l local, g global, w weak) and the
    // section it belongs to; a symbol with no section index is absolute.
    for index in order{let sym=&i.symbols[index];let t=if sym.function{" F ".to_string()}else{"   ".to_string()};let binding=match sym.binding{0=>"l",1=>"g",2=>"w",_=>"?"};let section=sym.section.and_then(|at|i.sections.get(at)).map(|section|section.name.as_str()).unwrap_or("*ABS*");out.push_str(&format!("{:016x}{} {binding} {:<10} {section} {}\n",sym.address,t,sym.size,sym.name));}
    out
}
fn relocations(i:&Image)->String{
    let mut out=String::from("RELOCATION RECORDS FOR FILE:\n");
    let mut section="";for r in &i.relocations{if r.section!=section{section=&r.section;out.push_str(&format!("RELOCATION RECORDS FOR [{}]:\nOFFSET           TYPE              VALUE\n",section));}out.push_str(&format!("{:016x}  R_{:<15} {}{}\n",r.address,r.kind,r.symbol,r.addend.map(|a|format!("{a:+}")).unwrap_or_default()));}
    if i.relocations.is_empty(){out.push_str("No relocation records were found in the selected image.\n");}out
}
fn disassemble(i:&Image,symbol:Option<&str>,all:bool,max_output:usize,deadline:Instant)->Result<String,String>{
    let selected=if let Some(name)=symbol{let sym=i.symbols.iter().find(|x|x.name==name&&x.function).ok_or_else(||format!("No symbol named {name} was found."))?;Some(sym.address)}else{None};
    let mut out=String::new();let sections=i.executable_sections().collect::<Vec<_>>();
    for sec in sections {let start=selected.unwrap_or(sec.address);if start<sec.address||start>=sec.address.saturating_add(sec.size){continue;}let bytes=i.bytes_for(sec);let off=(start-sec.address) as usize;let data=bytes.get(off..).unwrap_or(&[]);if data.is_empty(){continue;}
        if all{out.push_str(&format!("\nDisassembly of section {}:\n",sec.name));}else if selected.is_none(){out.push_str(&format!("\nDisassembly of section {}:\n",sec.name));}
        let mut at=0usize;let limit=if let Some(addr)=selected{let f=i.symbols.iter().find(|x|x.address==addr).map(|x|x.size as usize).filter(|x|*x>0).unwrap_or(512);f.min(data.len())}else{data.len()};
        while at<limit {if Instant::now()>=deadline||out.len()>max_output{break;}let pc=start+at as u64;let (len,text)=if i.architecture.contains("x86")||i.architecture=="i386"{let machine=if i.bits==32{crate::x86_decode::Machine::Bits32}else{crate::x86_decode::Machine::Bits64};match crate::x86_decode::decode(&data[at..],machine,pc){Ok(ins)=>(ins.length,ins.text),Err(_)=>(1,format!(".byte 0x{:02x}",data[at]))}}else if i.architecture.contains("aarch64"){if data.len()-at<4{break;}let word=if i.little_endian{u32::from_le_bytes(data[at..at+4].try_into().unwrap())}else{u32::from_be_bytes(data[at..at+4].try_into().unwrap())};let ins=crate::a64_decode::decode(word,pc);(4,ins.text)}else if (i.architecture.starts_with("arm")&&!i.architecture.contains("64"))||i.architecture=="riscv"||i.architecture.starts_with("riscv-"){match super::arch_decode::decode(&i.architecture,i.bits,i.little_endian,&data[at..],pc){Ok(ins)=>(ins.length,ins.text),Err(_)=>(1,format!(".byte 0x{:02x}",data[at]))}}else{return Err(format!("The in-process decoder does not recognize {} instructions.",i.architecture));};
            let n=len.max(1);let raw=data.get(at..at+n).unwrap_or(&[]).iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join(" ");out.push_str(&format!("  {:016x}: {:<24} {}\n",pc,raw,text));at+=n;
            if selected.is_some()&&text.starts_with("ret"){break;}
        }
        if selected.is_some(){break;}
    }
    if out.is_empty(){return Err("No executable sections were found in the selected image.".into());}Ok(out)
}
fn architecture_output()->String{"Native in-process architecture capabilities\nelf32-i386\nelf64-x86-64\npei-i386\npei-x86-64\nmach-o-i386\nmach-o-x86-64\nmach-o-arm64\narm32 (ARM state, common instructions and control flow)\naarch64\nriscv32 (including compressed control flow)\nriscv64 (including compressed control flow)\n".into()}
fn truncate_utf8(s:&str,max:usize)->String{let mut end=s.len().min(max);while !s.is_char_boundary(end){end-=1;}s[..end].to_string()}

/// Zstandard reject sentences for the image `dwarf::inspect` reads.
/// `follow_links` follows `dwarf::linked_debug_image`: the checksum-verified file,
/// the caller when no link is selected, or no image-content sentence when the
/// decoder rejects the link before it reads any image.
fn dwarf_zstd_limits(image:&Image,follow_links:bool)->Vec<String>{
    if !follow_links{return unhandled_zstd_limitations(image);}
    match selected_debug_image(image){
        Ok(Some(linked))=>unhandled_zstd_limitations(&linked),
        Ok(None)=>unhandled_zstd_limitations(image),
        Err(_)=>Vec::new(),
    }
}

/// Same acceptance as `dwarf::linked_debug_image`. `Ok(None)` is a missing section
/// or no checksum match. `Err` is a link the decoder rejects before reading the
/// caller, including `binary::read` failing on a checksum-valid candidate.
fn selected_debug_image(image:&Image)->Result<Option<Image>,String>{
    let Some(data)=image.sections.iter().find(|section|section.name==".gnu_debuglink").map(|section|image.bytes_for(section)) else{return Ok(None);};
    let Some(name_end)=data.iter().position(|byte|*byte==0) else{return Err("GNU debug-link name is not terminated".into());};
    if name_end==0{return Err("GNU debug-link name is empty".into());}
    let name=String::from_utf8_lossy(&data[..name_end]);
    let offset=(name_end+1+3)&!3;
    let crc_data=data.get(offset..offset+4).ok_or("GNU debug-link checksum is truncated")?;
    let crc_bytes:[u8;4]=crc_data.try_into().unwrap();
    let wanted=if image.little_endian{u32::from_le_bytes(crc_bytes)}else{u32::from_be_bytes(crc_bytes)};
    let file_name=std::path::Path::new(name.as_ref()).file_name().ok_or("GNU debug-link does not contain a file name")?;
    let parent=image.path.parent().unwrap_or_else(||std::path::Path::new("."));
    let mut candidates=vec![parent.join(file_name),parent.join(".debug").join(file_name)];
    if cfg!(unix){if let Ok(absolute)=image.path.strip_prefix("/"){candidates.push(std::path::PathBuf::from("/usr/lib/debug").join(absolute.parent().unwrap_or_else(||std::path::Path::new(""))).join(file_name));}}
    for candidate in candidates{
        let Ok(bytes)=std::fs::read(&candidate)else{continue;};
        if gnu_debug_crc32(&bytes)!=wanted{continue;}
        let debug=binary::read(candidate.to_str().ok_or("Debug-link path is not valid Unicode")?)?;
        return Ok(Some(debug));
    }
    Ok(None)
}

fn gnu_debug_crc32(data:&[u8])->u32{
    let mut crc=!0u32;
    for byte in data{crc^=u32::from(*byte);for _ in 0..8{crc=if crc&1!=0{0xedb8_8320^(crc>>1)}else{crc>>1};}}
    !crc
}

/// Limitation strings for ELF Zstandard debug sections the in-process decoder rejects.
/// Supported frames (no dictionary id, windowLog at most 27) add nothing: the original
/// objdump dwarf limitations do not mention them either. Dictionary ids and a window
/// descriptor exponent above 17 are the frames `dwarf::decompress_zstd` does not decode.
fn unhandled_zstd_limitations(image:&Image)->Vec<String>{
    if image.format!="elf"{return Vec::new();}
    let mut dictionary=false;
    let mut window=false;
    for section in &image.sections{
        if section.flags&0x800==0||!section.name.starts_with(".debug_"){continue;}
        let raw=image.bytes_for(section);
        let header=if image.bits==64{24}else{12};
        if raw.len()<header{continue;}
        let Some(compression)=read_u32(raw,0,image.little_endian) else{continue;};
        if compression!=2{continue;}
        note_unhandled_zstd(&raw[header..],&mut dictionary,&mut window);
    }
    let mut limits=Vec::new();
    if dictionary{limits.push("zstd dictionary frames are not decoded.".into());}
    if window{limits.push("zstd window exceeds the supported size.".into());}
    limits
}

fn note_unhandled_zstd(data:&[u8],dictionary:&mut bool,window:&mut bool){
    let mut pos=0usize;
    while pos+4<=data.len(){
        let Ok(magic_bytes)=data[pos..pos+4].try_into() else{return;};
        let magic=u32::from_le_bytes(magic_bytes);
        if magic&0xFFFF_FFF0==0x184D2A50{
            let Some(size_bytes)=data.get(pos+4..pos+8).and_then(|bytes|bytes.try_into().ok()) else{return;};
            let size=u32::from_le_bytes(size_bytes) as usize;
            pos=match pos.checked_add(8+size){Some(next) if next<=data.len()=>next,_=>return};
            continue;
        }
        if magic!=0xFD2FB528{return;}
        let Some(desc)=data.get(pos+4).copied() else{return;};
        if desc&0x08!=0{return;}
        let mut at=pos+5;
        let single=desc&0x20!=0;
        if !single{
            let Some(descriptor)=data.get(at).copied() else{return;};
            at+=1;
            if u32::from(descriptor>>3)>17{*window=true;}
        }
        let did_len=[0usize,1,2,4][usize::from(desc&3)];
        let Some(id_bytes)=data.get(at..at+did_len) else{return;};
        let mut did=0u32;
        for (index,byte) in id_bytes.iter().enumerate(){did|=u32::from(*byte)<< (8*index);}
        if did!=0{*dictionary=true;}
        at+=did_len;
        let fcs_len=match desc>>6{0=>if single{1}else{0},1=>2,2=>4,_=>8};
        at+=fcs_len;
        let Some(next)=skip_zstd_blocks(data,at,desc&0x04!=0) else{return;};
        pos=next;
    }
}

fn skip_zstd_blocks(data:&[u8],mut at:usize,checksum:bool)->Option<usize>{
    loop{
        let header=data.get(at..at.checked_add(3)?)?;
        let raw=u32::from(header[0])|(u32::from(header[1])<<8)|(u32::from(header[2])<<16);
        at+=3;
        let last=raw&1==1;
        let kind=(raw>>1)&3;
        let size=(raw>>3) as usize;
        at=match kind{
            0=>at.checked_add(size)?,
            1=>at.checked_add(1)?,
            2=>at.checked_add(size)?,
            _=>return None,
        };
        if at>data.len(){return None;}
        if last{break;}
    }
    if checksum{at=at.checked_add(4)?;}
    if at>data.len(){None}else{Some(at)}
}

fn read_u32(bytes:&[u8],at:usize,little:bool)->Option<u32>{
    let raw=bytes.get(at..at.checked_add(4)?)?;
    let bytes:[u8;4]=raw.try_into().ok()?;
    Some(if little{u32::from_le_bytes(bytes)}else{u32::from_be_bytes(bytes)})
}
