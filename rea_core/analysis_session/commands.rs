use super::{binary::{self,Image,Section,Symbol}, *};
use crate::Json;
use std::time::Instant;

pub(super) fn execute(args:&Json)->Result<Json,String>{
    let allowed=["path","command","asm_arch","asm_bits","asm_cpu","base_address","command_timeout_ms","max_output_bytes"];
    let fields=match args{Json::Obj(m)=>m,_=>return Err("Expected object".into())};
    if let Some(key)=fields.keys().find(|k|!allowed.contains(&k.as_str())){return Err(format!("Unexpected argument {key}"));}
    let path=text(args,"path").ok_or("path is required")?;
    if path.is_empty()||has_nul(path){return Err(input_error("execute_rizin_command","Analysis input is invalid. Check the arguments and try again.","Provide a non-empty local file path.",vec![("path".into(),"invalid_value".into(),"path must be a non-empty string without NUL bytes".into())]).string());}
    let command=text(args,"command").ok_or("command is required")?;
    if command.is_empty(){return error_result(input_error("execute_rizin_command","Analysis input is invalid. Check the arguments and try again.","Provide a non-empty single-line command.",vec![("command".into(),"invalid_value".into(),"command must contain at least 1 character".into())]));}
    if command.contains(['\n','\r'])||has_nul(command){return error_result(input_error("execute_rizin_command","Analysis input is invalid. Check the arguments and try again.","Provide a single-line command without NUL bytes.",vec![("command".into(),"invalid_value".into(),"command must not contain CR, LF, or NUL bytes".into())]));}
    for key in ["asm_arch","asm_cpu"]{if field(args,key).is_some(){let value=text(args,key).ok_or_else(||format!("{key} must be text"))?;if !valid_arch_token(value){return Err(format!("{key} has an invalid value"));}}}
    if field(args,"asm_bits").is_some(){let bits=integer(args,"asm_bits").ok_or("asm_bits must be an integer")?;if !(1..=64).contains(&bits){return Err("asm_bits must be between 1 and 64".into());}}
    if let Some(raw)=text(args,"base_address"){if raw.len()<3||raw.len()>18||!raw.starts_with("0x")||!raw[2..].bytes().all(|b|b.is_ascii_hexdigit()){return Err("base_address must be 0x-prefixed hexadecimal with 1 to 16 digits".into());}}else if field(args,"base_address").is_some(){return Err("base_address must be text".into());}
    let timeout=integer(args,"command_timeout_ms").unwrap_or(120_000);
    if timeout==0||timeout>2_147_483_647{return Err("command_timeout_ms must be between 1 and 2147483647".into());}
    let max_output=integer(args,"max_output_bytes").unwrap_or(16*1024*1024);
    if max_output==0||max_output>44_651_859{return Err("max_output_bytes must be between 1 and 44651859".into());}
    let started=Instant::now();
    let mut image=binary::read(path)?;
    let before_sha=image.digest();
    apply_raw_mapping(args,&mut image)?;
    let mut analysis=image.clone();
    if field(args,"base_address").is_none(){
        if let Some(arch)=text(args,"asm_arch"){analysis.architecture=arch.to_ascii_lowercase();}
        if let Some(bits)=integer(args,"asm_bits"){analysis.bits=bits as u8;}
    }
    // The command runs inside this process against REA's own decoder and image
    // reader. No external analysis program is launched, configured, or read.
    let (mut stdout,mut stderr,completion)=run_commands(&mut image,&mut analysis,command,args,timeout,started);
    let exit_code=if completion=="unknown"{-1}else{0};
    let was_truncated=stdout.len().saturating_add(stderr.len())>max_output as usize;
    if was_truncated {
        let room=max_output as usize;
        if stdout.len()>room{stdout=truncate_utf8(&stdout,room);stderr.clear();}
        else{stderr=truncate_utf8(&stderr,room-stdout.len());}
    }
    let completion=if was_truncated {"unknown"} else {completion};
    let elapsed=started.elapsed().as_millis() as u64;
    let after_bytes=std::fs::read(&image.path).map_err(|e|format!("{}: {e}",image.path.display()))?;
    image.bytes=after_bytes.clone();
    let after_sha=crate::cdp_client::sha256_hex(&after_bytes);
    let raw_fields=vec![("stdout",s(&stdout)),("stderr",s(&stderr)),("exit_code",n(exit_code)),("elapsed_ms",n(elapsed)),("artifact_sha256_after",s(&after_sha))];
    let raw=object(raw_fields);
    let normalized=command_summary("execute_rizin_command",command,&stdout,&stderr,exit_code,completion,was_truncated,&before_sha,&after_sha);
    let mut limitations=vec!["Analysis was performed by the in-process decoder and image reader; provider plug-ins and commands outside the native command set are not invoked.".to_string()];
    if image.bits==0 {limitations.push("The input is a raw or unrecognized image; mapping and architecture use the caller's raw-image settings.".into());}
    if text(args,"asm_cpu").is_some(){limitations.push("CPU-specific feature variants are not modeled by the in-process decoder; asm_cpu is recorded but does not alter decoding.".into());}
    if was_truncated{limitations.push("Captured command output reached max_output_bytes; retained output is a prefix and completion is unknown.".into());}
    Ok(native_analysis_evidence(&image,args.clone(),normalized,raw,limitations))
}

/// The provider that produced the observation: REA's own in-process analysis
/// engine. The shared envelope builder derives a provider name from a
/// two-case map that cannot name a native engine, so the stamp is set here.
const NATIVE_ANALYSIS_PROVIDER_ID:&str="rea-native-analysis";
const NATIVE_ANALYSIS_PROVIDER_NAME:&str="REA native analysis engine";
fn native_analysis_evidence(image:&Image,parameters:Json,normalized:Json,raw:Json,limitations:Vec<String>)->Json{
    // The provider is one of the record's semantic fields, so it is settled
    // before the record is sealed: a record sealed under one provider and
    // published under another is a record no verifier can authenticate.
    file_evidence(image,"execute_rizin_command",parameters,object(vec![
        ("id",s(NATIVE_ANALYSIS_PROVIDER_ID)),("name",s(NATIVE_ANALYSIS_PROVIDER_NAME)),("version",s("1"))]),normalized,raw,limitations)
}

fn valid_arch_token(value:&str)->bool{let mut chars=value.chars();let Some(first)=chars.next()else{return false};first.is_ascii_alphanumeric()&&chars.all(|c|c.is_ascii_alphanumeric()||matches!(c,'+'|'-'|'.'|'_'))}

fn apply_raw_mapping(args:&Json,image:&mut Image)->Result<(),String>{
    let Some(base)=text(args,"base_address") else{return Ok(())};
    let Some(digits)=base.strip_prefix("0x") else{return Err("base_address must be 0x-prefixed hexadecimal".into())};
    let address=u64::from_str_radix(digits,16).map_err(|_|"base_address must fit in 64 bits")?;
    let bits=integer(args,"asm_bits").unwrap_or(64) as u8;
    if bits==0||bits>64{return Err("asm_bits must be between 1 and 64".into());}
    image.format="raw-binary".into(); image.architecture=text(args,"asm_arch").unwrap_or(if bits==64{"x86-64"}else{"i386"}).to_ascii_lowercase();
    image.bits=bits; image.image_base=address; image.entry=address; image.machine=0;
    image.sections=vec![Section{name:"raw".into(),kind:1,flags:4,address,offset:0,size:image.bytes.len() as u64,virtual_size:image.bytes.len() as u64,file_size:image.bytes.len() as u64,entry_size:1,executable:true}];
    image.symbols.clear(); image.relocations.clear(); Ok(())
}

fn run_commands(image:&mut Image,analysis:&mut Image,source:&str,args:&Json,timeout_ms:u64,started:Instant)->(String,String,&'static str){
    let mut out=String::new(); let mut err=String::new(); let mut status="complete";
    let statements=split_statements(source);
    for (index,line) in statements.iter().enumerate(){
        if line.trim().is_empty(){continue;}
        if started.elapsed().as_millis()>=timeout_ms as u128 {
            err=format!("ERROR: command timed out after {timeout_ms} ms\n");
            status="unknown";
            break;
        }
        match run_one(image,analysis,line.trim(),args){
            Ok(text)=>{if !text.is_empty(){if !out.is_empty(){out.push('\n');}out.push_str(&text);}}
            Err((reason,command))=>{
                err=format!("ERROR: {}\n",match reason.as_str(){"unknown_command"=>format!("Command '{}' does not exist.",command),"wrong_argument_count"=>format!("Wrong number of arguments passed to `{}`, see its help with `{}?`",command,command),_=>format!("core: Error while executing command: {reason}")});
                status="rejected"; let _=index; break;
            }
        }
    }
    (out,err,status)
}

fn split_statements(input:&str)->Vec<String>{
    let mut out=Vec::new();let mut buf=String::new();let mut quote=None;let mut escaped=false;
    for c in input.chars(){if escaped{buf.push(c);escaped=false;continue;} if c=='\\'{buf.push(c);escaped=true;continue;}
        if let Some(q)=quote{buf.push(c);if c==q{quote=None;}continue;} if c=='\''||c=='"'{quote=Some(c);buf.push(c);continue;}
        if c==';'||c=='\n'||c=='\r'{out.push(std::mem::take(&mut buf));}else{buf.push(c);}}
    out.push(buf);out
}

/// The complete command surface of REA's in-process analysis engine. It is
/// the whole set of statements this tool accepts; nothing else is dispatched.
const NATIVE_ANALYSIS_COMMAND_HELP:&str="\
Native analysis commands:
  ? | ?v | ?V                 show this command set
  e [key[=value]]             read or set the selected analysis settings
  s [address]                 seek to an address
  i | ij                      file information
  iI | iIj                    file header
  iS | iSj                    sections
  is | isj                    symbols
  ie | iej                    entry points
  ii | iij                    imports
  iR | iRj                    relocations
  afl | aflj                  function list
  aa | aaa | aap              run the native function discovery
  af | afi                    function information
  pdf | pd | pD | pdc         disassemble
  px | x                      hex dump
  p8                          print bytes
  ps | psw                    print string
  iz | izz | izj | izzj      strings
  axt | axtj                  references to an address
  agf | agfj                  call graph
  afbj                        basic block graph
  om | oml                    memory map
  wx | w                      write bytes
  q | q!                      stop
";

fn run_one(image:&mut Image,analysis:&mut Image,line:&str,args:&Json)->Result<String,(String,String)>{
    if line=="?"||line=="?V"||line=="?v" {return Ok(NATIVE_ANALYSIS_COMMAND_HELP.to_string());}
    let (cmd,rest)=line.split_once(char::is_whitespace).map(|(a,b)|(a,b.trim())).unwrap_or((line,""));
    if cmd=="e" {return env_command(rest,args);}
    if cmd=="s" {let addr=address_from(rest).unwrap_or(image.entry);return Ok(format!("0x{addr:x}"));}
    if cmd=="i"||cmd=="ij" {return Ok(display_json(image_info(image,cmd=="ij")));}
    if cmd=="iI"||cmd=="iIj" {return Ok(display_json(image_header(image,cmd.ends_with('j'))));}
    if cmd=="iS"||cmd=="iSj" {return Ok(display_json(section_listing(image,cmd.ends_with('j'))));}
    if cmd=="is"||cmd=="isj" {return Ok(display_json(symbol_listing(image,cmd.ends_with('j'))));}
    if cmd=="ie"||cmd=="iej" {return Ok(display_json(entry_listing(image,cmd.ends_with('j'))));}
    if cmd=="ii"||cmd=="iij" {return Ok(display_json(import_listing(image,cmd.ends_with('j'))));}
    if cmd=="iR"||cmd=="iRj" {return Ok(display_json(relocation_listing(image,cmd.ends_with('j'))));}
    if cmd=="afl"||cmd=="aflj" {return Ok(display_json(function_listing(analysis,cmd.ends_with('j'))));}
    if cmd=="aaa"||cmd=="aa"||cmd=="aap" {let functions=discover_functions(analysis);return Ok(format!("Analyzed {} executable sections and {} function entries.",analysis.executable_sections().count(),functions.len()));}
    if cmd=="af"||cmd=="afi" {let addr=address_from(rest).unwrap_or(analysis.entry);return Ok(function_info(analysis,addr));}
    if cmd=="pdf"||cmd=="pd"||cmd=="pD"||cmd=="pdc" {
        let (count,address)=parse_count_address(rest,if cmd=="pdf"{128}else{16},analysis.entry).unwrap_or((if cmd=="pdf"{128}else{16},analysis.entry));
        return disassemble(analysis,address,count,cmd=="pdc").map_err(|e|(e,cmd.to_string()));
    }
    if cmd=="px"||cmd=="x" {let (count,address)=parse_count_address(rest,64,image.entry).unwrap_or((64,image.entry));return Ok(hexdump(image,address,count));}
    if cmd=="p8" {let (count,address)=parse_count_address(rest,16,image.entry).unwrap_or((16,image.entry));return Ok(bytes_at(image,address,count).map_err(|error|(error,cmd.to_string()))?.iter().map(|byte|format!("{byte:02x}")).collect());}
    if cmd=="ps" {let (count,address)=parse_count_address(rest,256,image.entry).unwrap_or((256,image.entry));let bytes=bytes_at(image,address,count.min(65_536)).map_err(|error|(error,cmd.to_string()))?;let end=bytes.iter().position(|byte|*byte==0).unwrap_or(bytes.len());return Ok(String::from_utf8_lossy(&bytes[..end]).into_owned());}
    if cmd=="psw" {let (count,address)=parse_count_address(rest,128,image.entry).unwrap_or((128,image.entry));let bytes=bytes_at(image,address,count.saturating_mul(2).min(131_072)).map_err(|error|(error,cmd.to_string()))?;let mut units=Vec::new();for pair in bytes.chunks_exact(2){let unit=if image.little_endian{u16::from_le_bytes([pair[0],pair[1]])}else{u16::from_be_bytes([pair[0],pair[1]])};if unit==0{break;}units.push(unit);}return Ok(String::from_utf16_lossy(&units));}
    if cmd=="iz"||cmd=="izz"||cmd=="izj"||cmd=="izzj" {return Ok(display_json(strings_listing(image,cmd.ends_with('j'))));}
    if cmd=="axt"||cmd=="axtj" {let addr=address_from(rest).unwrap_or(analysis.entry);return Ok(display_json(xrefs_to(analysis,addr,cmd.ends_with('j'))));}
    if cmd=="agf"||cmd=="agfj" {let addr=address_from(rest).unwrap_or(analysis.entry);return Ok(display_json(call_graph(analysis,addr,cmd.ends_with('j'))));}
    if cmd=="afbj" {let addr=address_from(rest).unwrap_or(analysis.entry);return Ok(display_json(cfg(analysis,addr)));}
    if cmd=="om"||cmd=="oml" {return Ok(image.executable_sections().map(|sec|format!("0x{:x} 0x{:x} {}",sec.address,sec.size,sec.name)).collect::<Vec<_>>().join("\n"));}
    if cmd=="wx"||cmd=="w" {let output=patch_bytes(analysis,rest).map_err(|e|(e,cmd.into()))?;image.bytes=analysis.bytes.clone();return Ok(output);}
    if cmd=="q"||cmd=="q!" {return Ok(String::new());}
    Err(("unknown_command".into(),cmd.to_string()))
}

fn display_json(value:Json)->String{match value{Json::Str(text)=>text,other=>other.string()}}

fn env_command(rest:&str,args:&Json)->Result<String,(String,String)>{
    let (key,value)=rest.split_once('=').unwrap_or((rest,""));
    let key=key.trim();let value=value.trim();
    let current=match key {"asm.arch"=>text(args,"asm_arch").unwrap_or("x86-64"),"asm.bits"=>return Ok(integer(args,"asm_bits").unwrap_or(64).to_string()),"asm.cpu"=>text(args,"asm_cpu").unwrap_or("generic"),"asm.os"=>std::env::consts::OS,_=>return Err(("unknown_command".into(),format!("e {key}")))};
    if value.is_empty(){Ok(current.to_string())}else{Ok(format!("{key} = {value}"))}
}

fn image_info(image:&Image,json:bool)->Json{
    let fields=vec![("format",s(&image.format)),("file",s(image.file_name())),("architecture",s(&image.architecture)),("bits",n(image.bits)),("endian",s(if image.little_endian{"little"}else{"big"})),("base",s(format!("0x{:x}",image.image_base))), ("entry",s(format!("0x{:x}",image.entry))), ("size",n(image.bytes.len()))];
    if json {object(fields)} else{s(format!("{} {}-bit {}-endian\nfile: {}\nsize: {}\nbase: 0x{:x}\nentry: 0x{:x}",image.format,image.bits,if image.little_endian{"little"}else{"big"},image.path.display(),image.bytes.len(),image.image_base,image.entry))}
}
fn image_header(image:&Image,json:bool)->Json{
    let value=object(vec![("format",s(&image.format)),("arch",s(&image.architecture)),("bits",n(image.bits)),("machine",n(image.machine)),("entry",s(format!("0x{:x}",image.entry))),("base",s(format!("0x{:x}",image.image_base))),("endian",s(if image.little_endian{"little"}else{"big"}))]);
    if json{value}else{s(format!("format {}\narch {}\nbits {}\nendian {}\nimage base 0x{:x}\nentry 0x{:x}",image.format,image.architecture,image.bits,if image.little_endian{"little"}else{"big"},image.image_base,image.entry))}
}
fn section_listing(image:&Image,json:bool)->Json{
    let rows=image.sections.iter().map(|sec|object(vec![("name",s(&sec.name)),("vaddr",s(format!("0x{:x}",sec.address))), ("paddr",n(sec.offset)),("size",n(sec.size)),("perm",s(format!("{}{}{}",if sec.executable{'x'}else{'-'},if sec.flags&1!=0{'w'}else{'-'},if sec.flags&2!=0{'r'}else{'-'})))] )).collect::<Vec<_>>();
    if json{Json::Arr(rows)}else{s(image.sections.iter().enumerate().map(|(i,sec)|format!("{} 0x{:016x} 0x{:08x} 0x{:08x} {}",i,sec.address,sec.offset,sec.size,sec.name)).collect::<Vec<_>>().join("\n"))}
}
fn symbol_listing(image:&Image,json:bool)->Json{
    let rows=image.symbols.iter().map(|sym|object(vec![("name",s(&sym.name)),("vaddr",s(format!("0x{:x}",sym.address))), ("size",n(sym.size)),("type",s(if sym.function{"FUNC"}else{"OBJECT"}))])).collect::<Vec<_>>();
    if json{Json::Arr(rows)}else{s(image.symbols.iter().map(|sym|format!("0x{:016x} {}{}",sym.address,if sym.function{"func "}else{""},sym.name)).collect::<Vec<_>>().join("\n"))}
}
fn entry_listing(image:&Image,json:bool)->Json{if json{Json::Arr(vec![object(vec![("vaddr",s(format!("0x{:x}",image.entry))),("type",s("program"))])])}else{s(format!("0x{:x} entry0",image.entry))}}
fn import_listing(image:&Image,json:bool)->Json{
    let rows=image.symbols.iter().filter(|sym|sym.address==0).map(|sym|object(vec![("name",s(&sym.name)),("type",s("symbol"))])).collect::<Vec<_>>();
    if json{Json::Arr(rows)}else{s(rows.iter().filter_map(|r|r.get("name").ok()?.text().ok()).map(|name|format!("{name}")).collect::<Vec<_>>().join("\n"))}
}
fn relocation_listing(image:&Image,json:bool)->Json{
    let rows=image.relocations.iter().map(|rel|object(vec![
        ("section",s(&rel.section)),("vaddr",s(format!("0x{:x}",rel.address))),
        ("type",n(rel.kind)),("symbol",s(&rel.symbol)),
        ("addend",rel.addend.map(n).unwrap_or(Json::Null)),
    ])).collect::<Vec<_>>();
    if json { Json::Arr(rows) }
    else { s(image.relocations.iter().map(|rel|format!("0x{:016x} R_{} {}{} [{}]",rel.address,rel.kind,rel.symbol,rel.addend.map(|value|format!("{value:+}")).unwrap_or_default(),rel.section)).collect::<Vec<_>>().join("\n")) }
}

fn discover_functions(image:&Image)->Vec<Symbol>{
    let mut out=image.symbols.iter().filter(|s|s.function&&s.address!=0).cloned().collect::<Vec<_>>();
    if image.entry!=0&&!out.iter().any(|s|s.address==image.entry){out.push(Symbol{name:"entry0".into(),address:image.entry,size:0,section:image.section_at(image.entry).and_then(|s|image.sections.iter().position(|x|std::ptr::eq(x,s))),function:true,binding:0});}
    if image.format=="pe"{
        for pdata in image.sections.iter().filter(|section|section.name==".pdata"){
            let bytes=image.bytes_for(pdata);
            if image.architecture.contains("x86-64"){
                for record in bytes.chunks_exact(12){let begin=binary::rd32(record,0,true).unwrap_or(0) as u64;let end=binary::rd32(record,4,true).unwrap_or(0) as u64;if begin==0||end<=begin{continue;}let address=image.image_base.saturating_add(begin);if image.section_at(address).is_some_and(|section|section.executable)&&!out.iter().any(|function|function.address==address){let section=image.sections.iter().position(|candidate|address>=candidate.address&&address<candidate.address.saturating_add(candidate.size));out.push(Symbol{name:format!("fcn.{address:x}"),address,size:end-begin,section,function:true,binding:0});}}
            }else if image.architecture.contains("aarch64")||image.architecture.contains("arm64"){
                for record in bytes.chunks_exact(8){let begin=binary::rd32(record,0,true).unwrap_or(0) as u64;if begin==0{continue;}let address=image.image_base.saturating_add(begin);if image.section_at(address).is_some_and(|section|section.executable)&&!out.iter().any(|function|function.address==address){let section=image.sections.iter().position(|candidate|address>=candidate.address&&address<candidate.address.saturating_add(candidate.size));out.push(Symbol{name:format!("fcn.{address:x}"),address,size:0,section,function:true,binding:0});}}
            }
        }
    }
    for sec in image.executable_sections(){
        let bytes=image.bytes_for(sec);let mut at=0usize;
        while at<bytes.len(){let addr=sec.address.saturating_add(at as u64);match decode_call_target(image,&bytes[at..],addr){Ok((len,Some(dest)))=>{if image.section_at(dest).is_some_and(|s|s.executable)&&!out.iter().any(|x|x.address==dest){out.push(Symbol{name:format!("fcn.{dest:x}"),address:dest,size:0,section:image.sections.iter().position(|x|x.executable&&dest>=x.address&&dest<x.address.saturating_add(x.size)),function:true,binding:0});}at=at.saturating_add(len.max(1));},Ok((len,None))=>at=at.saturating_add(len.max(1)),Err(_)=>at+=1,}}
    }
    out.sort_by_key(|s|s.address);out.dedup_by_key(|s|s.address);out
}
fn function_listing(image:&Image,json:bool)->Json{
    let funcs=discover_functions(image);
    if json{return Json::Arr(funcs.iter().map(|f|object(vec![("offset",s(format!("0x{:x}",f.address))),("name",s(&f.name)),("size",n(f.size)),("type",s("fcn"))])).collect());}
    s(funcs.iter().map(|f|format!("0x{:016x} {} {}",f.address,f.size,f.name)).collect::<Vec<_>>().join("\n"))
}
fn function_info(image:&Image,address:u64)->String{
    let func=discover_functions(image).into_iter().filter(|f|f.address<=address).max_by_key(|f|f.address);
    match func{Some(f)=>format!("name: {}\naddr: 0x{:x}\nsize: {}\nbits: {}",f.name,f.address,f.size,image.bits),None=>format!("No function starts before 0x{address:x}")}
}

fn parse_count_address(rest:&str,default_count:usize,default_address:u64)->Option<(usize,u64)>{
    let (before,after)=rest.split_once('@').map(|(a,b)|(a.trim(),Some(b.trim()))).unwrap_or((rest.trim(),None));
    let tokens=before.split_whitespace().collect::<Vec<_>>();let mut count=default_count;let mut next=0usize;
    if let Some(first)=tokens.first(){if let Ok(value)=first.parse::<usize>(){count=value;next=1;}}
    let address=if let Some(raw)=after{Some(parse_num(raw)?)}else{tokens.get(next).and_then(|value|parse_num(value))};
    if !before.is_empty()&&address.is_none()&&next==0{return None;}
    Some((count,address.unwrap_or(default_address)))
}
fn address_from(rest:&str)->Option<u64>{rest.rsplit_once('@').and_then(|x|parse_num(x.1.trim())).or_else(||rest.split_whitespace().find_map(parse_num))}
fn parse_num(s:&str)->Option<u64>{let s=s.trim().trim_matches(',');if let Some(x)=s.strip_prefix("0x").or_else(||s.strip_prefix("0X")){u64::from_str_radix(x,16).ok()}else{s.parse().ok()}}

#[derive(Clone,Copy)]
enum ControlFlow{Call(Option<u64>),Jump{target:Option<u64>,conditional:bool},Return,Terminal,Other}
fn decode_control(image:&Image,bytes:&[u8],address:u64)->Result<(usize,ControlFlow),String>{
    if image.architecture.contains("x86")||image.architecture=="i386"||image.architecture.starts_with("pe-machine") {
        let machine=match image.bits{16=>crate::x86_decode::Machine::Bits16,32=>crate::x86_decode::Machine::Bits32,_=>crate::x86_decode::Machine::Bits64};
        let ins=crate::x86_decode::decode(bytes,machine,address)?;
        let flow=match ins.flow{crate::x86_decode::Flow::Call{target,..}=>ControlFlow::Call(target),crate::x86_decode::Flow::Jump{conditional,target,..}=>ControlFlow::Jump{target,conditional},crate::x86_decode::Flow::Return=>ControlFlow::Return,crate::x86_decode::Flow::Terminal=>ControlFlow::Terminal,crate::x86_decode::Flow::Fallthrough=>ControlFlow::Other};
        Ok((ins.length,flow))
    } else if image.architecture.contains("aarch64")||image.architecture.contains("arm64") {
        if bytes.len()<4{return Err("truncated instruction".into());}
        let word=read_u32(image,&bytes[..4]);let ins=crate::a64_decode::decode(word,address);
        let target=ins.flow.destinations.first().copied();
        let flow=match ins.flow.kind{"call"=>ControlFlow::Call(target),"jump"=>ControlFlow::Jump{target,conditional:ins.flow.conditional},"return"=>ControlFlow::Return,"terminal"=>ControlFlow::Terminal,_=>ControlFlow::Other};
        Ok((4,flow))
    } else if (image.architecture.starts_with("arm")&&!image.architecture.contains("64"))||image.architecture=="riscv"||image.architecture.starts_with("riscv-") {
        let ins=super::arch_decode::decode(&image.architecture,image.bits,image.little_endian,bytes,address)?;
        let flow=match ins.flow{super::arch_decode::Flow::Call(target)=>ControlFlow::Call(target),super::arch_decode::Flow::Jump{target,conditional}=>ControlFlow::Jump{target,conditional},super::arch_decode::Flow::Return=>ControlFlow::Return,super::arch_decode::Flow::Terminal=>ControlFlow::Terminal,super::arch_decode::Flow::Other=>ControlFlow::Other};
        Ok((ins.length,flow))
    } else {Err(format!("no native decoder is available for {}",image.architecture))}
}
fn read_u32(image:&Image,bytes:&[u8])->u32{if image.little_endian{u32::from_le_bytes(bytes[..4].try_into().unwrap())}else{u32::from_be_bytes(bytes[..4].try_into().unwrap())}}
fn decode_one(image:&Image,bytes:&[u8],address:u64)->Result<(usize,Option<u64>),String>{
    let (len,flow)=decode_control(image,bytes,address)?;let target=match flow{ControlFlow::Call(t)|ControlFlow::Jump{target:t,..}=>t,_=>None};Ok((len,target))
}
fn decode_call_target(image:&Image,bytes:&[u8],address:u64)->Result<(usize,Option<u64>),String>{
    let (len,flow)=decode_control(image,bytes,address)?;Ok((len,match flow{ControlFlow::Call(target)=>target,_=>None}))
}
fn disassemble(image:&Image,address:u64,count:usize,pseudocode:bool)->Result<String,String>{
    let sec=image.section_at(address).ok_or_else(||format!("address 0x{address:x} is not mapped in an executable section"))?;
    if !sec.executable{return Err(format!("address 0x{address:x} is not executable"));}
    let offset=usize::try_from(address-sec.address).map_err(|_|"address is outside the native image")?;
    let bytes=image.bytes_for(sec).get(offset..).ok_or("address has no file-backed bytes")?;
    let mut lines=Vec::new();let mut at=0usize;let n=count.min(4096);
    for _ in 0..n {
        if at>=bytes.len(){break;}
        let pc=address.saturating_add(at as u64);
        let decoded=if image.architecture.contains("aarch64")||image.architecture.contains("arm64") {
            if bytes.len()-at<4{break;}let word=read_u32(image,&bytes[at..at+4]);let ins=crate::a64_decode::decode(word,pc);Ok((4,ins.mnemonic,ins.text,ins.flow.destinations.first().copied()))
        }else if (image.architecture.starts_with("arm")&&!image.architecture.contains("64"))||image.architecture=="riscv"||image.architecture.starts_with("riscv-") {
            super::arch_decode::decode(&image.architecture,image.bits,image.little_endian,&bytes[at..],pc).map(|ins|(ins.length,ins.mnemonic,ins.text,ins.target))
        }else{
            let machine=match image.bits{16=>crate::x86_decode::Machine::Bits16,32=>crate::x86_decode::Machine::Bits32,_=>crate::x86_decode::Machine::Bits64};
            crate::x86_decode::decode(&bytes[at..],machine,pc).map(|ins|{let target=match ins.flow{crate::x86_decode::Flow::Call{target,..}|crate::x86_decode::Flow::Jump{target,..}=>target,_=>None};(ins.length,ins.mnemonic,ins.text,target)})
        };
        let Ok((len,mnemonic,assembly,target))=decoded else {lines.push(format!("0x{pc:x}  .byte 0x{:02x}",bytes[at]));at+=1;continue;};
        let raw=bytes.get(at..at.saturating_add(len)).unwrap_or(&[]).iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join(" ");
        if pseudocode {
            let pseudo=if mnemonic.starts_with('j') {format!("if (...) goto loc_{:x};",target.unwrap_or(pc))}else if mnemonic.starts_with("call")||mnemonic=="bl" {format!("call sub_{:x}();",target.unwrap_or(pc))}else if mnemonic.starts_with("ret") {"return;".into()}else{format!("{};",assembly)};
            lines.push(format!("0x{pc:x}: {pseudo}"));
        } else {lines.push(format!("0x{pc:016x}  {:<32}  {assembly}",raw));}
        at=at.saturating_add(len.max(1));
        if pseudocode&& (mnemonic.starts_with("ret")||mnemonic=="ud2"||mnemonic=="hlt") {break;}
    }
    if lines.is_empty(){return Err("no instructions are mapped at the selected address".into());}
    Ok(lines.join("\n"))
}
fn hexdump(image:&Image,address:u64,count:usize)->String{
    let Some(sec)=image.section_at(address) else{return format!("Address 0x{address:x} is not mapped.")};
    let Some(off)=usize::try_from(address-sec.address).ok() else{return String::new()};let bytes=image.bytes_for(sec).get(off..).unwrap_or(&[]);let selected=bytes.iter().copied().take(count.min(4096)).collect::<Vec<_>>();let mut rows=Vec::new();
    for (i,chunk) in selected.chunks(16).enumerate(){let vals=chunk.iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join(" ");let asc=chunk.iter().map(|b|if (0x20..=0x7e).contains(b){*b as char}else{'.'}).collect::<String>();rows.push(format!("0x{:08x}  {:<47}  {}",address+(i*16) as u64,vals,asc));}rows.join("\n")
}
fn bytes_at(image:&Image,address:u64,count:usize)->Result<&[u8],String>{
    let section=image.section_at(address).ok_or_else(||format!("Address 0x{address:x} is not mapped."))?;
    let offset=usize::try_from(address-section.address).map_err(|_|"address is outside the image")?;
    let data=image.bytes_for(section).get(offset..).unwrap_or(&[]);
    Ok(&data[..data.len().min(count)])
}
fn strings_listing(image:&Image,json:bool)->Json{
    let mut rows=Vec::new();for sec in &image.sections{let bytes=image.bytes_for(sec);let mut i=0;while i<bytes.len(){if !bytes[i].is_ascii_graphic()&&bytes[i]!=b' '{i+=1;continue;}let start=i;while i<bytes.len()&&(bytes[i].is_ascii_graphic()||bytes[i]==b' '){i+=1;}if i-start>=4{rows.push((sec.address+start as u64,String::from_utf8_lossy(&bytes[start..i]).into_owned()));}}
        for parity in 0..2{let mut at=parity;while at+1<bytes.len(){let start=at;let mut units=Vec::new();while at+1<bytes.len(){let pair=[bytes[at],bytes[at+1]];let unit=if image.little_endian{u16::from_le_bytes(pair)}else{u16::from_be_bytes(pair)};if unit==0{break;}let character=if (0xd800..=0xdbff).contains(&unit){if at+3>=bytes.len(){break;}let low_pair=[bytes[at+2],bytes[at+3]];let low=if image.little_endian{u16::from_le_bytes(low_pair)}else{u16::from_be_bytes(low_pair)};if !(0xdc00..=0xdfff).contains(&low){break;}units.push(unit);units.push(low);at+=4;let point=0x10000+(((unit as u32-0xd800)<<10)|(low as u32-0xdc00));char::from_u32(point).unwrap()}else{if (0xdc00..=0xdfff).contains(&unit){break;}units.push(unit);at+=2;char::from_u32(unit as u32).unwrap()};if character.is_control(){if unit>=0xd800{units.truncate(units.len().saturating_sub(2));}else{units.pop();}break;}}
                if units.len()>=4{rows.push((sec.address+start as u64,String::from_utf16_lossy(&units)));}
                at=at.saturating_add(2);
            }}
    }
    rows.sort_by_key(|(address,_)|*address);
    if json{Json::Arr(rows.into_iter().map(|(a,v)|object(vec![("vaddr",s(format!("0x{a:x}"))),("string",s(v))])).collect())}else{s(rows.into_iter().map(|(a,v)|format!("0x{a:016x} {}",v)).collect::<Vec<_>>().join("\n"))}
}
fn xrefs_to(image:&Image,address:u64,json:bool)->Json{
    let mut refs=Vec::new();for sec in image.executable_sections(){let bytes=image.bytes_for(sec);let mut at=0;while at<bytes.len(){let pc=sec.address+at as u64;match decode_one(image,&bytes[at..],pc){Ok((len,Some(dest)))=>{if dest==address{refs.push((pc,sec.name.clone()));}at+=len.max(1);},Ok((len,None))=>at+=len.max(1),Err(_)=>at+=1}}}
    if json{Json::Arr(refs.iter().map(|(a,nm)|object(vec![("from",s(format!("0x{a:x}"))),("section",s(nm))])).collect())}else{s(refs.iter().map(|(a,nm)|format!("0x{a:x} in {nm}")).collect::<Vec<_>>().join("\n"))}
}
fn call_graph(image:&Image,address:u64,json:bool)->Json{
    let (_,calls)=analyze_function(image,address);
    if json{Json::Arr(calls.iter().map(|a|object(vec![("offset",s(format!("0x{a:x}"))),("type",s("call"))])).collect())}else{s(calls.iter().map(|a|format!("0x{address:x} -> 0x{a:x}")).collect::<Vec<_>>().join("\n"))}
}
fn cfg(image:&Image,address:u64)->Json{let (blocks,_)=analyze_function(image,address);object(vec![("function",s(format!("0x{address:x}"))),("blocks",Json::Arr(blocks))])}
fn analyze_function(image:&Image,address:u64)->(Vec<Json>,Vec<u64>){
    use std::collections::{BTreeSet,VecDeque};
    let Some(first)=image.section_at(address).filter(|sec|sec.executable)else{return(Vec::new(),Vec::new())};
    let symbol=image.symbols.iter().find(|sym|sym.function&&sym.address==address&&sym.size>0);
    let inferred_end=symbol.map(|sym|address.saturating_add(sym.size)).unwrap_or_else(||image.symbols.iter().filter(|sym|sym.function&&sym.address>address).map(|sym|sym.address).min().unwrap_or_else(||first.address.saturating_add(first.size)));
    let mut pending=VecDeque::from([address]);let mut seen_blocks=BTreeSet::new();let mut seen_instructions=BTreeSet::new();let mut blocks=Vec::new();let mut calls=BTreeSet::new();
    while let Some(start)=pending.pop_front(){
        if !seen_blocks.insert(start){continue;}
        let Some(section)=image.section_at(start).filter(|sec|sec.executable)else{continue};
        let end=if start>=address&&start<inferred_end{inferred_end.min(section.address.saturating_add(section.size))}else{section.address.saturating_add(section.size)};
        let bytes=image.bytes_for(section);let Ok(mut pos)=usize::try_from(start.saturating_sub(section.address))else{continue};
        let mut pc=start;let mut instructions=Vec::new();let mut successors=BTreeSet::new();
        loop{
            if pc>=end||pos>=bytes.len()||!seen_instructions.insert(pc){break;}
            let Ok((len,flow))=decode_control(image,&bytes[pos..],pc)else{break;};if len==0{break;}
            instructions.push(object(vec![("address",s(format!("0x{pc:x}"))),("size",n(len))]));
            let next=pc.saturating_add(len as u64);pos=pos.saturating_add(len);
            match flow{
                ControlFlow::Call(Some(target))=>{calls.insert(target);pc=next;}
                ControlFlow::Call(None)|ControlFlow::Other=>pc=next,
                ControlFlow::Jump{target,conditional}=>{
                    if let Some(target)=target{successors.insert(target);pending.push_back(target);}
                    if conditional&&next<end{successors.insert(next);pending.push_back(next);}
                    pc=next;break;
                }
                ControlFlow::Return|ControlFlow::Terminal=>{pc=next;break;}
            }
        }
        if !instructions.is_empty(){blocks.push(object(vec![("start",s(format!("0x{start:x}"))),("end",s(format!("0x{pc:x}"))),("successors",Json::Arr(successors.iter().map(|target|s(format!("0x{target:x}"))).collect())),("instructions",Json::Arr(instructions))]));}
    }
    (blocks,calls.into_iter().collect())
}
fn patch_bytes(image:&mut Image,rest:&str)->Result<String,String>{
    let (hex,at)=rest.split_once('@').ok_or("write command requires bytes and @ address")?;let address=parse_num(at.trim()).ok_or("write address is invalid")?;let bytes=hex.split_whitespace().flat_map(|part|part.as_bytes().chunks(2).filter_map(|chunk|std::str::from_utf8(chunk).ok()).filter_map(|x|u8::from_str_radix(x,16).ok())).collect::<Vec<_>>();
    if bytes.is_empty(){return Err("write command contains no bytes".into());}let offset=image.file_offset(address).ok_or("write address is not file-backed")?;let end=offset.checked_add(bytes.len()).ok_or("write range overflows the file")?;if end>image.bytes.len(){return Err("write range extends beyond the file-backed image".into());}let mut file=std::fs::OpenOptions::new().write(true).open(&image.path).map_err(|e|e.to_string())?;use std::io::{Seek,SeekFrom,Write};file.seek(SeekFrom::Start(offset as u64)).map_err(|e|e.to_string())?;file.write_all(&bytes).map_err(|e|e.to_string())?;file.flush().map_err(|e|e.to_string())?;image.bytes[offset..end].copy_from_slice(&bytes);Ok(format!("wrote {} bytes at 0x{address:x}",bytes.len()))
}
fn truncate_utf8(value:&str,limit:usize)->String{let mut end=value.len().min(limit);while !value.is_char_boundary(end){end-=1;}value[..end].to_string()}
