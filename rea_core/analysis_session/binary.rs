//! In-process executable image reader used by the command and object views.
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct Section {
    pub name: String,
    pub kind: u32,
    pub flags: u64,
    pub address: u64,
    pub offset: u64,
    pub size: u64,
    pub virtual_size: u64,
    pub file_size: u64,
    pub entry_size: u64,
    pub executable: bool,
}

#[derive(Clone, Debug)]
pub struct Symbol {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub section: Option<usize>,
    pub function: bool,
    pub binding: u8,
}

#[derive(Clone, Debug)]
pub struct Relocation {
    pub section: String,
    pub address: u64,
    pub kind: u64,
    pub symbol: String,
    pub addend: Option<i64>,
}

#[derive(Clone, Debug)]
pub struct Image {
    pub path: PathBuf,
    pub bytes: Vec<u8>,
    pub format: String,
    pub architecture: String,
    pub bits: u8,
    pub little_endian: bool,
    pub image_base: u64,
    pub entry: u64,
    pub machine: u64,
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
    pub relocations: Vec<Relocation>,
}

pub fn read(path: &str) -> Result<Image, String> {
    let path_buf = PathBuf::from(path);
    let meta = fs::metadata(&path_buf).map_err(|e| format!("{path}: {e}"))?;
    if !meta.is_file() { return Err(format!("{path}: not a regular file")); }
    let bytes = fs::read(&path_buf).map_err(|e| format!("{path}: {e}"))?;
    let (format, architecture, bits, little, base, entry, machine, sections, symbols, relocations) =
        if bytes.starts_with(b"\x7fELF") { parse_elf(&bytes)? }
        else if bytes.starts_with(b"MZ") { parse_pe(&bytes)? }
        else if is_macho(&bytes) { parse_macho(&bytes)? }
        else { ("binary".into(), "unknown".into(), 0, true, 0, 0, 0, Vec::new(), Vec::new(), Vec::new()) };
    Ok(Image { path: path_buf, bytes, format, architecture, bits, little_endian: little,
        image_base: base, entry, machine, sections, symbols, relocations })
}

fn is_macho(b: &[u8]) -> bool {
    b.get(..4).is_some_and(|m| matches!(m, b"\xfe\xed\xfa\xce" | b"\xce\xfa\xed\xfe" | b"\xfe\xed\xfa\xcf" | b"\xcf\xfa\xed\xfe" | b"\xca\xfe\xba\xbe" | b"\xbe\xba\xfe\xca"))
}

fn parse_elf(b: &[u8]) -> Result<(String,String,u8,bool,u64,u64,u64,Vec<Section>,Vec<Symbol>,Vec<Relocation>),String> {
    if b.len() < 52 { return Err("ELF header is truncated".into()); }
    let class = b[4]; let le = match b[5] { 1=>true, 2=>false, _=>return Err("ELF byte order is invalid".into()) };
    let bits = match class { 1=>32,2=>64,_=>return Err("ELF class is invalid".into()) };
    let machine = rd16(b,18,le).ok_or("ELF machine field is truncated")? as u64;
    let entry = if bits==64 { rd64(b,24,le) } else { rd32(b,24,le).map(u64::from) }.ok_or("ELF entry field is truncated")?;
    let shoff = if bits==64 { rd64(b,40,le) } else { rd32(b,32,le).map(u64::from) }.ok_or("ELF section table offset is truncated")? as usize;
    let shentsize = rd16(b,if bits==64 {58}else{46},le).ok_or("ELF section entry size is truncated")? as usize;
    let shnum = rd16(b,if bits==64 {60}else{48},le).ok_or("ELF section count is truncated")? as usize;
    let shstr = rd16(b,if bits==64 {62}else{50},le).ok_or("ELF section name index is truncated")? as usize;
    let minimum = if bits==64 {64}else{40};
    if shnum > 0 && shentsize < minimum { return Err("ELF section entry size is invalid".into()); }
    let mut raw = Vec::with_capacity(shnum);
    for i in 0..shnum {
        let at = shoff.checked_add(i.checked_mul(shentsize).ok_or("ELF section table overflows")?).ok_or("ELF section table overflows")?;
        if at.checked_add(minimum).is_none_or(|e|e>b.len()) { return Err("ELF section table is truncated".into()); }
        raw.push(if bits==64 {
            RawSection { name:rd32(b,at,le).unwrap_or(0), kind:rd32(b,at+4,le).unwrap_or(0), flags:rd64(b,at+8,le).unwrap_or(0), addr:rd64(b,at+16,le).unwrap_or(0), off:rd64(b,at+24,le).unwrap_or(0), size:rd64(b,at+32,le).unwrap_or(0), link:rd32(b,at+40,le).unwrap_or(0) as usize, info:rd32(b,at+44,le).unwrap_or(0), align:rd64(b,at+48,le).unwrap_or(0), entsize:rd64(b,at+56,le).unwrap_or(0) }
        } else {
            RawSection { name:rd32(b,at,le).unwrap_or(0), kind:rd32(b,at+4,le).unwrap_or(0), flags:rd32(b,at+8,le).unwrap_or(0) as u64, addr:rd32(b,at+12,le).unwrap_or(0) as u64, off:rd32(b,at+16,le).unwrap_or(0) as u64, size:rd32(b,at+20,le).unwrap_or(0) as u64, link:rd32(b,at+24,le).unwrap_or(0) as usize, info:rd32(b,at+28,le).unwrap_or(0), align:rd32(b,at+32,le).unwrap_or(0) as u64, entsize:rd32(b,at+36,le).unwrap_or(0) as u64 }
        });
    }
    let names = raw.get(shstr).and_then(|s| span(b,s.off,s.size)).unwrap_or(&[]);
    let mut sections = Vec::new();
    for r in &raw {
        let name = cstr(names, r.name as usize).unwrap_or_default();
        sections.push(Section { name, kind:r.kind, flags:r.flags, address:r.addr, offset:r.off, size:r.size, virtual_size:r.size, file_size:if r.kind==8{0}else{r.size}, entry_size:r.entsize, executable:r.flags & 4 != 0 });
    }
    // Stripped ELF shared objects can have no section table at all. Keep their
    // file-backed PT_LOAD ranges so address-based reads and disassembly still
    // work from the program headers.
    if sections.is_empty() {
        let phoff = if bits==64 { rd64(b,32,le) } else { rd32(b,28,le).map(u64::from) }
            .ok_or("ELF program table offset is truncated")?;
        let phentsize = rd16(b,if bits==64 {54}else{42},le).ok_or("ELF program entry size is truncated")? as usize;
        let phnum = rd16(b,if bits==64 {56}else{44},le).ok_or("ELF program count is truncated")? as usize;
        let minimum = if bits==64 {56}else{32};
        if phnum > 0 {
            if phentsize < minimum { return Err("ELF program entry size is invalid".into()); }
            let table_start = usize::try_from(phoff).map_err(|_|"ELF program table offset exceeds this host's address space")?;
            let table_size = phentsize.checked_mul(phnum).ok_or("ELF program table overflows")?;
            if table_start.checked_add(table_size).is_none_or(|end|end>b.len()) { return Err("ELF program table is truncated".into()); }
            let mut load_index=0usize;
            for i in 0..phnum {
                let at=table_start+i*phentsize;
                let (kind,flags,offset,address,file_size,memory_size)=if bits==64 {
                    (rd32(b,at,le).unwrap_or(0),rd32(b,at+4,le).unwrap_or(0),rd64(b,at+8,le).unwrap_or(0),rd64(b,at+16,le).unwrap_or(0),rd64(b,at+32,le).unwrap_or(0),rd64(b,at+40,le).unwrap_or(0))
                } else {
                    (rd32(b,at,le).unwrap_or(0),rd32(b,at+24,le).unwrap_or(0),rd32(b,at+4,le).unwrap_or(0) as u64,rd32(b,at+8,le).unwrap_or(0) as u64,rd32(b,at+16,le).unwrap_or(0) as u64,rd32(b,at+20,le).unwrap_or(0) as u64)
                };
                if kind!=1 || file_size==0 { continue; }
                if span(b,offset,file_size).is_none() { return Err("ELF load segment extends beyond the file".into()); }
                let section_flags=(if flags&4!=0 {2}else{0})|(if flags&2!=0 {1}else{0})|(if flags&1!=0 {4}else{0});
                sections.push(Section { name:format!("LOAD{load_index}"),kind:0,flags:section_flags,address,offset,size:file_size,virtual_size:memory_size.max(file_size),file_size,entry_size:1,executable:flags&1!=0 });
                load_index+=1;
            }
        }
    }
    let mut symbols = Vec::new();
    for (si,r) in raw.iter().enumerate() {
        if r.kind != 2 && r.kind != 11 { continue; }
        let Some(strtab) = raw.get(r.link).and_then(|s| span(b,s.off,s.size)) else { continue; };
        let stride = if r.entsize > 0 { r.entsize as usize } else if bits==64 {24}else{16};
        if stride < if bits==64 {24}else{16} { continue; }
        let data = span(b,r.off,r.size).unwrap_or(&[]);
        for rec in data.chunks_exact(stride) {
            let nameoff = rd32(rec,0,le).unwrap_or(0) as usize;
            let (info, shndx, value, size) = if bits==64 {
                (rec.get(4).copied().unwrap_or(0), rd16(rec,6,le).unwrap_or(0) as usize, rd64(rec,8,le).unwrap_or(0), rd64(rec,16,le).unwrap_or(0))
            } else {
                (rec.get(12).copied().unwrap_or(0), rd16(rec,14,le).unwrap_or(0) as usize, rd32(rec,4,le).unwrap_or(0) as u64, rd32(rec,8,le).unwrap_or(0) as u64)
            };
            let name = cstr(strtab,nameoff).unwrap_or_default();
            if !name.is_empty() { symbols.push(Symbol { name, address:value, size, section:if shndx==0 {None} else {Some(shndx)}, function:info & 15 == 2, binding:info >> 4 }); }
        }
        let _ = si;
    }
    let mut relocations = Vec::new();
    for r in &raw {
        if r.kind != 4 && r.kind != 9 { continue; }
        let secname = sections.get(r.info as usize).map(|s|s.name.clone()).unwrap_or_default();
        let symtab = raw.get(r.link);
        let symstride = symtab.map(|s| if s.entsize>0{s.entsize as usize}else if bits==64{24}else{16}).unwrap_or(0);
        let syms = symtab.and_then(|s|span(b,s.off,s.size)).unwrap_or(&[]);
        let strtab = symtab.and_then(|s|raw.get(s.link)).and_then(|s|span(b,s.off,s.size)).unwrap_or(&[]);
        let stride = if r.entsize>0 {r.entsize as usize} else if bits==64 {if r.kind==4{24}else{16}} else if r.kind==4 {12}else{8};
        if stride == 0 {continue;}
        for rec in span(b,r.off,r.size).unwrap_or(&[]).chunks_exact(stride) {
            let (address, info, addend) = if bits==64 { (rd64(rec,0,le).unwrap_or(0),rd64(rec,8,le).unwrap_or(0),if r.kind==4 {Some(rd64(rec,16,le).unwrap_or(0) as i64)}else{None}) }
                else { (rd32(rec,0,le).unwrap_or(0) as u64,rd32(rec,4,le).unwrap_or(0) as u64,if r.kind==4 {Some(rd32(rec,8,le).unwrap_or(0) as i32 as i64)}else{None}) };
            let (symidx, typ) = if bits==64 {(info>>32,info&0xffff_ffff)}else{(info>>8,info&0xff)};
            let n = (symidx as usize).saturating_mul(symstride);
            let symname = syms.get(n..n+symstride).and_then(|rec|rd32(rec,0,le)).and_then(|x|cstr(strtab,x as usize)).unwrap_or_default();
            relocations.push(Relocation { section:secname.clone(), address, kind:typ, symbol:symname, addend });
        }
    }
    let base = raw.iter().filter(|s|s.kind==1 && s.addr!=0).map(|s|s.addr).min()
        .unwrap_or_else(||sections.iter().filter(|s|s.kind==0).map(|s|s.address).min().unwrap_or(0));
    Ok(("elf".into(), elf_arch(machine,bits), bits, le, base, entry, machine, sections, symbols, relocations))
}

#[derive(Clone,Copy)] struct RawSection { name:u32, kind:u32, flags:u64, addr:u64, off:u64, size:u64, link:usize, info:u32, align:u64, entsize:u64 }

fn parse_pe(b: &[u8]) -> Result<(String,String,u8,bool,u64,u64,u64,Vec<Section>,Vec<Symbol>,Vec<Relocation>),String> {
    let pe = rd32(b,0x3c,true).ok_or("PE header offset is truncated")? as usize;
    if b.get(pe..pe+4)!=Some(b"PE\0\0") { return Err("DOS image has no PE signature".into()); }
    let coff=pe+4; let machine=rd16(b,coff,true).ok_or("PE COFF header is truncated")? as u64;
    let count=rd16(b,coff+2,true).unwrap_or(0) as usize;
    let symptr=rd32(b,coff+8,true).unwrap_or(0) as usize; let nsyms=rd32(b,coff+12,true).unwrap_or(0) as usize;
    let optlen=rd16(b,coff+16,true).unwrap_or(0) as usize; let opt=coff+20;
    let magic=rd16(b,opt,true).unwrap_or(0); let bits=if magic==0x20b{64}else{32};
    let entry_rva=rd32(b,opt+16,true).unwrap_or(0) as u64;
    let base=if bits==64{rd64(b,opt+24,true).unwrap_or(0)}else{rd32(b,opt+28,true).unwrap_or(0) as u64};
    let sections_at=opt.checked_add(optlen).ok_or("PE section table overflows")?;
    let mut sections=Vec::new(); let mut raw_offsets=Vec::new();
    for i in 0..count {
        let at=sections_at+i*40; if at+40>b.len(){return Err("PE section table is truncated".into());}
        let name=fixed_name(b.get(at..at+8).unwrap_or(&[])); let vs=rd32(b,at+8,true).unwrap_or(0) as u64;
        let va=rd32(b,at+12,true).unwrap_or(0) as u64; let raw=rd32(b,at+16,true).unwrap_or(0) as u64;
        let rawptr=rd32(b,at+20,true).unwrap_or(0) as u64; let chars=rd32(b,at+36,true).unwrap_or(0) as u64;
        raw_offsets.push((rawptr,raw,va)); sections.push(Section{name,kind:0,flags:chars,address:base.saturating_add(va),offset:rawptr,size:raw.max(vs),virtual_size:vs,file_size:raw,entry_size:0,executable:chars&0x2000_0000!=0});
    }
    let mut symbols=Vec::new(); let mut coff_names=Vec::new();
    if symptr>0 && nsyms>0 && symptr.checked_add(nsyms.saturating_mul(18)).is_some_and(|e|e<=b.len()) {
        let strings_at=symptr+nsyms*18; let strings_len=rd32(b,strings_at,true).unwrap_or(4) as usize;
        let strings=b.get(strings_at..strings_at.saturating_add(strings_len)).unwrap_or(&[]);
        let mut i=0;
        while i<nsyms {
            let at=symptr+i*18; let namebytes=b.get(at..at+8).unwrap_or(&[]);
            let name=if rd32(namebytes,0,true)==Some(0) {cstr(strings,rd32(namebytes,4,true).unwrap_or(0) as usize).unwrap_or_default()} else {fixed_name(namebytes)};
            let value=rd32(b,at+8,true).unwrap_or(0) as u64; let section=rd16(b,at+12,true).unwrap_or(0) as i16;
            let typ=rd16(b,at+14,true).unwrap_or(0); let storage=b.get(at+16).copied().unwrap_or(0); let aux=b.get(at+17).copied().unwrap_or(0) as usize;
            if !name.is_empty() {
                let secidx=if section>0 {Some(section as usize-1)}else{None};
                let addr=secidx.and_then(|s|sections.get(s).map(|sec|sec.address.saturating_add(value))).unwrap_or(value);
                let function=typ&0x20!=0;
                symbols.push(Symbol{name:name.clone(),address:addr,size:0,section:secidx,function,binding:storage});
                coff_names.push(name);
            } else {coff_names.push(String::new());}
            i=i.saturating_add(aux+1);
        }
    }
    let header_span=rd32(b,opt+60,true).unwrap_or(0) as u64;
    let directories=opt+if bits==64{112}else{96};
    let export_rva=rd32(b,directories,true).unwrap_or(0) as u64;
    let import_rva=rd32(b,directories+8,true).unwrap_or(0) as u64;
    if export_rva!=0 {
        if let Some(at)=pe_offset_for_rva(b,&raw_offsets,header_span,export_rva){
            if at.checked_add(40).is_some_and(|end|end<=b.len()){
                let functions=rd32(b,at+20,true).unwrap_or(0) as usize;
                let names=rd32(b,at+24,true).unwrap_or(0) as usize;
                let functions_rva=rd32(b,at+28,true).unwrap_or(0) as u64;
                let names_rva=rd32(b,at+32,true).unwrap_or(0) as u64;
                let ordinals_rva=rd32(b,at+36,true).unwrap_or(0) as u64;
                let name_table=pe_offset_for_rva(b,&raw_offsets,header_span,names_rva);
                let ordinal_table=pe_offset_for_rva(b,&raw_offsets,header_span,ordinals_rva);
                let function_table=pe_offset_for_rva(b,&raw_offsets,header_span,functions_rva);
                if let (Some(name_table),Some(ordinal_table),Some(function_table))=(name_table,ordinal_table,function_table){
                    for index in 0..names{
                        let Some(name_rva)=rd32(b,name_table.saturating_add(index.saturating_mul(4)),true).map(u64::from) else{break};
                        let Some(ordinal)=rd16(b,ordinal_table.saturating_add(index.saturating_mul(2)),true).map(usize::from) else{break};
                        if ordinal>=functions{continue;}
                        let Some(function_rva)=rd32(b,function_table.saturating_add(ordinal.saturating_mul(4)),true).map(u64::from) else{break};
                        let Some(name_at)=pe_offset_for_rva(b,&raw_offsets,header_span,name_rva) else{continue};
                        let Some(name)=cstr(b,name_at) else{continue;};if name.is_empty(){continue;}
                        let address=base.saturating_add(function_rva);let function=sections.iter().any(|section|section.executable&&address>=section.address&&address<section.address.saturating_add(section.size));
                        if !symbols.iter().any(|symbol|symbol.name==name&&symbol.address==address){symbols.push(Symbol{name,address,size:0,section:sections.iter().position(|section|address>=section.address&&address<section.address.saturating_add(section.size)),function,binding:0});}
                    }
                }
            }
        }
    }
    if import_rva!=0 {
        if let Some(directory)=pe_offset_for_rva(b,&raw_offsets,header_span,import_rva){
            let descriptor_count=b.len().saturating_sub(directory)/20;
            for descriptor_index in 0..descriptor_count{
                let at=directory.saturating_add(descriptor_index.saturating_mul(20));
                let original=rd32(b,at,true).unwrap_or(0) as u64;let name_rva=rd32(b,at+12,true).unwrap_or(0) as u64;let first_thunk=rd32(b,at+16,true).unwrap_or(0) as u64;
                if original==0&&name_rva==0&&first_thunk==0{break;}
                let lookup=if original==0{first_thunk}else{original};if lookup==0{continue;}
                let width=if bits==64{8usize}else{4usize};
                let Some(mut thunk_at)=pe_offset_for_rva(b,&raw_offsets,header_span,lookup) else{continue;};
                let Some(iat_rva)=usize::try_from(if first_thunk==0{lookup}else{first_thunk}).ok()else{continue;};
                let thunk_count=b.len().saturating_sub(thunk_at)/width;
                for index in 0..thunk_count{
                    let value=if bits==64{rd64(b,thunk_at,true).unwrap_or(0)}else{rd32(b,thunk_at,true).unwrap_or(0) as u64};
                    if value==0{break;}
                    let ordinal_mask=if bits==64{1u64<<63}else{1u64<<31};
                    let name=if value&ordinal_mask!=0{format!("ordinal_{}",value&0xffff)}else{
                        let import_name_rva=value as u32 as u64;
                        pe_offset_for_rva(b,&raw_offsets,header_span,import_name_rva).and_then(|offset|cstr(b,offset.saturating_add(2))).unwrap_or_default()
                    };
                    if !name.is_empty()&&!symbols.iter().any(|symbol|symbol.address==0&&symbol.name==name){symbols.push(Symbol{name,address:0,size:0,section:None,function:true,binding:0});}
                    let _=iat_rva.saturating_add(index.saturating_mul(width));thunk_at=thunk_at.saturating_add(width);
                }
            }
        }
    }
    let mut relocations=Vec::new();
    for (i,(rawptr,rawsize,rva)) in raw_offsets.iter().copied().enumerate() {
        if let Some(sec)=sections.get(i) {
            let table=sections_at+i*40+24; let relocptr=rd32(b,table,true).unwrap_or(0) as usize; let count=rd16(b,table+4,true).unwrap_or(0) as usize;
            for j in 0..count {
                let at=relocptr+j*10; if at+10>b.len(){break;}
                let off=rd32(b,at,true).unwrap_or(0) as u64; let sym=rd32(b,at+4,true).unwrap_or(0) as usize;
                let typ=rd16(b,at+8,true).unwrap_or(0) as u64;
                relocations.push(Relocation{section:sec.name.clone(),address:base.saturating_add(rva).saturating_add(off),kind:typ,symbol:coff_names.get(sym).cloned().unwrap_or_default(),addend:None});
            }
        }
        let _= (rawptr,rawsize);
    }
    let arch=pe_arch(machine);
    Ok(("pe".into(),arch,bits,true,base,base.saturating_add(entry_rva),machine,sections,symbols,relocations))
}

fn pe_offset_for_rva(bytes:&[u8],sections:&[(u64,u64,u64)],headers_size:u64,rva:u64)->Option<usize>{
    if rva<headers_size{return usize::try_from(rva).ok().filter(|offset|*offset<bytes.len());}
    for (raw_offset,raw_size,virtual_address) in sections{
        let raw_end=virtual_address.saturating_add(*raw_size);
        if rva>=*virtual_address&&rva<raw_end{
            let offset=raw_offset.checked_add(rva-*virtual_address)?;return usize::try_from(offset).ok().filter(|offset|*offset<bytes.len());
        }
    }
    None
}

fn parse_macho(b:&[u8]) -> Result<(String,String,u8,bool,u64,u64,u64,Vec<Section>,Vec<Symbol>,Vec<Relocation>),String> {
    if b.len()>=8&&matches!(&b[..4],b"\xca\xfe\xba\xbe"|b"\xbe\xba\xfe\xca"|b"\xca\xfe\xba\xbf"|b"\xbf\xba\xfe\xca"){
        let fat_little=matches!(&b[..4],b"\xbe\xba\xfe\xca"|b"\xbf\xba\xfe\xca");let fat_64=matches!(&b[..4],b"\xca\xfe\xba\xbf"|b"\xbf\xba\xfe\xca");
        let count=rd32(b,4,fat_little).ok_or("Universal Mach-O header is truncated")? as usize;let stride=if fat_64{32usize}else{20usize};
        for index in 0..count{
            let at=8usize.checked_add(index.checked_mul(stride).ok_or("Universal Mach-O architecture table overflows")?).ok_or("Universal Mach-O architecture table overflows")?;
            if at.checked_add(stride).is_none_or(|end|end>b.len()){return Err("Universal Mach-O architecture table is truncated".into());}
            let offset=if fat_64{rd64(b,at+8,fat_little)}else{rd32(b,at+8,fat_little).map(u64::from)}.ok_or("Universal Mach-O slice offset is truncated")?;
            let size=if fat_64{rd64(b,at+16,fat_little)}else{rd32(b,at+12,fat_little).map(u64::from)}.ok_or("Universal Mach-O slice size is truncated")?;
            let Some(slice)=span(b,offset,size)else{continue;};
            if !is_macho(slice){continue;}
            let (format,architecture,bits,little,base,entry,machine,mut sections,symbols,relocations)=parse_macho(slice)?;
            for section in &mut sections{section.offset=section.offset.saturating_add(offset);}
            return Ok((format,architecture,bits,little,base,entry,machine,sections,symbols,relocations));
        }
        return Err("Universal Mach-O contains no readable architecture slice".into());
    }
    if b.len()<28{return Err("Mach-O header is truncated".into());}
    let magic=&b[..4]; let (le,bits)=match magic {b"\xce\xfa\xed\xfe"=>(true,32),b"\xfe\xed\xfa\xce"=>(false,32),b"\xcf\xfa\xed\xfe"=>(true,64),b"\xfe\xed\xfa\xcf"=>(false,64),_=>return Err("Universal Mach-O requires selecting a slice".into())};
    let machine=rd32(b,4,le).unwrap_or(0) as u64; let ncmd=rd32(b,16,le).unwrap_or(0) as usize;
    let mut at=if bits==64{32}else{28}; let mut sections=Vec::new(); let mut symtab=None; let mut entryoff=None;let mut text_segment=None;
    for _ in 0..ncmd {
        let cmd=rd32(b,at,le).ok_or("Mach-O load command is truncated")?; let size=rd32(b,at+4,le).ok_or("Mach-O load command size is truncated")? as usize;
        if size<8 || at.checked_add(size).is_none_or(|e|e>b.len()){return Err("Mach-O load command has an invalid size".into());}
        if cmd==2 && size>=24 {symtab=Some((rd32(b,at+8,le).unwrap_or(0) as usize,rd32(b,at+12,le).unwrap_or(0) as usize,rd32(b,at+16,le).unwrap_or(0) as usize,rd32(b,at+20,le).unwrap_or(0) as usize));}
        if cmd==0x8000_0028 && size>=24 {entryoff=Some(rd64(b,at+8,le).unwrap_or(0));}
        if (cmd==1 && bits==32)||(cmd==0x19 && bits==64) {
            let segname=fixed_name(b.get(at+8..at+24).unwrap_or(&[]));
            let (vmaddr,fileoff,nsects,sectstart)=if bits==64{(rd64(b,at+24,le).unwrap_or(0),rd64(b,at+40,le).unwrap_or(0),rd32(b,at+64,le).unwrap_or(0) as usize,at+72)}else{(rd32(b,at+24,le).unwrap_or(0) as u64,rd32(b,at+32,le).unwrap_or(0) as u64,rd32(b,at+48,le).unwrap_or(0) as usize,at+56)};
            if segname=="__TEXT"{text_segment=Some((vmaddr,fileoff));}
            let stride=if bits==64{80}else{68};
            for n in 0..nsects {
                let s=sectstart+n*stride;if s+stride>at+size||s+stride>b.len(){break;}
                let name=fixed_name(b.get(s..s+16).unwrap_or(&[]));
                let (addr,sz,off,align,flags)=if bits==64{(rd64(b,s+32,le).unwrap_or(0),rd64(b,s+40,le).unwrap_or(0),rd32(b,s+48,le).unwrap_or(0) as u64,rd32(b,s+52,le).unwrap_or(0),rd32(b,s+64,le).unwrap_or(0))}else{(rd32(b,s+32,le).unwrap_or(0) as u64,rd32(b,s+36,le).unwrap_or(0) as u64,rd32(b,s+40,le).unwrap_or(0) as u64,rd32(b,s+44,le).unwrap_or(0),rd32(b,s+56,le).unwrap_or(0))};
                let sect=if name.is_empty(){segname.clone()}else{format!("{segname},{name}")};
                let kind=flags&0xff;let file_size=if matches!(kind,1|12|18){0}else{sz};
                sections.push(Section{name:sect,kind:flags,flags:flags as u64,address:addr,offset:off,size:sz,virtual_size:sz,file_size,entry_size:1,executable:flags&0x8000_0000!=0 || segname=="__TEXT"});
                let _= (vmaddr,fileoff,align);
            }
        }
        at+=size;
    }
    let mut symbols=Vec::new();
    if let Some((symoff,nsyms,stroff,strsize))=symtab {
        let strtab=b.get(stroff..stroff.saturating_add(strsize)).unwrap_or(&[]); let stride=if bits==64{16}else{12};
        for i in 0..nsyms {let off=symoff+i*stride;if off+stride>b.len(){break;} let strx=rd32(b,off,le).unwrap_or(0) as usize;
            let typ=b[off+4];let sect=b[off+5] as usize;let value=if bits==64{rd64(b,off+8,le).unwrap_or(0)}else{rd32(b,off+8,le).unwrap_or(0) as u64};
            let name=cstr(strtab,strx).unwrap_or_default(); if !name.is_empty(){symbols.push(Symbol{name,address:value,size:0,section:if sect==0{None}else{Some(sect-1)},function:typ&0x0e==0x0e,binding:(typ>>4)&1});}
        }
    }
    let entry=entryoff.and_then(|offset|text_segment.map(|(vmaddr,fileoff)|vmaddr.saturating_add(offset.saturating_sub(fileoff)))).unwrap_or(0);
    Ok(("mach-o".into(),macho_arch(machine),bits,le,sections.iter().map(|s|s.address).min().unwrap_or(0),entry,machine,sections,symbols,Vec::new()))
}

pub fn span(b:&[u8],off:u64,size:u64)->Option<&[u8]> { let start=usize::try_from(off).ok()?; let len=usize::try_from(size).ok()?; b.get(start..start.checked_add(len)?) }
pub fn rd16(b:&[u8],at:usize,le:bool)->Option<u16>{let x=b.get(at..at.checked_add(2)?)?;Some(if le{u16::from_le_bytes([x[0],x[1]])}else{u16::from_be_bytes([x[0],x[1]])})}
pub fn rd32(b:&[u8],at:usize,le:bool)->Option<u32>{let x=b.get(at..at.checked_add(4)?)?;Some(if le{u32::from_le_bytes(x.try_into().ok()?)}else{u32::from_be_bytes(x.try_into().ok()?)})}
pub fn rd64(b:&[u8],at:usize,le:bool)->Option<u64>{let x=b.get(at..at.checked_add(8)?)?;Some(if le{u64::from_le_bytes(x.try_into().ok()?)}else{u64::from_be_bytes(x.try_into().ok()?)})}
pub fn cstr(b:&[u8],at:usize)->Option<String>{let rest=b.get(at..)?;let end=rest.iter().position(|x|*x==0).unwrap_or(rest.len());Some(String::from_utf8_lossy(&rest[..end]).into_owned())}
fn fixed_name(b:&[u8])->String{let end=b.iter().position(|x|*x==0).unwrap_or(b.len());String::from_utf8_lossy(&b[..end]).into_owned()}
fn elf_arch(m:u64,bits:u8)->String { match m {3=>"i386".into(),62=>"x86-64".into(),40=>"arm".into(),183=>"aarch64".into(),8=>"mips".into(),20=>"powerpc".into(),21=>"powerpc64".into(),243=>"riscv".into(),22=>"s390x".into(),2=>"sparc".into(),43=>"sparcv9".into(),_=>format!("elf-machine-{m}-{bits}") } }
fn pe_arch(m:u64)->String { match m {0x14c=>"i386".into(),0x8664=>"i386:x86-64".into(),0x1c0|0x1c4=>"arm".into(),0xaa64=>"aarch64".into(),0x200=>"ia64".into(),_=>format!("pe-machine-{m:x}") } }
fn macho_arch(m:u64)->String { match m {7=>"i386".into(),0x0100_0007=>"i386:x86-64".into(),12=>"arm".into(),0x0100_000c=>"aarch64".into(),18=>"powerpc".into(),0x0100_0012=>"powerpc64".into(),_=>format!("mach-o-cpu-{m:x}") } }

impl Image {
    pub fn architecture_description(&self)->String { if self.bits==0 {return "unknown architecture".into();} format!("{} ({}-bit, {})",self.architecture,self.bits,if self.little_endian{"little-endian"}else{"big-endian"}) }
    pub fn executable_sections(&self)->impl Iterator<Item=&Section> { self.sections.iter().filter(|s|s.executable && s.size>0) }
    pub fn bytes_for(&self, section:&Section)->&[u8] { let start=usize::try_from(section.offset).ok();let Some(start)=start else{return &[]};let available=self.bytes.len().saturating_sub(start) as u64;let len=usize::try_from(section.file_size.min(available)).unwrap_or(0);self.bytes.get(start..start.saturating_add(len)).unwrap_or(&[]) }
    pub fn file_offset(&self,address:u64)->Option<usize> { self.sections.iter().find_map(|s|{let end=s.address.checked_add(s.file_size)?;(address>=s.address&&address<end).then(||s.offset.checked_add(address-s.address).and_then(|x|usize::try_from(x).ok())).flatten()}) }
    pub fn section_at(&self,address:u64)->Option<&Section> { self.sections.iter().find(|s|address>=s.address&&address<s.address.saturating_add(s.size)) }
    pub fn digest(&self)->String { crate::cdp_client::sha256_hex(&self.bytes) }
    pub fn absolute_path(&self)->String { std::fs::canonicalize(&self.path).unwrap_or_else(|_|self.path.clone()).display().to_string() }
    pub fn file_name(&self)->String { Path::new(&self.path).file_name().and_then(|x|x.to_str()).unwrap_or("binary").to_string() }
}
