use super::binary::{self,Image};
use std::collections::BTreeMap;
use std::path::{Path,PathBuf};
use std::time::Instant;

pub(super) fn inspect(image:&Image,follow_links:bool,max_output:usize,deadline:Instant)->Result<String,String>{
    let mut out=String::new();
    let has_debug_link=section(image,&[".gnu_debuglink"]).is_some();
    let (selected,link_note)=if follow_links{match linked_debug_image(image)?{Some((debug,note))=>(debug,note),None=>(image.clone(),if has_debug_link{String::from("No checksum-valid external debug-link file was found.\n")}else{String::new()})}}else{(image.clone(),String::new())};
    let (source,expanded_notes)=expand_compressed_sections(&selected)?;
    if source.path!=image.path{out.push_str(&format!("Using external debug information from {}\n{}",source.path.display(),link_note));}
    else if follow_links&&!link_note.is_empty(){out.push_str(&link_note);}
    for note in expanded_notes{out.push_str(&note);}
    let debug_info=section(&source,&[".debug_info","__debug_info"]);
    let debug_abbrev=section(&source,&[".debug_abbrev","__debug_abbrev"]);
    let debug_str=section(&source,&[".debug_str","__debug_str"]).unwrap_or(&[]);
    let line_str=section(&source,&[".debug_line_str","__debug_line_str"]).unwrap_or(&[]);
    let str_offsets=section(&source,&[".debug_str_offsets","__debug_str_offsets"]).unwrap_or(&[]);
    let addr=section(&source,&[".debug_addr","__debug_addr"]).unwrap_or(&[]);
    let types=section(&source,&[".debug_types","__debug_types"]);
    let mut sections_found=0usize;
    for sec in &source.sections{
        if sec.name.starts_with(".debug_")||sec.name.starts_with(".zdebug_")||sec.name.starts_with("__debug_")||sec.name==".eh_frame"||sec.name=="__eh_frame"{
            sections_found+=1;out.push_str(&format!("\n{} section: {} bytes at file offset 0x{:x}\n",sec.name,sec.size,sec.offset));
        }
    }
    if sections_found==0{out.push_str("Contents of the .debug_info section:\nNo DWARF or frame debug sections are present in the selected file.\n");return Ok(out);}
    if let Some(lines)=section(&source,&[".debug_line","__debug_line"]){
        out.push_str("\nContents of the .debug_line section:\n");
        decode_line_programs(&mut out,lines,debug_str_or_empty(&source),section(&source,&[".debug_line_str","__debug_line_str"]).unwrap_or(&[]),source.little_endian,if source.bits==32{4}else{8},max_output,deadline)?;
    }
    out.push_str("\nContents of the .debug_info section:\n");
    if let Some(info)=debug_info{
        let abbrev=debug_abbrev.ok_or("DWARF information exists without an abbreviation section")?;
        decode_units(&mut out,info,abbrev,debug_str,line_str,str_offsets,addr,source.little_endian,false,max_output,deadline)?;
    }else{out.push_str("No .debug_info section is present.\n");}
    if let Some(info)=types{if let Some(abbrev)=debug_abbrev{decode_units(&mut out,info,abbrev,debug_str,line_str,str_offsets,addr,source.little_endian,true,max_output,deadline)?;}}
    Ok(out)
}

fn debug_str_or_empty(image:&Image)->&[u8]{section(image,&[".debug_str","__debug_str"]).unwrap_or(&[])}

fn section<'a>(image:&'a Image,names:&[&str])->Option<&'a [u8]>{image.sections.iter().find(|s|names.contains(&s.name.as_str())).map(|s|image.bytes_for(s))}

const MAX_DECOMPRESSED_DWARF:usize=536_870_912;

fn expand_compressed_sections(image:&Image)->Result<(Image,Vec<String>),String>{
    let mut expanded=image.clone();
    let mut notes=Vec::new();
    let mut total_expanded=0usize;
    for index in 0..image.sections.len(){
        let section=&image.sections[index];
        let gnu_name=section.name.starts_with(".zdebug_");
        let elf_compressed=image.format=="elf"&&section.flags&0x800!=0&&section.name.starts_with(".debug_");
        if !gnu_name&&!elf_compressed{continue;}
        let raw=image.bytes_for(section);
        let (expected,compressed,kind)=if gnu_name{
            if raw.len()<12||raw.get(..4)!=Some(b"ZLIB"){return Err(format!("{} has an invalid GNU compressed-DWARF header",section.name));}
            let expected=usize::try_from(read_u64_at(raw,4,false)?).map_err(|_|format!("{} expands beyond this host's address space",section.name))?;
            (expected,&raw[12..],"GNU zlib")
        }else{
            if raw.len()<12{return Err(format!("{} has a truncated ELF compression header",section.name));}
            let compression=read_u32_at(raw,0,image.little_endian)?;
            let (header_size,expected)=if image.bits==64{
                if raw.len()<24{return Err(format!("{} has a truncated ELF64 compression header",section.name));}
                (24,usize::try_from(read_u64_at(raw,8,image.little_endian)?).map_err(|_|format!("{} expands beyond this host's address space",section.name))?)
            }else{
                (12,usize::try_from(read_u32_at(raw,4,image.little_endian)?).unwrap_or(usize::MAX))
            };
            if compression!=1&&compression!=2{return Err(format!("{} uses unsupported ELF compression type {compression}",section.name));}
            (expected,&raw[header_size..],if compression==2{"ELF Zstandard"}else{"ELF zlib"})
        };
        if expected>MAX_DECOMPRESSED_DWARF||total_expanded.checked_add(expected).is_none_or(|total|total>MAX_DECOMPRESSED_DWARF){return Err(format!("{} declares {expected} decompressed bytes, above the remaining {}-byte DWARF expansion budget",section.name,MAX_DECOMPRESSED_DWARF.saturating_sub(total_expanded)));}
        let bytes=if kind=="ELF Zstandard"{decompress_zstd(compressed,expected)}else{inflate_zlib(compressed,expected)}
            .map_err(|error|format!("{} could not be expanded: {error}",section.name))?;
        total_expanded+=bytes.len();
        let offset=u64::try_from(expanded.bytes.len()).map_err(|_|"expanded image offset exceeds 64 bits")?;
        expanded.bytes.extend_from_slice(&bytes);
        let destination=&mut expanded.sections[index];
        if gnu_name{destination.name=format!(".debug_{}",section.name.trim_start_matches(".zdebug_"));}
        destination.offset=offset;
        destination.size=bytes.len() as u64;
        destination.virtual_size=bytes.len() as u64;
        destination.file_size=bytes.len() as u64;
        destination.flags&=!0x800;
        notes.push(format!("Expanded {} section ({} bytes, {kind}) to {} bytes.\n",section.name,raw.len(),bytes.len()));
    }
    Ok((expanded,notes))
}

/// The largest window a DWARF section frame may declare.
///
/// RFC 8878 sets the window of a frame from its window descriptor: an
/// exponent of 17 declares at most 2^27 + (2^27 / 8) * 7 bytes. The DWARF
/// reader accepts every frame whose descriptor exponent is at most 17, so the
/// allowance is the largest window such a descriptor can declare.
const DWARF_WINDOW_LIMIT:usize=251_658_240;

/// Decode a Zstandard frame that carries a DWARF section.
///
/// The section declares the size it expands to, and the decode must produce
/// exactly that many bytes.
fn decompress_zstd(data:&[u8],expected:usize)->Result<Vec<u8>,String>{
    let budget=crate::zstd_codec::Budget::new(expected).with_window(DWARF_WINDOW_LIMIT);
    crate::zstd_codec::decode_exact(data,expected,budget)
}

fn inflate_zlib(data:&[u8],expected:usize)->Result<Vec<u8>,String>{
    if data.len()<6{return Err("zlib stream is shorter than its header and checksum".into());}
    let cmf=data[0];let flags=data[1];
    if cmf&0x0f!=8||cmf>>4>7||((u16::from(cmf)<<8)|u16::from(flags))%31!=0{return Err("zlib header is invalid or does not use DEFLATE".into());}
    if flags&0x20!=0{return Err("zlib preset dictionaries are not supported for DWARF sections".into());}
    let checksum=u32::from_be_bytes(data[data.len()-4..].try_into().unwrap());
    let stream=&data[2..data.len()-4];
    let mut bits=BitReader{data:stream,at:0};
    let mut output=Vec::with_capacity(expected);
    let mut final_block=false;
    while !final_block{
        final_block=bits.read_bits(1)?!=0;
        match bits.read_bits(2)?{
            0=>{
                bits.align_byte();
                let length=bits.read_bits(16)? as usize;
                let complement=bits.read_bits(16)? as u16;
                if (length as u16)!=!complement{return Err("DEFLATE stored-block length check failed".into());}
                if output.len().checked_add(length).is_none_or(|end|end>expected){return Err("DEFLATE output exceeds the declared DWARF section size".into());}
                for _ in 0..length{output.push(bits.read_bits(8)? as u8);}
            }
            1=>{
                let literal=Huffman::fixed_literal();
                let distance=Huffman::fixed_distance();
                inflate_codes(&mut bits,&literal,&distance,&mut output,expected)?;
            }
            2=>{
                let (literal,distance)=dynamic_huffman(&mut bits)?;
                inflate_codes(&mut bits,&literal,&distance,&mut output,expected)?;
            }
            _=>return Err("DEFLATE reserved block type is invalid".into()),
        }
    }
    if bits.consumed_bytes()!=stream.len(){return Err("DEFLATE stream has trailing or unconsumed bytes".into());}
    if output.len()!=expected{return Err(format!("DEFLATE produced {} bytes but the section declares {expected}",output.len()));}
    if adler32(&output)!=checksum{return Err("zlib Adler-32 checksum does not match".into());}
    Ok(output)
}

struct BitReader<'a>{data:&'a [u8],at:usize}
impl BitReader<'_>{
    fn read_bits(&mut self,count:u8)->Result<u32,String>{
        let end=self.at.checked_add(count as usize).ok_or("DEFLATE bit position overflows")?;
        if end>self.data.len().saturating_mul(8){return Err("DEFLATE stream is truncated".into());}
        let mut value=0u32;
        for bit in 0..count{let byte=self.data[self.at/8];value|=u32::from((byte>>(self.at%8))&1)<<bit;self.at+=1;}
        Ok(value)
    }
    fn align_byte(&mut self){self.at=self.at.saturating_add(7)&!7;}
    fn consumed_bytes(&self)->usize{self.at.saturating_add(7)/8}
}

struct Huffman{tables:Vec<Vec<Option<u16>>>,max_bits:usize}
impl Huffman{
    fn build(lengths:&[u8],max_allowed:usize,allow_empty:bool)->Result<Self,String>{
        let max_bits=lengths.iter().copied().max().unwrap_or(0) as usize;
        if max_bits>max_allowed{return Err("DEFLATE Huffman code length is invalid".into());}
        if max_bits==0{if allow_empty{return Ok(Self{tables:vec![Vec::new()],max_bits:0});}return Err("DEFLATE Huffman alphabet is empty".into());}
        let mut counts=vec![0u32;max_bits+1];
        for length in lengths.iter().copied().filter(|length|*length!=0){counts[length as usize]+=1;}
        let mut code=0u32;let mut next=vec![0u32;max_bits+1];
        for length in 1..=max_bits{code=(code+counts[length-1])<<1;if code+counts[length]>(1u32<<length){return Err("DEFLATE Huffman tree is oversubscribed".into());}next[length]=code;}
        let mut tables=std::iter::once(Vec::new()).collect::<Vec<_>>();
        for length in 1..=max_bits{tables.push(vec![None;1usize<<length]);}
        for (symbol,length) in lengths.iter().copied().enumerate(){if length==0{continue;}let slot=&mut next[length as usize];let index=*slot as usize;*slot+=1;tables[length as usize][index]=Some(symbol as u16);}
        Ok(Self{tables,max_bits})
    }
    fn fixed_literal()->Self{let mut lengths=vec![8u8;288];lengths[0..144].fill(8);lengths[144..256].fill(9);lengths[256..280].fill(7);lengths[280..].fill(8);Self::build(&lengths,15,false).unwrap()}
    fn fixed_distance()->Self{Self::build(&vec![5u8;32],15,false).unwrap()}
    fn decode(&self,bits:&mut BitReader<'_>)->Result<u16,String>{
        if self.max_bits==0{return Err("DEFLATE distance alphabet is empty".into());}
        let mut code=0usize;
        for length in 1..=self.max_bits{code=(code<<1)|bits.read_bits(1)? as usize;if let Some(Some(symbol))=self.tables.get(length).and_then(|table|table.get(code)){return Ok(*symbol);}}
        Err("DEFLATE Huffman code is invalid".into())
    }
}

fn dynamic_huffman(bits:&mut BitReader<'_>)->Result<(Huffman,Huffman),String>{
    let literal_count=bits.read_bits(5)? as usize+257;
    let distance_count=bits.read_bits(5)? as usize+1;
    let code_count=bits.read_bits(4)? as usize+4;
    if literal_count>286||distance_count>32{return Err("DEFLATE dynamic alphabet size is invalid".into());}
    let order=[16usize,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15];
    let mut code_lengths=[0u8;19];
    for slot in order.iter().take(code_count){code_lengths[*slot]=bits.read_bits(3)? as u8;}
    let code_tree=Huffman::build(&code_lengths,7,false)?;
    let total=literal_count+distance_count;let mut lengths=Vec::with_capacity(total);
    while lengths.len()<total{
        match code_tree.decode(bits)?{
            value @ 0..=15=>lengths.push(value as u8),
            16=>{let prior=*lengths.last().ok_or("DEFLATE repeat code has no preceding length")?;let repeat=bits.read_bits(2)? as usize+3;if lengths.len()+repeat>total{return Err("DEFLATE code-length repeat exceeds its alphabet".into());}lengths.extend(std::iter::repeat_n(prior,repeat));}
            17=>{let repeat=bits.read_bits(3)? as usize+3;if lengths.len()+repeat>total{return Err("DEFLATE zero repeat exceeds its alphabet".into());}lengths.extend(std::iter::repeat_n(0,repeat));}
            18=>{let repeat=bits.read_bits(7)? as usize+11;if lengths.len()+repeat>total{return Err("DEFLATE long zero repeat exceeds its alphabet".into());}lengths.extend(std::iter::repeat_n(0,repeat));}
            _=>return Err("DEFLATE code-length symbol is invalid".into()),
        }
    }
    let literal=Huffman::build(&lengths[..literal_count],15,false)?;
    if lengths[256]==0{return Err("DEFLATE literal/length tree has no end-of-block code".into());}
    let distance=Huffman::build(&lengths[literal_count..],15,true)?;
    Ok((literal,distance))
}

const LENGTH_BASE:[usize;29]=[3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258];
const LENGTH_EXTRA:[u8;29]=[0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0];
const DISTANCE_BASE:[usize;30]=[1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577];
const DISTANCE_EXTRA:[u8;30]=[0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13];

fn inflate_codes(bits:&mut BitReader<'_>,literal:&Huffman,distance:&Huffman,output:&mut Vec<u8>,expected:usize)->Result<(),String>{
    loop{
        match literal.decode(bits)?{
            value @ 0..=255=>{if output.len()>=expected{return Err("DEFLATE output exceeds the declared DWARF section size".into());}output.push(value as u8);}
            256=>return Ok(()),
            symbol @ 257..=285=>{
                let index=(symbol-257) as usize;let length=LENGTH_BASE[index]+bits.read_bits(LENGTH_EXTRA[index])? as usize;
                let distance_symbol=distance.decode(bits)? as usize;if distance_symbol>=DISTANCE_BASE.len(){return Err("DEFLATE distance code is reserved".into());}
                let back=DISTANCE_BASE[distance_symbol]+bits.read_bits(DISTANCE_EXTRA[distance_symbol])? as usize;
                if back==0||back>output.len(){return Err("DEFLATE back-reference precedes the output buffer".into());}
                if output.len().checked_add(length).is_none_or(|end|end>expected){return Err("DEFLATE output exceeds the declared DWARF section size".into());}
                for _ in 0..length{let byte=output[output.len()-back];output.push(byte);}
            }
            _=>return Err("DEFLATE literal/length code is reserved".into()),
        }
    }
}

fn adler32(data:&[u8])->u32{let(mut a,mut b)=(1u32,0u32);for byte in data{a=(a+u32::from(*byte))%65521;b=(b+a)%65521;}(b<<16)|a}

#[derive(Clone)]
struct LineFile{name:String,directory:u64}

fn decode_line_programs(out:&mut String,data:&[u8],debug_str:&[u8],line_str:&[u8],little:bool,fallback_address_size:usize,max_output:usize,deadline:Instant)->Result<(),String>{
    let mut unit_at=0usize;let mut unit_count=0usize;let mut row_count=0usize;
    while unit_at+4<=data.len(){
        if deadline_expired(out,max_output,deadline){return Ok(());}
        let unit_start=unit_at;let initial=read_u32_at(data,unit_at,little)?;unit_at+=4;if initial==0{continue;}
        let (length,offset_size)=if initial==u32::MAX{let size=usize::try_from(read_u64_at(data,unit_at,little)?).map_err(|_|"DWARF line unit is too large")?;unit_at+=8;(size,8usize)}else{(initial as usize,4usize)};
        let end=unit_at.checked_add(length).ok_or("DWARF line unit range overflows")?;if end>data.len(){return Err("DWARF line unit is truncated".into());}
        let mut c=Cursor::at(data,unit_at,little);let version=c.u16()?;if !(2..=5).contains(&version){return Err(format!("DWARF line-table version {version} is unsupported"));}
        let (address_size,segment_size)=if version==5{(c.u8()? as usize,c.u8()? as usize)}else{(fallback_address_size,0)};
        if version==5&&(!(1..=8).contains(&address_size)||segment_size>8){return Err("DWARF line-table address or segment size is invalid".into());}
        let header_length=usize::try_from(c.uint(offset_size)?).map_err(|_|"DWARF line header is too large")?;
        let header_end=c.at.checked_add(header_length).ok_or("DWARF line header range overflows")?;if header_end>end{return Err("DWARF line header exceeds its unit".into());}
        let min_instruction=c.u8()? as u64;let max_ops=if version>=4{u64::from(c.u8()?)}else{1};
        let default_is_stmt=c.u8()?!=0;let line_base=c.u8()? as i8 as i64;let line_range=c.u8()? as u64;let opcode_base=c.u8()?;
        if min_instruction==0||max_ops==0||line_range==0||opcode_base==0{return Err("DWARF line-table instruction parameters are invalid".into());}
        let mut standard_lengths=Vec::with_capacity(opcode_base.saturating_sub(1) as usize);for _ in 1..opcode_base{standard_lengths.push(c.u8()? as usize);}
        let(mut directories,mut files)=(Vec::<String>::new(),Vec::<LineFile>::new());
        if version<5{
            loop{if c.at>=header_end{return Err("DWARF directory table has no terminator".into());}let value=c.cstring()?;if value.is_empty(){break;}directories.push(value);if directories.len()>1_000_000{return Err("DWARF directory table budget exceeded".into());}}
            loop{if c.at>=header_end{return Err("DWARF file table has no terminator".into());}let name=c.cstring()?;if name.is_empty(){break;}let directory=c.uleb()?;let _timestamp=c.uleb()?;let _size=c.uleb()?;files.push(LineFile{name,directory});if files.len()>1_000_000{return Err("DWARF file table budget exceeded".into());}}
        }else{
            let directory_formats=read_line_formats(&mut c,header_end)?;let directory_count=bounded_count(c.uleb()?,"DWARF directory table")?;
            for _ in 0..directory_count{let entry=read_line_entry(&mut c,&directory_formats,debug_str,line_str,offset_size,little)?;directories.push(line_text(&entry,1).unwrap_or_default());}
            let file_formats=read_line_formats(&mut c,header_end)?;let file_count=bounded_count(c.uleb()?,"DWARF file table")?;
            for _ in 0..file_count{let entry=read_line_entry(&mut c,&file_formats,debug_str,line_str,offset_size,little)?;files.push(LineFile{name:line_text(&entry,1).unwrap_or_default(),directory:line_number(&entry,2).unwrap_or(0)});}
        }
        if c.at>header_end{return Err("DWARF line table entries exceed their header".into());}
        c.at=header_end;
        out.push_str(&format!("\nLine unit at offset 0x{unit_start:x}, version {version}, {} directories, {} files\n",directories.len(),files.len()));
        let mut state=LineState{address:0,op_index:0,file:1,line:1,column:0,is_stmt:default_is_stmt,basic_block:false,prologue_end:false,epilogue_begin:false};
        while c.at<end{
            if deadline_expired(out,max_output,deadline){return Ok(());}let opcode=c.u8()?;
            if opcode==0{
                let extended_length=c.uleb_usize()?;if extended_length==0{return Err("DWARF extended line opcode has zero length".into());}
                let extended_end=c.at.checked_add(extended_length).ok_or("DWARF extended line opcode range overflows")?;if extended_end>end{return Err("DWARF extended line opcode exceeds its unit".into());}
                let extended=c.u8()?;match extended{
                    1=>{emit_line_row(out,&state,&files,&directories,version,true);row_count+=1;state=LineState{address:0,op_index:0,file:1,line:1,column:0,is_stmt:default_is_stmt,basic_block:false,prologue_end:false,epilogue_begin:false};},
                    2=>{if segment_size>0{let _=c.bytes(segment_size)?;}state.address=c.uint(address_size)?;state.op_index=0;},
                    3 if version<5=>{let name=c.cstring()?;let directory=c.uleb()?;let _timestamp=c.uleb()?;let _size=c.uleb()?;files.push(LineFile{name,directory});},
                    _=>{}
                }
                c.at=extended_end;continue;
            }
            if opcode<opcode_base{
                match opcode{
                    1=>{emit_line_row(out,&state,&files,&directories,version,false);row_count+=1;state.basic_block=false;state.prologue_end=false;state.epilogue_begin=false;},
                    2=>advance_line_address(&mut state,c.uleb()?,min_instruction,max_ops)?,
                    3=>state.line=state.line.checked_add(c.sleb()?).ok_or("DWARF line number overflows")?,
                    4=>state.file=c.uleb()?,5=>state.column=c.uleb()?,
                    6=>state.is_stmt=!state.is_stmt,7=>state.basic_block=true,
                    8=>advance_line_address(&mut state,u64::from(255u8.saturating_sub(opcode_base))/line_range,min_instruction,max_ops)?,
                    9=>{state.address=state.address.checked_add(u64::from(c.u16()?)).ok_or("DWARF line address overflows")?;state.op_index=0;},
                    10=>state.prologue_end=true,11=>state.epilogue_begin=true,12=>{let _isa=c.uleb()?;},
                    _=>{let index=(opcode-1) as usize;if let Some(count)=standard_lengths.get(index){for _ in 0..*count{let _=c.uleb()?;}}else{return Err(format!("DWARF standard line opcode {opcode} has no operand descriptor"));}}
                }
            }else{
                let adjusted=u64::from(opcode-opcode_base);advance_line_address(&mut state,adjusted/line_range,min_instruction,max_ops)?;
                state.line=state.line.checked_add(line_base+(adjusted%line_range) as i64).ok_or("DWARF line number overflows")?;
                emit_line_row(out,&state,&files,&directories,version,false);row_count+=1;state.basic_block=false;state.prologue_end=false;state.epilogue_begin=false;
            }
            if row_count>5_000_000{return Err("DWARF line-row budget exceeded".into());}
        }
        unit_at=end;unit_count+=1;if unit_count>1_000_000{return Err("DWARF line-unit budget exceeded".into());}
    }
    if unit_count==0{out.push_str("No complete line-table units are present.\n");}
    Ok(())
}

#[derive(Clone,Copy)]
struct LineState{address:u64,op_index:u64,file:u64,line:i64,column:u64,is_stmt:bool,basic_block:bool,prologue_end:bool,epilogue_begin:bool}

fn advance_line_address(state:&mut LineState,operations:u64,min_instruction:u64,max_ops:u64)->Result<(),String>{
    let total=state.op_index.checked_add(operations).ok_or("DWARF operation index overflows")?;
    let instructions=total/max_ops;state.address=state.address.checked_add(instructions.checked_mul(min_instruction).ok_or("DWARF line address delta overflows")?).ok_or("DWARF line address overflows")?;state.op_index=total%max_ops;Ok(())
}

fn emit_line_row(out:&mut String,state:&LineState,files:&[LineFile],directories:&[String],version:u16,end_sequence:bool){
    let file=if state.file==0{"<unknown>".to_string()}else{files.get(state.file.saturating_sub(1) as usize).map(|entry|{
        let dir_index=if version==5{usize::try_from(entry.directory).unwrap_or(usize::MAX)}else if entry.directory==0{usize::MAX}else{usize::try_from(entry.directory-1).unwrap_or(usize::MAX)};
        let dir=directories.get(dir_index).map(String::as_str).unwrap_or("");
        if dir.is_empty()||Path::new(&entry.name).is_absolute()||entry.name.as_bytes().get(1)==Some(&b':'){entry.name.clone()}else{format!("{}{}{}",dir,if dir.ends_with('/')||dir.ends_with('\\'){""}else{"/"},entry.name)}
    }).unwrap_or_else(||format!("<file {}>",state.file))};
    out.push_str(&format!("  0x{:0width$x} {:<56} {}:{} col {}{}{}{}{}\n",state.address,file,state.line.max(0),state.column,if state.is_stmt{" is_stmt"}else{""},if state.basic_block{" basic_block"}else{""},if state.prologue_end{" prologue_end"}else{""},if state.epilogue_begin{" epilogue_begin"}else{""},if end_sequence{" end_sequence"}else{""},width=std::mem::size_of::<usize>()*2));
}

fn bounded_count(value:u64,what:&str)->Result<usize,String>{let value=usize::try_from(value).map_err(|_|format!("{what} is too large"))?;if value>1_000_000{return Err(format!("{what} budget exceeded"));}Ok(value)}
fn read_line_formats(c:&mut Cursor<'_>,header_end:usize)->Result<Vec<(u64,u64)>,String>{
    if c.at>=header_end{return Err("DWARF line format table is truncated".into());}let count=c.u8()? as usize;if count>64{return Err("DWARF line format table is too large".into());}let mut formats=Vec::with_capacity(count);for _ in 0..count{formats.push((c.uleb()?,c.uleb()?));}Ok(formats)
}
fn read_line_entry(c:&mut Cursor<'_>,formats:&[(u64,u64)],debug_str:&[u8],line_str:&[u8],offset_size:usize,little:bool)->Result<Vec<(u64,Value)>,String>{
    let mut values=Vec::with_capacity(formats.len());for(content,form)in formats{values.push((*content,read_line_form(c,*form,offset_size,little,debug_str,line_str)?));}Ok(values)
}
fn read_line_form(c:&mut Cursor<'_>,form:u64,offset_size:usize,_little:bool,debug_str:&[u8],line_str:&[u8])->Result<Value,String>{
    Ok(match form{
        0x05=>Value::Unsigned(c.uint(2)?),0x06=>Value::Unsigned(c.uint(4)?),0x07=>Value::Unsigned(c.uint(8)?),0x08=>Value::Text(c.cstring()?),
        0x09=>{let length=c.uleb_usize()?;Value::Blob(c.bytes(length)?.to_vec())},
        0x0a=>{let length=c.u8()? as usize;Value::Blob(c.bytes(length)?.to_vec())},
        0x0b=>Value::Unsigned(c.uint(1)?),0x0c=>Value::Flag(c.u8()?!=0),0x0d=>Value::Signed(c.sleb()?),
        0x0e=>{let offset=usize::try_from(c.uint(offset_size)?).map_err(|_|"DWARF string offset is too large")?;Value::Text(read_cstring(debug_str,offset)?)},
        0x0f=>Value::Unsigned(c.uleb()?),0x17=>Value::Unsigned(c.uint(offset_size)?),
        0x18=>{let length=c.uleb_usize()?;Value::Blob(c.bytes(length)?.to_vec())},0x1e=>Value::Blob(c.bytes(16)?.to_vec()),
        0x1f=>{let offset=usize::try_from(c.uint(offset_size)?).map_err(|_|"DWARF line string offset is too large")?;Value::Text(read_cstring(line_str,offset)?)},
        _=>return Err(format!("DWARF line-table form 0x{form:x} is unsupported"))
    })
}
fn line_text(values:&[(u64,Value)],content:u64)->Option<String>{values.iter().find_map(|(kind,value)|if *kind==content{if let Value::Text(text)=value{Some(text.clone())}else{None}}else{None})}
fn line_number(values:&[(u64,Value)],content:u64)->Option<u64>{values.iter().find_map(|(kind,value)|if *kind==content{match value{Value::Unsigned(v)=>Some(*v),Value::Signed(v)=>u64::try_from(*v).ok(),_=>None}}else{None})}

fn linked_debug_image(image:&Image)->Result<Option<(Image,String)>,String>{
    let Some(data)=section(image,&[".gnu_debuglink"])else{return Ok(None)};
    let Some(name_end)=data.iter().position(|b|*b==0)else{return Err("GNU debug-link name is not terminated".into())};
    if name_end==0{return Err("GNU debug-link name is empty".into());}
    let name=String::from_utf8_lossy(&data[..name_end]).into_owned();
    let offset=(name_end+1+3)&!3;
    let crc_data=data.get(offset..offset+4).ok_or("GNU debug-link checksum is truncated")?;
    let wanted=if image.little_endian{u32::from_le_bytes(crc_data.try_into().unwrap())}else{u32::from_be_bytes(crc_data.try_into().unwrap())};
    let file_name=Path::new(&name).file_name().ok_or("GNU debug-link does not contain a file name")?;
    let parent=image.path.parent().unwrap_or_else(||Path::new("."));
    let mut candidates=vec![parent.join(file_name),parent.join(".debug").join(file_name)];
    if cfg!(unix){if let Ok(absolute)=image.path.strip_prefix("/"){candidates.push(PathBuf::from("/usr/lib/debug").join(absolute.parent().unwrap_or_else(||Path::new(""))).join(file_name));}}
    for candidate in candidates{
        let Ok(bytes)=std::fs::read(&candidate)else{continue};
        let found=crc32(&bytes);
        if found!=wanted{continue;}
        let debug=binary::read(candidate.to_str().ok_or("Debug-link path is not valid Unicode")?)?;
        let note=format!("Verified GNU debug-link file {name} with checksum 0x{wanted:08x}.\n");
        return Ok(Some((debug,note)));
    }
    Ok(None)
}

fn crc32(data:&[u8])->u32{let mut crc=!0u32;for byte in data{crc^=u32::from(*byte);for _ in 0..8{crc=if crc&1!=0{0xedb8_8320^(crc>>1)}else{crc>>1};}}!crc}

#[derive(Clone)]
struct AbbrevAttr{name:u64,form:u64,implicit:Option<i64>}
struct Abbrev{tag:u64,children:bool,attributes:Vec<AbbrevAttr>}
#[derive(Clone)]
enum Value{Text(String),Unsigned(u64),Signed(i64),Flag(bool),Index(u64,bool),Blob(Vec<u8>)}

fn decode_units(out:&mut String,info:&[u8],abbrev_data:&[u8],debug_str:&[u8],line_str:&[u8],str_offsets:&[u8],addr_data:&[u8],little:bool,types_section:bool,max_output:usize,deadline:Instant)->Result<(),String>{
    let mut unit_at=0usize;let mut unit_count=0usize;let mut die_count=0usize;
    while unit_at+4<=info.len(){
        if deadline_expired(out,max_output,deadline){return Ok(());}let unit_start=unit_at;let initial=read_u32_at(info,unit_at,little)?;unit_at+=4;
        if initial==0{continue;}
        let (unit_length,offset_size)=if initial==u32::MAX{let len=read_u64_at(info,unit_at,little)?;unit_at+=8;(usize::try_from(len).map_err(|_|"DWARF unit length is too large")?,8usize)}else{(initial as usize,4usize)};
        let end=unit_at.checked_add(unit_length).ok_or("DWARF unit range overflows")?;if end>info.len(){return Err("DWARF compilation unit is truncated".into());}
        let mut c=Cursor::at(info,unit_at,little);let version=c.u16()?;if !(2..=5).contains(&version){return Err(format!("DWARF version {version} is unsupported"));}
        let (address_size,abbrev_offset)=if version==5{
            let kind=c.u8()?;let address_size=c.u8()? as usize;let abbreviation=c.uint(offset_size)?;
            if matches!(kind,2|6){let _signature=c.uint(8)?;let _type_offset=c.uint(offset_size)?;}else if matches!(kind,4|5){let _dwo_id=c.uint(8)?;}
            (address_size,abbreviation)
        }else{let abbreviation=c.uint(offset_size)?;let address_size=c.u8()? as usize;(address_size,abbreviation)};
        if !(1..=8).contains(&address_size){return Err("DWARF address size is outside 1 through 8".into());}
        if types_section&&version==4{let _signature=c.uint(8)?;let _type_offset=c.uint(offset_size)?;}
        let unit_dies=c.at;
        let abbrevs=parse_abbrevs(abbrev_data,usize::try_from(abbrev_offset).map_err(|_|"DWARF abbreviation offset is too large")?,little)?;
        let mut depth=0usize;let mut die_index=0usize;let mut string_base=None;let mut address_base=None;
        out.push_str(&format!("\n{} unit at offset 0x{unit_start:x}, version {version}, address size {address_size}, abbreviation offset 0x{abbrev_offset:x}\n",if types_section{"Type"}else{"Compilation"}));
        while c.at<end{
            if deadline_expired(out,max_output,deadline){return Ok(());}
            let die_offset=c.at;let code=c.uleb()?;if code==0{if depth==0{break;}depth-=1;continue;}
            let declaration=abbrevs.get(&code).ok_or_else(||format!("DWARF abbreviation code {code} is not declared at offset 0x{die_offset:x}"))?;
            let mut values=Vec::with_capacity(declaration.attributes.len());
            for attribute in &declaration.attributes{let value=read_form(&mut c,attribute.form,attribute.implicit,version,offset_size,address_size,little,debug_str,line_str)?;values.push((attribute.name,value));}
            if depth==0{for(name,value)in &values{match (*name,value){(0x72,Value::Unsigned(v))=>string_base=Some(*v),(0x73,Value::Unsigned(v))=>address_base=Some(*v),_=>{}}}}
            out.push_str(&format!("  0x{die_offset:08x} {}DW_TAG_{}", "  ".repeat(depth.min(128)),tag_name(declaration.tag)));
            for(name,value)in values{let rendered=render_value(&value,offset_size,address_size,little,string_base,address_base,str_offsets,addr_data,debug_str);out.push_str(&format!("\n{}<DW_AT_{}> : {}","  ".repeat(depth.min(128)+1),attribute_name(name),rendered));}
            out.push('\n');
            if declaration.children{depth=depth.checked_add(1).ok_or("DWARF nesting depth overflowed")?;if depth>4096{return Err("DWARF nesting depth exceeds 4096".into());}}
            die_index+=1;die_count+=1;if die_index>2_000_000||die_count>5_000_000{return Err("DWARF DIE budget exceeded".into());}
        }
        if c.at<unit_dies||c.at>end{return Err("DWARF unit cursor escaped its bounds".into());}
        unit_count+=1;if unit_count>1_000_000{return Err("DWARF unit budget exceeded".into());}unit_at=end;
    }
    Ok(())
}

fn deadline_expired(out:&mut String,max_output:usize,deadline:Instant)->bool{if out.len()>=max_output||Instant::now()>=deadline{out.push_str("\n... DWARF decoding stopped at the output or time budget ...\n");true}else{false}}

fn parse_abbrevs(data:&[u8],offset:usize,little:bool)->Result<BTreeMap<u64,Abbrev>,String>{
    let mut c=Cursor::at(data,offset,little);let mut out=BTreeMap::new();let mut budget=0usize;
    loop{let code=c.uleb()?;if code==0{break;}let tag=c.uleb()?;let children=c.u8()?!=0;let mut attributes=Vec::new();loop{let name=c.uleb()?;let form=c.uleb()?;if name==0&&form==0{break;}let implicit=if form==0x21{Some(c.sleb()?)}else{None};attributes.push(AbbrevAttr{name,form,implicit});if attributes.len()>4096{return Err("DWARF abbreviation has too many attributes".into());}}
        if out.insert(code,Abbrev{tag,children,attributes}).is_some(){return Err("DWARF abbreviation code is duplicated".into());}budget+=1;if budget>1_000_000{return Err("DWARF abbreviation budget exceeded".into());}}
    Ok(out)
}

fn read_form(c:&mut Cursor<'_>,form:u64,implicit:Option<i64>,version:u16,offset_size:usize,address_size:usize,little:bool,debug_str:&[u8],line_str:&[u8])->Result<Value,String>{
    let form=if form==0x16{let nested=c.uleb()?;return read_form(c,nested,None,version,offset_size,address_size,little,debug_str,line_str); }else{form};
    Ok(match form{
        0x01=>Value::Unsigned(c.uint(address_size)?),
        0x03=>{let length=c.u16()? as usize;Value::Blob(c.bytes(length)?.to_vec())},
        0x04=>{let length=c.u32()? as usize;Value::Blob(c.bytes(length)?.to_vec())},
        0x05=>Value::Unsigned(c.uint(2)?),0x06=>Value::Unsigned(c.uint(4)?),0x07=>Value::Unsigned(c.uint(8)?),
        0x08=>Value::Text(c.cstring()?),0x09=>{let length=c.uleb_usize()?;Value::Blob(c.bytes(length)?.to_vec())},
        0x0a=>{let length=c.u8()? as usize;Value::Blob(c.bytes(length)?.to_vec())},0x0b=>Value::Unsigned(c.uint(1)?),0x0c=>Value::Flag(c.u8()?!=0),
        0x0d=>Value::Signed(c.sleb()?),0x0e=>Value::Text(read_string(debug_str,c.uint(offset_size)? as usize)?),
        0x0f=>Value::Unsigned(c.uleb()?),0x10=>Value::Unsigned(c.uint(if version==2{address_size}else{offset_size})?),
        0x11=>Value::Unsigned(c.uint(1)?),0x12=>Value::Unsigned(c.uint(2)?),0x13=>Value::Unsigned(c.uint(4)?),0x14=>Value::Unsigned(c.uint(8)?),
        0x15=>Value::Unsigned(c.uleb()?),0x16=>Value::Unsigned(c.uleb()?),0x17=>Value::Unsigned(c.uint(offset_size)?),
        0x18=>{let length=c.uleb_usize()?;Value::Blob(c.bytes(length)?.to_vec())},0x19=>Value::Flag(true),0x1a=>Value::Index(c.uleb()?,true),0x1b=>Value::Index(c.uleb()?,false),
        0x1c=>Value::Unsigned(c.uint(4)?),0x1d=>Value::Unsigned(c.uint(offset_size)?),0x1e=>Value::Blob(c.bytes(16)?.to_vec()),0x1f=>Value::Text(read_string(line_str,c.uint(offset_size)? as usize)?),
        0x20=>Value::Unsigned(c.uint(8)?),0x21=>Value::Signed(implicit.ok_or("DW_FORM_implicit_const has no abbreviation value")?),0x22=>Value::Unsigned(c.uleb()?),0x23=>Value::Unsigned(c.uleb()?),0x24=>Value::Unsigned(c.uint(8)?),
        0x25=>Value::Index(c.uint(1)?,true),0x26=>Value::Index(c.uint(2)?,true),0x27=>Value::Index(c.uint(3)?,true),0x28=>Value::Index(c.uint(4)?,true),
        0x29=>Value::Index(c.uint(1)?,false),0x2a=>Value::Index(c.uint(2)?,false),0x2b=>Value::Index(c.uint(3)?,false),0x2c=>Value::Index(c.uint(4)?,false),
        0x1f01=>Value::Index(c.uleb()?,false),0x1f02=>Value::Index(c.uleb()?,true),
        _=>return Err(format!("DWARF form 0x{form:x} is unsupported")),
    })
}

fn render_value(value:&Value,offset_size:usize,address_size:usize,little:bool,string_base:Option<u64>,address_base:Option<u64>,str_offsets:&[u8],addresses:&[u8],debug_str:&[u8])->String{
    match value{
        Value::Text(text)=>format!("\"{}\"",escape(text)),Value::Unsigned(value)=>format!("0x{value:x}"),Value::Signed(value)=>value.to_string(),Value::Flag(value)=>value.to_string(),
        Value::Blob(bytes)=>format!("{} bytes [{}]",bytes.len(),bytes.iter().take(24).map(|b|format!("{b:02x}")).collect::<Vec<_>>().join(" ")),
        Value::Index(index,is_string)=>{
            if *is_string{let base=string_base.unwrap_or(8);let at=base.saturating_add(index.saturating_mul(offset_size as u64)) as usize;let string_offset=read_uint_at(str_offsets,at,offset_size,little).ok().and_then(|offset|usize::try_from(offset).ok());if let Some(text)=string_offset.and_then(|offset|read_cstring(debug_str,offset).ok()){return format!("\"{}\" (strx {index})",escape(&text));}format!("strx {index}")}
            else{let base=address_base.unwrap_or(0);let at=base.saturating_add(index.saturating_mul(address_size as u64)) as usize;read_uint_at(addresses,at,address_size,little).map(|value|format!("0x{value:x} (addrx {index})")).unwrap_or_else(|_|format!("addrx {index}"))}
        }
    }
}

fn read_string(data:&[u8],offset:usize)->Result<String,String>{read_cstring(data,offset)}
fn read_cstring(data:&[u8],offset:usize)->Result<String,String>{let rest=data.get(offset..).ok_or("DWARF string offset is outside its section")?;let end=rest.iter().position(|b|*b==0).ok_or("DWARF string is unterminated")?;Ok(String::from_utf8_lossy(&rest[..end]).into_owned())}
fn read_uint_at(data:&[u8],offset:usize,size:usize,little:bool)->Result<u64,String>{let end=offset.checked_add(size).ok_or("DWARF table range overflows")?;let bytes=data.get(offset..end).ok_or("DWARF table entry is truncated")?;let mut value=0u64;if little{for(i,b)in bytes.iter().enumerate(){if i<8{value|=u64::from(*b)<<(i*8);}}}else{for b in bytes.iter().take(8){value=(value<<8)|u64::from(*b);}}Ok(value)}
fn read_u32_at(data:&[u8],offset:usize,little:bool)->Result<u32,String>{Ok(read_uint_at(data,offset,4,little)? as u32)}
fn read_u64_at(data:&[u8],offset:usize,little:bool)->Result<u64,String>{read_uint_at(data,offset,8,little)}
fn escape(value:&str)->String{value.chars().flat_map(|c|match c{'\\'=>"\\\\".chars().collect::<Vec<_>>(),'"'=>"\\\"".chars().collect(), '\n'=>"\\n".chars().collect(),'\r'=>"\\r".chars().collect(),'\t'=>"\\t".chars().collect(),c=>vec![c]}).collect()}

struct Cursor<'a>{data:&'a [u8],at:usize,little:bool}
impl<'a> Cursor<'a>{
    fn at(data:&'a [u8],at:usize,little:bool)->Self{Self{data,at,little}}
    fn bytes(&mut self,size:usize)->Result<&'a [u8],String>{let end=self.at.checked_add(size).ok_or("DWARF cursor range overflows")?;let bytes=self.data.get(self.at..end).ok_or("DWARF data is truncated")?;self.at=end;Ok(bytes)}
    fn uint(&mut self,size:usize)->Result<u64,String>{let offset=self.at;let _=self.bytes(size)?;read_uint_at(self.data,offset,size,self.little)}
    fn u8(&mut self)->Result<u8,String>{Ok(self.uint(1)? as u8)}fn u16(&mut self)->Result<u16,String>{Ok(self.uint(2)? as u16)}fn u32(&mut self)->Result<u32,String>{Ok(self.uint(4)? as u32)}
    fn uleb(&mut self)->Result<u64,String>{let mut value=0u64;let mut shift=0u32;for _ in 0..10{let byte=self.u8()?;let part=u64::from(byte&0x7f);if shift>=64&&part!=0{return Err("DWARF ULEB128 overflows".into());}value|=part.checked_shl(shift).unwrap_or(0);if byte&0x80==0{return Ok(value);}shift+=7;}Err("DWARF ULEB128 is too long".into())}
    fn uleb_usize(&mut self)->Result<usize,String>{usize::try_from(self.uleb()?).map_err(|_|"DWARF block length is too large".into())}
    fn sleb(&mut self)->Result<i64,String>{let mut value=0u64;let mut shift=0u32;let mut byte=0u8;for _ in 0..10{byte=self.u8()?;value|=u64::from(byte&0x7f).checked_shl(shift).unwrap_or(0);shift+=7;if byte&0x80==0{break;}}if byte&0x80!=0{return Err("DWARF SLEB128 is too long".into());}if shift<64&&byte&0x40!=0{value|=u64::MAX<<shift;}Ok(value as i64)}
    fn cstring(&mut self)->Result<String,String>{let start=self.at;let rest=self.data.get(start..).ok_or("DWARF string offset is outside its section")?;let end=rest.iter().position(|b|*b==0).ok_or("DWARF string is unterminated")?;self.at=start+end+1;Ok(String::from_utf8_lossy(&rest[..end]).into_owned())}
}

fn tag_name(tag:u64)->&'static str{match tag{0x01=>"array_type",0x02=>"class_type",0x04=>"enumeration_type",0x05=>"formal_parameter",0x0b=>"lexical_block",0x0d=>"member",0x0f=>"pointer_type",0x10=>"reference_type",0x11=>"compile_unit",0x13=>"structure_type",0x15=>"subroutine_type",0x16=>"typedef",0x17=>"union_type",0x18=>"unspecified_parameters",0x1d=>"inlined_subroutine",0x1e=>"module",0x1f=>"ptr_to_member_type",0x21=>"subrange_type",0x24=>"base_type",0x26=>"const_type",0x2e=>"subprogram",0x34=>"variable",0x35=>"volatile_type",0x37=>"namespace",0x3a=>"partial_unit",0x3b=>"imported_unit",0x3c=>"condition",0x3d=>"shared_type",0x41=>"atomic_type",0x42=>"call_site",0x43=>"call_site_parameter",0x44=>"skeleton_unit",0x45=>"immutable_type",_=>"unknown"}}
fn attribute_name(name:u64)->&'static str{match name{0x01=>"sibling",0x02=>"location",0x03=>"name",0x09=>"ordering",0x0b=>"byte_size",0x0c=>"bit_offset",0x0d=>"bit_size",0x10=>"stmt_list",0x11=>"low_pc",0x12=>"high_pc",0x13=>"language",0x18=>"prototyped",0x1b=>"comp_dir",0x1c=>"const_value",0x20=>"inline",0x25=>"producer",0x27=>"pure",0x2a=>"return_addr",0x2e=>"bit_stride",0x31=>"abstract_origin",0x32=>"accessibility",0x34=>"artificial",0x37=>"count",0x38=>"data_member_location",0x39=>"decl_column",0x3a=>"decl_file",0x3b=>"decl_line",0x3c=>"declaration",0x40=>"frame_base",0x47=>"specification",0x49=>"type",0x4a=>"use_location",0x4c=>"virtuality",0x52=>"entry_pc",0x55=>"ranges",0x58=>"call_file",0x59=>"call_line",0x5a=>"description",0x6e=>"linkage_name",0x6f=>"string_length_bit_size",0x70=>"string_length_byte_size",0x71=>"rank",0x72=>"str_offsets_base",0x73=>"addr_base",0x74=>"rnglists_base",0x75=>"dwo_name",0x76=>"reference",0x77=>"rvalue_reference",0x78=>"macros",0x79=>"call_all_calls",0x7a=>"call_all_source_calls",0x7b=>"call_all_tail_calls",0x7c=>"call_return_pc",0x7d=>"call_value",0x7e=>"call_origin",0x7f=>"call_parameter",0x80=>"call_pc",0x81=>"call_tail_call",0x82=>"call_target",0x83=>"call_target_clobbered",0x84=>"call_data_location",0x85=>"call_data_value",0x86=>"noreturn",0x87=>"alignment",0x88=>"export_symbols",0x89=>"deleted",0x8a=>"defaulted",0x8b=>"loclists_base",_=>"unknown"}}

