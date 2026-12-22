//! Original bounded image transport validation. Framing/dimensions are checked;
//! this is not a pixel decoder or a claim that the selected model supports vision.
use super::*;
fn put(target:&mut Json,key:&str,value:Json){if let Obj(fields)=target{fields.insert(key.into(),value);}}
fn text(value:&Json,key:&str)->String{field(value,key).unwrap_or("").to_string()}
pub const MAX_IMAGE_BYTES:usize=2*1024*1024;
pub const MAX_TOTAL_BYTES:usize=2*1024*1024;
pub const MAX_IMAGES:usize=4;
fn dimensions(w:u32,h:u32)->Result<(u32,u32)>{
    if w==0||h==0||w>16384||h>16384||u64::from(w)*u64::from(h)>32_000_000{return Err("Image dimensions exceed 16384 per side or 32 million pixels".into());}Ok((w,h))
}
fn be32(b:&[u8])->u32{u32::from_be_bytes([b[0],b[1],b[2],b[3]])}
fn crc(bytes:&[u8])->u32{let mut v=!0u32;for b in bytes{v^=u32::from(*b);for _ in 0..8{v=(v>>1)^(0xedb88320u32.wrapping_mul(v&1));}}!v}
fn png(b:&[u8])->Result<(u32,u32)>{
    if b.len()<33||&b[..8]!=b"\x89PNG\r\n\x1a\n"{return Err("Invalid PNG signature".into());}
    let mut p=8;let mut count=0;let mut dims=None;let mut data=false;
    while p<b.len(){
        count+=1;if count>4096||b.len()-p<12{return Err("Invalid PNG chunk framing".into());}
        let n=be32(&b[p..p+4]) as usize;
        let end=p.checked_add(12).and_then(|v|v.checked_add(n)).ok_or("PNG length overflow")?;
        if end>b.len(){return Err("Truncated PNG chunk".into());}
        let typ=&b[p+4..p+8];let payload=&b[p+8..end-4];
        if crc(&b[p+4..end-4])!=be32(&b[end-4..end]){return Err("PNG checksum mismatch".into());}
        if count==1{
            if typ!=b"IHDR"||n!=13{return Err("PNG must start with IHDR".into());}
            dims=Some(dimensions(be32(payload),be32(&payload[4..]))?);
            let depth=payload[8];let color=payload[9];
            let valid=match color{0=>[1,2,4,8,16].contains(&depth),2|4|6=>[8,16].contains(&depth),3=>[1,2,4,8].contains(&depth),_=>false};
            if !valid||payload[10]!=0||payload[11]!=0||payload[12]>1{return Err("Unsupported PNG header".into());}
        }else if typ==b"IHDR"{return Err("Duplicate PNG header".into());}
        if typ==b"IDAT"{data=true;}
        if typ==b"IEND"{if n!=0||!data||end!=b.len(){return Err("Invalid PNG end".into());}return dims.ok_or("Missing PNG dimensions".into());}
        p=end;
    }Err("PNG is missing IEND".into())
}
fn jpeg(b:&[u8])->Result<(u32,u32)>{
    if b.len()<4||b[..2]!=[255,216]{return Err("Invalid JPEG signature".into());}
    let mut p=2;let mut dims=None;let mut scan=false;let mut entropy=false;let mut count=0;
    while p<b.len(){
        if entropy{while p<b.len()&&b[p]!=255{p+=1;}if p==b.len(){break;}}
        if b[p]!=255{return Err("Invalid JPEG marker".into());}while p<b.len()&&b[p]==255{p+=1;}if p==b.len(){break;}
        let marker=b[p];p+=1;
        if entropy&&(marker==0||(0xd0..=0xd7).contains(&marker)){continue;}
        entropy=false;count+=1;if count>65536{return Err("Too many JPEG segments".into());}
        if marker==0xd9{if !scan||p!=b.len(){return Err("Invalid JPEG end".into());}return dims.ok_or("Missing JPEG dimensions".into());}
        if marker==0||marker==0xd8||(0xd0..=0xd7).contains(&marker){return Err("Unexpected JPEG marker".into());}
        if marker==1{continue;}
        if b.len()-p<2{return Err("Truncated JPEG length".into());}let n=u16::from_be_bytes([b[p],b[p+1]])as usize;
        if n<2||n>b.len()-p{return Err("Truncated JPEG segment".into());}
        if [0xc0,0xc1,0xc2].contains(&marker){
            if n<8||b[p+2]!=8{return Err("Unsupported JPEG frame".into());}
            let components=b[p+7] as usize;if ![1,3,4].contains(&components)||n!=8+3*components{return Err("Invalid JPEG component frame".into());}
            if dims.is_some(){return Err("Multiple JPEG frames unsupported".into());}
            dims=Some(dimensions(u16::from_be_bytes([b[p+5],b[p+6]])as u32,u16::from_be_bytes([b[p+3],b[p+4]])as u32)?);
        }else if (0xc0..=0xcf).contains(&marker)&&![0xc4,0xc8,0xcc].contains(&marker){return Err("Unsupported JPEG encoding".into());}
        if marker==0xda{if dims.is_none()||n<6||n!=6+2*b[p+2]as usize{return Err("Invalid JPEG scan".into());}scan=true;entropy=true;}
        p+=n;
    }Err("JPEG is missing complete end marker".into())
}
pub fn image(input:&Json)->Result<Json>{
    let name=field(input,"name")?;if name.is_empty()||name.len()>256||name.chars().any(char::is_control){return Err("Image name must be 1–256 bytes without control characters".into());}
    if let Ok(kind)=input.get("kind"){if kind!=&s("image"){return Err("Unsupported attachment kind".into());}}
    let mime=field(input,"mime")?;if !["image/png","image/jpeg"].contains(&mime){return Err("Only PNG and JPEG image attachments are supported".into());}
    let declared=match input.get("bytes")?{Num(v)=>v.parse::<usize>().map_err(|_|"Invalid attachment byte count")?,_=>return Err("Attachment byte count must be an integer".into())};
    let data=field(input,"data")?;
    if declared==0||declared>MAX_IMAGE_BYTES||data.len()>((MAX_IMAGE_BYTES+2)/3)*4{return Err("Image exceeds 2 MiB; choose a smaller image".into());}
    let raw=network::unbase64(data)?;
    if raw.len()!=declared||network::b64(&raw)!=data{return Err("Image size or canonical base64 does not match".into());}
    let (w,h)=if mime=="image/png"{png(&raw)?}else{jpeg(&raw)?};
    Ok(obj(vec![("kind",s("image")),("name",s(name)),("mime",s(mime)),("data",s(data)),("bytes",Num(declared.to_string())),("width",Num(w.to_string())),("height",Num(h.to_string()))]))
}
fn attachment_kind(value:&Json)->Result<String>{
    match value.get("kind"){Ok(kind)=>Ok(kind.text()?.to_string()),Err(_)=>Ok("image".into())}
}
pub fn images(message:&Json)->Result<Vec<Json>>{
    let list=match message.get("attachments"){Ok(v)=>v.array()?,Err(_)=>return Ok(Vec::new())};
    if !list.is_empty()&&field(message,"role")?!="user"{return Err("Attachments may only be attached to user messages".into());}
    let mut total=0;let mut count=0;let mut out=Vec::new();
    for value in list{if attachment_kind(value)?!="image"{continue;}let valid=image(value)?;count+=1;if count>MAX_IMAGES{return Err("At most four images may be attached".into());}total+=field_number(&valid,"bytes")?;if total>MAX_TOTAL_BYTES{return Err("Attached images exceed 2 MiB total".into());}out.push(valid);}
    Ok(out)
}
pub const MAX_DOCUMENTS:usize=4;
pub const MAX_DOCUMENT_BYTES:usize=32*1024*1024;
/// A document attachment keeps the complete original in the workspace. Its
/// metadata travels in the conversation; the file bytes are resolved again for
/// each provider request, never stored as base64 in saved state.
pub fn document(input:&Json)->Result<Json>{
    if attachment_kind(input)?!="document"{return Err("Unsupported attachment kind".into());}
    let name=field(input,"name")?;
    if name.is_empty()||name.len()>256||name.chars().any(char::is_control){return Err("Document name must be 1–256 bytes without control characters".into());}
    let mime=field(input,"mime")?;
    if mime.is_empty()||mime.len()>127||mime.chars().any(|c|c.is_control()||c.is_whitespace())||!mime.contains('/'){return Err("Document MIME type is invalid".into());}
    let declared=match input.get("bytes")?{Num(v)=>v.parse::<usize>().map_err(|_|"Invalid attachment byte count")?,_=>return Err("Attachment byte count must be an integer".into())};
    if declared==0||declared>MAX_DOCUMENT_BYTES{return Err("Document exceeds 32 MiB".into());}
    let stored=field(input,"stored")?;
    if !stored.starts_with("rllm-attachment-")||stored.len()>128||!stored.bytes().all(|b|b.is_ascii_alphanumeric()||b".-".contains(&b)){return Err("Invalid staged document name".into());}
    let mut out=obj(vec![("kind",s("document")),("name",s(name)),("mime",s(mime)),("bytes",Num(declared.to_string())),("stored",s(stored))]);
    if let Ok(data)=input.get("data"){if data!=&Null{let data=data.text()?;let raw=network::unbase64(data)?;if raw.len()!=declared||network::b64(&raw)!=data{return Err("Document size or canonical base64 does not match".into());}put(&mut out,"data",s(data));}}
    if let Ok(note)=input.get("note"){if note!=&Null{let note=note.text()?;if note.len()>64*1024{return Err("Document preview exceeds 64 KiB".into());}put(&mut out,"note",s(note));}}
    Ok(out)
}
pub fn documents(message:&Json)->Result<Vec<Json>>{
    let list=match message.get("attachments"){Ok(v)=>v.array()?,Err(_)=>return Ok(Vec::new())};
    if !list.is_empty()&&field(message,"role")?!="user"{return Err("Attachments may only be attached to user messages".into());}
    let mut count=0;let mut out=Vec::new();
    for value in list{if attachment_kind(value)?!="document"{continue;}let valid=document(value)?;count+=1;if count>MAX_DOCUMENTS{return Err("At most four documents may be attached".into());}out.push(valid);}
    Ok(out)
}
/// Validated images and documents together, for flows that carry every attachment on.
pub fn list(message:&Json)->Result<Vec<Json>>{let mut out=images(message)?;out.extend(documents(message)?);Ok(out)}
pub fn has_documents(messages:&[Json])->Result<bool>{for message in messages{if !documents(message)?.is_empty(){return Ok(true);}}Ok(false)}
/// Document formats each provider protocol can carry as a native document.
pub fn native_document(protocol:&str,mime:&str)->bool{
    match protocol{
        "chat"=>mime=="application/pdf",
        "messages"=>mime=="application/pdf"||mime.starts_with("text/"),
        "content"=>mime=="application/pdf"||mime.starts_with("text/"),
        _=>false,
    }
}
fn field_number(v:&Json,key:&str)->Result<usize>{match v.get(key)?{Num(n)=>n.parse::<usize>().map_err(|_|"Invalid attachment size".into()),_=>Err("Invalid attachment size".into())}}
/// Base64 transport bytes for images and hydrated documents, not tokenizer counts.
pub fn encoded_bytes(messages:&[Json])->Result<usize>{
    let mut bytes=0usize;let mut decoded=0usize;let mut count=0;
    for message in messages{
        for value in images(message)?{count+=1;decoded+=field_number(&value,"bytes")?;bytes=bytes.checked_add(field(&value,"data")?.len()).ok_or("Attachment size overflow")?;}
        for value in documents(message)?{if let Ok(data)=value.get("data"){if let Ok(data)=data.text(){bytes=bytes.checked_add(data.len()).ok_or("Attachment size overflow")?;}}}
    }
    if count>MAX_IMAGES||decoded>MAX_TOTAL_BYTES{return Err("Conversation images exceed four images or 2 MiB; start a new chat or remove images".into());}Ok(bytes)
}
/// Safe UI metadata: never includes the encoded payload or extracted preview.
pub fn metadata(value:&Json)->Result<Json>{
    let mut value=if attachment_kind(value)?=="document"{document(value)?}else{image(value)?};
    if let Obj(fields)=&mut value{fields.remove("data");fields.remove("note");}
    Ok(value)
}
/// Resolve staged workspace documents for one provider request. Documents the
/// selected protocol can carry inline receive base64 `data` within the
/// remaining 4 MiB wire budget; the others receive a bounded readable `note`
/// with the original workspace path. The hydrated fields live only in this
/// request copy and are never written to saved state.
pub fn hydrate(messages:&mut [Json],workspace:&str,protocol:&str)->Result<()>{
    if !has_documents(messages)?{return Ok(());}
    let root=std::path::Path::new(workspace);
    if workspace.is_empty()||!root.is_dir(){return Err("The workspace is unavailable, so attached documents cannot be read".into());}
    let base=Arr(messages.to_vec()).string().len();
    let mut remaining=(4*1024*1024usize).saturating_sub(base).saturating_sub(512*1024);
    for message in messages.iter_mut(){
        let list=match message.get("attachments"){Ok(v)=>v.array()?.to_vec(),Err(_)=>continue};
        let any=list.iter().any(|value|attachment_kind(value).map(|kind|kind=="document").unwrap_or(false));
        if !any{continue;}
        let mut updated=Vec::with_capacity(list.len());
        for value in list{
            if attachment_kind(&value)?!="document"{updated.push(value);continue;}
            let mut doc=document(&value)?;
            let name=text(&doc,"name");let stored=text(&doc,"stored");let declared=field_number(&doc,"bytes")?;
            let path=root.join(&stored);
            let meta=std::fs::symlink_metadata(&path).map_err(|_|format!("Attached document {name} is no longer available in the workspace. Remove it and attach the file again."))?;
            if !meta.is_file()||meta.len()!=declared as u64{return Err(format!("Attached document {name} changed or is unavailable. Remove it and attach the file again."));}
            let bytes=std::fs::read(&path).map_err(|error|format!("Attached document {name} could not be read: {error}"))?;
            if bytes.len()>MAX_DOCUMENT_BYTES{return Err("Attached document exceeds 32 MiB".into());}
            let mime=text(&doc,"mime");
            let encoded=bytes.len().checked_add(2).map(|n|(n/3)*4).ok_or("Attachment size overflow")?;
            if native_document(protocol,&mime)&&encoded<=remaining{
                let data=network::b64(&bytes);
                put(&mut doc,"data",s(&data));
                remaining-=encoded;
                updated.push(doc);
                continue;
            }
            let note=crate::file_attachment::preview(&name,&stored,&bytes,"");
            remaining=remaining.saturating_sub(note.len());
            put(&mut doc,"note",s(&note));
            updated.push(doc);
        }
        put(message,"attachments",Arr(updated));
    }
    Ok(())
}
