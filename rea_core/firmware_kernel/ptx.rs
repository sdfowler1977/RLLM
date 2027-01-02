use super::*;
use std::collections::BTreeMap;

#[derive(Clone)]
struct Token { text:String, start:usize, end:usize }

pub(super) struct Analysis {
    pub(super) object:Json,
    pub(super) kernels:Vec<Json>,
    pub(super) artifacts:Vec<Json>,
    pub(super) discovery:&'static str,
    pub(super) payloads:&'static str,
    pub(super) limitations:Vec<String>,
}

fn tokenize(bytes:&[u8])->(Vec<Token>,Option<&'static str>){
    let mut out=Vec::new();let mut at=0usize;let mut problem=None;
    while at<bytes.len(){
        if bytes[at].is_ascii_whitespace(){at+=1;continue;}
        if bytes.get(at..at+2)==Some(b"//") {at+=2;while at<bytes.len()&&bytes[at]!=b'\n'{at+=1;}continue;}
        if bytes.get(at..at+2)==Some(b"/*") {at+=2;let Some(rel)=bytes[at..].windows(2).position(|w|w==b"*/")else{problem=Some("PTX block comment is unterminated; later declarations are unknown.");break;};at+=rel+2;continue;}
        if bytes[at]==b'"'{at+=1;let mut closed=false;while at<bytes.len(){if bytes[at]==b'\\'{at=(at+2).min(bytes.len());}else if bytes[at]==b'"'{at+=1;closed=true;break;}else{at+=1;}}if !closed{problem=Some("PTX string literal is unterminated; later declarations are unknown.");break;}continue;}
        let start=at;
        if b"(){}[],;[]".contains(&bytes[at]){at+=1;}
        else{while at<bytes.len()&&!bytes[at].is_ascii_whitespace()&&!b"(){}[],;[]\"".contains(&bytes[at])&&bytes.get(at..at+2)!=Some(b"//")&&bytes.get(at..at+2)!=Some(b"/*"){at+=1;}}
        if at==start{at+=1;continue;}
        if out.len()>=1_000_000{problem=Some("PTX token scan reached one million tokens; remaining declarations are unknown.");break;}
        out.push(Token{text:String::from_utf8_lossy(&bytes[start..at]).into_owned(),start,end:at});
    }
    (out,problem)
}
fn version_ok(s:&str)->bool{let Some((a,b))=s.split_once('.')else{return false;};!a.is_empty()&&!b.is_empty()&&a.bytes().all(|c|c.is_ascii_digit())&&b.bytes().all(|c|c.is_ascii_digit())}
fn target_part(s:&str)->Option<(String,u64,String)>{
    let prefix=if s.starts_with("sm_"){"sm_"}else if s.starts_with("compute_"){"compute_"}else{return None;};
    let rest=&s[prefix.len()..];let digits=rest.bytes().take_while(|b|b.is_ascii_digit()).count();if digits==0{return None;}
    let suffix=&rest[digits..];if !suffix.is_empty()&&!matches!(suffix,"a"|"f"){return None;}
    let arch=rest[..digits].parse::<u64>().ok()?;let normalized=format!("sm_{}{}",&rest[..digits],suffix);
    Some((s.to_string(),arch,normalized))
}
fn source_loc(container:&str,start:usize,end:usize)->Json{jobj(vec![
    ("container_id",jstr(container)),("offset",jnum(start as u64)),("size",jnum(end.saturating_sub(start) as u64)),
    ("section_index",Null),("section_name",Null)])}
fn scalar_size(s:&str)->Option<u64>{
    if s==".pred"{return Some(1);}
    let digits=s.strip_prefix('.')?.strip_prefix('b').or_else(||s.strip_prefix('.')?.strip_prefix('u')).or_else(||s.strip_prefix('.')?.strip_prefix('s')).or_else(||s.strip_prefix('.')?.strip_prefix('f'))?;
    match digits{"8"=>Some(1),"16"=>Some(2),"32"=>Some(4),"64"=>Some(8),"128"=>Some(16),_=>None}
}
fn extent(s:&str)->Option<u64>{
    if let Some(x)=s.strip_prefix("0x"){u64::from_str_radix(x,16).ok()}
    else if let Some(x)=s.strip_prefix("0b"){u64::from_str_radix(x,2).ok()}
    else if s.len()>1&&s.starts_with('0'){u64::from_str_radix(&s[1..],8).ok()}
    else{s.parse().ok()}
}
fn align_up(value:u64,align:u64)->Option<u64>{if align==0||!align.is_power_of_two(){return None;}value.checked_add(align-1).map(|n|n&!(align-1))}
fn parameter(tokens:&[Token],address_size:u64,offset:u64,offset_known:bool)->(Json,Option<u64>,bool){
    let explicit=tokens.iter().position(|t|t.text==".align").and_then(|i|tokens.get(i+1)).and_then(|t|extent(&t.text));
    let vector=tokens.iter().find_map(|t|match t.text.as_str(){".v2"=>Some(2u64),".v4"=>Some(4u64),_=>None}).unwrap_or(1);
    let ty_at=tokens.iter().position(|t|scalar_size(&t.text).is_some());
    let ty=ty_at.and_then(|i|tokens.get(i)).map(|t|t.text.clone());
    let ptr=tokens.iter().any(|t|t.text==".ptr");
    let name_at=ty_at.and_then(|i|tokens.iter().enumerate().skip(i+1).find(|(_,t)|!t.text.starts_with('.')&&!matches!(t.text.as_str(),"["|"]"|"<"|">"|","|";"|"=" )&&!t.text.bytes().all(|b|b.is_ascii_digit())).map(|(i,_)|i));
    let name=name_at.and_then(|i|tokens.get(i)).map(|t|t.text.clone());
    let array_len=name_at.and_then(|i|tokens.get(i+1).filter(|t|t.text=="[")).and_then(|_|name_at.and_then(|i|tokens.get(i+2))).and_then(|t|extent(&t.text));
    let array_closed=name_at.and_then(|i|tokens.get(i+1).filter(|t|t.text=="[")).map(|_|name_at.and_then(|i|tokens.get(i+3)).is_some_and(|t|t.text=="]"));
    let mut size=if ptr{Some(address_size/8)}else{ty.as_deref().and_then(scalar_size).and_then(|n|n.checked_mul(vector))};
    let mut known=size.is_some()&&name.is_some();
    if name_at.and_then(|i|tokens.get(i+1)).is_some_and(|t|t.text=="["){
        if array_closed==Some(true){size=size.and_then(|n|array_len.and_then(|count|n.checked_mul(count)));}else{size=None;}
        if name_at.and_then(|i|tokens.get(i+4)).is_some_and(|t|t.text=="["){size=None;}
        known&=size.is_some();
    }
    let natural=size.filter(|n|n.is_power_of_two()).unwrap_or(1).min(16);
    let alignment=explicit.unwrap_or(natural);
    if alignment==0||!alignment.is_power_of_two(){known=false;}
    let placed=if known&&offset_known{align_up(offset,alignment)}else{None};
    let next=match(placed,size){(Some(start),Some(n))=>start.checked_add(n),_=>None};
    let type_name=match(vector,ty.as_deref()){(1,Some(v))=>Some(v.to_string()),(n,Some(v))=>Some(format!(".v{n} {v}")),_=>None};
    (jobj(vec![("ordinal",jnum(0)),("name",name.map(jstr).unwrap_or(Null)),("offset",placed.map(jnum).unwrap_or(Null)),
        ("size",size.map(jnum).unwrap_or(Null)),("type",type_name.map(jstr).unwrap_or(Null)),("hidden",Null)]),next,known)
}
fn split_parameters(tokens:&[Token],start:usize,end:usize)->Vec<&[Token]>{
    let mut groups=Vec::new();let mut at=start;let mut begin=start;let mut nesting=0i32;
    while at<end{match tokens[at].text.as_str(){"["|"("=>nesting+=1,"]"|")"=>nesting-=1,"," if nesting==0=>{if begin<at{groups.push(&tokens[begin..at]);}begin=at+1;},_=>()};at+=1;}
    if begin<end{groups.push(&tokens[begin..end]);}groups
}
fn parse_params(tokens:&[Token],start:usize,end:usize,address_size:u64,container:&str)->(Vec<Json>,Option<u64>,Json,bool){
    let groups=split_parameters(tokens,start,end);let mut rows=Vec::new();let mut cursor=0u64;let mut known=true;let mut source_start=None;let mut source_end=None;
    for (ordinal,group) in groups.iter().enumerate(){
        let body=group.iter().position(|t|t.text==".param").map(|i|&group[i..]).unwrap_or(group);
        source_start=Some(source_start.map_or(body.first().map(|t|t.start).unwrap_or(0),|v:usize|v.min(body.first().map(|t|t.start).unwrap_or(v))));
        source_end=Some(body.last().map(|t|t.end).unwrap_or(0));
        let (row,next,valid)=parameter(body,address_size,cursor,known);let mut map=match row{Obj(m)=>m,_=>BTreeMap::new().into()};map.insert("ordinal".into(),jnum(ordinal as u64));rows.push(Obj(map));
        if !valid||next.is_none(){known=false;}else{cursor=next.unwrap();}
    }
    let loc=if let(Some(a),Some(b))=(source_start,source_end){source_loc(container,a,b)}else{Null};
    (rows,if known{Some(cursor)}else{None},loc,known)
}
fn resource_bytes(tokens:&[Token],directive:&str,container:&str)->(Option<u64>,Json,bool){
    let mut total=0u64;let mut found=false;let mut known=true;let mut begin=None;let mut end=None;let mut i=0usize;
    while i<tokens.len(){if tokens[i].text!=directive{i+=1;continue;}found=true;let start=i;let mut stop=i+1;while stop<tokens.len()&&tokens[stop].text!=";"{stop+=1;}
        if stop==tokens.len(){known=false;break;}let decl=&tokens[i+1..stop];if decl.iter().any(|t|t.text==".extern"){known=false;}
        let ty_at=decl.iter().position(|t|scalar_size(&t.text).is_some());let ty=ty_at.and_then(|at|scalar_size(&decl[at].text));
        let vector=decl.iter().find_map(|t|match t.text.as_str(){".v2"=>Some(2u64),".v4"=>Some(4u64),_=>None}).unwrap_or(1);
        let base=ty.and_then(|n|n.checked_mul(vector));let align=decl.iter().position(|t|t.text==".align").and_then(|n|decl.get(n+1)).and_then(|t|extent(&t.text)).or_else(||base.filter(|n|n.is_power_of_two()).map(|n|n.min(16))).unwrap_or(1);
        if let (Some(base),Some(ty_at))=(base,ty_at){
            let mut j=ty_at+1;let mut declarations=0usize;
            while j<decl.len(){if decl[j].text==","{j+=1;continue;}if decl[j].text.starts_with('.')||decl[j].text.bytes().all(|b|b.is_ascii_digit()){j+=1;continue;}
                if matches!(decl[j].text.as_str(),"["|"]"|"<"|">"|"="){j+=1;continue;}
                declarations+=1;let mut count=1u64;
                if decl.get(j+1).is_some_and(|t|t.text=="["){
                    if let Some(n)=decl.get(j+2).and_then(|t|extent(&t.text)).filter(|n|*n>0){count=n;}else{known=false;}
                    if !decl.get(j+3).is_some_and(|t|t.text=="]"){known=false;}j+=4;
                    if decl.get(j).is_some_and(|t|t.text=="["){known=false;}
                }else{j+=1;}
                match (align_up(total,align),base.checked_mul(count)){(Some(at),Some(size))=>match at.checked_add(size){Some(next)=>total=next,None=>known=false},_=>known=false}
            }
            if declarations==0{known=false;}
        }else{known=false;}
        begin=Some(begin.map_or(tokens[start].start,|v:usize|v.min(tokens[start].start)));end=Some(tokens[stop].end);i=stop+1;
    }
    let loc=if let(Some(a),Some(b))=(begin,end){source_loc(container,a,b)}else{Null};
    (if known{Some(total)}else if found{None}else{Some(0)},loc,found&&known)
}
fn register_facts(tokens:&[Token],container:&str)->(Vec<Json>,Json,bool){
    let mut counts:BTreeMap<String,u64>=BTreeMap::new();let mut first=None;let mut last=None;let mut known=true;let mut i=0usize;
    while i<tokens.len(){if tokens[i].text!=".reg"{i+=1;continue;}let start=i;let mut stop=i+1;while stop<tokens.len()&&tokens[stop].text!=";"{stop+=1;}
        if stop==tokens.len(){known=false;break;}let decl=&tokens[i+1..stop];let ty=decl.iter().find(|t|scalar_size(&t.text).is_some()||t.text==".pred").map(|t|t.text.clone());let Some(ty)=ty else{known=false;i=stop+1;continue;};
        let mut j=decl.iter().position(|t|t.text==ty).unwrap_or(0)+1;
        while j<decl.len(){if decl[j].text==","{j+=1;continue;}if !decl[j].text.starts_with('%'){j+=1;continue;}let mut n=1u64;if decl.get(j+1).is_some_and(|t|t.text=="<"){n=decl.get(j+2).and_then(|t|extent(&t.text)).unwrap_or(0);if !decl.get(j+3).is_some_and(|t|t.text==">")||n==0{known=false;}j+=4;}else{j+=1;}if n>0{let slot=counts.entry(ty.clone()).or_insert(0);if let Some(sum)=slot.checked_add(n){*slot=sum;}else{known=false;}}}
        first=Some(first.map_or(tokens[start].start,|v:usize|v.min(tokens[start].start)));last=Some(tokens[stop].end);i=stop+1;
    }
    let rows=counts.into_iter().map(|(ty,count)|jobj(vec![("type",jstr(ty)),("count",jnum(count))])).collect();
    let loc=if let(Some(a),Some(b))=(first,last){source_loc(container,a,b)}else{Null};(rows,loc,known)
}
fn kernel(tokens:&[Token],index:usize,address_size:u64,container:&str)->(Option<Json>,bool){
    let Some(name)=tokens.get(index+1)else{return(None,false);};let open=(index+2..tokens.len()).find(|i|tokens[*i].text=="(");let Some(open)=open else{return(None,false);};
    let mut depth=1i32;let mut close=None;for i in open+1..tokens.len(){if tokens[i].text=="("{depth+=1;}if tokens[i].text==")"{depth-=1;if depth==0{close=Some(i);break;}}}
    let Some(close)=close else{return(None,false);};let (params,param_bytes,param_loc,param_complete)=parse_params(tokens,open+1,close,address_size,container);
    let body_open=(close+1..tokens.len()).find(|i|matches!(tokens[*i].text.as_str(),"{"|";"));let Some(body_open)=body_open else{return(None,false);};
    let mut body_end=body_open;if tokens[body_open].text=="{"{let mut braces=1i32;let mut found=None;for i in body_open+1..tokens.len(){if tokens[i].text=="{"{braces+=1;}if tokens[i].text=="}"{braces-=1;if braces==0{found=Some(i);break;}}}let Some(n)=found else{return(None,false);};body_end=n;}
    let body=&tokens[body_open..=body_end];let id=format!("{container}:kernel-{}",index);let (virtual_regs,reg_loc,regs_complete)=register_facts(body,container);
    let (shared,shared_loc,shared_complete)=resource_bytes(body,".shared",container);
    let(private,private_loc,private_complete)=resource_bytes(body,".local",container);
    let row=jobj(vec![("id",jstr(&id)),("object_id",jstr(container)),("representation",jstr("ptx-declarations")),("name",jstr(&name.text)),("symbol",jstr(&name.text)),
        ("parameter_count",jnum(params.len() as u64)),("parameter_bytes",param_bytes.map(jnum).unwrap_or(Null)),("parameters",Arr(params)),
        ("registers",jobj(vec![("physical",Null),("sgpr",Null),("vgpr",Null),("agpr",Null),("virtual",Arr(virtual_regs))])),
        ("shared_bytes",shared.map(jnum).unwrap_or(Null)),("private_bytes",private.map(jnum).unwrap_or(Null)),
        ("location",source_loc(container,tokens[index].start,tokens[body_end].end)),
        ("sources",jobj(vec![("parameters",param_loc),("registers",reg_loc),("shared",shared_loc),("private",private_loc)])),
        ("limitations",Arr(vec![jstr("PTX source declarations do not establish machine-code resource use or runtime allocation.")]))]);
    (Some(row),param_complete&&regs_complete&&shared_complete&&private_complete)
}

pub(super) fn analyze(bytes:&[u8],digest:&str,analysis:&str,object_ids:&[String],targets:&[String])->Option<Analysis>{
    let text=std::str::from_utf8(bytes).ok()?;let scan_bytes=bytes.len().min(16*1024*1024);let(tokens,token_issue)=tokenize(&bytes[..scan_bytes]);
    if tokens.first().map(|t|t.text.as_str())!=Some(".version")||!tokens.get(1).is_some_and(|t|version_ok(&t.text)){return None;}
    let mut target:Option<(String,u64,String)>=None;let mut unsupported=false;let mut ambiguous=false;let mut braces=0i32;let mut address_size=64u64;
    for (i,t) in tokens.iter().enumerate(){if t.text=="{"{braces+=1;continue;}if t.text=="}"{braces=(braces-1).max(0);continue;}if braces!=0{continue;}
        if t.text==".address_size"{if let Some(n)=tokens.get(i+1).and_then(|x|x.text.parse::<u64>().ok()).filter(|x|matches!(x,32|64)){address_size=n;}}
        if t.text==".target"{let mut j=i+1;while let Some(candidate)=tokens.get(j){if let Some(parsed)=target_part(&candidate.text){match &target{None=>target=Some(parsed),Some(current) if parsed.1>current.1=>target=Some(parsed),Some(current) if parsed.1==current.1&&parsed.2!=current.2=>ambiguous=true,_=>()}j+=1;if tokens.get(j).is_some_and(|x|x.text==","){j+=1;continue;}}else{if j==i+1{unsupported=true;}break;}}}
    }
    let Some((spelling,_,identity))=target else{return None;};let mut limitations=vec!["Static declarations only; no GPU execution, machine-code disassembly, host launch correlation or runtime compatibility was verified.".to_string(),"Object IDs are positional identities scoped to artifact.sha256. Locations inside decoded objects name their containing object; they are not file offsets.".into()];
    if unsupported{limitations.push("Unsupported PTX target directives leave the effective target unknown.".into());}
    if ambiguous{limitations.push("Same-generation PTX target profiles cannot be represented by one effective target.".into());}
    let text_truncated=scan_bytes<bytes.len();if text_truncated{limitations.push("PTX target and kernel scan reached the 16 MiB text budget before all declarations were examined.".into());}
    if let Some(issue)=token_issue{limitations.push(issue.into());}
    let object_id="file@0";let selected_id=object_ids.is_empty()||object_ids.iter().any(|x|x==object_id);
    let selected_target=targets.is_empty()||targets.iter().any(|t|t==&spelling||t==&identity);
    let selected=selected_id&&selected_target&&analysis=="kernels";
    let mut kernels=Vec::new();let mut complete=true;let mut kernel_limit_hit=false;
    if selected{
        let mut depth=0i32;for i in 0..tokens.len(){if tokens[i].text=="{"{depth+=1;continue;}if tokens[i].text=="}"{depth=(depth-1).max(0);continue;}if depth==0&&tokens[i].text==".entry"{if kernels.len()>=8192{complete=false;kernel_limit_hit=true;break;}let(row,ok)=kernel(&tokens,i,address_size,object_id);if let Some(row)=row{kernels.push(row);}else{complete=false;}complete&=ok;}}
    }
    if token_issue.is_some()||text_truncated||unsupported||ambiguous{complete=false;}
    if kernel_limit_hit{limitations.push("PTX kernel scan reached its 8192-row response limit; later declarations are unknown.".into());}
    let mut object_limitations=Vec::new();if unsupported||ambiguous{object_limitations.extend(limitations.iter().skip(2).cloned());}
    let inspection=if analysis=="inventory"{"inventory"}else if !selected{"not-selected"}else if complete{"complete"}else{"partial"};
    let object=jobj(vec![("id",jstr(object_id)),("parent_id",Null),("kind",jstr("ptx")),("target",if unsupported||ambiguous{Null}else{jstr(&spelling)}),
        ("payload_target",if selected&&!unsupported&&!ambiguous{jstr(&spelling)}else{Null}),("cuda_target_header",Null),("amd_target_metadata",Null),
        ("target_consistency",if selected{jstr("single-source")}else{jstr("unexamined")}),("bundle_id",Null),("compression",jstr("none")),("compression_id",Null),
        ("encoded_size",jnum(bytes.len() as u64)),("decoded_size",jnum(bytes.len() as u64)),("sha256",if selected{jstr(digest)}else{Null}),("raw_flags",Null),
        ("location",jobj(vec![("container_id",Null),("offset",jnum(0)),("size",jnum(bytes.len() as u64)),("section_index",Null),("section_name",Null)])),
        ("metadata_location",jobj(vec![("container_id",Null),("offset",jnum(0)),("size",jnum(0)),("section_index",Null),("section_name",Null)])),
        ("inspection",jstr(inspection)),("limitations",Arr(object_limitations.into_iter().map(Str).collect()))]);
    let artifacts=if selected{vec![jobj(vec![("id",jstr(format!("{object_id}/ptx"))),("object_id",jstr(object_id)),("sha256",jstr(digest)),
        ("media_type",jstr("text/x-ptx")),("encoding",jstr("utf-8")),("byte_length",jnum(bytes.len() as u64)),("text",jstr(text)),
        ("location",source_loc(object_id,0,bytes.len()))])]}else{Vec::new()};
    let discovery=if unsupported||ambiguous||text_truncated||token_issue.is_some(){"partial"}else{"complete"};
    let payloads=if analysis!="kernels"{"not-requested"}else if !selected{"partial"}else if complete{"complete"}else{"partial"};
    if selected&&kernels.is_empty(){limitations.push("No .entry kernel declaration was found in the selected PTX text.".into());}
    if selected&&!complete{limitations.push("One or more PTX parameter or resource declarations could not be fully interpreted.".into());}
    Some(Analysis{object,kernels,artifacts,discovery,payloads,limitations})
}
