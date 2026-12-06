//! Resolve request values into send calls in retained source. No URL templates.
use super::{Json,Json::*,Result,obj,s};
use super::rea_owned::*;
use std::{path::Path,collections::BTreeMap};
#[derive(Clone)]
struct Token{v:String,line:usize,literal:bool}
fn tokens(source:&str)->Vec<Token>{
    let mut out=Vec::new();let mut chars=source.chars().peekable();let mut line=1;
    while let Some(c)=chars.next(){
        if c=='\n'{line+=1;continue;}if c.is_whitespace(){continue;}
        if c=='/'&&chars.peek()==Some(&'/'){while chars.peek().is_some_and(|c|*c!='\n'){chars.next();}continue;}
        if c=='/'&&chars.peek()==Some(&'*'){chars.next();let mut prev=' ';for c in chars.by_ref(){if c=='\n'{line+=1;}if prev=='*'&&c=='/'{break;}prev=c;}continue;}
        let at=line;
        if c=='"'||c=='\''||c=='`'{let mut v=String::new();while let Some(x)=chars.next(){if x==c{break;}if x=='\\'{if let Some(x)=chars.next(){v.push(match x{'n'=>'\n','r'=>'\r','t'=>'\t',x=>x});}}else{if x=='\n'{line+=1;}v.push(x);}}out.push(Token{v,line:at,literal:true});}
        else if c.is_alphanumeric()||c=='_'||c=='$'{let mut v=c.to_string();while chars.peek().is_some_and(|c|c.is_alphanumeric()||*c=='_'||*c=='$'){v.push(chars.next().unwrap());}out.push(Token{v,line:at,literal:false});}
        else{out.push(Token{v:c.to_string(),line:at,literal:false});}
    }out
}
/// A resolved value plus the request verb and body the source attached to it, so a request
/// object built with `.post(body)` still carries its method to the send call that receives it.
#[derive(Clone)]
struct Value{text:String,lines:Vec<usize>,method:Option<&'static str>,body:Option<Box<Value>>}
fn value(text:String,lines:Vec<usize>)->Value{Value{text,lines,method:None,body:None}}
/// A call whose argument carries the request target, so a builder chain such as
/// `new Request.Builder().url("https://host/x").build()` or `URI.create("https://host/x")`
/// resolves to the URL instead of failing on the surrounding identifiers. A parenthesised
/// group contributes only when one of these names precedes it, which keeps unrelated
/// arguments out of the URL (`RequestBody.create(MediaType.parse("text/plain"), payload)`).
const URL_ARGUMENTS: &[&str] = &["url","uri","setUrl","set_url","withUrl","create","parse","RequestBuilder"];
fn group_end(t:&[Token],open:usize)->usize{
    let mut depth=0;let mut j=open+1;
    while j<t.len(){match t[j].v.as_str(){"("=>depth+=1,")" if depth==0=>break,")"=>depth-=1,_=>{}}j+=1;}
    j
}
fn verb(name:&str)->Option<&'static str>{match name{"post"=>Some("POST"),"put"=>Some("PUT"),"delete"=>Some("DELETE"),"patch"=>Some("PATCH"),"head"=>Some("HEAD"),_=>None}}
fn eval(t:&[Token],env:&BTreeMap<String,Value>)->Option<Value>{
    if t.is_empty(){return None;}
    let mut text=String::new();let mut lines=Vec::new();let mut contributed=false;
    let mut method:Option<&'static str>=None;let mut body:Option<Box<Value>>=None;
    let mut i=0;
    while i<t.len(){let tok=&t[i];
        if matches!(tok.v.as_str(),"."|","|"&"|"+"|")"|";"){i+=1;continue;}
        if tok.v=="("{
            let j=group_end(t,i);
            let carries=i>0 && !t[i-1].literal && URL_ARGUMENTS.iter().any(|v|t[i-1].v==*v);
            if carries && j>i+1{if let Some(inner)=eval(&t[i+1..j],env){text.push_str(&inner.text);lines.extend(inner.lines);contributed|=inner.text.len()>0;}}
            i=j+1;continue;
        }
        // A builder chain names the verb and its body on the request object itself.
        if !tok.literal && verb(&tok.v).is_some() && t.get(i+1).is_some_and(|x|x.v=="("){
            method=verb(&tok.v);
            let j=group_end(t,i+1);
            if let Some(v)=t.get(i+2..j).and_then(|s|eval(s,env)){body=Some(Box::new(v));}
            i=j+1;continue;
        }
        if tok.literal{if tok.v.contains("${"){return None;}text.push_str(&tok.v);lines.push(tok.line);contributed=true;i+=1;continue;}
        if tok.v.starts_with(|c:char|c.is_alphabetic()||c=='_'||c=='$'){
            if let Some(v)=env.get(&tok.v){text.push_str(&v.text);lines.extend(v.lines.clone());contributed=true;method=method.or(v.method);if body.is_none(){body=v.body.clone();}}
            i+=1;continue;
        }
        i+=1;
    }
    if !contributed{return None;}
    lines.sort();lines.dedup();
    Some(Value{text,lines,method,body})
}
fn sender(name:&str)->Option<&'static str>{match name {"fetch"|"request"|"send"|"SendAsync"|"execute"|"enqueue"|"curl_easy_perform"|"connect"|"getResponseCode"|"getInputStream"=>Some(""),"get"|"GetAsync"|"GetStringAsync"|"Get"=>Some("GET"),"post"|"PostAsync"|"Post"=>Some("POST"),"put"|"PutAsync"=>Some("PUT"),"delete"|"DeleteAsync"=>Some("DELETE"),_=>None}}
/// A call chain that names the verb explicitly: OkHttp's `.post(body)`, Retrofit's
/// `.method("POST", body)`, or libcurl's CURLOPT_POST. Indices are absolute in `t`.
fn chain_verb(t:&[Token],from:usize,to:usize)->Option<(&'static str,usize)>{
    for i in from..to{match t[i].v.as_str(){
        "CURLOPT_POST"|"CURLOPT_POSTFIELDS"=>return Some(("POST",i)),
        "method"=>{
            if t.get(i+1).is_some_and(|x|x.v=="("){if let Some(lit)=t.get(i+2).filter(|x|x.literal){return Some((Box::leak(lit.v.to_ascii_uppercase().into_boxed_str()),i));}}
        },
        name=>{
            if verb(name).is_some() && t.get(i+1).is_some_and(|x|x.v=="("){return Some((verb(name).unwrap(),i));}
        }
    }}None
}
/// Argument span of the call whose callee token is at `i`: (first argument start,
/// first argument end, closing parenthesis).
fn call_args(t:&[Token],i:usize)->Option<(usize,usize,usize)>{
    if t.get(i+1).is_none_or(|x|x.v!="("){return None;}
    let end=group_end(t,i+1);
    let mut arg_end=i+2;let mut depth=0;
    while arg_end<end{if t[arg_end].v==","&&depth==0{break;}match t[arg_end].v.as_str(){"("=>depth+=1,")"=>depth-=1,_=>{}}arg_end+=1;}
    Some((i+2,arg_end,end))
}
pub fn sites(root:&Path)->Result<Vec<Json>>{
    let mut out=Vec::new();for path in files(root)? {
        if !matches!(path.extension().and_then(|x|x.to_str()),Some("js"|"mjs"|"cjs"|"jsx"|"ts"|"tsx"|"rs"|"go"|"cs"|"java"|"kt"|"c"|"cpp"|"cc"|"swift")){continue;}
        let bytes=read(&path)?;let Ok(source)=std::str::from_utf8(&bytes)else{continue;};
        let t=tokens(source);let lines:Vec<_>=source.lines().collect();let mut env=BTreeMap::new();
        for i in 0..t.len(){
            if t[i].v=="=" && i>0{let end=(i+1..t.len()).find(|&j|t[j].v==";"||t[j].line>t[i].line).unwrap_or(t.len());if let Some(value)=eval(&t[i+1..end],&env){env.insert(t[i-1].v.clone(),value);}else{env.remove(&t[i-1].v);}}
            // libcurl configures the target on the handle before the send call, so the handle
            // carries the URL from the option call to curl_easy_perform.
            if t[i].v=="curl_easy_setopt"{
                if let Some((a,_,end))=call_args(&t,i){
                    if let Some(p)=(a..end).find(|&j|t[j].v=="CURLOPT_URL"){
                        if let (Some(handle),Some(lit))=(t.get(a).filter(|x|!x.literal),t.get(p+1..end).and_then(|s|s.iter().find(|x|x.literal&&(x.v.starts_with("http://")||x.v.starts_with("https://"))))){
                            env.insert(handle.v.clone(),value(lit.v.clone(),vec![lit.line]));
                        }
                    }
                }
                continue;
            }
            let Some(default)=sender(&t[i].v)else{continue;};
            let Some((a,arg_end,end))=call_args(&t,i)else{continue;};
            let mut url=eval(&t[a..arg_end],&env);let mut chain=(a,end);
            if url.is_none() && arg_end==a {
                // The target is carried by the call that receives this one:
                // client.newCall(request).execute()
                if i>=2 && t[i-1].v=="." && t[i-2].v==")"{
                    let mut depth=0;let mut k=i-2;let mut open=None;
                    while k>0{match t[k].v.as_str(){")"=>depth+=1,"("=>{depth-=1;if depth==0{open=Some(k);break;}}_=>{}}k-=1;}
                    if let Some(o)=open{url=eval(&t[o+1..i-2],&env);chain=(o+1,i-2);}
                }
                // Or by the object the verb is called on: url.openConnection()
                if url.is_none() && i>=2 {url=env.get(&t[i-2].v).cloned();}
            }
            let Some(url)=url else{continue;};if !url.text.starts_with("http://")&&!url.text.starts_with("https://"){continue;}
            let mut method=if default.is_empty(){"GET".to_string()}else{default.to_string()};
            let mut body=if default=="POST"||default=="PUT"{t.get(arg_end+1..end).and_then(|s|eval(s,&env))}else{None};
            if default.is_empty(){
                let mut chain_verb_found=false;
                if let Some((verb,at))=chain_verb(&t,chain.0,chain.1){
                    chain_verb_found=true;method=verb.to_string();
                    if t[at].v=="CURLOPT_POSTFIELDS"{body=t.get(at+1..chain.1).and_then(|s|s.iter().find(|x|x.literal)).map(|x|value(x.v.clone(),vec![x.line]));}
                    else if let Some((ba,bae,be))=call_args(&t,at){body=if t[at].v=="method"{t.get(bae.min(be)+1..be).and_then(|s|eval(s,&env))}else{eval(&t[ba..bae],&env)};}
                }
                // Otherwise the request object recorded the verb and body when it was built.
                if !chain_verb_found && url.method.is_some(){
                    method=url.method.unwrap().to_string();body=url.body.as_ref().map(|v|(**v).clone());
                }
            }
            for j in arg_end..end {if (t[j].v=="method"||t[j].v=="body")&&t.get(j+1).is_some_and(|x|x.v==":"||x.v=="="){let stop=(j+2..end).find(|&k|[",","}"].contains(&t[k].v.as_str())).unwrap_or(end);if let Some(v)=t.get(j+2..stop).and_then(|s|eval(s,&env)){if t[j].v=="method"{method=v.text.to_ascii_uppercase();}else{body=Some(v);}}}}
            let ln=t[i].line;let function=lines[..ln].iter().rev().find(|l|["fn ","func ","function ","void ","async ","public ","private ","static "].iter().any(|v|l.contains(v))).unwrap_or(&"top-level");
            out.push(obj(vec![("file",s(&path.to_string_lossy())),("line",n(ln)),("function",s(function.trim())),("code",s(lines.get(ln-1).copied().unwrap_or(""))),("source_sha256",s(&digest(&bytes))),("callee",s(&t[i].v)),("method",s(&method)),("resolved_url",s(&url.text)),("resolved_body",body.as_ref().map(|v|s(&v.text)).unwrap_or(Null)),("dataflow",Arr(url.lines.iter().map(|&ln|obj(vec![("line",n(ln)),("code",s(lines.get(ln-1).copied().unwrap_or("")))])).collect()))]));
        }
    }Ok(out)
}
