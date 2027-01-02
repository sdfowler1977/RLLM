//! Transient model/OAuth redirect requests; saved connection settings are untouched.
use super::*;
use std::sync::{Mutex,OnceLock};
#[path="resource_url.rs"] mod resource_url;
fn get<'a>(v:&'a Json,k:&str)->&'a Json{v.get(k).unwrap_or(&Null)}
fn text(v:&Json,k:&str)->String{get(v,k).text().unwrap_or("").into()}
fn number(v:&Json,k:&str)->usize{match get(v,k){Num(n)=>n.parse().unwrap_or(0),_=>0}}
fn boolean(v:&Json,k:&str)->bool{get(v,k)==&Bool(true)}
fn array(v:&Json,k:&str)->Vec<Json>{get(v,k).array().cloned().unwrap_or_default()}
fn put(v:&mut Json,k:&str,value:Json){if let Obj(fields)=v{fields.insert(k.into(),value);}}
static REQUESTS:OnceLock<Mutex<std::collections::BTreeMap<String,Json>>>=OnceLock::new();
struct Parallel{effect:Json,requests:Vec<Json>,indexes:Vec<usize>,results:Vec<Json>}
static PARALLEL:OnceLock<Mutex<std::collections::BTreeMap<String,Parallel>>>=OnceLock::new();
fn parallel()->&'static Mutex<std::collections::BTreeMap<String,Parallel>>{PARALLEL.get_or_init(||Mutex::new(std::collections::BTreeMap::new()))}
fn parallel_key(root:&str,e:&Json)->String{format!("{root}\0{}",text(e,"consult"))}
fn requests()->&'static Mutex<std::collections::BTreeMap<String,Json>>{REQUESTS.get_or_init(||Mutex::new(std::collections::BTreeMap::new()))}
pub(crate) fn eligible(e:&Json)->bool{let p=text(e,"purpose");p=="model"||p=="connection_test"||p.starts_with("oauth_token:")||p.starts_with("model_metadata:")}
fn key(root:&str,e:&Json)->String{format!("{root}\0{}",obj(vec![("purpose",s(&text(e,"purpose"))),("model",s(&text(e,"model_ticket"))),("child",s(&text(e,"child_ticket")))]).string())}
pub(crate) fn forget(root:&str,input:Option<&Json>){if crate::busy_nav_preview_active(){return;}let mut held=requests().lock().unwrap_or_else(|e|e.into_inner());if let Some(input)=input{held.remove(&key(root,input));if text(input,"purpose")=="parallel"{parallel().lock().unwrap_or_else(|e|e.into_inner()).remove(&parallel_key(root,input));}}else{let prefix=format!("{root}\0");held.retain(|key,_|!key.starts_with(&prefix));parallel().lock().unwrap_or_else(|e|e.into_inner()).retain(|key,_|!key.starts_with(&prefix));}}
pub(crate) fn track(root:&str,e:&Json){
 if crate::busy_nav_preview_active(){return;}
 if text(e,"kind")=="network"&&eligible(e){requests().lock().unwrap_or_else(|e|e.into_inner()).insert(key(root,e),e.clone());}
 if text(e,"kind")=="parallel"{let requests=array(e,"requests");if requests.iter().any(eligible){let count=requests.len();parallel().lock().unwrap_or_else(|e|e.into_inner()).entry(parallel_key(root,e)).or_insert_with(||Parallel{effect:e.clone(),requests,indexes:(0..count).collect(),results:vec![Null;count]});}}
}
pub(crate) enum ParallelResponse{Retry(Json),Complete(Json)}
pub(crate) fn parallel_response(root:&str,input:&Json)->Option<ParallelResponse>{
 let key=parallel_key(root,input);let mut held=parallel().lock().unwrap_or_else(|e|e.into_inner());let mut state=held.remove(&key)?;
 let results=array(input,"results");if results.len()!=state.requests.len(){return None;}
 let mut again=Vec::new();let mut indexes=Vec::new();
 for ((request,index),mut result) in state.requests.iter().zip(&state.indexes).zip(results){
  if boolean(&result,"ok")&&eligible(request){if let Ok(raw)=unbase64(&text(&result,"data")){
   match next(request,&raw){Ok(Some(next))=>{again.push(next);indexes.push(*index);continue;},Err(error)=>{put(&mut result,"ok",Bool(false));put(&mut result,"error",s(&error));},Ok(None)=>{}}
  }}
  state.results[*index]=result;
 }
 if again.is_empty(){let mut out=input.clone();put(&mut out,"results",Arr(state.results.clone()));held.insert(key,state);Some(ParallelResponse::Complete(out))}else{
  let mut effect=state.effect.clone();put(&mut effect,"requests",Arr(again.clone()));state.requests=again;state.indexes=indexes;held.insert(key,state);Some(ParallelResponse::Retry(effect))
 }
}
fn domain(host:&str)->Option<String>{
 let host=host.trim_end_matches('.').to_ascii_lowercase();
 if host.parse::<std::net::IpAddr>().is_ok(){return None;}
 let labels=host.split('.').collect::<Vec<_>>();let mut suffix=1;
 for rule in include_str!("http_public_suffixes.txt").lines().filter(|v|!v.starts_with("//")){
  let exception=rule.starts_with('!');let rule=rule.trim_start_matches('!');let wildcard=rule.starts_with("*.");let tail=rule.trim_start_matches("*.");
  if host==tail||host.ends_with(&format!(".{tail}")){
   let n=tail.split('.').count();if wildcard&&labels.len()<=n{continue;}
   if exception{suffix=n-1;break;}suffix=suffix.max(n+usize::from(wildcard));
  }
 }
 (labels.len()>suffix).then(||labels[labels.len()-suffix-1..].join("."))
}
pub(crate) fn related(a:&str,b:&str)->bool{a.trim_end_matches('.').eq_ignore_ascii_case(b.trim_end_matches('.'))||domain(a).zip(domain(b)).is_some_and(|(a,b)|a==b)}
pub(crate) fn redact_known(message:&str)->String{
 fn collect(e:&Json,secrets:&mut Vec<String>){
  let wire=field(e,"wire").unwrap_or("");let head=wire.split("\r\n\r\n").next().unwrap_or("");
  for line in head.split("\r\n").skip(1){if let Some((name,value))=line.split_once(':'){
   let name=name.to_ascii_lowercase();let value=value.trim();
   if (name=="authorization"||name.contains("key")||name.contains("token")||name=="cookie")&&!value.is_empty(){secrets.push(value.to_string());if let Some((_,token))=value.split_once(' '){if !token.is_empty(){secrets.push(token.to_string());}}}
  }}
 }
 let mut secrets=Vec::new();for e in requests().lock().unwrap_or_else(|e|e.into_inner()).values(){collect(e,&mut secrets);}
 for state in parallel().lock().unwrap_or_else(|e|e.into_inner()).values(){for e in array(&state.effect,"requests"){collect(&e,&mut secrets);}}
 secrets.sort_by_key(|v|std::cmp::Reverse(v.len()));secrets.dedup();
 let mut out=message.to_string();for secret in secrets{out=out.replace(&secret,"[redacted]");}out
}
pub(crate) fn next(e:&Json,raw:&[u8])->Result<Option<Json>>{
 let Some((status,location))=super::redirect_location(raw)? else{return Ok(None)};
 plan(e,status,&location).map(Some)
}
pub(crate) fn plan(e:&Json,status:u16,location:&str)->Result<Json>{
 let wire=field(e,"wire")?;let(head,body)=wire.split_once("\r\n\r\n").ok_or("Redirect request headers are incomplete")?;
 let mut lines=head.split("\r\n");let mut first=lines.next().unwrap_or("").split_whitespace();let method=first.next().unwrap_or("");let path=first.next().unwrap_or("/");
 let host=text(e,"host");let host=if host.contains(':'){format!("[{host}]")}else{host};
 let fallback=format!("{host}:{}",number(e,"port"));
 let authority=head.split("\r\n").skip(1).find_map(|line|line.split_once(':').filter(|(name,_)|name.eq_ignore_ascii_case("host")).map(|(_,value)|value.trim())).unwrap_or(&fallback);
 let base=format!("{}://{authority}{path}",if boolean(e,"tls"){"https"}else{"http"});
 let base=resource_url::parse(&base).map_err(|e|e.to_string())?;
 let target=resource_url::resolve(&base,location).map_err(|e|e.to_string())?;
 let origin=target.origin();
 if origin.scheme!=resource_url::Scheme::Https{return Err("Redirect target must use HTTPS.".into());}
 let hops=number(e,"http_redirect_hops");if hops>=5{return Err("HTTP redirect exceeded 5 hops".into());}
 let original=if text(e,"http_redirect_origin").is_empty(){base.origin().host.address()}else{text(e,"http_redirect_origin")};
 let original_port=if get(e,"http_redirect_origin_port")==&Null{usize::from(base.origin().port)}else{number(e,"http_redirect_origin_port")};
 let keep=origin.scheme==resource_url::Scheme::Https&&usize::from(origin.port)==original_port&&related(&original,&origin.host.address());
 let get=status==303&&method!="HEAD"||matches!(status,301|302)&&method=="POST";
 let mut headers=Vec::new();
 for line in lines{let(name,value)=line.split_once(':').ok_or("Invalid redirect request header")?;
  if transport_header(name)||name.eq_ignore_ascii_case("proxy-authorization")||!keep&&["authorization","x-xai-token-auth","cookie"].iter().any(|n|name.eq_ignore_ascii_case(n))||get&&["content-type","content-encoding"].iter().any(|n|name.eq_ignore_ascii_case(n)){continue;}
  headers.push((name,value.trim().to_string()));
 }
 let method=if get{"GET"}else{method};let body=if get{""}else{body};
 let mut wire=format!("{method} {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\nAccept-Encoding: identity\r\nContent-Length: {}\r\n",target.request_target(),origin.host.authority_host(),origin.port,body.len());
 for (name,value) in headers{wire.push_str(&format!("{name}: {value}\r\n"));}
 wire.push_str("User-Agent: RLLM web reader\r\n\r\n");wire.push_str(body);
 let mut out=e.clone();put(&mut out,"host",s(&origin.host.address()));put(&mut out,"port",Num(origin.port.to_string()));put(&mut out,"tls",Bool(true));put(&mut out,"wire",s(&wire));
 if let Obj(fields)=&mut out{fields.remove("tls_host");}
 put(&mut out,"http_redirect_origin",s(&original));put(&mut out,"http_redirect_origin_port",Num(original_port.to_string()));put(&mut out,"http_redirect_hops",Num((hops+1).to_string()));Ok(out)
}
pub(crate) fn response(root:&str,input:&Json,raw:&[u8])->Result<Option<Json>>{
 if !eligible(input){return Ok(None);}
 let request=requests().lock().unwrap_or_else(|e|e.into_inner()).get(&key(root,input)).cloned();
 match request{Some(e)=>next(&e,raw),None=>Ok(None)}
}
