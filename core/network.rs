use super::*;
#[path="http_redirect.rs"] pub(crate) mod http_redirect;
pub(crate) fn redirect_location(raw:&[u8])->Result<Option<(u16,String)>>{
    let (head,start)=scan_response_head(raw)?;
    if (100..200).contains(&head.code){return redirect_location(&raw[start..]);}
    if !matches!(head.code,301|302|303|307|308){return Ok(None);}
    decoded_bytes_with_interim(raw,0,head.code,false,true)?;
    let header=std::str::from_utf8(&raw[..start]).map_err(|_|"Invalid response headers")?;
    let mut location=None;
    for line in header.split("\r\n").skip(1).filter(|s|!s.is_empty()){
        let(name,value)=response_field(line)?;
        if name.eq_ignore_ascii_case("location"){location=Some(value.to_string());}
    }
    Ok(Some((head.code,location.ok_or("HTTP redirect has no Location")?)))
}
#[derive(Clone)]
pub struct Url {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}
pub fn url(text: &str, plain: bool) -> Result<Url> {
    if text.chars().any(char::is_control) {
        return Err("Address contains spaces or control characters".into());
    }
    if let Some(share) = share_location(text)? {
        return Ok(share);
    }
    if text.contains(' ') {
        return Err("Address contains spaces or control characters".into());
    }
    let (tls, rest) = if let Some(v) = text.strip_prefix("https://") {
        (true, v)
    } else if let Some(v) = text.strip_prefix("http://") {
        (false, v)
    } else {
        return Err("Address must begin with https:// or http://, or use a Windows share, mapped drive, or smb:// address".into());
    };
    let cut = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..cut];
    let path = if cut < rest.len() {
        if rest.as_bytes()[cut]==b'?' {format!("/{}",&rest[cut..])}else{rest[cut..].into()}
    } else {
        "/".into()
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('?')
        || text.contains('#')
    {
        return Err("Invalid address; credentials belong in their own fields".into());
    }
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']').ok_or("Invalid IPv6 address")?;
        let tail = &authority[end + 1..];
        (
            authority[1..end].to_string(),
            if tail.is_empty() {
                None
            } else {
                Some(tail.strip_prefix(':').ok_or("Invalid port")?)
            },
        )
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), Some(p)),
            None => (authority.to_string(), None),
        }
    };
    let port = match port {
        Some(p) => p.parse::<u16>().map_err(|_| "Invalid port")?,
        None => {
            if tls {
                443
            } else {
                80
            }
        }
    };
    if port == 0 || host.is_empty() {
        return Err("Invalid host or port".into());
    }
    // An explicit http:// scheme is the opt-in for a private or single-label LAN host.
    // Public HTTP stays refused unless the saved connection allows unencrypted access.
    if !tls && !plain && !lan_http_host(&host) && !share_marker(&path) {
        return Err(
            "HTTP is disabled. Enable unencrypted access explicitly for a trusted LAN.".into(),
        );
    }
    Ok(Url {
        tls,
        host,
        port,
        path,
    })
}
/// True when the address is a Windows UNC path, a drive-letter path, or an smb:// URL.
pub fn file_share(text: &str) -> bool {
    share_location(text).ok().flatten().is_some()
}
fn public_ip(ip:std::net::IpAddr)->bool{
    match ip{
        std::net::IpAddr::V4(ip)=>!matches!(ip.octets(),
            [0|10|127|224..=255, ..] | [100,64..=127, ..] | [169,254, ..] |
            [172,16..=31, ..] | [192,168, ..] | [192,0,0|2,_] | [192,88,99,_] |
            [198,18|19, ..] | [198,51,100,_] | [203,0,113,_]),
        std::net::IpAddr::V6(ip)=>{
            let octets=ip.octets();
            // The well-known DNS64 prefix may carry only a public IPv4 target.
            if octets[..12]==[0,0x64,0xff,0x9b,0,0,0,0,0,0,0,0]{
                let [a,b,c,d]=octets[12..].try_into().unwrap();
                return public_ip(std::net::Ipv4Addr::new(a,b,c,d).into());
            }
            let [first,second,..]=ip.segments();
            matches!(first,0x2000..=0x3fff)
                && !matches!(first,0x2002|0x3fff)
                && !(first==0x2001&&(second<=0x01ff||second==0x0db8))
        }
    }
}

pub fn public_web_url(target:&str)->bool{
    let Ok(url)=url(target,false) else{return false;};
    if url.port!=443||target.len()>2048||target.contains('\\'){return false;}
    let path=url.path.split('?').next().unwrap_or("");
    if path.split('/').any(|part|matches!(part,"."|".."))||path.contains(';'){return false;}
    if path.as_bytes().windows(3).any(|part|{
        if part[0]!=b'%' {return false;}
        let Ok(hex)=std::str::from_utf8(&part[1..])else{return true;};
        match u8::from_str_radix(hex,16){
            Ok(byte)=>byte.is_ascii_alphanumeric()||b"./\\%_-~;".contains(&byte),
            Err(_)=>true,
        }
    }){return false;}
    if url.path.split_once('?').is_some_and(|(_,query)|query.split(['&',';']).any(|field|{
        let key=field.split('=').next().unwrap_or("").to_ascii_lowercase();
        let normalized=key.replace(['_','-'],"");
        key.contains('%') || matches!(normalized.as_str(),
            "apikey"|"accesstoken"|"authtoken"|"idtoken"|"refreshtoken"|"sessiontoken"|"auth"|"authorization"|
            "clientsecret"|"credential"|"key"|"password"|"secret"|"session"|"sessionid"|"signature"|"sig"|"token")
            || key.starts_with("x-amz-") || key.starts_with("x-goog-")
    })){return false;}
    if let Ok(ip)=url.host.parse(){return public_ip(ip);}
    let host=url.host.trim_end_matches('.').to_ascii_lowercase();
    let Some((_,suffix))=host.rsplit_once('.')else{return false;};
    host.len()<=253 && suffix.bytes().any(|b|b.is_ascii_alphabetic())
        && !matches!(suffix,"localhost"|"local"|"internal"|"lan"|"onion")
        && !host.ends_with(".home.arpa")
        && host.split('.').all(|label|!label.is_empty()&&label.len()<=63&&!label.starts_with('-')&&!label.ends_with('-')
            && label.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'))
}

/// The platform must connect to the same numeric address after this check.
pub fn public_web_address(input:&Json)->Result<Json>{
    use std::net::{IpAddr,Ipv4Addr,Ipv6Addr};
    let value=field(input,"address")?;
    if value.len()>24{return Err("Invalid resolved public web address".into());}
    let bytes=unbase64(value)?;
    let ip=match bytes.as_slice(){
        [a,b,c,d]=>IpAddr::V4(Ipv4Addr::new(*a,*b,*c,*d)),
        raw if raw.len()==16=>IpAddr::V6(Ipv6Addr::from(<[u8;16]>::try_from(raw).map_err(|_|"Invalid IPv6 address")?)),
        _=>return Err("Invalid resolved public web address".into()),
    };
    if !public_ip(ip){return Err("Automatic page read stopped because the site resolved to a private or reserved address".into());}
    Ok(Bool(true))
}
pub fn encoded(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char)
        } else {
            out.push_str(&format!("%{b:02X}"))
        }
    }
    out
}
pub(crate) fn field_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}
pub(crate) fn transport_header(name: &str) -> bool {
    ["host", "connection", "content-length", "transfer-encoding", "accept-encoding",
     "te", "trailer", "expect", "upgrade", "proxy-connection", "user-agent"].contains(&name.to_ascii_lowercase().as_str())
}
pub fn credential_header(name:&str,prefix:&str,key:&str)->Result<(String,String)>{
    if name.len()>64||!field_name(name)||transport_header(name)||name.eq_ignore_ascii_case("content-type")
        ||prefix.len()>64||key.chars().chain(prefix.chars()).any(char::is_control){return Err("Invalid authentication header or prefix".into());}
    Ok((name.into(),if prefix.is_empty(){key.into()}else{format!("{prefix} {key}")}))
}
pub(crate) fn bearer_token(token:&str)->bool{!token.is_empty()&&token.bytes().all(|b|b.is_ascii_alphanumeric()||b"-._~+/=".contains(&b))}
fn strip_prefix_ci<'a>(value:&'a str,prefix:&str)->Option<&'a str>{
 let bytes=value.as_bytes();
 if bytes.len()<prefix.len()||!bytes[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes()){return None;}
 Some(&value[prefix.len()..])
}
/// Strip one layer of matching quotes from a pasted credential.
///
/// The text outside the closing quote is kept, so a scheme-only paste
/// ("Bearer ") still carries the separator that tells it apart from a token.
fn unquote_credential(value:&str)->&str{
 let end=value.trim_end();
 if end.len()>=2{
  let bytes=end.as_bytes();let first=bytes[0];let last=bytes[bytes.len()-1];
  if (first==b'"'&&last==b'"')||(first==b'\''&&last==b'\''){return &value[1..end.len()-1];}
 }
 value
}
/// Recognise the bearer scheme in a pasted credential.
///
/// The scheme is only a prefix when a separator follows it, so a credential
/// that is exactly the word "Bearer" stays the token it legally is. A pasted
/// header line has already proved the intent, so there the scheme word alone
/// is a scheme with no token behind it.
fn bearer_scheme<'a>(value:&'a str,header_line:bool)->Option<&'a str>{
 let rest=strip_prefix_ci(value.trim_start(),"bearer")?;
 if rest.is_empty(){return if header_line{Some(rest)}else{None};}
 if rest.as_bytes()[0].is_ascii_whitespace(){return Some(rest);}
 None
}
/// One canonical MCP bearer credential.
///
/// A pasted credential arrives in the shapes a clipboard or a copied header
/// line produces: bare, padded, quoted, scheme-prefixed, or prefixed with the
/// header name itself. The normaliser returns the bare token every MCP request
/// then carries. '=' may sit anywhere in that token. Control characters,
/// whitespace and other punctuation are still refused. A value that cannot
/// be a token is refused here instead of being sent. A blank value is no
/// credential, not a malformed one.
pub(crate) fn mcp_bearer_token(raw:&str)->Result<Option<String>>{
 if raw.len()>8192||raw.chars().any(char::is_control){return Err("Invalid MCP bearer token format.".into());}
 if raw.trim().is_empty(){return Ok(None);}
 // The trailing separator is kept while the scheme is recognised, so a
 // scheme-only paste stays apart from a token that happens to be the word
 // "Bearer".
 let mut value=unquote_credential(raw.trim_start());
 let mut header_line=false;
 for _ in 0..12{
  value=unquote_credential(value);
  if let Some(rest)=strip_prefix_ci(value.trim_start(),"authorization:"){
   value=rest.trim_start();
   header_line=true;
   continue;
  }
  if let Some(rest)=bearer_scheme(value,header_line){
   value=rest.trim_start();
   continue;
  }
  break;
 }
 let token=value.trim();
 if token.is_empty()||!bearer_token(token){return Err("Invalid MCP bearer token format.".into());}
 Ok(Some(token.to_string()))
}
/// The canonical Authorization header for an MCP credential.
///
/// The header name is a fixed literal so a caller can push it into the
/// request builder the same way it pushes its own literal header names.
pub(crate) fn mcp_authorization_header(token:&str)->Result<(&'static str,String)>{
 let (_name,value)=credential_header("Authorization","Bearer",token)?;
 Ok(("Authorization",value))
}
/// A 404 may name the request before the shared refusal sentence. The method
/// and path carry no query, userinfo, or header, so a credential cannot ride
/// along in the status.
fn not_found_tail(tail: &str) -> &str {
    let Some(stripped) = tail.strip_prefix(' ') else { return tail; };
    let Some(dot) = stripped.find(". ") else { return tail; };
    let target = &stripped[..dot];
    let mut parts = target.split(' ');
    let Some(method) = parts.next() else { return tail; };
    let Some(path) = parts.next() else { return tail; };
    if parts.next().is_some() || !not_found_target(method, path) { return tail; }
    &stripped[dot..]
}
fn not_found_target(method: &str, path: &str) -> bool {
    matches!(method, "GET" | "POST" | "PUT" | "DELETE" | "PROPFIND" | "MKCOL")
        && (1..=2048).contains(&path.len())
        && path.starts_with('/')
        && !path.contains(['?', '#', '@', ' '])
        && path.bytes().all(|byte| byte.is_ascii_graphic())
}
pub(crate) fn http_error(code:u16,body:&[u8])->String {
    fn get<'a>(v:&'a Json,k:&str)->&'a Json{v.get(k).unwrap_or(&Null)}
    let raw=String::from_utf8_lossy(body);
    let parsed=parse(&raw).ok();
    let message=parsed.as_ref().and_then(|v|{
        [get(get(v,"error"),"message"),get(v,"message"),get(v,"detail"),get(v,"error")]
            .into_iter().find_map(|v|if let Str(v)=v{Some(v.as_str())}else{None})
    }).unwrap_or(&raw);
    let message=http_redirect::redact_known(message);
    let mut words=Vec::new();let mut hide=false;
    for word in message.split_whitespace(){
        let lower=word.to_ascii_lowercase();
        let label=["bearer","basic","authorization","api_key","api-key","apikey","access_token","refresh_token","client_secret","password","token","secret","credential"].iter().any(|key|lower.trim_matches(|c:char|!c.is_ascii_alphanumeric()&&c!='_'&&c!='-')==*key);
        let assigned=["token=","token:","key=","key:","secret=","password=","authorization:"].iter().any(|key|lower.contains(key));
        let opaque=word.split(|c:char|!c.is_ascii_alphanumeric()&&!"-_.+/=".contains(c)).any(|part|part.len()>=24)
            ||lower.starts_with("sk-")||lower.starts_with("xai-")||lower.starts_with("eyj");
        words.push(if hide||assigned||opaque{"[redacted]".to_string()}else{word.chars().filter(|c|!c.is_control()&&!matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')).collect()});
        hide=label||assigned;
    }
    let excerpt=words.join(" ").chars().take(300).collect::<String>();
    let detail=if excerpt.is_empty(){".".to_string()}else{format!(": {excerpt}{}",if excerpt.ends_with(['.','!','?']){""}else{"."})};
    format!("HTTP {code}{detail} Check server address, credentials, model and permissions.")
}
fn provider_error_text(body: &[u8]) -> Option<String> {
    if body.is_empty() || body.len() > 1024 { return None; }
    let text = std::str::from_utf8(body).ok()?;
    if text.chars().any(char::is_control) { return None; }
    let value = parse(text).ok()?;
    let error = value.get("error").ok()?;
    let message = match error {
        Str(text) => text.as_str(),
        Obj(_) => match error.get("message") { Ok(Str(text)) => text.as_str(), _ => return None },
        _ => return None,
    };
    if message.is_empty() || message.len() > 240 || message.chars().any(char::is_control) { return None; }
    let lower = message.to_ascii_lowercase();
    if lower.contains("bearer ") || lower.contains("authorization:") { return None; }
      Some(http_redirect::redact_known(message))
}
fn provider_not_found(body: &[u8]) -> String {
    let mut message = "HTTP 404. Check server address, credentials, model and permissions.".to_string();
    if let Some(detail) = provider_error_text(body) {
        message.push(' ');
        message.push_str(&detail);
    }
    message
}
/// Name a 404 with the method and URL path that failed. Other statuses and a
/// target that could carry a credential stay unchanged.
pub(crate) fn name_not_found(error: &str, method: &str, path: &str) -> String {
    const TAIL: &str = ". Check server address, credentials, model and permissions.";
    if !not_found_target(method, path) { return error.to_string(); }
    let Some(rest) = error.strip_prefix("HTTP ") else { return error.to_string(); };
    let digits = rest.bytes().take_while(|byte| byte.is_ascii_digit()).count();
    if &rest[..digits] != "404" { return error.to_string(); }
    let after = &rest[digits..];
    if !after.starts_with(TAIL) && !(after.starts_with(": ") && after.contains(&TAIL[2..])) { return error.to_string(); }
    format!("HTTP 404 {method} {path}{after}")
}
/// The one model id a 404 names as currently loaded, when the sentence does.
pub(crate) fn served_model_id(text: &str) -> Option<String> {
    const MARK: &str = "currently serving '";
    let rest = text.get(text.find(MARK)? + MARK.len()..)?;
    let id = rest.get(..rest.find('\'')?)?;
    if (1..=256).contains(&id.len()) && id.bytes().all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'"' | b'\\' | b'`')) {
        Some(id.to_string())
    } else {
        None
    }
}
/// Safe provider sentence from a framed 404, with headers and credentials left out.
pub(crate) fn not_found_detail(bytes: &[u8]) -> Option<String> {
    let (code, body) = decoded_bytes_with_interim(bytes, 0, 404, false, false).ok()?;
    if code != 404 { return None; }
    provider_error_text(&body)
}
/// The status the product's own decoder refused a response for, when the
/// refusal was the status.
///
/// A diagnostic may name only this status. The decoder refuses a head it
/// cannot read before it reads a status, so a status the framing rules
/// rejected never becomes a number a product message could name.
pub(crate) fn mcp_refused_status(error:&str)->Option<u16>{
 let rest=error.strip_prefix("HTTP ")?;
 let digits=rest.as_bytes().iter().take_while(|byte|byte.is_ascii_digit()).count();
 if digits==0{return None;}
 let code:u16=rest[..digits].parse().ok()?;
 let mut tail=&rest[digits..];
 if code==404 {tail=not_found_tail(tail);}
 let status_refusal=tail.starts_with(". Check server address, credentials, model and permissions.")
  || matches!(tail,": redirects are not followed; enter the final server address"|": server returned representation metadata.");
 if status_refusal{Some(code)}else{None}
}
/// The header block a peer answered with, read with the product's own
/// response rules.
///
/// The reader skips the informational replies the product's decoder skips, so
/// a challenge is read from the same head the decoder judged. A head the
/// response rules reject yields no head at all, never a guessed one.
pub(crate) fn mcp_response_head(raw:&[u8])->Option<&str>{
 let mut start=0;
 for _ in 0..=4{
  let relative=raw.get(start..)?.windows(4).position(|window|window==b"\r\n\r\n")?;
  if relative>65536{return None;}
  let end=start+relative;
  let head=std::str::from_utf8(&raw[start..end]).ok()?;
  let code=response_status(head.lines().next()?).ok()?;
  if (100..200).contains(&code){start=end+4;continue;}
  return Some(head);
 }
 None
}
pub(crate) fn storage_oauth_context(connection:&Json)->Json{
    Obj(["url","tls_name","plain","oauth"].into_iter().map(|key|(key.into(),connection.get(key).unwrap_or(&Null).clone())).collect())
}
pub fn storage_authorization(connection:&Json)->Result<Option<(String,String)>>{
    let oauth=match connection.get("oauth_enabled"){Ok(Bool(value))=>*value,Ok(Null)|Err(_)=>false,_=>return Err("Network storage authorization mode must be a toggle".into())};
    if oauth{
        let tokens=connection.get("oauth_tokens").map_err(|_|"Sign in through network storage authorization first")?;
        if tokens.get("storage_connection")!=Ok(&storage_oauth_context(connection)){return Err("Network storage authorization destination changed; sign in again".into());}
        if tokens.get("refresh_uncertain")==Ok(&Bool(true)){return Err("The previous storage authorization refresh outcome is unconfirmed; sign in again".into());}
        let token=tokens.get("access_token").and_then(Json::text).map_err(|_|"Network storage authorization has no access token")?;
        if token.len()>8192||!bearer_token(token){return Err("Network storage authorization returned an invalid access token".into());}
        let expiry=match tokens.get("expires_at"){Ok(Num(v))=>v.parse::<u64>().map_err(|_|"Network storage token lifetime is invalid")?,_=>return Err("Network storage token lifetime is invalid".into())};
        let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_|"System clock is before the supported epoch")?.as_secs();
        if expiry>0&&now.saturating_add(15)>=expiry{return Err("Network storage authorization has expired; refresh or sign in from storage settings".into());}
        return credential_header("Authorization","Bearer",token).map(Some);
    }
    fn setting<'a>(connection:&'a Json,key:&str)->Result<&'a str>{match connection{Null=>Ok(""),Obj(fields)=>match fields.get(key){None|Some(Null)=>Ok(""),Some(Str(value))=>Ok(value),_=>Err(format!("Network storage {key} must be text"))},_=>Err("Network storage connection must be an object".into())}}
    let key=setting(connection,"key")?;
    if !key.is_empty(){
        if key.len()>8192{return Err("Network storage access key exceeds8192bytes".into());}
        let name=setting(connection,"auth_header")?.trim();let name=if name.is_empty(){"Authorization"}else{name};
        let prefix=if connection.get("auth_prefix").is_ok_and(|v|v!=&Null){setting(connection,"auth_prefix")?.trim()}else{"Bearer"};
        return credential_header(name,prefix,key).map(Some);
    }
    let user=setting(connection,"user")?;if user.is_empty(){return Ok(None);}
    Ok(Some(("Authorization".into(),format!("Basic {}",b64(format!("{}:{}",user,setting(connection,"password")?).as_bytes())))))
}
pub fn b64(bytes: &[u8]) -> String {
    let table = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::new();
    for c in bytes.chunks(3) {
        let n = ((c[0] as u32) << 16)
            | ((c.get(1).copied().unwrap_or(0) as u32) << 8)
            | (c.get(2).copied().unwrap_or(0) as u32);
        for i in 0..4 {
            if i > c.len() {
                o.push('=')
            } else {
                o.push(table[((n >> (18 - 6 * i)) & 63) as usize] as char)
            }
        }
    }
    o
}
pub fn unbase64(text: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut n = 0u32;
    let mut bits = 0;
    for b in text.bytes() {
        if b == b'=' {
            break;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err("Invalid encoded response".into()),
        };
        n = (n << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((n >> bits) as u8);
        }
    }
    Ok(out)
}
/// Media chunks carry exact bytes. Reject ignored suffixes and unused bits,
/// while retaining valid padded and unpadded forms.
pub(super) fn unbase64_media_chunk(text: &str) -> Result<Vec<u8>> {
    let bytes = unbase64(text)?;
    let canonical = b64(&bytes);
    if text != canonical && text != canonical.trim_end_matches('=') {
        return Err("Invalid Base64 media chunk".into());
    }
    Ok(bytes)
}
pub fn wire(
    address: &str,
    plain: bool,
    method: &str,
    body: &str,
    headers: Vec<(&str, String)>,
) -> Result<Json> {
    let u = url(address, plain)?;
    if body.len() > 4 * 1024 * 1024 {
        return Err("Request exceeds 4 MiB".into());
    }
    if !["GET", "POST", "PUT", "PROPFIND", "MKCOL", "DELETE"].contains(&method) {
        return Err("Unsupported HTTP method".into());
    }
    let bridged = share_location(address)?.is_some() || bridge_http(&u);
    let (connect_host, connect_port, connect_tls, bridge_token) = if bridged {
        let (port, token) = share_bridge()?;
        ("127.0.0.1".to_string(), port, false, Some(token))
    } else {
        (u.host.clone(), u.port, u.tls, None)
    };
    let host = if u.host.contains(':') {
        format!("[{}]", u.host)
    } else {
        u.host.clone()
    };
    let mut wire=format!("{} {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\nAccept-Encoding: identity\r\nContent-Length: {}\r\n",method,u.path,host,u.port,body.len());
    let mut names = std::collections::BTreeSet::new();
    for (name, value) in headers {
        if value.chars().any(|c| c.is_control()) || !field_name(name) || transport_header(name)
            || !names.insert(name.to_ascii_lowercase())
        {
            return Err("Invalid HTTP header".into());
        }
        wire.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(token) = bridge_token {
        if !names.insert("x-rllm-share".into()) {
            return Err("Invalid HTTP header".into());
        }
        wire.push_str(&format!("X-Rllm-Share: {token}\r\n"));
    }
    // The client owns User-Agent so every outbound request identifies this product and a caller cannot omit or replace it.
    wire.push_str("User-Agent: RLLM web reader\r\n");
    wire.push_str("\r\n");
    wire.push_str(body);
    Ok(obj(vec![
        ("kind", s("network")),
        ("host", s(&connect_host)),
        ("port", Num(connect_port.to_string())),
        ("tls", Bool(connect_tls)),
        ("wire", s(&wire)),
    ]))
}
/// An explicitly selected HTTPS identity may differ from its VPN routing address.
/// The platform still validates the ordinary trust chain and this DNS identity.
pub fn tls_identity(effect: &mut Json, name: &str) -> Result<()> {
    let name = name.trim().to_ascii_lowercase();
    if name.is_empty() { return Ok(()); }
    if effect.get("tls")?!=&Bool(true) { return Err("A certificate hostname requires HTTPS; clear it before using HTTP".into()); }
    if name.len()>253 || name.parse::<std::net::IpAddr>().is_ok() || name.split('.').any(|label| {
        label.is_empty() || label.len()>63 || label.starts_with('-') || label.ends_with('-') ||
        !label.bytes().all(|b| b.is_ascii_alphanumeric() || b==b'-')
    }) { return Err("Enter only the DNS hostname on the server certificate, without scheme, port, path or wildcard".into()); }
    let old_host=field(effect,"host")?.to_string();
    let port=match effect.get("port")?{Num(n)=>n.parse::<u16>().map_err(|_|"Invalid request port")?,_=>return Err("Missing request port".into())};
    let old_host=if old_host.contains(':'){format!("[{old_host}]")}else{old_host};
    let old=format!("\r\nHost: {}:{}\r\n",old_host,port);
    let replacement=format!("\r\nHost: {}:{}\r\n",name,port);
    let binary=effect.get("wire_base64").is_ok_and(|v|v!=&Null);
    if binary&&effect.get("wire").is_ok_and(|v|v!=&Null){return Err("Request framing is ambiguous; no TLS identity was applied".into());}
    let wire=if binary{unbase64(field(effect,"wire_base64")?)?}else{field(effect,"wire")?.as_bytes().to_vec()};
    let end=wire.windows(4).position(|v|v==b"\r\n\r\n").filter(|n|*n<=65536).ok_or("Request headers are incomplete; no TLS identity was applied")?+4;
    let header=std::str::from_utf8(&wire[..end]).map_err(|_|"Request headers are invalid; no TLS identity was applied")?;
    if header.matches(&old).count()!=1{return Err("Request authority is missing or duplicated; no TLS identity was applied".into());}
    let mut updated=header.replacen(&old,&replacement,1).into_bytes();updated.extend_from_slice(&wire[end..]);
    let value=if binary{b64(&updated)}else{String::from_utf8(updated).map_err(|_|"Request text is invalid; no TLS identity was applied")?};
    let Obj(fields)=effect else{return Err("Invalid request effect".into())};
    fields.insert(if binary{"wire_base64"}else{"wire"}.into(),s(&value));
    fields.insert("tls_host".into(),s(&name));
    Ok(())
}
pub fn decoded_bytes(bytes: &[u8]) -> Result<(u16, Vec<u8>)> {
    decoded_bytes_with_interim(bytes, 0, 0, false, false)
}
pub(super) fn response_status(line: &str) -> Result<u16> {
    let bytes = line.as_bytes();
    if bytes.len() < 13 || (!line.starts_with("HTTP/1.0 ") && !line.starts_with("HTTP/1.1 "))
        || !bytes[9..12].iter().all(u8::is_ascii_digit) || bytes[12] != b' '
        || bytes[13..].iter().any(|b| *b < 32 && *b != 9 || *b == 127) {
        return Err("Invalid HTTP status line".into());
    }
    let status = line[9..12].parse::<u16>().map_err(|_| "Invalid status code")?;
    if !(100..600).contains(&status) { return Err("Invalid status code".into()); }
    Ok(status)
}
pub(super) fn response_field(line: &str) -> Result<(&str, &str)> {
    let (name, value) = line.split_once(':').ok_or("Invalid response header")?;
    if !field_name(name) || value.bytes().any(|b| b < 32 && b != 9 || b == 127) {
        return Err("Invalid response header".into());
    }
    Ok((name, value.trim_matches([' ', '\t'])))
}
pub(super) fn response_length(value: &str) -> Result<usize> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Invalid response length".into());
    }
    value.parse().map_err(|_| "Invalid response length".into())
}
pub(super) const RESPONSE_TRAILER_LIMIT: usize = 16384;

pub(super) fn response_trailer(line: &[u8]) -> Result<()> {
    let line = std::str::from_utf8(line).map_err(|_| "Invalid chunk trailers")?;
    let (name, _) = response_field(line)?;
    if ["content-length", "transfer-encoding", "content-encoding"]
        .iter().any(|field| name.eq_ignore_ascii_case(field))
    {
        return Err("Framing trailer forbidden".into());
    }
    Ok(())
}
pub(super) const CHUNK_HEADER_LIMIT: usize = 8192;

pub(super) fn chunk_line_end(pending: &[u8]) -> Result<Option<usize>> {
    bounded_delimiter(pending,b"\r\n",CHUNK_HEADER_LIMIT,"Chunk header exceeds bound")
}

pub(super) fn response_head_end(pending: &[u8]) -> Result<Option<usize>> {
    bounded_delimiter(pending,b"\r\n\r\n",65536,"HTTP headers exceed bound")
}

fn bounded_delimiter(pending: &[u8], delimiter: &[u8], limit: usize, error: &str) -> Result<Option<usize>> {
    let bounded = &pending[..pending.len().min(limit + delimiter.len())];
    if let Some(end) = bounded.windows(delimiter.len()).position(|bytes| bytes == delimiter) {
        return Ok(Some(end));
    }
    // Trailing delimiter bytes can complete in the next read.
    let partial = (1..delimiter.len()).rev().find(|&len|pending.ends_with(&delimiter[..len])).unwrap_or(0);
    if pending.len() - partial > limit {
        return Err(error.into());
    }
    Ok(None)
}

// Parse framing metadata without interpreting application-specific extensions.
pub(super) fn chunk_size(line: &[u8]) -> Result<u64> {
    if line.len() > CHUNK_HEADER_LIMIT { return Err("Chunk header exceeds bound".into()); }
    let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    let mut p = 0;
    while p < line.len() && line[p].is_ascii_hexdigit() { p += 1; }
    if p == 0 { return Err("Invalid chunk size".into()); }
    let size = u64::from_str_radix(std::str::from_utf8(&line[..p]).unwrap(), 16)
        .map_err(|_| "Invalid chunk size")?;
    while p < line.len() {
        while p < line.len() && matches!(line[p], b' ' | b'\t') { p += 1; }
        if line.get(p) != Some(&b';') { return Err("Invalid chunk extension".into()); }
        p += 1;
        while p < line.len() && matches!(line[p], b' ' | b'\t') { p += 1; }
        let name = p;
        while p < line.len() && token(line[p]) { p += 1; }
        if p == name { return Err("Invalid chunk extension".into()); }
        let after_name = p;
        while p < line.len() && matches!(line[p], b' ' | b'\t') { p += 1; }
        if line.get(p) != Some(&b'=') { p = after_name; continue; }
        p += 1;
        while p < line.len() && matches!(line[p], b' ' | b'\t') { p += 1; }
        if line.get(p) == Some(&b'"') {
            p += 1;
            loop {
                let b = *line.get(p).ok_or("Invalid chunk extension")?;
                p += 1;
                if b == b'"' { break; }
                if b == b'\\' {
                    let escaped = *line.get(p).ok_or("Invalid chunk extension")?;
                    if !(escaped == 9 || escaped >= 32 && escaped != 127) {
                        return Err("Invalid chunk extension".into());
                    }
                    p += 1;
                } else if !(b == 9 || b == 32 || b == 33 || (35..=91).contains(&b) || b >= 93 && b != 127) {
                    return Err("Invalid chunk extension".into());
                }
            }
        } else {
            let value = p;
            while p < line.len() && token(line[p]) { p += 1; }
            if p == value { return Err("Invalid chunk extension".into()); }
        }
    }
    Ok(size)
}
/// The framing facts one response head carries. The shared head scanner reads
/// every field of a head once, so every buffered surface that routes through
/// the shared decoder judges the same head from the same facts.
struct ResponseHead {
    code: u16,
    length: Option<usize>,
    chunked: bool,
    /// The coding this head applies, when it names one.
    coding: Option<String>,
}

/// Read one response head and return its framing facts with the offset just
/// past the head. Every framing field is counted as it appears, so a repeated
/// field is refused as a duplicate in the order the fields appear, exactly as
/// the frame session refuses a repeated framing header. The coding's transport
/// applicability is left to the caller, because a head that names one coding
/// twice is ambiguous whatever coding the repeated fields carry, and the
/// duplicate refusal must not be masked by the coding's own value.
fn scan_response_head(bytes: &[u8]) -> Result<(ResponseHead, usize)> {
    let end = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("Incomplete HTTP headers")?;
    if end > 65536 {
        return Err("HTTP headers exceed limit".into());
    }
    let header = std::str::from_utf8(&bytes[..end]).map_err(|_| "Invalid response headers")?;
    let mut lines = header.split("\r\n");
    let status = lines.next().ok_or("Missing status")?;
    let code = response_status(status)?;
    let mut chunked = false;
    let mut length = None;
    // One field per name per head, as the frame session enforces it. A single
    // field naming several codings is one field and stays legal input.
    let mut coding: Option<String> = None;
    for line in lines {
        let (k, v) = response_field(line)?;
        match k.to_ascii_lowercase().as_str() {
            "transfer-encoding" => {
                if chunked {
                    return Err("Duplicate transfer encoding".into());
                }
                if v.trim().eq_ignore_ascii_case("chunked") {
                    chunked = true
                } else {
                    return Err("Unsupported transfer encoding".into());
                }
            }
            "content-length" => {
                let n = response_length(v)?;
                if length.replace(n).is_some() {
                    return Err("Duplicate response length".into());
                }
            }
            "content-encoding" => {
                if coding.is_some() {
                    return Err("Duplicate response coding".into());
                }
                coding = Some(v.trim().to_string());
            }
            _ => {}
        }
    }
    Ok((ResponseHead { code, length, chunked, coding }, end + 4))
}
fn decoded_bytes_with_interim(bytes: &[u8], interim_count: u8, allowed_error: u16, coded:bool, provider_stream: bool) -> Result<(u16, Vec<u8>)> {
    if !provider_stream && bytes.len() > 8 * 1024 * 1024 {
        return Err("Response exceeds 8 MiB".into());
    }
    let (head, body_at) = scan_response_head(bytes)?;
    let code = head.code;
    let chunked = head.chunked;
    let length = head.length;
    // The head has been read whole, so its framing facts are settled before the
    // coding's value is judged: a head that names one coding twice is refused
    // as the duplicate it is, and never as the coding this transport refuses.
    if code != 304 && !coded {
        if let Some(coding) = head.coding.as_deref() {
            if !coding.eq_ignore_ascii_case("identity") {
                return Err("Compressed response not supported by this transport".into());
            }
        }
    }
    if chunked && length.is_some() {
        return Err("Ambiguous response framing".into());
    }
    if (100..200).contains(&code) {
        if interim_count >= 4 { return Err("Too many informational HTTP responses".into()); }
        if code == 101 || chunked || length.unwrap_or(0) != 0 {
            return Err("Unsupported informational response".into());
        }
        return decoded_bytes_with_interim(&bytes[body_at..], interim_count + 1, allowed_error, coded, provider_stream);
    }
    let data = &bytes[body_at..];
    let out = if code == 204 || code == 304 {
        if !data.is_empty() || (code == 204 && (chunked || length.unwrap_or(0) != 0)) {
            return Err("Body on bodyless response".into());
        }
        Vec::new()
    } else if chunked {
        let mut out = Vec::new();
        let mut p = 0;
        loop {
            let line = data[p..]
                .windows(2)
                .position(|w| w == b"\r\n")
                .ok_or("Incomplete chunk header")?;
            let n = chunk_size(&data[p..p + line])?;
            let n = usize::try_from(n).map_err(|_| "Invalid chunk size")?;
            p += line + 2;
            if n == 0 {
                let trailers = &data[p..];
                if trailers != b"\r\n" {
                    if !trailers.ends_with(b"\r\n\r\n") || trailers.len() > RESPONSE_TRAILER_LIMIT {
                        return Err("Incomplete chunk trailers".into());
                    }
                    let text =
                        std::str::from_utf8(trailers).map_err(|_| "Invalid chunk trailers")?;
                    for line in text[..text.len() - 4].split("\r\n") {
                        response_trailer(line.as_bytes())?;
                    }
                }
                break;
            }
            let next = p.checked_add(n).and_then(|end| end.checked_add(2))
                .filter(|end| *end <= data.len()).ok_or("Incomplete chunk data")?;
            if &data[next - 2..next] != b"\r\n" {
                return Err("Invalid chunk terminator".into());
            }
            if provider_stream {
                out.try_reserve(n).map_err(|_| "Insufficient memory to decode the provider stream")?;
            }
            out.extend_from_slice(&data[p..next - 2]);
            p = next;
        }
        out
    } else {
        if let Some(n) = length {
            if n != data.len() {
                return Err("Incomplete or oversized response body".into());
            }
        }
        let mut out = Vec::new();
        if provider_stream {
            out.try_reserve_exact(data.len()).map_err(|_| "Insufficient memory to decode the provider stream")?;
        }
        out.extend_from_slice(data);
        out
    };
    if code == 304 {
        return Err("HTTP 304: server returned representation metadata.".into());
    }
    if !(200..300).contains(&code) && (allowed_error == 0 || code != allowed_error) {
        if provider_stream && code == 404 {
            return Err(provider_not_found(&out));
        }
        return Err(http_error(code, &out));
    }
    Ok((code, out))
}
pub(super) fn verification_body(raw:&[u8])->Result<(bool,Vec<u8>)>{
    let (head,start)=scan_response_head(raw)?;
    if !matches!(head.code,200|202|403|429|503){return Err(String::new());}
    let header=std::str::from_utf8(&raw[..start]).map_err(|_|String::new())?;
    for line in header.lines(){
        if let Some((name,value))=line.split_once(':'){
            if name.eq_ignore_ascii_case("Content-Type") && !value.trim_start().to_ascii_lowercase().starts_with("text/html"){return Err(String::new());}
        }
    }
    let (_,body)=decoded_bytes_with_interim(raw,0,head.code,true,false)?;
    match head.coding.as_deref(){
        Some(coding) if coding.eq_ignore_ascii_case("gzip")=>Ok((true,body)),
        Some(coding) if !coding.eq_ignore_ascii_case("identity")=>Err(String::new()),
        _=>Ok((false,body))
    }
}
pub fn decoded(bytes: &[u8]) -> Result<(u16, String)> {
    let (code, data) = decoded_bytes(bytes)?;
    Ok((
        code,
        String::from_utf8(data).map_err(|_| "File or response is not UTF-8 text")?,
    ))
}
pub(super) fn http_error_status(message: &str) -> Option<u16> {
    let rest = message.strip_prefix("HTTP ")?;
    let digits = rest.get(..3)?;
    if !digits.bytes().all(|byte| byte.is_ascii_digit())
        || !matches!(rest.as_bytes().get(3), Some(b'.' | b':' | b' '))
    {
        return None;
    }
    let status = digits.parse::<u16>().ok()?;
    (100..600).contains(&status).then_some(status)
}
pub(super) const MODEL_RESPONSE_ALLOWANCE: &str = "Model response exceeds the current device response allowance";

pub(super) fn decoded_provider_stream(bytes: &[u8]) -> Result<(u16, String)> {
    let (code, data) = decoded_bytes_with_interim(bytes, 0, 0, false, true)?;
    Ok((code, String::from_utf8(data).map_err(|_| "File or response is not UTF-8 text")?))
}
pub(super) fn provider_error_message(message: &str) -> Option<String> {
    let payload = message.strip_prefix("Server error: ").unwrap_or(message);
    let value = parse(payload).ok()?;
    retryable_provider_error(&value).map(|error| format!("Server error: {}", error.string()))
}
pub(super) fn provider_error_body(body: &[u8]) -> Option<String> {
    if !body.windows(b"internal_error".len()).any(|part| part == b"internal_error")
        && !body.windows(b"http_code".len()).any(|part| part == b"http_code")
    {
        return None;
    }
    let payload = std::str::from_utf8(body).ok()?;
    let value = parse(payload).ok()?;
    retryable_provider_error(&value).map(|error| format!("Server error: {}", error.string()))
}
fn retryable_provider_error(value: &Json) -> Option<&Json> {
    let error = value.get("error").ok().filter(|error| *error != &Null).unwrap_or(value);
    let text = |key: &str| match error.get(key) {
        Ok(Str(value)) => Some(value.as_str()),
        Ok(Num(value)) => Some(value.as_str()),
        _ => None,
    };
    let internal = matches!(error, Str(value) if value == "internal_error")
        || text("code") == Some("internal_error")
        || text("type") == Some("internal_error");
    let server_status = text("http_code").and_then(|status| status.parse::<u16>().ok())
        .is_some_and(|status| (500..600).contains(&status));
    (internal || server_status).then_some(error)
}
/// A recoverable create may inspect a framed 404 before a conditional PUT.
/// Redirects, auth failures, malformed framing and all other errors stay errors.
pub fn decoded_optional_file(bytes:&[u8])->Result<(u16,String)>{
    let (code,data)=decoded_bytes_with_interim(bytes,0,404,false,false)?;
    Ok((code,String::from_utf8(data).map_err(|_|"File or response is not UTF-8 text")?))
}
pub fn strong_etag(bytes: &[u8]) -> Result<String> {
    let mut rest = bytes;
    for _ in 0..=4 {
        let end = rest
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or("Incomplete HTTP headers")?;
        if end > 65536 {
            return Err("HTTP headers exceed limit".into());
        }
        let header = std::str::from_utf8(&rest[..end]).map_err(|_| "Invalid response headers")?;
        let mut lines = header.split("\r\n");
        let status = lines.next().ok_or("Missing status")?;
        let code = response_status(status)?;
        if (100..200).contains(&code) {
            rest = &rest[end + 4..];
            continue;
        }
        let mut tag: Option<&str> = None;
        for line in lines {
            let (name, value) = response_field(line)?;
            if name.eq_ignore_ascii_case("etag") && tag.replace(value).is_some() {
                return Err("Ambiguous network file ETag".into());
            }
        }
        let tag = tag.ok_or("Network server did not supply an ETag for safe updating")?;
        let bytes = tag.as_bytes();
        if bytes.len() < 2
            || bytes.len() > 256
            || bytes[0] != b'"'
            || bytes[bytes.len() - 1] != b'"'
            || !bytes[1..bytes.len() - 1]
                .iter()
                .all(|b| *b == b'!' || (b'#'..=b'~').contains(b) || *b >= 128)
            || tag.chars().any(char::is_control)
        {
            return Err("Network server did not supply a strong ETag for safe updating".into());
        }
        return Ok(tag.to_string());
    }
    Err("Too many informational HTTP responses".into())
}
pub fn wire_binary(
    address: &str,
    plain: bool,
    body: &[u8],
    headers: Vec<(&str, String)>,
) -> Result<Json> {
    if body.len() > 5 * 1024 * 1024 {
        return Err("Binary request exceeds 5 MiB".into());
    }
    let mut effect = wire(address, plain, "PUT", "", headers)?;
    let framing = effect.get("wire")?.text()?;
    let header = framing.replacen(
        "Content-Length: 0\r\n",
        &format!("Content-Length: {}\r\n", body.len()),
        1,
    );
    if header == framing {
        return Err("Unable to frame binary request".into());
    }
    let mut bytes = header.into_bytes();
    bytes.extend_from_slice(body);
    if let Obj(fields) = &mut effect {
        fields.remove("wire");
        fields.insert("wire_base64".into(), s(&b64(&bytes)));
    }
    Ok(effect)
}

pub fn decoded_optional_bytes(bytes:&[u8])->Result<(u16,Vec<u8>)>{decoded_bytes_with_interim(bytes,0,404,false,false)}

/// Explicit page/resource transport only. Default transport remains identity.
pub fn decoded_coded_bytes(bytes:&[u8])->Result<(u16,Vec<u8>)>{decoded_bytes_with_interim(bytes,0,0,true,false)}
pub fn page_wire(address:&str,plain:bool,headers:Vec<(&str,String)>)->Result<Json>{let mut effect=wire(address,plain,"GET","",headers)?;let w=effect.get("wire")?.text()?.replacen("Accept-Encoding: identity\r\n","Accept-Encoding: gzip, identity\r\n",1);if let Obj(ref mut fields)=effect{fields.insert("wire".into(),s(&w));}Ok(effect)}

const FRAME_CHUNK:usize=65536;
const FRAME_MAX:u64=256*1024*1024;
#[derive(Default)]pub(super) struct ResponseFrame{buf:Vec<u8>,pub(super) status:u16,mode:u8,left:u64,total:u64,interim:u8,trailers:usize,pub(super) done:bool,wire_only:bool,head_only:bool,created_body:bool}
impl ResponseFrame{
 pub(super) fn artifact(submission:bool)->Self{Self{created_body:submission,..Self::default()}}
 pub(super) fn feed(&mut self,bytes:&[u8])->Result<Vec<u8>>{
  if bytes.len()>FRAME_CHUNK||self.buf.len()+bytes.len()>FRAME_CHUNK*2{return Err("HTTP frame exceeds bound".into());}if self.done&&!bytes.is_empty(){return Err("Bytes after framed response".into());}self.buf.extend_from_slice(bytes);let mut body=Vec::new();
  loop{if self.status==0 {
   let Some(end)=response_head_end(&self.buf)?else{break;};
   let head=std::str::from_utf8(&self.buf[..end]).map_err(|_|"Invalid HTTP headers")?;let mut lines=head.split("\r\n");let line=lines.next().ok_or("Missing status")?;let status=response_status(line)?;
   let mut length=None;let mut te=false;let mut names=std::collections::BTreeSet::new();
   for line in lines{let(k,value)=response_field(line)?;let k=k.to_ascii_lowercase();if ["content-length","transfer-encoding","content-encoding"].contains(&k.as_str())&&!names.insert(k.clone()){return Err("Duplicate framing header".into());}match k.as_str(){"content-length"=>{if value.is_empty()||!value.bytes().all(|x|x.is_ascii_digit()){return Err("Invalid content length".into());}length=Some(value.parse::<u64>().map_err(|_|"Invalid content length")?);},"transfer-encoding"=>{if !value.eq_ignore_ascii_case("chunked"){return Err("Unsupported transfer encoding".into());}te=true;},"content-encoding"=>if !self.wire_only&&status!=304&&!self.head_only&&!value.eq_ignore_ascii_case("identity"){return Err("Unsupported content encoding".into());},_=>{}}}
   if te&&length.is_some(){return Err("Ambiguous HTTP framing".into());}self.buf.drain(..end+4);
   if status<200{self.interim+=1;if self.interim>4||status==101||te||length.unwrap_or(0)!=0{return Err("Unsupported informational response".into());}continue;}
   self.status=status;if self.head_only||status==304{self.mode=1;self.left=0;}else if status==204{if te||length.unwrap_or(0)!=0{return Err("Body on bodyless response".into());}self.mode=1;self.left=0;}else if te{self.mode=3;}else if let Some(n)=length{if n>FRAME_MAX{return Err("Response exceeds stream bound".into());}self.mode=1;self.left=n;}else{self.mode=2;}
  }
  match self.mode{
   1=>{let n=(self.left as usize).min(self.buf.len());body.extend(self.buf.drain(..n));self.left-=n as u64;if self.left==0{self.done=true;if !self.buf.is_empty(){return Err("Extra HTTP body bytes".into());}}break;},
   2=>{body.append(&mut self.buf);break;},
   3=>{let Some(end)=chunk_line_end(&self.buf)?else{break;};self.left=chunk_size(&self.buf[..end])?;if self.left>FRAME_MAX{return Err("Chunk exceeds bound".into());}self.buf.drain(..end+2);self.mode=if self.left==0{6}else{4};},
   4=>{let n=(self.left as usize).min(self.buf.len());body.extend(self.buf.drain(..n));self.left-=n as u64;if self.left==0{self.mode=5;}else{break;}},
   5=>{if self.buf.len()<2{break;}if &self.buf[..2]!=b"\r\n"{return Err("Missing chunk terminator".into());}self.buf.drain(..2);self.mode=3;},
   6 => {
    let Some(end) = self.buf.windows(2).position(|pair| pair == b"\r\n") else {
     if self.trailers + self.buf.len() > RESPONSE_TRAILER_LIMIT {
      return Err("Trailers exceed bound".into());
     }
     break;
    };
    self.trailers += end + 2;
    if self.trailers > RESPONSE_TRAILER_LIMIT { return Err("Trailers exceed bound".into()); }
    if end != 0 { response_trailer(&self.buf[..end])?; }
    self.buf.drain(..end + 2);
    if end == 0 {
     if !self.buf.is_empty() { return Err("Extra HTTP body bytes".into()); }
     self.done = true;
     break;
    }
   },
   _=>return Err("Invalid HTTP stream".into())
  }if body.len()>FRAME_CHUNK{break;}
  }
  self.total=self.total.checked_add(body.len()as u64).ok_or("Body overflow")?;if self.total>FRAME_MAX||(!self.wire_only&&self.status!=200&&!(self.created_body&&self.status==201)&&self.total>FRAME_CHUNK as u64){return Err("Response body exceeds bound".into());}Ok(body)
 }
 pub(super) fn finish(&self)->Result<()>{if self.status==0||(!self.done&&self.mode!=2)||!self.buf.is_empty(){Err("HTTP response framing is incomplete".into())}else{Ok(())}}
}

struct FrameSession{owner:String,limit:usize,seen:usize,created:std::time::Instant,http:ResponseFrame}
static FRAME_IDS:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(1);
static FRAMES:std::sync::OnceLock<std::sync::Mutex<std::collections::BTreeMap<u64,FrameSession>>>=std::sync::OnceLock::new();
fn frame_number(v:&Json,key:&str)->Result<u64>{match v.get(key)?{Num(n)=>n.parse().map_err(|_|"Invalid response frame number".into()),_=>Err("Response frame number required".into())}}
pub(super) fn frame(v:&Json)->Result<Json>{
 let owner=field(v,"owner")?;if owner.is_empty()||owner.len()>128{return Err("Invalid response frame owner".into());}
 let mut slots=FRAMES.get_or_init(||std::sync::Mutex::new(std::collections::BTreeMap::new())).lock().map_err(|_|"Response framing is occupied".to_string())?;
 slots.retain(|_,s|s.created.elapsed().as_secs()<120);
 if field(v,"op")?=="network_frame_open"{
  let limit=usize::try_from(frame_number(v,"limit")?).map_err(|_|"Invalid response bound")?;if limit==0||limit>6*1024*1024{return Err("Response bound must be1..6291456bytes".into());}if slots.len()>=8{return Err("Response framing capacity occupied".into());}
  let head=match v.get("head_only"){Err(_)=>false,Ok(Bool(v))=>*v,_=>return Err("Invalid HEAD response mode".into())};
  let id=FRAME_IDS.try_update(std::sync::atomic::Ordering::Relaxed,std::sync::atomic::Ordering::Relaxed,|n|n.checked_add(1).filter(|n|*n<=i64::MAX as u64)).map_err(|_|"Response frame identifiers exhausted")?;
  slots.insert(id,FrameSession{owner:owner.into(),limit,seen:0,created:std::time::Instant::now(),http:ResponseFrame{wire_only:true,head_only:head,..Default::default()}});return Ok(Num(id.to_string()));
 }
 let id=frame_number(v,"id")?;let current=slots.get(&id).is_some_and(|s|s.owner==owner);
 if field(v,"op")?=="network_frame_close"{if current{slots.remove(&id);}return Ok(Bool(current));}if !current{return Err("Response frame owner expired or changed".into());}
 if field(v,"op")?=="network_frame_finish"{let session=slots.remove(&id).unwrap();if !session.http.done&&v.get("eof")!=Ok(&Bool(true)){return Err("Response framing requires more bytes or observed EOF".into());}session.http.finish()?;return Ok(obj(vec![("status",Num(session.http.status.to_string())),("bytes",Num(session.seen.to_string()))]));}
 if field(v,"op")?!="network_frame_feed"{return Err("Unknown response frame operation".into());}
 let result=(||{let encoded=field(v,"data")?;if encoded.len()>87400{return Err("Response chunk exceeds bound".into());}let bytes=unbase64(encoded)?;let session=slots.get_mut(&id).unwrap();session.seen=session.seen.checked_add(bytes.len()).ok_or("Response size overflow")?;if session.seen>session.limit{return Err("Response exceeds current memory bound".into());}session.http.feed(&bytes)?;if [1,4].contains(&session.http.mode)&&session.http.left>session.limit.saturating_sub(session.seen)as u64{return Err("Declared response exceeds current memory bound".into());}Ok(obj(vec![("ready",Bool(session.http.done)),("status",Num(session.http.status.to_string()))]))})();
 if result.is_err(){slots.remove(&id);}result
}

/// Device authorization alone needs the protocol's framed HTTP 400 responses.
/// Other HTTP errors and all existing callers retain their strict status policy.
pub fn decoded_authorization(bytes: &[u8]) -> Result<(u16, String)> {
    let (status, data) = decoded_bytes_with_interim(bytes, 0, 400, false, false)?;
    Ok((status, String::from_utf8(data).map_err(|_| "Authorization response is not UTF-8")?))
}

fn lan_http_host(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() { return false; }
    if host == "localhost" { return true; }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() { return !public_ip(ip); }
    if !host.contains('.') { return host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') && !host.starts_with('-') && !host.ends_with('-'); }
    host.ends_with(".local") || host.ends_with(".lan") || host.ends_with(".internal") || host.ends_with(".home.arpa")
}
fn share_marker(path: &str) -> bool {
    let path = path.split('?').next().unwrap_or(path);
    path.starts_with("/.unc/") || path.starts_with("/.drive/") || path.starts_with("/.smb/")
}
fn bridge_http(u: &Url) -> bool {
    !u.tls && u.port != 80 && u.port != 443 && share_marker(&u.path)
}
fn share_location(text: &str) -> Result<Option<Url>> {
    if text.len() > 8192 { return Err("Address is too long".into()); }
    let lower = text.to_ascii_lowercase();
    if lower.starts_with("smb://") { return parse_smb_url(text).map(Some); }
    if text.starts_with("\\\\") || text.starts_with("//") { return parse_unc_url(text).map(Some); }
    let bytes = text.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        if bytes.len() >= 3 && (bytes[2] == b'\\' || bytes[2] == b'/') {
            return parse_drive_url(text).map(Some);
        }
        return Err("Enter a mapped drive such as Z:\\folder".into());
    }
    Ok(None)
}
fn decode_segment(raw: &str) -> Result<String> {
    let mut out = Vec::new();
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() { return Err("Invalid path escape".into()); }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).map_err(|_| "Invalid path escape")?;
            out.push(u8::from_str_radix(hex, 16).map_err(|_| "Invalid path escape")?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let text = String::from_utf8(out).map_err(|_| "Invalid path text")?;
    if text.is_empty() || text == "." || text == ".." || text.len() > 255
        || text.chars().any(|c| c.is_control() || c == '/' || c == '\\' || c == '%' || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|')
    {
        return Err("Enter a network path without dot segments, links, or reserved characters".into());
    }
    Ok(text)
}
fn logical_path(marker: &str, segments: &[String], directory: bool) -> String {
    let mut path = format!("/{marker}");
    for segment in segments {
        path.push('/');
        path.push_str(&encoded(segment));
    }
    if directory { path.push('/'); }
    path
}
fn split_share_path(text: &str) -> Result<(Vec<String>, bool)> {
    let directory = text.ends_with('/') || text.ends_with('\\');
    let mut segments = Vec::new();
    for part in text.split(['/', '\\']) {
        if part.is_empty() { continue; }
        segments.push(decode_segment(part)?);
        if segments.len() > 64 { return Err("Network path is too deep".into()); }
    }
    let directory = directory || segments.is_empty();
    Ok((segments, directory))
}
fn host_label(host: &str) -> Result<String> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 || host.split('.').any(|label| label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')) {
        return Err("Invalid network server name".into());
    }
    Ok(host)
}
fn parse_unc_url(text: &str) -> Result<Url> {
    if text.contains(['?', '#', '@']) { return Err("Invalid address; credentials belong in their own fields".into()); }
    let rest = if let Some(rest) = text.strip_prefix("\\\\?\\UNC\\").or_else(|| text.strip_prefix("//?/UNC/")) {
        rest
    } else if let Some(rest) = text.strip_prefix("\\\\?\\").or_else(|| text.strip_prefix("//?/")) {
        if rest.as_bytes().get(1) == Some(&b':') { return parse_drive_url(&rest.replace('/', "\\")); }
        return Err("Use \\\\server\\share or \\\\?\\UNC\\server\\share".into());
    } else {
        text.trim_start_matches(['\\', '/'])
    };
    let (segments, directory) = split_share_path(rest)?;
    if segments.len() < 2 { return Err("Enter the server and share name, for example \\\\server\\share".into()); }
    let host = host_label(&segments[0])?;
    Ok(Url { tls: false, host, port: 445, path: logical_path(".unc", &segments[1..], directory) })
}
fn parse_drive_url(text: &str) -> Result<Url> {
    if text.contains(['?', '#', '@']) { return Err("Invalid mapped drive path".into()); }
    let text = text.strip_prefix("\\\\?\\").or_else(|| text.strip_prefix("//?/")).unwrap_or(text);
    let bytes = text.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || (bytes[2] != b'\\' && bytes[2] != b'/') {
        return Err("Enter a mapped drive such as Z:\\folder".into());
    }
    let (segments, directory) = split_share_path(&text[3..])?;
    let directory = directory || text.len() == 3;
    Ok(Url { tls: false, host: (bytes[0] as char).to_ascii_lowercase().to_string(), port: 445, path: logical_path(".drive", &segments, directory) })
}
fn parse_smb_url(text: &str) -> Result<Url> {
    let Some(rest) = text.get(6..) else { return Err("Enter smb://server/share".into()); };
    if rest.contains(['@', '#', '?', ' ']) || rest.chars().any(char::is_control) {
        return Err("Invalid address; credentials belong in their own fields".into());
    }
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    if authority.is_empty() { return Err("Enter smb://server/share".into()); }
    let (host, port) = if let Some(body) = authority.strip_prefix('[') {
        let (host, tail) = body.split_once(']').ok_or("Invalid IPv6 SMB address")?;
        let port = if let Some(port) = tail.strip_prefix(':') { port.parse::<u16>().map_err(|_| "Invalid port")? } else if tail.is_empty() { 445 } else { return Err("Invalid SMB port".into()); };
        (host.to_ascii_lowercase(), port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if port.bytes().all(|b| b.is_ascii_digit()) { (host.to_ascii_lowercase(), port.parse::<u16>().map_err(|_| "Invalid port")?) } else { (authority.to_ascii_lowercase(), 445) }
    } else { (authority.to_ascii_lowercase(), 445) };
    if port == 0 || host.is_empty() || host.contains(['/', '\\']) { return Err("Invalid SMB server or port".into()); }
    if host.parse::<std::net::IpAddr>().is_err() { host_label(&host)?; }
    let (segments, directory) = split_share_path(path)?;
    if segments.is_empty() { return Err("Enter smb://server/share".into()); }
    Ok(Url { tls: false, host, port, path: logical_path(".smb", &segments, directory) })
}

fn share_bridge() -> Result<(u16, String)> {
    static SLOT: std::sync::OnceLock<std::sync::Mutex<Option<(u16, String)>>> = std::sync::OnceLock::new();
    let slot = SLOT.get_or_init(|| std::sync::Mutex::new(None));
    let mut guard = slot.lock().unwrap_or_else(|poison| poison.into_inner());
    if let Some((port, token)) = guard.as_ref() {
        return Ok((*port, token.clone()));
    }
    let token = share_token()?;
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .map_err(|_| "The network share bridge could not bind to loopback".to_string())?;
    let port = listener.local_addr().map_err(|_| "The network share bridge has no local port".to_string())?.port();
    let owned = token.clone();
    std::thread::Builder::new()
        .name("rllm-share".into())
        .spawn(move || share_accept(listener, owned))
        .map_err(|_| "The network share bridge could not start".to_string())?;
    *guard = Some((port, token.clone()));
    Ok((port, token))
}
fn share_token() -> Result<String> {
    let mut raw = [0u8; 32];
    random_bytes(&mut raw)?;
    Ok(raw.iter().map(|b| format!("{b:02x}")).collect())
}
fn random_bytes(out: &mut [u8]) -> Result<()> {
    if out.len() > u32::MAX as usize { return Err("Random request is too large".into()); }
    #[cfg(windows)]
    {
        #[link(name = "advapi32")]
        extern "system" { fn SystemFunction036(buffer: *mut u8, length: u32) -> u8; }
        let ok = unsafe { SystemFunction036(out.as_mut_ptr(), out.len() as u32) };
        if ok == 0 { return Err("Windows random source failed".into()); }
        return Ok(());
    }
    #[cfg(not(windows))]
    {
        let mut file = std::fs::File::open("/dev/urandom").map_err(|_| "Random source unavailable".to_string())?;
        std::io::Read::read_exact(&mut file, out).map_err(|_| "Random source unavailable".to_string())
    }
}
fn bytes_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() { return false; }
    let mut diff = 0u8;
    for i in 0..left.len() { diff |= left[i] ^ right[i]; }
    diff == 0
}
fn hex_bytes(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }
fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 { return None; }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok()).collect()
}

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
const K512: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc, 0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2, 0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65, 0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c8fb213f, 0xbf597fc7beef0ee4, 0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df, 0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30, 0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8, 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec, 0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178, 0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c, 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];
const MD5K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];
const MD5S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = [0x6a09e667u32, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let mut msg = data.to_vec();
    let bits = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bits.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 { w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap()); }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let mut a = h;
        for i in 0..64 {
            let s1 = a[4].rotate_right(6) ^ a[4].rotate_right(11) ^ a[4].rotate_right(25);
            let ch = (a[4] & a[5]) ^ (!a[4] & a[6]);
            let t1 = a[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(K256[i]).wrapping_add(w[i]);
            let s0 = a[0].rotate_right(2) ^ a[0].rotate_right(13) ^ a[0].rotate_right(22);
            let maj = (a[0] & a[1]) ^ (a[0] & a[2]) ^ (a[1] & a[2]);
            a[7] = a[6]; a[6] = a[5]; a[5] = a[4]; a[4] = a[3].wrapping_add(t1); a[3] = a[2]; a[2] = a[1]; a[1] = a[0]; a[0] = t1.wrapping_add(s0.wrapping_add(maj));
        }
        for i in 0..8 { h[i] = h[i].wrapping_add(a[i]); }
    }
    let mut out = [0u8; 32];
    for i in 0..8 { out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes()); }
    out
}
fn sha512(data: &[u8]) -> [u8; 64] {
    let mut h = [0x6a09e667f3bcc908u64, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1, 0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179];
    let mut msg = data.to_vec();
    let bits = (data.len() as u128).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 128 != 112 { msg.push(0); }
    msg.extend_from_slice(&bits.to_be_bytes());
    for chunk in msg.chunks_exact(128) {
        let mut w = [0u64; 80];
        for i in 0..16 { w[i] = u64::from_be_bytes(chunk[i * 8..i * 8 + 8].try_into().unwrap()); }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let mut a = h;
        for i in 0..80 {
            let s1 = a[4].rotate_right(14) ^ a[4].rotate_right(18) ^ a[4].rotate_right(41);
            let ch = (a[4] & a[5]) ^ (!a[4] & a[6]);
            let t1 = a[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(K512[i]).wrapping_add(w[i]);
            let s0 = a[0].rotate_right(28) ^ a[0].rotate_right(34) ^ a[0].rotate_right(39);
            let maj = (a[0] & a[1]) ^ (a[0] & a[2]) ^ (a[1] & a[2]);
            a[7] = a[6]; a[6] = a[5]; a[5] = a[4]; a[4] = a[3].wrapping_add(t1); a[3] = a[2]; a[2] = a[1]; a[1] = a[0]; a[0] = t1.wrapping_add(s0.wrapping_add(maj));
        }
        for i in 0..8 { h[i] = h[i].wrapping_add(a[i]); }
    }
    let mut out = [0u8; 64];
    for i in 0..8 { out[i * 8..i * 8 + 8].copy_from_slice(&h[i].to_be_bytes()); }
    out
}
fn md_pad(data: &[u8]) -> Vec<u8> {
    let mut msg = data.to_vec();
    let bits = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bits.to_le_bytes());
    msg
}
fn md4(data: &[u8]) -> [u8; 16] {
    fn f(x: u32, y: u32, z: u32) -> u32 { (x & y) | (!x & z) }
    fn g(x: u32, y: u32, z: u32) -> u32 { (x & y) | (x & z) | (y & z) }
    fn h(x: u32, y: u32, z: u32) -> u32 { x ^ y ^ z }
    let mut s = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
    for chunk in md_pad(data).chunks_exact(64) {
        let mut x = [0u32; 16];
        for i in 0..16 { x[i] = u32::from_le_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap()); }
        let (mut a, mut b, mut c, mut d) = (s[0], s[1], s[2], s[3]);
        let step = |a: &mut u32, b: u32, c: u32, d: u32, f: u32, k: u32, word: u32, rot: u32| { *a = a.wrapping_add(f).wrapping_add(word).wrapping_add(k).rotate_left(rot); };
        // Registers rotate as (d, rol(a+F+x+k), b, c). MD4 does not add b after the rotate.
        for i in 0..16 { let n = a.wrapping_add(f(b, c, d)).wrapping_add(x[i]).rotate_left([3, 7, 11, 19][i % 4]); a = d; d = c; c = b; b = n; }
        let idx2 = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];
        for i in 0..16 { let n = a.wrapping_add(g(b, c, d)).wrapping_add(x[idx2[i]]).wrapping_add(0x5a827999).rotate_left([3, 5, 9, 13][i % 4]); a = d; d = c; c = b; b = n; }
        let idx3 = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
        for i in 0..16 { let n = a.wrapping_add(h(b, c, d)).wrapping_add(x[idx3[i]]).wrapping_add(0x6ed9eba1).rotate_left([3, 9, 11, 15][i % 4]); a = d; d = c; c = b; b = n; }
        let _ = step;
        s[0] = s[0].wrapping_add(a); s[1] = s[1].wrapping_add(b); s[2] = s[2].wrapping_add(c); s[3] = s[3].wrapping_add(d);
    }
    let mut out = [0u8; 16];
    for (i, v) in s.iter().enumerate() { out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes()); }
    out
}
fn md5(data: &[u8]) -> [u8; 16] {
    let mut s = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
    for chunk in md_pad(data).chunks_exact(64) {
        let mut x = [0u32; 16];
        for i in 0..16 { x[i] = u32::from_le_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap()); }
        let (mut a, mut b, mut c, mut d) = (s[0], s[1], s[2], s[3]);
        for i in 0..64 {
            let (f, g) = if i < 16 { ((b & c) | (!b & d), i) }
                else if i < 32 { ((d & b) | (!d & c), (5 * i + 1) % 16) }
                else if i < 48 { (b ^ c ^ d, (3 * i + 5) % 16) }
                else { (c ^ (b | !d), (7 * i) % 16) };
            let n = b.wrapping_add(a.wrapping_add(f).wrapping_add(MD5K[i]).wrapping_add(x[g]).rotate_left(MD5S[i]));
            a = d; d = c; c = b; b = n;
        }
        s[0] = s[0].wrapping_add(a); s[1] = s[1].wrapping_add(b); s[2] = s[2].wrapping_add(c); s[3] = s[3].wrapping_add(d);
    }
    let mut out = [0u8; 16];
    for (i, v) in s.iter().enumerate() { out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes()); }
    out
}
fn hmac_md5(key: &[u8], msg: &[u8]) -> [u8; 16] { hmac16(md5, key, msg) }
fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 { block[..32].copy_from_slice(&sha256(key)); } else { block[..key.len()].copy_from_slice(key); }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 { ipad[i] = block[i] ^ 0x36; opad[i] = block[i] ^ 0x5c; }
    let mut inner = ipad.to_vec();
    inner.extend_from_slice(msg);
    let digest = sha256(&inner);
    let mut outer = opad.to_vec();
    outer.extend_from_slice(&digest);
    sha256(&outer)
}
fn hmac16(hash: fn(&[u8]) -> [u8; 16], key: &[u8], msg: &[u8]) -> [u8; 16] {
    let mut block = [0u8; 64];
    if key.len() > 64 { block[..16].copy_from_slice(&hash(key)); } else { block[..key.len()].copy_from_slice(key); }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 { ipad[i] = block[i] ^ 0x36; opad[i] = block[i] ^ 0x5c; }
    let mut inner = ipad.to_vec();
    inner.extend_from_slice(msg);
    let digest = hash(&inner);
    let mut outer = opad.to_vec();
    outer.extend_from_slice(&digest);
    hash(&outer)
}

const fn gf8_const(mut left: u8, mut right: u8) -> u8 {
    let mut product = 0u8;
    let mut round = 0;
    while round < 8 {
        if right & 1 != 0 { product ^= left; }
        let carry = left & 0x80;
        left = left.wrapping_shl(1);
        if carry != 0 { left ^= 0x1b; }
        right >>= 1;
        round += 1;
    }
    product
}
const fn sbox_const(value: u8) -> u8 {
    if value == 0 { return 0x63; }
    let mut power = value;
    let mut inverse = 1u8;
    let mut exponent = 0xfeu8;
    while exponent != 0 {
        if exponent & 1 != 0 { inverse = gf8_const(inverse, power); }
        power = gf8_const(power, power);
        exponent >>= 1;
    }
    let mut rotated = inverse;
    let mut result = inverse;
    let mut turn = 0;
    while turn < 4 { rotated = rotated.rotate_left(1); result ^= rotated; turn += 1; }
    result ^ 0x63
}
const fn sbox_table() -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut index = 0;
    while index < 256 { table[index] = sbox_const(index as u8); index += 1; }
    table
}
const SBOX: [u8; 256] = sbox_table();
const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
fn aes128(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let mut words = [0u32; 44];
    for i in 0..4 { words[i] = u32::from_be_bytes(key[i * 4..i * 4 + 4].try_into().unwrap()); }
    for i in 4..44 {
        let mut temp = words[i - 1];
        if i % 4 == 0 {
            let bytes = temp.rotate_left(8).to_be_bytes();
            temp = u32::from_be_bytes([SBOX[bytes[0] as usize], SBOX[bytes[1] as usize], SBOX[bytes[2] as usize], SBOX[bytes[3] as usize]]) ^ ((RCON[i / 4 - 1] as u32) << 24);
        }
        words[i] = words[i - 4] ^ temp;
    }
    let mut round_key = [0u8; 176];
    for (i, word) in words.iter().enumerate() { round_key[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes()); }
    let mut state = *block;
    for i in 0..16 { state[i] ^= round_key[i]; }
    for round in 1..10 {
        for b in &mut state { *b = SBOX[*b as usize]; }
        aes_shift(&mut state);
        aes_mix(&mut state);
        let off = round * 16;
        for i in 0..16 { state[i] ^= round_key[off + i]; }
    }
    for b in &mut state { *b = SBOX[*b as usize]; }
    aes_shift(&mut state);
    for i in 0..16 { state[i] ^= round_key[160 + i]; }
    state
}
fn aes_shift(state: &mut [u8; 16]) {
    let saved = *state;
    state[1] = saved[5]; state[5] = saved[9]; state[9] = saved[13]; state[13] = saved[1];
    state[2] = saved[10]; state[6] = saved[14]; state[10] = saved[2]; state[14] = saved[6];
    state[3] = saved[15]; state[7] = saved[3]; state[11] = saved[7]; state[15] = saved[11];
}
fn aes_mix(state: &mut [u8; 16]) {
    let xt = |value: u8| { let mask = ((value & 0x80) >> 7).wrapping_neg(); value.wrapping_shl(1) ^ (0x1b & mask) };
    for column in 0..4 {
        let i = column * 4;
        let a = [state[i], state[i + 1], state[i + 2], state[i + 3]];
        state[i] = xt(a[0]) ^ xt(a[1]) ^ a[1] ^ a[2] ^ a[3];
        state[i + 1] = a[0] ^ xt(a[1]) ^ xt(a[2]) ^ a[2] ^ a[3];
        state[i + 2] = a[0] ^ a[1] ^ xt(a[2]) ^ xt(a[3]) ^ a[3];
        state[i + 3] = xt(a[0]) ^ a[0] ^ a[1] ^ a[2] ^ xt(a[3]);
    }
}
fn cmac_dbl(src: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut carry = 0u8;
    for i in (0..16).rev() { out[i] = (src[i] << 1) | carry; carry = src[i] >> 7; }
    if src[0] & 0x80 != 0 { out[15] ^= 0x87; }
    out
}
fn aes_cmac(key: &[u8; 16], msg: &[u8]) -> [u8; 16] {
    let k1 = cmac_dbl(&aes128(key, &[0u8; 16]));
    let k2 = cmac_dbl(&k1);
    let blocks = if msg.is_empty() { 1 } else { msg.len().div_ceil(16) };
    let complete = !msg.is_empty() && msg.len() % 16 == 0;
    let start = (blocks - 1) * 16;
    let slice = if msg.is_empty() { &[][..] } else { &msg[start..] };
    let mut last = [0u8; 16];
    last[..slice.len()].copy_from_slice(slice);
    if !complete { last[slice.len()] = 0x80; }
    let sub = if complete { k1 } else { k2 };
    for i in 0..16 { last[i] ^= sub[i]; }
    let mut x = [0u8; 16];
    if blocks > 1 {
        for block in msg[..start].chunks_exact(16) {
            for i in 0..16 { x[i] ^= block[i]; }
            x = aes128(key, &x);
        }
    }
    for i in 0..16 { x[i] ^= last[i]; }
    aes128(key, &x)
}
fn crypto_ready() -> Result<()> {
    static OK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let ok = *OK.get_or_init(|| {
        let cmac_key = unhex("2b7e151628aed2a6abf7158809cf4f3c").unwrap();
        let key: [u8; 16] = cmac_key.as_slice().try_into().unwrap();
        hex_bytes(&md4(b"")) == "31d6cfe0d16ae931b73c59d7e0c089c0"
            && hex_bytes(&md4(b"abc")) == "a448017aaf21d8525fc10ae87aa6729d"
            && hex_bytes(&md5(b"")) == "d41d8cd98f00b204e9800998ecf8427e"
            && hex_bytes(&md5(b"abc")) == "900150983cd24fb0d6963f7d28e17f72"
            && hex_bytes(&sha256(b"")) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            && hex_bytes(&sha256(b"abc")) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            && hex_bytes(&sha512(b"")) == "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
            && hex_bytes(&hmac_sha256(b"key", b"The quick brown fox jumps over the lazy dog")) == "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
            && hex_bytes(&hmac_md5(b"key", b"The quick brown fox jumps over the lazy dog")) == "80070713463e7749b90c2dc24911e275"
            && hex_bytes(&aes128(&[0u8; 16], &[0u8; 16])) == "66e94bd4ef8a2c3b884cfa59ca342b2e"
            && hex_bytes(&aes_cmac(&key, b"")) == "bb1d6929e95937287fa37d129b756746"
            && hex_bytes(&aes_cmac(&key, &unhex("6bc1bee22e409f96e93d7e117393172a").unwrap())) == "070a16b46b4d4144f79bdd9dd04a287c"
    });
    if ok { Ok(()) } else { Err("SMB cryptography self-check failed".into()) }
}

fn share_trace(method: &str, path: &str, status: u16, note: &str) {
    let Ok(target) = std::env::var("RLLM_SHARE_TRACE") else { return };
    if target.is_empty() || target.len() > 1024 || note.len() > 80 || path.len() > 512 { return; }
    if note.bytes().any(|b| b < 32 || b == 127) || path.bytes().any(|b| b < 32 || b == 127) { return; }
    let line = format!("{method} {path} {status} {note}\n");
    if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(target) {
        let _ = std::io::Write::write_all(&mut file, line.as_bytes());
    }
}
fn share_accept(listener: std::net::TcpListener, token: String) {
    loop {
        let Ok((stream, _)) = listener.accept() else { continue };
        share_client(stream, &token);
    }
}
fn share_client(mut stream: std::net::TcpStream, token: &str) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(30)));
    let peer_ok = matches!(stream.peer_addr(), Ok(addr) if addr.ip() == std::net::Ipv4Addr::LOCALHOST);
    if !peer_ok { return; }
    let reply = match share_read(&mut stream, token) {
        Ok(reply) => reply,
        Err(error) => ShareReply { status: 400, reason: "Bad Request", ctype: "text/plain; charset=utf-8", etag: String::new(), body: error.into_bytes(), note: "REQ".into() },
    };
    let bytes = share_http(&reply);
    let _ = std::io::Write::write_all(&mut stream, &bytes);
    let _ = stream.shutdown(std::net::Shutdown::Both);
}
struct ShareReply { status: u16, reason: &'static str, ctype: &'static str, etag: String, body: Vec<u8>, note: String }
fn share_reply(status: u16, reason: &'static str, body: &str, note: &str) -> ShareReply {
    ShareReply { status, reason, ctype: "text/plain; charset=utf-8", etag: String::new(), body: body.as_bytes().to_vec(), note: note.into() }
}
fn share_http(reply: &ShareReply) -> Vec<u8> {
    let mut head = format!("HTTP/1.1 {} {}\r\nConnection: close\r\nContent-Length: {}\r\n", reply.status, reply.reason, reply.body.len());
    if !reply.ctype.is_empty() && reply.status != 204 { head.push_str(&format!("Content-Type: {}\r\n", reply.ctype)); }
    if !reply.etag.is_empty() { head.push_str(&format!("ETag: {}\r\n", reply.etag)); }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    if reply.status != 204 { out.extend_from_slice(&reply.body); }
    out
}
fn share_read(stream: &mut std::net::TcpStream, token: &str) -> Result<ShareReply> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if buf.len() > 65536 { return Err("HTTP headers exceed bound".into()); }
        let n = std::io::Read::read(stream, &mut tmp).map_err(|e| e.to_string())?;
        if n == 0 { return Err("Incomplete HTTP headers".into()); }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") { break pos + 4; }
    };
    let header = std::str::from_utf8(&buf[..head_end - 4]).map_err(|_| "Invalid request headers")?;
    let mut lines = header.split("\r\n");
    let request = lines.next().ok_or("Missing request line")?;
    let mut parts = request.split(' ');
    let method = parts.next().ok_or("Missing method")?;
    let target = parts.next().ok_or("Missing path")?;
    let version = parts.next().ok_or("Missing version")?;
    if parts.next().is_some() || version != "HTTP/1.1" || !method.bytes().all(|b| b.is_ascii_uppercase()) { return Err("Invalid request line".into()); }
    let mut headers = Vec::new();
    let mut seen_share = false;
    let mut length = None;
    let mut presented = String::new();
    for line in lines {
        if line.is_empty() || line.starts_with(' ') || line.starts_with('\t') { return Err("Invalid request header".into()); }
        let (name, value) = line.split_once(':').ok_or("Invalid request header")?;
        if !field_name(name) || value.bytes().any(|b| b < 32 && b != 9 || b == 127) { return Err("Invalid request header".into()); }
        let name = name.to_ascii_lowercase();
        let value = value.trim_matches([' ', '\t']).to_string();
        if name == "content-length" {
            if length.replace(value.parse::<usize>().map_err(|_| "Invalid content length")?).is_some() { return Err("Duplicate content length".into()); }
        } else if name == "transfer-encoding" {
            return Err("Chunked share requests are not accepted".into());
        } else if name == "x-rllm-share" {
            if seen_share { return Err("Duplicate share token".into()); }
            seen_share = true;
            presented = value.clone();
        } else if headers.iter().any(|(have, _)| have == &name) && matches!(name.as_str(), "host" | "authorization" | "if-match" | "if-none-match") {
            return Err("Duplicate request header".into());
        }
        headers.push((name, value));
    }
    let Some(length) = length else { return Err("Content-Length is required".into()); };
    if length > 4 * 1024 * 1024 { return share_err(413, "Payload Too Large", "Request exceeds 4 MiB", "SIZE"); }
    if presented.len() != token.len() || !bytes_equal(presented.as_bytes(), token.as_bytes()) {
        return share_err(403, "Forbidden", "Share request was not accepted", "TOKEN");
    }
    let mut body = buf[head_end..].to_vec();
    while body.len() < length {
        let n = std::io::Read::read(stream, &mut tmp).map_err(|e| e.to_string())?;
        if n == 0 { return Err("Incomplete request body".into()); }
        body.extend_from_slice(&tmp[..n]);
        if body.len() > length { return Err("Request body exceeds Content-Length".into()); }
    }
    if body.len() != length { return Err("Request body exceeds Content-Length".into()); }
    let host = headers.iter().find(|(n, _)| n == "host").map(|(_, v)| v.clone()).ok_or("Missing host")?;
    let (logical_host, logical_port) = split_logical_host(&host)?;
    let reply = share_dispatch(method, target, &logical_host, logical_port, &headers, &body);
    share_trace(method, target, reply.status, &reply.note);
    Ok(reply)
}
fn share_err(status: u16, reason: &'static str, body: &str, note: &str) -> Result<ShareReply> {
    Ok(share_reply(status, reason, body, note))
}
fn split_logical_host(value: &str) -> Result<(String, u16)> {
    if let Some(rest) = value.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').ok_or("Invalid share host")?;
        let port = tail.strip_prefix(':').ok_or("Invalid share host")?.parse::<u16>().map_err(|_| "Invalid share host")?;
        if port == 0 || host.is_empty() { return Err("Invalid share host".into()); }
        return Ok((host.to_string(), port));
    }
    let (host, port) = value.rsplit_once(':').ok_or("Invalid share host")?;
    let port = port.parse::<u16>().map_err(|_| "Invalid share host")?;
    if port == 0 || host.is_empty() { return Err("Invalid share host".into()); }
    Ok((host.to_string(), port))
}
fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
}
fn share_dispatch(method: &str, target: &str, host: &str, port: u16, headers: &[(String, String)], body: &[u8]) -> ShareReply {
    if !["GET", "PUT", "PROPFIND", "MKCOL", "DELETE", "POST"].contains(&method) {
        return share_reply(405, "Method Not Allowed", "Unsupported method", "METHOD");
    }
    let (marker, segments, directory) = match share_target(target) {
        Ok(value) => value,
        Err(error) => return share_reply(400, "Bad Request", &error, "PATH"),
    };
    if matches!(method, "POST" | "DELETE") { return share_reply(405, "Method Not Allowed", "This share operation is not available", "METHOD"); }
    match marker.as_str() {
        ".unc" | ".drive" => {
            #[cfg(windows)]
            { share_windows(method, &marker, host, port, &segments, directory, headers, body) }
            #[cfg(not(windows))]
            { let _ = (host, port, segments, directory, headers, body); share_reply(400, "Bad Request", "Windows UNC and mapped drives are available on Windows. On Android, open the share as smb://server/share.", "PLATFORM") }
        }
        ".smb" => share_smb(method, host, port, &segments, directory, headers, body),
        _ => share_reply(404, "Not Found", "Share path was not recognized", "PATH"),
    }
}
fn share_target(target: &str) -> Result<(String, Vec<String>, bool)> {
    if target.len() > 4096 || target.contains(['?', '#', '\\']) { return Err("Invalid network path".into()); }
    let directory = target.ends_with('/');
    let trimmed = target.trim_end_matches('/');
    let mut parts = trimmed.split('/');
    if parts.next() != Some("") { return Err("Invalid network path".into()); }
    let marker = parts.next().ok_or("Invalid network path")?;
    if !matches!(marker, ".unc" | ".drive" | ".smb") { return Err("Invalid network path".into()); }
    let mut segments = Vec::new();
    for part in parts {
        if part.is_empty() { return Err("Invalid network path".into()); }
        segments.push(decode_segment(part)?);
        if segments.len() > 64 { return Err("Network path is too deep".into()); }
    }
    if marker != ".drive" && segments.is_empty() { return Err("Enter the share name".into()); }
    let directory = directory || segments.is_empty();
    Ok((marker.into(), segments, directory))
}
fn xml_escape(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}
fn share_href(host: &str, port: u16, marker: &str, segments: &[String], directory: bool) -> String {
    let shown = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
    format!("http://{shown}:{port}{}", logical_path(marker, segments, directory))
}
fn dav_entry(href: &str, name: &str, directory: bool) -> String {
    let kind = if directory { "<collection/>" } else { "" };
    format!("<response><href>{}</href><propstat><prop><displayname>{}</displayname><resourcetype>{kind}</resourcetype></prop><status>HTTP/1.1 200 OK</status></propstat></response>", xml_escape(href), xml_escape(name))
}
fn dav_body(entries: &[String]) -> Vec<u8> {
    format!("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<multistatus xmlns=\"DAV:\">\n{}\n</multistatus>", entries.join("\n")).into_bytes()
}
fn etag_of(bytes: &[u8]) -> String { format!("\"{}\"", hex_bytes(&sha256(bytes))) }
fn listable_name(name: &str) -> bool { decode_segment(name).is_ok() }

#[cfg(windows)]
fn drive_is_remote(letter: char) -> Result<bool> {
    #[link(name = "kernel32")]
    extern "system" { fn GetDriveTypeW(root: *const u16) -> u32; }
    let mut wide: Vec<u16> = format!("{}:\\", letter.to_ascii_uppercase()).encode_utf16().collect();
    wide.push(0);
    let kind = unsafe { GetDriveTypeW(wide.as_ptr()) };
    Ok(kind == 4)
}
#[cfg(windows)]
fn reparse_point(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_type().is_symlink() || meta.file_attributes() & 0x400 != 0
}
#[cfg(windows)]
fn share_windows(method: &str, marker: &str, host: &str, port: u16, segments: &[String], directory: bool, headers: &[(String, String)], body: &[u8]) -> ShareReply {
    let root = if marker == ".unc" {
        if host_label(host).is_err() || segments.is_empty() { return share_reply(400, "Bad Request", "Enter \\\\server\\share", "PATH"); }
        let mut path = format!(r"\\?\UNC\{host}");
        for segment in segments { path.push('\\'); path.push_str(segment); }
        path
    } else {
        let mut chars = host.chars();
        let Some(letter) = chars.next() else { return share_reply(400, "Bad Request", "Enter a mapped drive such as Z:\\folder", "PATH"); };
        if chars.next().is_some() || !letter.is_ascii_alphabetic() { return share_reply(400, "Bad Request", "Enter a mapped drive such as Z:\\folder", "PATH"); }
        match drive_is_remote(letter) {
            Ok(true) => {}
            Ok(false) => return share_reply(403, "Forbidden", "Map the network drive first, or open it as \\\\server\\share. Local disks stay in device storage.", "LOCAL"),
            Err(_) => return share_reply(403, "Forbidden", "Map the network drive first, or open it as \\\\server\\share. Local disks stay in device storage.", "LOCAL"),
        }
        let mut path = format!(r"\\?\{}:", letter.to_ascii_uppercase());
        if segments.is_empty() { path.push('\\'); }
        for segment in segments { path.push('\\'); path.push_str(segment); }
        path
    };
    let _ = headers;
    match windows_operate(method, &root, directory, headers, body) {
        Ok(kind) => windows_reply(kind, host, port, marker, segments),
        Err(reply) => reply,
    }
}
#[cfg(windows)]
enum WinKind { Listing { rows: Vec<(String, bool)>, is_dir: bool }, File(Vec<u8>), Created, Updated, Folder }
#[cfg(windows)]
fn windows_link(path: &std::path::Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => reparse_point(&meta),
        Err(_) => false,
    }
}
#[cfg(windows)]
fn windows_operate(method: &str, path: &str, directory: bool, headers: &[(String, String)], body: &[u8]) -> std::result::Result<WinKind, ShareReply> {
    let path = std::path::Path::new(path);
    if windows_link(path) && std::fs::symlink_metadata(path).is_ok() {
        return Err(share_reply(403, "Forbidden", "Network path is a link or reparse point", "LINK"));
    }
    let meta = std::fs::symlink_metadata(path);
    match method {
        "PROPFIND" => {
            let meta = meta.map_err(|_| share_reply(404, "Not Found", "Network path was not found", "404"))?;
            if reparse_point(&meta) { return Err(share_reply(403, "Forbidden", "Network path is a link or reparse point", "LINK")); }
            if meta.is_dir() {
                let mut rows = Vec::new();
                let entries = std::fs::read_dir(path).map_err(|_| share_reply(403, "Forbidden", "Network folder could not be listed", "LIST"))?;
                for entry in entries {
                    let entry = entry.map_err(|_| share_reply(403, "Forbidden", "Network folder could not be listed", "LIST"))?;
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if !listable_name(&name) { continue; }
                    let info = match entry.metadata() { Ok(info) => info, Err(_) => continue };
                    if reparse_point(&info) || info.file_type().is_symlink() { continue; }
                    rows.push((name, info.is_dir()));
                    if rows.len() > 500 { return Err(share_reply(507, "Insufficient Storage", "Folder exceeds 500 entries", "CAP")); }
                }
                rows.sort_by(|a, b| a.0.cmp(&b.0));
                Ok(WinKind::Listing { rows, is_dir: true })
            } else {
                Ok(WinKind::Listing { rows: Vec::new(), is_dir: false })
            }
        }
        "GET" => {
            let meta = meta.map_err(|_| share_reply(404, "Not Found", "Network path was not found", "404"))?;
            if reparse_point(&meta) { return Err(share_reply(403, "Forbidden", "Network path is a link or reparse point", "LINK")); }
            if meta.is_dir() || directory { return Err(share_reply(405, "Method Not Allowed", "Network folder is not a file", "DIR")); }
            if meta.len() > 4 * 1024 * 1024 { return Err(share_reply(413, "Payload Too Large", "Network file exceeds 4 MiB", "SIZE")); }
            let bytes = std::fs::read(path).map_err(|_| share_reply(403, "Forbidden", "Network file could not be read", "READ"))?;
            Ok(WinKind::File(bytes))
        }
        "PUT" => {
            if directory { return Err(share_reply(405, "Method Not Allowed", "Network folder is not a file", "DIR")); }
            if body.len() > 4 * 1024 * 1024 { return Err(share_reply(413, "Payload Too Large", "Request exceeds 4 MiB", "SIZE")); }
            let created = put_file(path, headers, body)?;
            Ok(if created { WinKind::Created } else { WinKind::Updated })
        }
        "MKCOL" => {
            if meta.is_ok() { return Err(share_reply(405, "Method Not Allowed", "Network folder already exists", "EXISTS")); }
            match std::fs::create_dir(path) {
                Ok(()) => Ok(WinKind::Folder),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Err(share_reply(405, "Method Not Allowed", "Network folder already exists", "EXISTS")),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(share_reply(409, "Conflict", "Network parent folder was not found", "PARENT")),
                Err(_) => Err(share_reply(403, "Forbidden", "Network folder could not be created", "MKCOL")),
            }
        }
        _ => Err(share_reply(405, "Method Not Allowed", "This share operation is not available", "METHOD")),
    }
}
#[cfg(windows)]
fn put_file(path: &std::path::Path, headers: &[(String, String)], body: &[u8]) -> std::result::Result<bool, ShareReply> {
    let if_match = header_value(headers, "if-match");
    let if_none = header_value(headers, "if-none-match");
    if if_match.is_some() == if_none.is_some() { return Err(share_reply(400, "Bad Request", "PUT requires If-None-Match or If-Match", "PRE")); }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && std::fs::metadata(parent).is_err() {
            return Err(share_reply(409, "Conflict", "Network parent folder was not found", "PARENT"));
        }
        if windows_link(parent) { return Err(share_reply(403, "Forbidden", "Network path is a link or reparse point", "LINK")); }
    }
    if let Some(tag) = if_none {
        if tag.trim() != "*" { return Err(share_reply(400, "Bad Request", "A new file requires If-None-Match *", "PRE")); }
        match std::fs::OpenOptions::new().write(true).create_new(true).open(path) {
            Ok(mut file) => {
                std::io::Write::write_all(&mut file, body).map_err(|_| share_reply(403, "Forbidden", "Network file could not be written", "WRITE"))?;
                Ok(true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Err(share_reply(412, "Precondition Failed", "Network file already exists", "EXISTS")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(share_reply(409, "Conflict", "Network parent folder was not found", "PARENT")),
            Err(_) => Err(share_reply(403, "Forbidden", "Network file could not be created", "WRITE")),
        }
    } else {
        if windows_link(path) { return Err(share_reply(403, "Forbidden", "Network path is a link or reparse point", "LINK")); }
        let current = std::fs::read(path).map_err(|_| share_reply(412, "Precondition Failed", "Network file was not found for update", "MISS"))?;
        let wanted = if_match.unwrap_or("").trim();
        if wanted != "*" {
            let have = etag_of(&current);
            let bare = wanted.trim_matches('"');
            if !bare.eq_ignore_ascii_case(have.trim_matches('"')) { return Err(share_reply(412, "Precondition Failed", "Network file changed", "ETAG")); }
        }
        let mut file = std::fs::OpenOptions::new().write(true).truncate(true).open(path).map_err(|_| share_reply(403, "Forbidden", "Network file could not be updated", "WRITE"))?;
        std::io::Write::write_all(&mut file, body).map_err(|_| share_reply(403, "Forbidden", "Network file could not be updated", "WRITE"))?;
        Ok(false)
    }
}
#[cfg(windows)]
fn windows_reply(kind: WinKind, host: &str, port: u16, marker: &str, segments: &[String]) -> ShareReply {
    match kind {
        WinKind::Listing { rows, is_dir } => share_listing(host, port, marker, segments, is_dir, rows),
        WinKind::File(bytes) => ShareReply { status: 200, reason: "OK", ctype: "text/plain; charset=utf-8", etag: etag_of(&bytes), body: bytes, note: String::new() },
        WinKind::Created => share_reply(201, "Created", "", ""),
        WinKind::Updated => ShareReply { status: 204, reason: "No Content", ctype: "", etag: String::new(), body: Vec::new(), note: String::new() },
        WinKind::Folder => share_reply(201, "Created", "", ""),
    }
}
fn share_listing(host: &str, port: u16, marker: &str, segments: &[String], is_dir: bool, rows: Vec<(String, bool)>) -> ShareReply {
    let mut entries = Vec::new();
    if !is_dir {
        let name = segments.last().cloned().unwrap_or_default();
        entries.push(dav_entry(&share_href(host, port, marker, segments, false), &name, false));
    } else {
        let folder_name = segments.last().cloned().unwrap_or_else(|| host.to_string());
        entries.push(dav_entry(&share_href(host, port, marker, segments, true), &folder_name, true));
        for (child, child_dir) in rows {
            let mut next = segments.to_vec();
            next.push(child.clone());
            entries.push(dav_entry(&share_href(host, port, marker, &next, child_dir), &child, child_dir));
        }
    }
    ShareReply { status: 207, reason: "Multi-Status", ctype: "application/xml; charset=utf-8", etag: String::new(), body: dav_body(&entries), note: String::new() }
}

fn share_smb(method: &str, host: &str, port: u16, segments: &[String], directory: bool, headers: &[(String, String)], body: &[u8]) -> ShareReply {
    if let Err(error) = crypto_ready() {
        return share_reply(500, "Internal Server Error", &error, "CRYPTO");
    }
    if segments.is_empty() || host.is_empty() || host.contains(['/', '\\']) {
        return share_reply(400, "Bad Request", "Enter smb://server/share", "PATH");
    }
    let (user, password) = match smb_credentials(headers) {
        Ok(value) => value,
        Err(reply) => return reply,
    };
    if body.len() > 4 * 1024 * 1024 {
        return share_reply(413, "Payload Too Large", "Request exceeds 4 MiB", "SIZE");
    }
    let mut conn = match smb_login(host, port, &user, &password, &segments[0], false) {
        Ok(conn) => conn,
        Err(SmbStop::Retry) => match smb_login(host, port, &user, &password, &segments[0], true) {
            Ok(conn) => conn,
            Err(SmbStop::Retry) => return share_reply(401, "Unauthorized", "NTSTATUS C000000D", "C000000D"),
            Err(SmbStop::Reply(reply)) => return reply,
        },
        Err(SmbStop::Reply(reply)) => return reply,
    };
    let note = format!("D{:04X}", conn.dialect);
    let relative = segments[1..].join("\\");
    let outcome = smb_operate(&mut conn, method, &relative, directory, headers, body, host, port, segments, &note);
    smb_shutdown(&mut conn);
    outcome
}

enum SmbStop { Retry, Reply(ShareReply) }
struct SmbConn {
    stream: std::net::TcpStream,
    dialect: u16,
    signing_key: [u8; 16],
    cmac: bool,
    verify: bool,
    message_id: u64,
    session_id: u64,
    tree_id: u32,
    credit_charge: u16,
    max_read: u32,
    max_write: u32,
    max_transact: u32,
    file_id: Option<[u8; 16]>,
    tree: bool,
    dead: bool,
}

fn smb_credentials(headers: &[(String, String)]) -> std::result::Result<(String, String), ShareReply> {
    let Some(value) = header_value(headers, "authorization") else {
        return Err(share_reply(401, "Unauthorized", "SMB share needs a username and password", "AUTH"));
    };
    if value.len() < 6 || !value[..6].eq_ignore_ascii_case("basic ") {
        return Err(share_reply(401, "Unauthorized", "SMB share needs a username and password", "AUTH"));
    }
    let token = value[6..].trim();
    let bytes = unbase64(token).map_err(|_| share_reply(401, "Unauthorized", "SMB share needs a username and password", "AUTH"))?;
    let text = String::from_utf8(bytes).map_err(|_| share_reply(401, "Unauthorized", "SMB share needs a username and password", "AUTH"))?;
    let Some((user, password)) = text.split_once(':') else {
        return Err(share_reply(401, "Unauthorized", "SMB share needs a username and password", "AUTH"));
    };
    if user.trim().is_empty() || password.is_empty() || user.contains(':') || user.len() > 256 || password.len() > 256 {
        return Err(share_reply(401, "Unauthorized", "SMB share needs a username and password", "AUTH"));
    }
    Ok((user.to_string(), password.to_string()))
}

fn smb_login(host: &str, port: u16, user: &str, password: &str, share: &str, spnego: bool) -> std::result::Result<SmbConn, SmbStop> {
    let stream = smb_connect(host, port).map_err(SmbStop::Reply)?;
    let mut conn = SmbConn {
        stream,
        dialect: 0,
        signing_key: [0u8; 16],
        cmac: false,
        verify: false,
        message_id: 0,
        session_id: 0,
        tree_id: 0,
        credit_charge: 0,
        max_read: 65536,
        max_write: 65536,
        max_transact: 65536,
        file_id: None,
        tree: false,
        dead: false,
    };
    let mut guid = [0u8; 16];
    let mut salt = [0u8; 32];
    random_bytes(&mut guid).map_err(|error| SmbStop::Reply(share_reply(500, "Internal Server Error", &error, "CRYPTO")))?;
    random_bytes(&mut salt).map_err(|error| SmbStop::Reply(share_reply(500, "Internal Server Error", &error, "CRYPTO")))?;
    let negotiate = smb_frame(&conn, 0, &smb_negotiate_body(&guid, &salt), false);
    let mut preauth = [0u8; 64];
    preauth_update(&mut preauth, &negotiate);
    let response = smb_exchange(&mut conn, 0, negotiate).map_err(SmbStop::Reply)?;
    preauth_update(&mut preauth, &response);
    smb_take_negotiate(&mut conn, &response, &preauth).map_err(SmbStop::Reply)?;
    let (domain, account) = smb_account(user, "");
    let setup = ntlm_negotiate_message();
    let first_blob = if spnego { spnego_init(&setup) } else { setup.clone() };
    let first = smb_frame(&conn, 1, &smb_session_body(&first_blob), false);
    let challenge_msg = smb_exchange(&mut conn, 1, first).map_err(SmbStop::Reply)?;
    let challenge_status = smb_u32(&challenge_msg, 8).map_err(SmbStop::Reply)?;
    if challenge_status == 0xC000000D || challenge_status == 0xC00000BB {
        conn.dead = true;
        return Err(SmbStop::Retry);
    }
    if challenge_status != 0xC0000016 {
        return Err(SmbStop::Reply(smb_status_reply(challenge_status, "session")));
    }
    conn.session_id = smb_u64(&challenge_msg, 40).map_err(SmbStop::Reply)?;
    let security = smb_security(&challenge_msg).map_err(SmbStop::Reply)?;
    let challenge = ntlm_challenge_bytes(security).map_err(SmbStop::Reply)?;
    let (auth, session_key) = ntlm_authenticate(&setup, challenge, &account, password, &domain).map_err(SmbStop::Reply)?;
    smb_install_key(&mut conn, &session_key, &preauth);
    let auth_blob = if spnego { spnego_init_auth(&auth) } else { auth };
    let second = smb_frame(&conn, 1, &smb_session_body(&auth_blob), true);
    let done = smb_exchange(&mut conn, 1, second).map_err(SmbStop::Reply)?;
    let done_status = smb_u32(&done, 8).map_err(SmbStop::Reply)?;
    if done_status == 0xC000000D || done_status == 0xC00000BB {
        conn.dead = true;
        return Err(SmbStop::Retry);
    }
    if done_status != 0 {
        return Err(SmbStop::Reply(smb_status_reply(done_status, "session")));
    }
    let session_flags = smb_u16(&done, 66).map_err(SmbStop::Reply)?;
    if session_flags & 0x0003 != 0 {
        return Err(SmbStop::Reply(share_reply(401, "Unauthorized", "SMB guest access is not enough", "GUEST")));
    }
    let tree_path = if host.contains(':') { format!(r"\\[{host}]\{share}") } else { format!(r"\\{host}\{share}") };
    let tree = smb_frame(&conn, 3, &smb_tree_body(&tree_path), true);
    let tree_msg = smb_exchange(&mut conn, 3, tree).map_err(SmbStop::Reply)?;
    let tree_status = smb_u32(&tree_msg, 8).map_err(SmbStop::Reply)?;
    if tree_status != 0 {
        return Err(SmbStop::Reply(smb_status_reply(tree_status, "tree")));
    }
    let flags = smb_u32(&tree_msg, 16).map_err(SmbStop::Reply)?;
    if flags & 0x00000002 != 0 {
        return Err(SmbStop::Reply(share_reply(502, "Bad Gateway", "SMB tree connect response was asynchronous", "ASYNC")));
    }
    conn.tree_id = smb_u32(&tree_msg, 36).map_err(SmbStop::Reply)?;
    conn.tree = true;
    if tree_msg.len() < 64 + 8 {
        return Err(SmbStop::Reply(share_reply(502, "Bad Gateway", "SMB tree connect response is short", "SHORT")));
    }
    let share_type = tree_msg[66];
    let share_flags = smb_u32(&tree_msg, 68).map_err(SmbStop::Reply)?;
    if share_type != 1 {
        return Err(SmbStop::Reply(share_reply(403, "Forbidden", "SMB share is not a disk share", "TYPE")));
    }
    if share_flags & 0x00008000 != 0 {
        return Err(SmbStop::Reply(share_reply(403, "Forbidden", "This SMB share requires encryption, which this client does not enable", "ENCRYPT")));
    }
    Ok(conn)
}

fn smb_operate(conn: &mut SmbConn, method: &str, path: &str, directory: bool, headers: &[(String, String)], body: &[u8], host: &str, port: u16, segments: &[String], note: &str) -> ShareReply {
    let listed = |rows: Vec<(String, bool)>, is_dir: bool| {
        let mut reply = share_listing(host, port, ".smb", segments, is_dir, rows);
        reply.note = note.to_string();
        reply
    };
    match method {
        "PROPFIND" => match smb_open(conn, path, 0x00100081, 0x10, 1, 0x21) {
            Ok(opened) => {
                conn.file_id = Some(opened.id);
                if opened.attributes & 0x400 != 0 {
                    return share_reply(403, "Forbidden", "Network path is a link or reparse point", "LINK");
                }
                match smb_query(conn, opened.id) {
                    Ok(rows) => listed(rows, true),
                    Err(reply) => reply,
                }
            }
            Err(SmbStop::Reply(reply)) if reply.note == "C0000103" => match smb_open(conn, path, 0x00100081, 0x80, 1, 0x60) {
                Ok(opened) => {
                    conn.file_id = Some(opened.id);
                    if opened.attributes & 0x400 != 0 {
                        return share_reply(403, "Forbidden", "Network path is a link or reparse point", "LINK");
                    }
                    listed(Vec::new(), false)
                }
                Err(SmbStop::Reply(reply)) => reply,
                Err(SmbStop::Retry) => share_reply(401, "Unauthorized", "NTSTATUS C000000D", "C000000D"),
            },
            Err(SmbStop::Reply(reply)) => reply,
            Err(SmbStop::Retry) => share_reply(401, "Unauthorized", "NTSTATUS C000000D", "C000000D"),
        },
        "GET" => {
            if directory { return share_reply(405, "Method Not Allowed", "Network folder is not a file", "DIR"); }
            match smb_open(conn, path, 0x00100081, 0x80, 1, 0x60) {
                Ok(opened) => {
                    conn.file_id = Some(opened.id);
                    if opened.attributes & 0x400 != 0 {
                        return share_reply(403, "Forbidden", "Network path is a link or reparse point", "LINK");
                    }
                    if opened.eof > 4 * 1024 * 1024 {
                        return share_reply(413, "Payload Too Large", "Network file exceeds 4 MiB", "SIZE");
                    }
                    match smb_read_file(conn, opened.id, opened.eof) {
                        Ok(bytes) => ShareReply { status: 200, reason: "OK", ctype: "text/plain; charset=utf-8", etag: etag_of(&bytes), body: bytes, note: note.into() },
                        Err(reply) => reply,
                    }
                }
                Err(SmbStop::Reply(reply)) => reply,
                Err(SmbStop::Retry) => share_reply(401, "Unauthorized", "NTSTATUS C000000D", "C000000D"),
            }
        }
        "PUT" => {
            if directory { return share_reply(405, "Method Not Allowed", "Network folder is not a file", "DIR"); }
            let if_match = header_value(headers, "if-match");
            let if_none = header_value(headers, "if-none-match");
            if if_match.is_some() == if_none.is_some() {
                return share_reply(400, "Bad Request", "PUT requires If-None-Match or If-Match", "PRE");
            }
            if let Some(tag) = if_none {
                if tag.trim() != "*" { return share_reply(400, "Bad Request", "A new file requires If-None-Match *", "PRE"); }
                match smb_open(conn, path, 0x00100187, 0x80, 2, 0x60) {
                    Ok(opened) => {
                        conn.file_id = Some(opened.id);
                        if let Err(reply) = smb_write_file(conn, opened.id, body) { return reply; }
                        let mut reply = share_reply(201, "Created", "", &"");
                        reply.note = note.into();
                        reply
                    }
                    Err(SmbStop::Reply(reply)) => reply,
                    Err(SmbStop::Retry) => share_reply(401, "Unauthorized", "NTSTATUS C000000D", "C000000D"),
                }
            } else {
                let wanted = if_match.unwrap_or("").trim().to_string();
                match smb_open(conn, path, 0x00100081, 0x80, 1, 0x60) {
                    Ok(opened) => {
                        conn.file_id = Some(opened.id);
                        if opened.attributes & 0x400 != 0 {
                            return share_reply(403, "Forbidden", "Network path is a link or reparse point", "LINK");
                        }
                        if opened.eof > 4 * 1024 * 1024 {
                            return share_reply(413, "Payload Too Large", "Network file exceeds 4 MiB", "SIZE");
                        }
                        let current = match smb_read_file(conn, opened.id, opened.eof) {
                            Ok(bytes) => bytes,
                            Err(reply) => return reply,
                        };
                        smb_close_file(conn);
                        if wanted != "*" {
                            let have = etag_of(&current);
                            if !wanted.trim_matches('"').eq_ignore_ascii_case(have.trim_matches('"')) {
                                return share_reply(412, "Precondition Failed", "Network file changed", "ETAG");
                            }
                        }
                        match smb_open(conn, path, 0x00100187, 0x80, 4, 0x60) {
                            Ok(opened) => {
                                conn.file_id = Some(opened.id);
                                if let Err(reply) = smb_write_file(conn, opened.id, body) { return reply; }
                                ShareReply { status: 204, reason: "No Content", ctype: "", etag: String::new(), body: Vec::new(), note: note.into() }
                            }
                            Err(SmbStop::Reply(reply)) => reply,
                            Err(SmbStop::Retry) => share_reply(401, "Unauthorized", "NTSTATUS C000000D", "C000000D"),
                        }
                    }
                    Err(SmbStop::Reply(reply)) => {
                        if reply.note == "C0000034" || reply.note == "C000003A" {
                            share_reply(412, "Precondition Failed", "Network file was not found for update", &reply.note)
                        } else {
                            reply
                        }
                    }
                    Err(SmbStop::Retry) => share_reply(401, "Unauthorized", "NTSTATUS C000000D", "C000000D"),
                }
            }
        }
        "MKCOL" => {
            if path.is_empty() { return share_reply(405, "Method Not Allowed", "Network folder already exists", "EXISTS"); }
            match smb_open(conn, path, 0x00100081, 0x10, 2, 0x21) {
                Ok(opened) => {
                    conn.file_id = Some(opened.id);
                    let mut reply = share_reply(201, "Created", "", "");
                    reply.note = note.into();
                    reply
                }
                Err(SmbStop::Reply(reply)) => reply,
                Err(SmbStop::Retry) => share_reply(401, "Unauthorized", "NTSTATUS C000000D", "C000000D"),
            }
        }
        _ => share_reply(405, "Method Not Allowed", "This share operation is not available", "METHOD"),
    }
}

fn smb_account(user: &str, target: &str) -> (String, String) {
    if let Some((domain, name)) = user.split_once('\\') {
        (domain.to_string(), name.to_string())
    } else if let Some((name, domain)) = user.split_once('@') {
        (domain.to_string(), name.to_string())
    } else {
        (target.to_string(), user.to_string())
    }
}

fn smb_note_from(error: impl std::fmt::Display) -> String {
    let note: String = error.to_string().chars().filter(|c| !c.is_control()).take(60).collect();
    if note.is_empty() { "IO".into() } else { note }
}
fn smb_connect(host: &str, port: u16) -> std::result::Result<std::net::TcpStream, ShareReply> {
    if let Err(_reason) = super::application::egress_policy::before_dial(host) {
        return Err(share_reply(403, "Forbidden", "Outbound host is outside the owner allow list", "POLICY"));
    }
    use std::net::ToSocketAddrs;
    let mut addresses: Vec<std::net::SocketAddr> = match (host, port).to_socket_addrs() {
        Ok(addresses) => addresses.collect(),
        Err(error) => return Err(share_reply(502, "Bad Gateway", "SMB server could not be reached", &smb_note_from(error))),
    };
    addresses.sort_by_key(|addr| if addr.is_ipv4() { 0 } else { 1 });
    let Some(address) = addresses.into_iter().next() else {
        return Err(share_reply(502, "Bad Gateway", "SMB server could not be reached", "DIAL"));
    };
    let stream = match std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_secs(15)) {
        Ok(stream) => stream,
        Err(error) => return Err(share_reply(502, "Bad Gateway", "SMB server could not be reached", &smb_note_from(error))),
    };
    stream.set_nodelay(true).ok();
    stream.set_read_timeout(Some(std::time::Duration::from_secs(20))).ok();
    stream.set_write_timeout(Some(std::time::Duration::from_secs(20))).ok();
    Ok(stream)
}

#[cfg(test)]
mod parity_share_dial {
    use super::*;

    struct ClearOverride;
    impl Drop for ClearOverride {
        fn drop(&mut self) {
            super::super::application::egress_policy::clear_thread_override();
        }
    }

    #[test]
    fn parity_share_dial_refuses_before_resolution() {
        let _clear = ClearOverride;
        super::super::application::egress_policy::use_thread_override("enforce", &[("host", "198.51.100.8")]);
        let started = std::time::Instant::now();
        let error = smb_connect("203.0.113.9", 445).unwrap_err();
        assert_eq!(error.status, 403);
        assert_eq!(error.note, "POLICY");
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }
}

fn smb_write_all(conn: &mut SmbConn, bytes: &[u8]) -> std::result::Result<(), ShareReply> {
    if conn.dead { return Err(share_reply(502, "Bad Gateway", "SMB transport failed", "IO")); }
    match std::io::Write::write_all(&mut conn.stream, bytes) {
        Ok(()) => Ok(()),
        Err(error) => { conn.dead = true; Err(share_reply(502, "Bad Gateway", "SMB transport failed", &smb_note_from(error))) }
    }
}
fn smb_read_exact(conn: &mut SmbConn, out: &mut [u8]) -> std::result::Result<(), ShareReply> {
    if conn.dead { return Err(share_reply(502, "Bad Gateway", "SMB transport failed", "IO")); }
    match std::io::Read::read_exact(&mut conn.stream, out) {
        Ok(()) => Ok(()),
        Err(error) => { conn.dead = true; Err(share_reply(502, "Bad Gateway", "SMB transport failed", &smb_note_from(error))) }
    }
}
fn smb_send(conn: &mut SmbConn, message: &[u8]) -> std::result::Result<(), ShareReply> {
    if message.len() > 8 * 1024 * 1024 { return Err(share_reply(413, "Payload Too Large", "SMB request exceeds 8 MiB", "SIZE")); }
    let n = message.len() as u32;
    let header = [0u8, (n >> 16) as u8, (n >> 8) as u8, n as u8];
    smb_write_all(conn, &header)?;
    smb_write_all(conn, message)
}
fn smb_recv(conn: &mut SmbConn) -> std::result::Result<Vec<u8>, ShareReply> {
    let mut header = [0u8; 4];
    smb_read_exact(conn, &mut header)?;
    if header[0] != 0 { return Err(share_reply(502, "Bad Gateway", "SMB transport header was not a direct TCP message", "TCP")); }
    let n = ((header[1] as usize) << 16) | ((header[2] as usize) << 8) | header[3] as usize;
    if n < 64 || n > 8 * 1024 * 1024 { return Err(share_reply(502, "Bad Gateway", "SMB response exceeds 8 MiB", "SIZE")); }
    let mut message = vec![0u8; n];
    smb_read_exact(conn, &mut message)?;
    Ok(message)
}
fn smb_exchange(conn: &mut SmbConn, command: u16, message: Vec<u8>) -> std::result::Result<Vec<u8>, ShareReply> {
    let id = conn.message_id;
    conn.message_id = conn.message_id.saturating_add(if conn.credit_charge == 0 { 1 } else { conn.credit_charge as u64 });
    smb_send(conn, &message)?;
    for _ in 0..8 {
        let response = smb_recv(conn)?;
        smb_match(&response, command, id)?;
        let status = smb_u32(&response, 8)?;
        if status == 0x00000103 { continue; }
        smb_verify(conn, &response, status)?;
        return Ok(response);
    }
    Err(share_reply(504, "Gateway Timeout", "SMB server left the request pending", "PENDING"))
}
fn smb_frame(conn: &SmbConn, command: u16, body: &[u8], sign: bool) -> Vec<u8> {
    let mut message = vec![0u8; 64 + body.len()];
    message[0..4].copy_from_slice(&[0xFE, b'S', b'M', b'B']);
    message[4..6].copy_from_slice(&64u16.to_le_bytes());
    message[6..8].copy_from_slice(&conn.credit_charge.to_le_bytes());
    message[12..14].copy_from_slice(&command.to_le_bytes());
    let credit: u16 = if command == 0 { 1 } else { 64 };
    message[14..16].copy_from_slice(&credit.to_le_bytes());
    let flags: u32 = if sign { 0x00000008 } else { 0 };
    message[16..20].copy_from_slice(&flags.to_le_bytes());
    message[24..32].copy_from_slice(&conn.message_id.to_le_bytes());
    message[36..40].copy_from_slice(&conn.tree_id.to_le_bytes());
    message[40..48].copy_from_slice(&conn.session_id.to_le_bytes());
    message[64..].copy_from_slice(body);
    if sign {
        let signature = smb_mac(conn, &message);
        message[48..64].copy_from_slice(&signature);
    }
    message
}
fn smb_mac(conn: &SmbConn, message: &[u8]) -> [u8; 16] {
    if conn.cmac {
        aes_cmac(&conn.signing_key, message)
    } else {
        let full = hmac_sha256(&conn.signing_key, message);
        let mut out = [0u8; 16];
        out.copy_from_slice(&full[..16]);
        out
    }
}
fn smb_verify(conn: &SmbConn, message: &[u8], status: u32) -> std::result::Result<(), ShareReply> {
    if !conn.verify { return Ok(()); }
    let flags = smb_u32(message, 16)?;
    if flags & 0x00000008 == 0 {
        if status == 0 { return Err(share_reply(502, "Bad Gateway", "SMB signature missing", "SIG")); }
        return Ok(());
    }
    let mut copy = message.to_vec();
    let presented = copy[48..64].to_vec();
    copy[48..64].fill(0);
    let expect = smb_mac(conn, &copy);
    if !bytes_equal(&presented, &expect) {
        return Err(share_reply(502, "Bad Gateway", "SMB signature mismatch", "SIG"));
    }
    Ok(())
}
fn smb_match(message: &[u8], command: u16, id: u64) -> std::result::Result<(), ShareReply> {
    if message.len() < 64 || message[0..4] != [0xFE, b'S', b'M', b'B'] {
        return Err(share_reply(502, "Bad Gateway", "SMB response header is invalid", "HEAD"));
    }
    if smb_u16(message, 4)? != 64 || smb_u16(message, 12)? != command || smb_u64(message, 24)? != id {
        return Err(share_reply(502, "Bad Gateway", "SMB response does not match the request", "HEAD"));
    }
    if smb_u32(message, 16)? & 0x00000001 == 0 {
        return Err(share_reply(502, "Bad Gateway", "SMB response flag missing", "HEAD"));
    }
    Ok(())
}
fn smb_need<'a>(message: &'a [u8], at: usize, len: usize) -> std::result::Result<&'a [u8], ShareReply> {
    message.get(at..at + len).ok_or_else(|| share_reply(502, "Bad Gateway", "SMB response is short", "SHORT"))
}
fn smb_u16(message: &[u8], at: usize) -> std::result::Result<u16, ShareReply> {
    let bytes = smb_need(message, at, 2)?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}
fn smb_u32(message: &[u8], at: usize) -> std::result::Result<u32, ShareReply> {
    let bytes = smb_need(message, at, 4)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}
fn smb_u64(message: &[u8], at: usize) -> std::result::Result<u64, ShareReply> {
    let bytes = smb_need(message, at, 8)?;
    Ok(u64::from_le_bytes(bytes.try_into().unwrap()))
}
fn preauth_update(hash: &mut [u8; 64], message: &[u8]) {
    let mut data = hash.to_vec();
    data.extend_from_slice(message);
    *hash = sha512(&data);
}
fn smb_negotiate_body(guid: &[u8; 16], salt: &[u8; 32]) -> Vec<u8> {
    let mut body = vec![0u8; 112];
    body[0..2].copy_from_slice(&36u16.to_le_bytes());
    body[2..4].copy_from_slice(&5u16.to_le_bytes());
    body[4..6].copy_from_slice(&1u16.to_le_bytes());
    body[12..28].copy_from_slice(guid);
    body[28..32].copy_from_slice(&112u32.to_le_bytes());
    body[32..34].copy_from_slice(&2u16.to_le_bytes());
    for (i, dialect) in [0x0202u16, 0x0210, 0x0300, 0x0302, 0x0311].iter().enumerate() {
        body[36 + i * 2..38 + i * 2].copy_from_slice(&dialect.to_le_bytes());
    }
    body[48..50].copy_from_slice(&1u16.to_le_bytes());
    body[50..52].copy_from_slice(&38u16.to_le_bytes());
    body[56..58].copy_from_slice(&1u16.to_le_bytes());
    body[58..60].copy_from_slice(&32u16.to_le_bytes());
    body[60..62].copy_from_slice(&1u16.to_le_bytes());
    body[62..94].copy_from_slice(salt);
    body[96..98].copy_from_slice(&2u16.to_le_bytes());
    body[98..100].copy_from_slice(&6u16.to_le_bytes());
    body[104..106].copy_from_slice(&2u16.to_le_bytes());
    body[106..108].copy_from_slice(&0x0002u16.to_le_bytes());
    body[108..110].copy_from_slice(&0x0001u16.to_le_bytes());
    body
}
fn smb_take_negotiate(conn: &mut SmbConn, message: &[u8], preauth: &[u8; 64]) -> std::result::Result<(), ShareReply> {
    let status = smb_u32(message, 8)?;
    if status != 0 { return Err(smb_status_reply(status, "negotiate")); }
    if message.len() < 128 { return Err(share_reply(502, "Bad Gateway", "SMB negotiate response is short", "SHORT")); }
    let dialect = smb_u16(message, 68)?;
    if ![0x0202, 0x0210, 0x0300, 0x0302, 0x0311].contains(&dialect) {
        return Err(share_reply(502, "Bad Gateway", &format!("SMB dialect {dialect:04X} is not supported"), "DIALECT"));
    }
    conn.dialect = dialect;
    conn.credit_charge = if dialect == 0x0202 { 0 } else { 1 };
    conn.cmac = dialect >= 0x0300;
    let bound = |value: u32| if value == 0 { 65536 } else { value.min(65536) };
    conn.max_transact = bound(smb_u32(message, 92)?);
    conn.max_read = bound(smb_u32(message, 96)?);
    conn.max_write = bound(smb_u32(message, 100)?);
    if dialect == 0x0311 {
        let count = smb_u16(message, 70)? as usize;
        let mut offset = smb_u32(message, 124)? as usize;
        let mut saw = false;
        for _ in 0..count {
            if offset.saturating_add(8) > message.len() {
                return Err(share_reply(502, "Bad Gateway", "SMB negotiate context is short", "PREAUTH"));
            }
            let kind = smb_u16(message, offset)?;
            let data_len = smb_u16(message, offset + 2)? as usize;
            let data_at = offset + 8;
            if data_at + data_len > message.len() {
                return Err(share_reply(502, "Bad Gateway", "SMB negotiate context is short", "PREAUTH"));
            }
            if kind == 1 {
                if data_len < 6 { return Err(share_reply(502, "Bad Gateway", "SMB server preauth algorithm is not SHA-512", "PREAUTH")); }
                let algorithms = smb_u16(message, data_at)?;
                let algorithm = smb_u16(message, data_at + 4)?;
                if algorithms == 0 || algorithm != 1 {
                    return Err(share_reply(502, "Bad Gateway", "SMB server preauth algorithm is not SHA-512", "PREAUTH"));
                }
                saw = true;
            }
            offset = (data_at + data_len + 7) & !7;
        }
        if !saw { return Err(share_reply(502, "Bad Gateway", "SMB server did not offer SHA-512 preauth", "PREAUTH")); }
        let _ = preauth;
    }
    Ok(())
}
fn smb_install_key(conn: &mut SmbConn, session_key: &[u8; 16], preauth: &[u8; 64]) {
    conn.signing_key = match conn.dialect {
        0x0311 => smb_kdf(session_key, b"SMBSigningKey", preauth),
        0x0300 | 0x0302 => smb_kdf(session_key, b"SMB2AESCMAC", b"SmbSign"),
        _ => *session_key,
    };
    conn.verify = true;
}
fn smb_kdf(key: &[u8; 16], label: &[u8], context: &[u8]) -> [u8; 16] {
    // SP800-108 counter mode. The single 0x00 is the separator, not a second null in the label.
    let mut message = Vec::new();
    message.extend_from_slice(&1u32.to_be_bytes());
    message.extend_from_slice(label);
    message.push(0);
    message.extend_from_slice(context);
    message.extend_from_slice(&128u32.to_be_bytes());
    let mac = hmac_sha256(key, &message);
    let mut out = [0u8; 16];
    out.copy_from_slice(&mac[..16]);
    out
}
fn smb_session_body(token: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8; 24 + token.len()];
    body[0..2].copy_from_slice(&25u16.to_le_bytes());
    body[3] = 1;
    body[12..14].copy_from_slice(&88u16.to_le_bytes());
    body[14..16].copy_from_slice(&(token.len() as u16).to_le_bytes());
    body[24..].copy_from_slice(token);
    body
}
fn smb_tree_body(path: &str) -> Vec<u8> {
    let wide = utf16_bytes(path);
    let mut body = vec![0u8; 8 + wide.len()];
    body[0..2].copy_from_slice(&9u16.to_le_bytes());
    body[4..6].copy_from_slice(&72u16.to_le_bytes());
    body[6..8].copy_from_slice(&(wide.len() as u16).to_le_bytes());
    body[8..].copy_from_slice(&wide);
    body
}
fn smb_security(message: &[u8]) -> std::result::Result<&[u8], ShareReply> {
    if message.len() < 72 { return Err(share_reply(502, "Bad Gateway", "SMB session setup response is short", "SHORT")); }
    let offset = smb_u16(message, 68)? as usize;
    let len = smb_u16(message, 70)? as usize;
    message.get(offset..offset + len).ok_or_else(|| share_reply(502, "Bad Gateway", "SMB security buffer is short", "SHORT"))
}
fn ntlm_negotiate_message() -> Vec<u8> {
    let mut message = vec![0u8; 40];
    message[..8].copy_from_slice(b"NTLMSSP\0");
    message[8..12].copy_from_slice(&1u32.to_le_bytes());
    message[12..16].copy_from_slice(&0xA2880205u32.to_le_bytes());
    message[20..24].copy_from_slice(&40u32.to_le_bytes());
    message[28..32].copy_from_slice(&40u32.to_le_bytes());
    message[32..40].copy_from_slice(&[10, 0, 0, 0, 0, 0, 0, 0x0F]);
    message
}
fn ntlm_challenge_bytes(blob: &[u8]) -> std::result::Result<&[u8], ShareReply> {
    let Some(pos) = blob.windows(8).position(|window| window == b"NTLMSSP\0") else {
        return Err(share_reply(401, "Unauthorized", "SMB challenge was not NTLM", "NTLM"));
    };
    if pos == 0 { return Ok(blob); }
    let end = ntlm_extent(&blob[pos..])?;
    blob.get(pos..pos + end).ok_or_else(|| share_reply(401, "Unauthorized", "SMB challenge was not NTLM", "NTLM"))
}
fn ntlm_extent(message: &[u8]) -> std::result::Result<usize, ShareReply> {
    if message.len() < 48 || smb_u32(message, 8)? != 2 {
        return Err(share_reply(401, "Unauthorized", "SMB challenge was not NTLM", "NTLM"));
    }
    let flags = smb_u32(message, 20)?;
    if flags & 0x00000001 == 0 {
        return Err(share_reply(401, "Unauthorized", "SMB server NTLM challenge is not Unicode", "NTLM"));
    }
    let mut end = if flags & 0x02000000 != 0 { 56 } else { 48 };
    end = end.max(smb_u32(message, 16)? as usize + smb_u16(message, 12)? as usize);
    end = end.max(smb_u32(message, 44)? as usize + smb_u16(message, 40)? as usize);
    if end > message.len() { return Err(share_reply(401, "Unauthorized", "SMB challenge was truncated", "NTLM")); }
    Ok(end)
}
fn ntlm_authenticate(negotiate: &[u8], challenge: &[u8], user: &str, password: &str, domain_hint: &str) -> std::result::Result<(Vec<u8>, [u8; 16]), ShareReply> {
    let target = ntlm_target(challenge)?;
    let (domain, account) = if domain_hint.is_empty() { smb_account(user, &target) } else { (domain_hint.to_string(), user.to_string()) };
    if account.is_empty() { return Err(share_reply(401, "Unauthorized", "SMB share needs a username and password", "AUTH")); }
    // MS-NLMP User and UserDom are Unicode uppercase. The response key is HMAC-MD5(MD4(password), UTF-16(upper(user) + upper(domain))).
    let domain = domain.to_uppercase();
    let pairs = ntlm_av(challenge)?;
    let (av, timestamp) = ntlm_av_with_mic(&pairs);
    let stamp = timestamp.unwrap_or_else(filetime_now);
    let mut client_challenge = [0u8; 8];
    random_bytes(&mut client_challenge).map_err(|error| share_reply(500, "Internal Server Error", &error, "CRYPTO"))?;
    let server_challenge = smb_need(challenge, 24, 8)?;
    let temp = ntlm_temp(stamp, client_challenge, &av);
    let nt_hash = md4(&utf16_bytes(password));
    let mut label = account.to_uppercase();
    label.push_str(&domain);
    let response_key = hmac_md5(&nt_hash, &utf16_bytes(&label));
    let mut proof_input = server_challenge.to_vec();
    proof_input.extend_from_slice(&temp);
    let nt_proof = hmac_md5(&response_key, &proof_input);
    let mut nt_response = nt_proof.to_vec();
    nt_response.extend_from_slice(&temp);
    let mut lm_input = server_challenge.to_vec();
    lm_input.extend_from_slice(&client_challenge);
    let mut lm = hmac_md5(&response_key, &lm_input).to_vec();
    lm.extend_from_slice(&client_challenge);
    let session_key = hmac_md5(&response_key, &nt_proof);
    let auth = ntlm_auth_message(&lm, &nt_response, &domain, &account, &session_key, negotiate, challenge)?;
    Ok((auth, session_key))
}
fn ntlm_target(challenge: &[u8]) -> std::result::Result<String, ShareReply> {
    let len = smb_u16(challenge, 12)? as usize;
    let offset = smb_u32(challenge, 16)? as usize;
    let bytes = challenge.get(offset..offset + len).ok_or_else(|| share_reply(401, "Unauthorized", "SMB challenge target is short", "NTLM"))?;
    Ok(utf16_decode(bytes))
}
fn ntlm_av(challenge: &[u8]) -> std::result::Result<Vec<(u16, Vec<u8>)>, ShareReply> {
    let len = smb_u16(challenge, 40)? as usize;
    let offset = smb_u32(challenge, 44)? as usize;
    let data = challenge.get(offset..offset + len).ok_or_else(|| share_reply(401, "Unauthorized", "SMB challenge target info is short", "NTLM"))?;
    let mut pairs = Vec::new();
    let mut i = 0;
    while i + 4 <= data.len() {
        let id = u16::from_le_bytes([data[i], data[i + 1]]);
        let size = u16::from_le_bytes([data[i + 2], data[i + 3]]) as usize;
        if i + 4 + size > data.len() { break; }
        pairs.push((id, data[i + 4..i + 4 + size].to_vec()));
        i += 4 + size;
        if id == 0 { break; }
    }
    Ok(pairs)
}
fn ntlm_av_with_mic(pairs: &[(u16, Vec<u8>)]) -> (Vec<u8>, Option<[u8; 8]>) {
    let mut timestamp = None;
    let mut saw_flags = false;
    let mut body = Vec::new();
    for (id, value) in pairs {
        if *id == 0 { continue; }
        let mut value = value.clone();
        if *id == 7 && value.len() == 8 {
            let mut stamp = [0u8; 8];
            stamp.copy_from_slice(&value);
            timestamp = Some(stamp);
        }
        if *id == 6 {
            saw_flags = true;
            while value.len() < 4 { value.push(0); }
            let mut flags = u32::from_le_bytes(value[..4].try_into().unwrap());
            flags |= 0x00000002;
            value = flags.to_le_bytes().to_vec();
        }
        body.extend_from_slice(&id.to_le_bytes());
        body.extend_from_slice(&(value.len() as u16).to_le_bytes());
        body.extend_from_slice(&value);
    }
    if !saw_flags {
        body.extend_from_slice(&6u16.to_le_bytes());
        body.extend_from_slice(&4u16.to_le_bytes());
        body.extend_from_slice(&0x00000002u32.to_le_bytes());
    }
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    (body, timestamp)
}
fn ntlm_temp(stamp: [u8; 8], client_challenge: [u8; 8], av: &[u8]) -> Vec<u8> {
    let mut temp = Vec::new();
    temp.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 0]);
    temp.extend_from_slice(&stamp);
    temp.extend_from_slice(&client_challenge);
    temp.extend_from_slice(&[0, 0, 0, 0]);
    temp.extend_from_slice(av);
    temp
}
fn ntlm_auth_message(lm: &[u8], nt: &[u8], domain: &str, user: &str, session_key: &[u8; 16], negotiate: &[u8], challenge: &[u8]) -> std::result::Result<Vec<u8>, ShareReply> {
    let domain_bytes = utf16_bytes(domain);
    let user_bytes = utf16_bytes(user);
    let mut message = vec![0u8; 88 + lm.len() + nt.len() + domain_bytes.len() + user_bytes.len()];
    message[..8].copy_from_slice(b"NTLMSSP\0");
    message[8..12].copy_from_slice(&3u32.to_le_bytes());
    let mut offset = 88usize;
    let put_field = |message: &mut [u8], field: usize, bytes: &[u8], offset: &mut usize| {
        message[field..field + 2].copy_from_slice(&(bytes.len() as u16).to_le_bytes());
        message[field + 2..field + 4].copy_from_slice(&(bytes.len() as u16).to_le_bytes());
        message[field + 4..field + 8].copy_from_slice(&(*offset as u32).to_le_bytes());
        message[*offset..*offset + bytes.len()].copy_from_slice(bytes);
        *offset += bytes.len();
    };
    put_field(&mut message, 12, lm, &mut offset);
    put_field(&mut message, 20, nt, &mut offset);
    put_field(&mut message, 28, &domain_bytes, &mut offset);
    put_field(&mut message, 36, &user_bytes, &mut offset);
    put_field(&mut message, 44, &[], &mut offset);
    put_field(&mut message, 52, &[], &mut offset);
    message[60..64].copy_from_slice(&0xA2880205u32.to_le_bytes());
    message[64..72].copy_from_slice(&[10, 0, 0, 0, 0, 0, 0, 0x0F]);
    let mut mic_input = Vec::new();
    mic_input.extend_from_slice(negotiate);
    mic_input.extend_from_slice(challenge);
    mic_input.extend_from_slice(&message);
    let mic = hmac_md5(session_key, &mic_input);
    message[72..88].copy_from_slice(&mic);
    Ok(message)
}
fn filetime_now() -> [u8; 8] {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    secs.saturating_add(11_644_473_600).saturating_mul(10_000_000).to_le_bytes()
}
fn utf16_bytes(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(|unit| unit.to_le_bytes()).collect()
}
fn utf16_decode(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&units)
}
fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(content);
    out
}
fn spnego_init(ntlm: &[u8]) -> Vec<u8> {
    let ntlm_oid = der_tlv(0x06, &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a]);
    let mech_types = der_tlv(0xA0, &der_tlv(0x30, &ntlm_oid));
    let mech_token = der_tlv(0xA2, &der_tlv(0x04, ntlm));
    let mut sequence = mech_types;
    sequence.extend(mech_token);
    let token = der_tlv(0xA0, &der_tlv(0x30, &sequence));
    let mut app = der_tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x02]);
    app.extend(token);
    der_tlv(0x60, &app)
}
fn spnego_init_auth(ntlm: &[u8]) -> Vec<u8> {
    der_tlv(0xA1, &der_tlv(0x30, &der_tlv(0xA2, &der_tlv(0x04, ntlm))))
}
struct Opened { id: [u8; 16], eof: u64, attributes: u32 }
fn smb_open(conn: &mut SmbConn, path: &str, access: u32, attributes: u32, disposition: u32, options: u32) -> std::result::Result<Opened, SmbStop> {
    let wide = utf16_bytes(path);
    let extra = if wide.is_empty() { 1 } else { wide.len() };
    let mut body = vec![0u8; 56 + extra];
    body[0..2].copy_from_slice(&57u16.to_le_bytes());
    body[4..8].copy_from_slice(&2u32.to_le_bytes());
    body[24..28].copy_from_slice(&access.to_le_bytes());
    body[28..32].copy_from_slice(&attributes.to_le_bytes());
    body[32..36].copy_from_slice(&7u32.to_le_bytes());
    body[36..40].copy_from_slice(&disposition.to_le_bytes());
    body[40..44].copy_from_slice(&options.to_le_bytes());
    if wide.is_empty() {
        body[56] = 0;
    } else {
        body[44..46].copy_from_slice(&120u16.to_le_bytes());
        body[46..48].copy_from_slice(&(wide.len() as u16).to_le_bytes());
        body[56..].copy_from_slice(&wide);
    }
    let message = smb_frame(conn, 5, &body, true);
    let response = smb_exchange(conn, 5, message).map_err(SmbStop::Reply)?;
    let status = smb_u32(&response, 8).map_err(SmbStop::Reply)?;
    if status != 0 {
        return Err(SmbStop::Reply(smb_status_reply(status, if disposition == 2 && options & 1 != 0 { "mkcol" } else if disposition == 2 { "create" } else { "open" })));
    }
    if response.len() < 144 {
        return Err(SmbStop::Reply(share_reply(502, "Bad Gateway", "SMB create response is short", "SHORT")));
    }
    let mut id = [0u8; 16];
    id.copy_from_slice(&response[128..144]);
    let eof = smb_u64(&response, 112).map_err(SmbStop::Reply)?;
    let attributes = smb_u32(&response, 120).map_err(SmbStop::Reply)?;
    Ok(Opened { id, eof, attributes })
}
fn smb_query(conn: &mut SmbConn, file_id: [u8; 16]) -> std::result::Result<Vec<(String, bool)>, ShareReply> {
    let mut rows = Vec::new();
    let mut restart = true;
    for _ in 0..64 {
        let name = utf16_bytes("*");
        let mut body = vec![0u8; 32 + name.len()];
        body[0..2].copy_from_slice(&33u16.to_le_bytes());
        body[2] = 1;
        body[3] = if restart { 1 } else { 0 };
        body[8..24].copy_from_slice(&file_id);
        body[24..26].copy_from_slice(&96u16.to_le_bytes());
        body[26..28].copy_from_slice(&(name.len() as u16).to_le_bytes());
        body[28..32].copy_from_slice(&conn.max_transact.to_le_bytes());
        body[32..].copy_from_slice(&name);
        let message = smb_frame(conn, 14, &body, true);
        let response = smb_exchange(conn, 14, message)?;
        let status = smb_u32(&response, 8)?;
        let buffer = if response.len() >= 72 {
            let offset = smb_u16(&response, 66)? as usize;
            let len = smb_u32(&response, 68)? as usize;
            if len == 0 { &[] } else { response.get(offset..offset + len).ok_or_else(|| share_reply(502, "Bad Gateway", "SMB directory buffer is short", "SHORT"))? }
        } else {
            &[]
        };
        if matches!(status, 0 | 0x80000005 | 0x80000006) && !buffer.is_empty() {
            let mut cursor = 0usize;
            let mut guard = 0;
            while cursor + 64 <= buffer.len() && guard < 10000 {
                guard += 1;
                let next = u32::from_le_bytes(buffer[cursor..cursor + 4].try_into().unwrap()) as usize;
                let attributes = u32::from_le_bytes(buffer[cursor + 56..cursor + 60].try_into().unwrap());
                let name_len = u32::from_le_bytes(buffer[cursor + 60..cursor + 64].try_into().unwrap()) as usize;
                if cursor + 64 + name_len <= buffer.len() && name_len % 2 == 0 {
                    let text = utf16_decode(&buffer[cursor + 64..cursor + 64 + name_len]);
                    if text != "." && text != ".." && attributes & 0x400 == 0 && !text.contains('\u{FFFD}') && listable_name(&text) {
                        if rows.len() >= 500 {
                            return Err(share_reply(507, "Insufficient Storage", "Folder exceeds 500 entries", "CAP"));
                        }
                        rows.push((text, attributes & 0x10 != 0));
                    }
                }
                if next == 0 || next > buffer.len() - cursor { break; }
                cursor += next;
            }
        }
        if status == 0x80000006 || status == 0xC000000F { break; }
        if status != 0 && status != 0x80000005 {
            return Err(smb_status_reply(status, "propfind"));
        }
        restart = false;
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(rows)
}
fn smb_read_file(conn: &mut SmbConn, file_id: [u8; 16], eof: u64) -> std::result::Result<Vec<u8>, ShareReply> {
    let mut out = Vec::new();
    let mut offset = 0u64;
    while offset < eof {
        let len = ((eof - offset) as u32).min(conn.max_read).max(1);
        let mut body = vec![0u8; 49];
        body[0..2].copy_from_slice(&49u16.to_le_bytes());
        body[2] = 0x50;
        body[4..8].copy_from_slice(&len.to_le_bytes());
        body[8..16].copy_from_slice(&offset.to_le_bytes());
        body[16..32].copy_from_slice(&file_id);
        let message = smb_frame(conn, 8, &body, true);
        let response = smb_exchange(conn, 8, message)?;
        let status = smb_u32(&response, 8)?;
        if status != 0 { return Err(smb_status_reply(status, "get")); }
        if response.len() < 72 { return Err(share_reply(502, "Bad Gateway", "SMB read response is short", "SHORT")); }
        let data_off = response[66] as usize;
        let data_len = smb_u32(&response, 68)? as usize;
        let chunk = response.get(data_off..data_off + data_len).ok_or_else(|| share_reply(502, "Bad Gateway", "SMB read data is short", "SHORT"))?;
        if chunk.is_empty() { break; }
        out.extend_from_slice(chunk);
        offset += chunk.len() as u64;
        if out.len() > 4 * 1024 * 1024 {
            return Err(share_reply(413, "Payload Too Large", "Network file exceeds 4 MiB", "SIZE"));
        }
    }
    Ok(out)
}
fn smb_write_file(conn: &mut SmbConn, file_id: [u8; 16], data: &[u8]) -> std::result::Result<(), ShareReply> {
    let mut offset = 0usize;
    if data.is_empty() { return Ok(()); }
    while offset < data.len() {
        let end = (offset + conn.max_write as usize).min(data.len());
        let chunk = &data[offset..end];
        let mut body = vec![0u8; 48 + chunk.len()];
        body[0..2].copy_from_slice(&49u16.to_le_bytes());
        body[2..4].copy_from_slice(&112u16.to_le_bytes());
        body[4..8].copy_from_slice(&(chunk.len() as u32).to_le_bytes());
        body[8..16].copy_from_slice(&(offset as u64).to_le_bytes());
        body[16..32].copy_from_slice(&file_id);
        body[48..].copy_from_slice(chunk);
        let message = smb_frame(conn, 9, &body, true);
        let response = smb_exchange(conn, 9, message)?;
        let status = smb_u32(&response, 8)?;
        if status != 0 { return Err(smb_status_reply(status, "put")); }
        offset = end;
    }
    Ok(())
}
fn smb_close_file(conn: &mut SmbConn) {
    let Some(file_id) = conn.file_id.take() else { return };
    if conn.dead { return; }
    let mut body = vec![0u8; 24];
    body[0..2].copy_from_slice(&24u16.to_le_bytes());
    body[8..24].copy_from_slice(&file_id);
    let message = smb_frame(conn, 6, &body, true);
    let _ = smb_exchange(conn, 6, message);
}
fn smb_shutdown(conn: &mut SmbConn) {
    smb_close_file(conn);
    if conn.dead { return; }
    if conn.tree {
        let mut body = vec![0u8; 4];
        body[0..2].copy_from_slice(&4u16.to_le_bytes());
        let message = smb_frame(conn, 4, &body, true);
        if smb_exchange(conn, 4, message).is_ok() { conn.tree = false; }
    }
    if conn.dead || conn.session_id == 0 { return; }
    let mut body = vec![0u8; 4];
    body[0..2].copy_from_slice(&4u16.to_le_bytes());
    let message = smb_frame(conn, 2, &body, true);
    let _ = smb_exchange(conn, 2, message);
    conn.session_id = 0;
}
fn smb_status_reply(status: u32, op: &str) -> ShareReply {
    let note = format!("{status:08X}");
    match status {
        0xC000006D | 0xC0000064 | 0xC000006A => share_reply(401, "Unauthorized", &format!("NTSTATUS {note}"), &note),
        0xC0000022 => share_reply(403, "Forbidden", "SMB access was denied", &note),
        0xC00000CC => share_reply(404, "Not Found", "SMB share name was not found", &note),
        0xC0000034 if op == "get" || op == "propfind" || op == "open" => share_reply(404, "Not Found", "Network path was not found", &note),
        0xC0000034 => share_reply(404, "Not Found", "Network path was not found", &note),
        0xC000003A if op == "create" || op == "mkcol" || op == "put" => share_reply(409, "Conflict", "Network parent folder was not found", &note),
        0xC000003A => share_reply(404, "Not Found", "Network path was not found", &note),
        0xC0000035 if op == "mkcol" => share_reply(405, "Method Not Allowed", "Network folder already exists", &note),
        0xC0000035 => share_reply(412, "Precondition Failed", "Network file already exists", &note),
        0xC00000BA => share_reply(405, "Method Not Allowed", "Network folder is not a file", "C00000BA"),
        0xC0000103 => share_reply(404, "Not Found", "SMB path is not a directory", "C0000103"),
        0xC000000D => share_reply(400, "Bad Request", "NTSTATUS C000000D", "C000000D"),
        0xC00000BB => share_reply(400, "Bad Request", "NTSTATUS C00000BB", "C00000BB"),
        _ => share_reply(502, "Bad Gateway", &format!("NTSTATUS {note}"), &note),
    }
}
