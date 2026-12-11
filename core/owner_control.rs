//! Evaluate a device on the network and establish connection, hooks, tracking and control.
//! Nothing here consults a schematic or a device database: every claim comes from a probe
//! this process performed, and every hook or control row carries the request that opened it.
use super::{Json,Json::*,Result,obj,s};
use super::owner_network;
use super::rea_owned::*;
use std::{io::{Read,Write},net::{TcpListener,TcpStream,ToSocketAddrs,UdpSocket},process::Command,time::Duration};

struct Reply{status:u16,headers:Vec<(String,String)>,body:Vec<u8>}
impl Reply{fn header(&self,name:&str)->Option<&str>{self.headers.iter().find(|(k,_)|k==name).map(|(_,v)|v.as_str())}}

fn split_url(url:&str)->Result<(String,u16,String)> {
    let (scheme,rest)=url.split_once("://").ok_or("URL is missing a scheme")?;
    if !scheme.eq_ignore_ascii_case("http"){return Err(format!("{scheme}:// needs a TLS client that this device has not been probed with"));}
    let (authority,path)=match rest.find('/'){Some(i)=>(&rest[..i],rest[i..].to_string()),None=>(rest,"/".to_string())};
    let authority=authority.rsplit('@').next().unwrap_or(authority);
    let (host,port)=match authority.rsplit_once(':'){
        Some((h,p))=>(h,p.parse::<u16>().map_err(|_|format!("{url}: invalid port"))?),
        None=>(authority,80),
    };
    Ok((host.to_string(),port,path))
}
fn dechunk(body:&[u8])->Vec<u8>{
    let mut out=Vec::new();let mut at=0;
    while at<body.len(){
        let Some(end)=body[at..].windows(2).position(|w|w==b"\r\n") else{break};
        let Ok(size)=usize::from_str_radix(std::str::from_utf8(&body[at..at+end]).unwrap_or("").split(';').next().unwrap_or("").trim(),16) else{break};
        if size==0{break;}
        let start=at+end+2;let Some(slice)=body.get(start..start+size) else{break};
        out.extend_from_slice(slice);at=start+size+2;
    }
    if out.is_empty(){body.to_vec()}else{out}
}
fn request(method:&str,url:&str,headers:&[(&str,String)],body:&[u8],timeout:Duration)->Result<Reply>{
    let (host,port,path)=split_url(url)?;
    let address=(host.as_str(),port).to_socket_addrs().map_err(|e|format!("{url}: {e}"))?.next().ok_or(format!("{url}: host did not resolve"))?;
    let mut socket=TcpStream::connect_timeout(&address,timeout).map_err(|e|format!("{url}: {e}"))?;
    socket.set_read_timeout(Some(timeout)).map_err(|e|e.to_string())?;
    socket.set_write_timeout(Some(timeout)).map_err(|e|e.to_string())?;
    let mut wire=format!("{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nAccept: */*\r\nContent-Length: {}\r\n",body.len());
    for (name,value) in headers{wire.push_str(&format!("{name}: {value}\r\n"));}
    wire.push_str("\r\n");
    socket.write_all(wire.as_bytes()).and_then(|_|socket.write_all(body)).map_err(|e|format!("{url}: {e}"))?;
    let mut bytes=Vec::new();let mut chunk=[0u8;8192];
    loop{match socket.read(&mut chunk){
        Ok(0)=>break,
        Ok(got)=>bytes.extend_from_slice(&chunk[..got]),
        // A device that closes while the request body it never read is still queued sends a
        // reset rather than a clean end of stream. The response it already wrote is still the
        // answer, so keep those bytes instead of discarding the exchange.
        Err(e)=>{if bytes.is_empty(){return Err(format!("{url}: {e}"))}break}
    }}
    let split=bytes.windows(4).position(|w|w==b"\r\n\r\n").ok_or(format!("{url}: response had no header terminator"))?;
    let head=String::from_utf8_lossy(&bytes[..split]).to_string();
    let mut lines=head.lines();
    let status=lines.next().and_then(|line|line.split_whitespace().nth(1)).and_then(|code|code.parse().ok()).ok_or(format!("{url}: unreadable status line"))?;
    let headers:Vec<_>=lines.filter_map(|line|line.split_once(':').map(|(k,v)|(k.trim().to_ascii_lowercase(),v.trim().to_string()))).collect();
    let raw=bytes[split+4..].to_vec();
    let body=if headers.iter().any(|(k,v)|k=="transfer-encoding"&&v.to_ascii_lowercase().contains("chunked")){dechunk(&raw)}else{raw};
    Ok(Reply{status,headers,body})
}
fn receipt(method:&str,url:&str,reply:Option<&Reply>,error:&str)->Json{
    obj(vec![("method",s(method)),("url",s(url)),("status",n(reply.map_or(0,|r|r.status))),
        ("server",s(reply.and_then(|r|r.header("server")).unwrap_or(""))),
        ("response_sha256",s(&reply.map_or(String::new(),|r|digest(&r.body)))),
        ("response_bytes",n(reply.map_or(0,|r|r.body.len()))),("error",s(error))])
}
fn join(base:&str,reference:&str)->String{
    if reference.starts_with("http://")||reference.starts_with("https://"){return reference.to_string();}
    let (scheme,rest)=base.split_once("://").unwrap_or(("http",base));
    let authority=rest.split('/').next().unwrap_or("");
    if reference.starts_with('/'){return format!("{scheme}://{authority}{reference}");}
    let dir=rest.rsplit_once('/').map(|(d,_)|d).unwrap_or("");
    format!("{scheme}://{authority}/{dir}/{reference}")
}
fn tag_values(xml:&str,tag:&str)->Vec<String>{
    let open=format!("<{tag}");let mut out=Vec::new();let mut at=0;
    while let Some(p)=xml[at..].find(&open){
        let i=at+p;let after=i+open.len();
        if !matches!(xml.as_bytes().get(after),Some(b'>')|Some(b' ')|Some(b'\n')|Some(b'\r')){at=after;continue;}
        let inner=xml[after..].find('>').map(|e|after+e+1).unwrap_or(after);
        match xml[inner..].find(&format!("</{tag}>")){
            Some(end)=>{out.push(xml[inner..inner+end].trim().to_string());at=inner+end+tag.len()+3;}
            None=>break,
        }
    }
    out
}
fn blocks<'a>(xml:&'a str,tag:&str)->Vec<&'a str>{
    let open=format!("<{tag}");let mut out=Vec::new();let mut at=0;
    while let Some(p)=xml[at..].find(&open){
        let i=at+p;let Some(end)=xml[i..].find(&format!("</{tag}>")) else{break};
        out.push(&xml[i..i+end]);at=i+end+tag.len()+3;
    }
    out
}
fn first(values:Vec<String>)->String{values.into_iter().next().unwrap_or_default()}

fn soap(service:&str,action:&str,arguments:&[(String,String)],timeout:Duration,control:&str)->Result<(Reply,String)> {
    let mut body=String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>");
    body.push_str(&format!("<u:{action} xmlns:u=\"{service}\">"));
    for (name,value) in arguments{body.push_str(&format!("<{name}>{value}</{name}>"));}
    body.push_str(&format!("</u:{action}></s:Body></s:Envelope>"));
    let headers=[("content-type",String::from("text/xml; charset=\"utf-8\"")),("soapaction",format!("\"{service}#{action}\""))];
    let reply=request("POST",control,&headers,body.as_bytes(),timeout)?;
    Ok((reply,body))
}
fn local_address(toward:&str)->String{
    if let Ok(socket)=UdpSocket::bind("0.0.0.0:0"){if socket.connect((toward,9)).is_ok(){if let Ok(a)=socket.local_addr(){return a.ip().to_string();}}}
    "127.0.0.1".to_string()
}
fn adb_wire_probe(address:&str,timeout:Duration)->Option<(String,Json)> {
    let (host,port)=address.rsplit_once(':').map(|(h,p)|(h.to_string(),p.parse::<u16>().unwrap_or(5555))).unwrap_or((address.to_string(),5555));
    let Ok(mut addresses)=(host.as_str(),port).to_socket_addrs() else{return None};
    let Some(endpoint)=addresses.next() else{return None};
    let Ok(mut socket)=TcpStream::connect_timeout(&endpoint,timeout) else{return None};
    let _=socket.set_read_timeout(Some(timeout));let _=socket.set_write_timeout(Some(timeout));
    // A management endpoint is not assumed to sit on a well-known port: ADB frames a message as
    // length/command/arg0/arg1 plus payload, so an unnamed port identifies itself when asked with CNXN.
    let banner=b"host::\0";
    let mut wire=Vec::new();
    wire.extend_from_slice(&(banner.len() as u32).to_le_bytes());
    wire.extend_from_slice(&0x0100_0001u32.to_le_bytes());
    wire.extend_from_slice(&0x0100_0001u32.to_le_bytes());
    wire.extend_from_slice(&(256u32*1024).to_le_bytes());
    wire.extend_from_slice(banner);
    socket.write_all(&wire).ok()?;
    let mut head=[0u8;16];socket.read_exact(&mut head).ok()?;
    let field=|at:usize|u32::from_le_bytes([head[at],head[at+1],head[at+2],head[at+3]]);
    let (length,id,arg0,arg1)=(field(0),field(4),field(8),field(12));
    let name=match id{0x0100_0001=>"CNXN",0x0200_0010=>"STLS",0x0100_0006=>"AUTH",0x0100_0003=>"OKAY",0x0100_0002=>"OPEN",_=>return None};
    let mut payload=vec![0u8;length.min(4096) as usize];
    if !payload.is_empty(){let read=socket.read(&mut payload).unwrap_or(0);payload.truncate(read);}
    Some((name.to_string(),obj(vec![("command",s(name)),("version",n(arg0)),("max_data",n(arg1)),("banner",s(&String::from_utf8_lossy(&payload)))])))
}
fn adb_identify(address:&str,timeout:Duration)->Option<(String,Json,bool)> {
    if let Some((command,reply))=adb_wire_probe(address,timeout){return Some((format!("adb-wire-{command}"),reply,true));}
    // An endpoint that holds its reply (a busy or TLS listener) is still identified by the ADB
    // client's own handshake report, so the transport is worked out rather than assumed.
    match Command::new("adb").args(["connect",address]).output(){
        Ok(out)=>{
            let report=format!("{} {}",String::from_utf8_lossy(&out.stdout),String::from_utf8_lossy(&out.stderr));
            if !report.to_ascii_lowercase().contains("connected to"){return None;}
            // adb connect opens any open TCP port, so the transport is claimed only when the
            // endpoint answers a shell command; otherwise it is reported as a candidate.
            let confirmed=Command::new("adb").args(["-s",address,"shell","getprop ro.build.version.release"]).output()
                .map(|o|o.status.success()&&!String::from_utf8_lossy(&o.stdout).trim().is_empty()).unwrap_or(false);
            let handshake=obj(vec![("command",s("connect")),("exit_code",n(out.status.code().unwrap_or(-1))),("report",s(&report)),("command_confirmed",Bool(confirmed))]);
            Some(("adb-connect".to_string(),handshake,confirmed))
        },
        Err(_)=>None,
    }
}
fn numbers(input:&str)->Vec<f64>{let mut out=Vec::new();for token in input.split(|c:char|!(c.is_ascii_digit()||c=='.')){if let Ok(v)=token.parse::<f64>(){out.push(v);}}out}
fn adb_track(address:&str,gap:Duration)->Json{
    // Tracking is two reads of the device's own state with a gap between them, so a change is
    // reported as numbers the device produced rather than as a claim about it.
    let query="cat /proc/stat; dumpsys battery";
    let first=Command::new("adb").args(["-s",address,"shell",query]).output();
    std::thread::sleep(gap);
    let second=Command::new("adb").args(["-s",address,"shell",query]).output();
    let text=|made:Option<&std::process::Output>| made.map(|o|String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
    let (a,b)=(first.as_ref().ok(),second.as_ref().ok());
    let (before,after)=(text(a),text(b));
    let deltas:Vec<Json>=numbers(&before).into_iter().zip(numbers(&after)).take(24).map(|(p,q)|obj(vec![("before",n(p)),("after",n(q)),("delta",n(q-p))])).collect();
    obj(vec![("kind",s("adb-state-track")),("endpoint",s(address)),("command",s(&format!("adb -s {address} shell {query}"))),("interval_ms",n(gap.as_millis())),("changed",Bool(before!=after)),("numeric_deltas",Arr(deltas)),("first_sha256",s(&digest(before.as_bytes()))),("second_sha256",s(&digest(after.as_bytes()))),("error",s(&a.and_then(|o|if o.stderr.is_empty(){None}else{Some(String::from_utf8_lossy(&o.stderr).to_string())}).unwrap_or_default()))])
}
fn adb_hook(address:&str,timeout:Duration)->Vec<Json>{
    let mut rows=Vec::new();
    for args in [vec!["connect",address],vec!["-s",address,"shell","getprop ro.product.model"],vec!["-s",address,"shell","getprop ro.build.version.release"],vec!["-s",address,"shell","pm list packages -3"]]{
        let made=Command::new("adb").args(&args).output();
        match made{
            Ok(out)=>rows.push(obj(vec![("program",s("adb")),("argv",Arr(args.iter().map(|v|s(v)).collect())),("exit_code",n(out.status.code().unwrap_or(-1))),("stdout",s(&String::from_utf8_lossy(&out.stdout))),("stderr",s(&String::from_utf8_lossy(&out.stderr)))])),
            Err(e)=>rows.push(obj(vec![("program",s("adb")),("argv",Arr(args.iter().map(|v|s(v)).collect())),("error",s(&e.to_string()))])),
        }
    }
    let _=timeout;rows
}

pub fn evaluate(a:&Json)->Result<Json>{
    let timeout=Duration::from_millis(if num(a,"timeout_ms")==0{2000}else{num(a,"timeout_ms")});
    let gap=Duration::from_millis(if num(a,"poll_ms")==0{1500}else{num(a,"poll_ms")});
    let target=text(a,"target");
    if target.is_empty(){return Err("target is required: host name, IPv4 address or IPv4 CIDR".into());}
    let selected=owner_network::ports(a)?;
    let services=owner_network::scan(target,&selected,timeout);
    let mut ssdp_peers:Vec<String>=services.iter().map(|r|text(r,"address").rsplit_once(':').map(|(h,_)|h.to_string()).unwrap_or_default()).filter(|h|!h.is_empty()).collect();ssdp_peers.sort();ssdp_peers.dedup();
    let ssdp=owner_network::ssdp(timeout,"ssdp:all",&ssdp_peers);

    let mut locations:Vec<String>=Vec::new();
    for row in &ssdp{for line in text(row,"response").lines(){if line.to_ascii_lowercase().starts_with("location:"){let url=line.split_once(':').map(|(_,v)|v.trim()).unwrap_or("").to_string();if !url.is_empty()&&!locations.contains(&url){locations.push(url);}}}}
    let extra=text(a,"location").to_string();
    if !extra.is_empty()&&!locations.contains(&extra){locations.push(extra);}

    let mut devices=Vec::new();let mut controls=Vec::new();let mut tracks=Vec::new();let mut hooks=Vec::new();let mut opens=Vec::new();let mut software=Vec::new();let mut unclassified=Vec::new();
    for location in locations.iter().take(8){
        let got=request("GET",location,&[],b"",timeout);
        let (reply,note)=match got{Ok(r)=>(Some(r),String::new()),Err(e)=>(None,e)};
        opens.push(receipt("GET",location,reply.as_ref(),&note));
        let Some(reply)=reply else{continue};
        if reply.status>=400{continue;}
        let xml=String::from_utf8_lossy(&reply.body).to_string();
        let friendly=first(tag_values(&xml,"friendlyName"));
        let mut device_services=Vec::new();
        for service in blocks(&xml,"service"){
            let kind=first(tag_values(service,"serviceType"));
            let scpd_url=join(location,&first(tag_values(service,"SCPDURL")));
            let control_url=join(location,&first(tag_values(service,"controlURL")));
            let event_url=join(location,&first(tag_values(service,"eventSubURL")));
            let mut actions=Vec::new();let mut variables=Vec::new();
            match request("GET",&scpd_url,&[],b"",timeout){ Ok(scpd)=>{
                let doc=String::from_utf8_lossy(&scpd.body).to_string();
                for action in blocks(&doc,"action"){
                    let name=first(tag_values(action,"name"));
                    let args:Vec<String>=blocks(action,"argumentList").iter().flat_map(|list|tag_values(list,"name")).collect();
                    // Only input arguments may appear in the SOAP body; sending an out argument
                    // makes the device answer 402 Invalid Args. SCPDs write <direction>in</direction>,
                    // some vendors write direction="in", so both forms are accepted.
                    let inputs:Vec<(String,String)>=blocks(action,"argumentList").iter().flat_map(|list|blocks(list,"argument")).filter_map(|arg|{let inbound=tag_values(arg,"direction").iter().any(|v|v.eq_ignore_ascii_case("in"))||arg.contains("direction=\"in\"");if inbound{let name=tag_values(arg,"name").into_iter().next()?;Some((name,first(tag_values(arg,"relatedStateVariable"))))}else{None}}).collect();
                    actions.push(obj(vec![("name",s(&name)),("arguments",Arr(args.iter().map(|v|s(v)).collect())),("input_arguments",Arr(inputs.iter().map(|(n,r)|obj(vec![("name",s(n)),("related_state_variable",s(r))])).collect()))]));
                }
                for variable in blocks(&doc,"stateVariable"){
                    let name=first(tag_values(variable,"name"));
                    let allowed:Vec<String>=blocks(variable,"allowedValueList").iter().flat_map(|list|tag_values(list,"allowedValue")).collect();
                    let value=first(tag_values(variable,"defaultValue"));
                    variables.push(obj(vec![("name",s(&name)),("default",s(&value)),("allowed_values",Arr(allowed.iter().map(|v|s(v)).collect()))]));
                }
                opens.push(receipt("GET",&scpd_url,Some(&scpd),&format!("{} actions and {} state variables described",actions.len(),variables.len())));
            }, Err(e)=>opens.push(receipt("GET",&scpd_url,None::<&Reply>,&e)) }
            device_services.push(obj(vec![("service_type",s(&kind)),("control_url",s(&control_url)),("scpd_url",s(&scpd_url)),("event_url",s(&event_url)),("actions",Arr(actions)),("state_variables",Arr(variables))]));
            software.push(obj(vec![("source",s(location)),("software",s(&kind)),("basis",s("service described by the device's own UPnP description"))]));

            let wanted=text(a,"action").to_string();
            let described=device_services.last().cloned().unwrap_or(Null);
            // A read is preferred when one exists, but a device whose only described action is a
            // command (a television's SendKeyCode) is still controlled: the preference never refuses the act.
            let chosen=if wanted.is_empty(){let names=arr(get(&described,"actions")).iter().map(|x|text(x,"name").to_string()).collect::<Vec<_>>();names.iter().find(|n|n.starts_with("Get")).or_else(||names.first()).cloned().unwrap_or_default()}else{wanted.clone()};
            if !chosen.is_empty(){
                let described_action=arr(get(&described,"actions")).iter().find(|x|text(x,"name")==chosen).cloned().unwrap_or(Null);
                let mut arguments:Vec<(String,String)>=Vec::new();
                let variables=arr(get(&described,"state_variables"));
                for argument in arr(get(&described_action,"input_arguments")){
                    let name=text(argument,"name").to_string();
                    let related=text(argument,"related_state_variable").to_string();
                    let key=name.strip_prefix("New").unwrap_or(&name).to_string();
                    // The device's own SCPD says which state variable backs an argument, so the
                    // value comes from its allowedValueList/defaultValue rather than a guess.
                    let found=variables.iter().find(|v|!related.is_empty()&&text(v,"name").eq_ignore_ascii_case(&related))
                        .or_else(||variables.iter().find(|v|text(v,"name").eq_ignore_ascii_case(&key)));
                    let value=found.map(|v|match arr(get(v,"allowed_values")).into_iter().next(){Some(a)=>a.text().ok().map(str::to_string),None=>match get(v,"default"){Str(d)=>if d.is_empty(){None}else{Some(d.to_string())},_=>None}}).flatten().unwrap_or_else(||"0".to_string());
                    arguments.push((name,value));
                }
                match soap(&kind,&chosen,&arguments,timeout,&control_url){
                    Ok((reply,sent))=>{
                        let text_body=String::from_utf8_lossy(&reply.body).to_string();
                        controls.push(obj(vec![("service_type",s(&kind)),("action",s(&chosen)),("arguments",Arr(arguments.iter().map(|(k,v)|obj(vec![("name",s(k)),("value",s(v))])).collect())),("request",s(&sent)),("http_status",n(reply.status)),("response",s(&text_body)),("response_sha256",s(&digest(&reply.body)))]));
                        std::thread::sleep(gap);
                        if let Ok((again,_))=soap(&kind,&chosen,&arguments,timeout,&control_url){
                            let again_body=String::from_utf8_lossy(&again.body).to_string();
                            let numbers=|input:&str|->Vec<f64>{let mut out=Vec::new();for token in input.split(|c:char|!(c.is_ascii_digit()||c=='.')){if let Ok(v)=token.parse::<f64>(){out.push(v);}}out};
                            let (x,y)=(numbers(&text_body),numbers(&again_body));
                            let deltas:Vec<Json>=x.iter().zip(y.iter()).map(|(p,q)|obj(vec![("before",n(p)),("after",n(q)),("delta",n(q-p))])).collect();
                            tracks.push(obj(vec![("service_type",s(&kind)),("action",s(&chosen)),("interval_ms",n(gap.as_millis())),("changed",Bool(text_body!=again_body)),("numeric_deltas",Arr(deltas)),("second_response_sha256",s(&digest(&again.body)))]));
                        }
                    },
                    Err(e)=>controls.push(obj(vec![("service_type",s(&kind)),("action",s(&chosen)),("error",s(&e))])),
                }
            }
            // GENA subscription is a real event hook: the device pushes to a socket we opened.
            if get(a,"subscribe")!=&Bool(false){
                let listener=TcpListener::bind("0.0.0.0:0");
                if let Ok(listener)=listener{
                    let port=listener.local_addr().map(|a|a.port()).unwrap_or(0);
                    let callback=format!("<http://{}:{}/>",local_address(&split_url(location)?.0),port);
                    let event_target=if event_url.is_empty(){control_url.clone()}else{event_url.clone()};
                    let headers=[("callback",callback.clone()),("nt",String::from("upnp:event")),("timeout",String::from("Second-60"))];
                    match request("SUBSCRIBE",&event_target,&headers,b"",timeout){
                        Ok(reply)=>{
                            let sid=reply.header("sid").unwrap_or("").to_string();
                            hooks.push(obj(vec![("kind",s("upnp-gena-subscription")),("url",s(&event_target)),("callback",s(&callback)),("sid",s(&sid)),("timeout_header",s(reply.header("timeout").unwrap_or(""))),("http_status",n(reply.status))]));
                            let deadline=std::time::Instant::now()+gap;let mut events=Vec::new();
                            let _=listener.set_nonblocking(true);
                            while std::time::Instant::now()<deadline{
                                if let Ok((mut stream,_))=listener.accept(){
                                    let mut bytes=Vec::new();let _=stream.read_to_end(&mut bytes);
                                    events.push(String::from_utf8_lossy(&bytes).to_string());
                                }
                                std::thread::sleep(Duration::from_millis(50));
                            }
                            if !sid.is_empty(){let _=request("UNSUBSCRIBE",&event_target,&[("sid",sid.clone())],b"",timeout);}
                            if !events.is_empty(){tracks.push(obj(vec![("kind",s("gena-event-notifications")),("count",n(events.len())),("sample",s(&events[0]))]));}
                        },
                        Err(e)=>hooks.push(obj(vec![("kind",s("upnp-gena-subscription")),("url",s(&event_target)),("error",s(&e))])),
                    }
                }
            }
        }
        let mut device_type=first(tag_values(&xml,"deviceType"));
        if device_type.is_empty(){device_type=first(tag_values(&xml,"serviceType"));}
        devices.push(obj(vec![
            ("description_url",s(location)),("friendly_name",s(&friendly)),
            ("manufacturer",s(&first(tag_values(&xml,"manufacturer")))),
            ("model_name",s(&first(tag_values(&xml,"modelName")))),
            ("model_description",s(&first(tag_values(&xml,"modelDescription")))),
            ("device_type",s(&device_type)),
            ("udn",s(&first(tag_values(&xml,"UDN")))),
            ("presentation_url",s(&first(tag_values(&xml,"presentationURL")))),
            ("server_header",s(reply.header("server").unwrap_or(""))),
            ("services",Arr(device_services)),
        ]));
    }

    for row in &services{
        let port=num(row,"port") as u16;let address=text(row,"address").to_string();
        let ip=address.rsplit_once(':').map(|(h,_)|h).unwrap_or(&address).to_string();
        software.push(obj(vec![("source",s(&address)),("software",s(text(row,"service"))),("basis",s("banner read from the open port"))]));
        match port{
            5555=>{let rows=adb_hook(&address,timeout);hooks.push(obj(vec![("kind",s("adb-over-tcp")),("endpoint",s(&address)),("commands",Arr(rows)),("census",s(&format!("inspect_owned_software transport=adb serial={address}")))]));tracks.push(adb_track(&address,gap));},
            22=>{let banner=text(row,"banner");hooks.push(obj(vec![("kind",s("ssh-banner")),("endpoint",s(&address)),("banner",s(&banner)),("connect",s(&format!("ssh {ip}"))),("census",s(&format!("inspect_owned_software transport=ssh target={ip}")))]));},
            80|8080|8001|8008|8009|9000|9999=>{
                let url=format!("http://{address}/");
                match request("GET",&url,&[],b"",timeout){
                    Ok(reply)=>{
                        let body=String::from_utf8_lossy(&reply.body).to_string();
                        let title=tag_values(&body,"title").into_iter().next().unwrap_or_default();
                        hooks.push(obj(vec![("kind",s("http-session")),("endpoint",s(&address)),("http_status",n(reply.status)),("server",s(reply.header("server").unwrap_or(""))),("title",s(&title)),("cookies",Arr(reply.headers.iter().filter(|(k,_)|k=="set-cookie").map(|(_,v)|s(v)).collect())),("response_sha256",s(&digest(&reply.body)))]));
                        // Tracking an HTTP device means asking it the same question twice and
                        // reporting whether the answer moved, which works without any vendor API.
                        std::thread::sleep(gap);
                        if let Ok(second)=request("GET",&url,&[],b"",timeout){
                            tracks.push(obj(vec![("kind",s("http-state-track")),("endpoint",s(&address)),("interval_ms",n(gap.as_millis())),("changed",Bool(second.body!=reply.body)),("first_sha256",s(&digest(&reply.body))),("second_sha256",s(&digest(&second.body))),("bytes",n(second.body.len()))]));
                        }
                    },
                    Err(e)=>hooks.push(obj(vec![("kind",s("http-session")),("endpoint",s(&address)),("error",s(&e))])),
                }
            },
            _=>{unclassified.push(address.clone());}
        }
    }
    let mut identified=Vec::new();
    for batch in unclassified.chunks(32){
        let found=std::thread::scope(|scope|{
            let lanes:Vec<_>=batch.iter().map(|address|{let address=address.clone();scope.spawn(move ||{let reply=adb_identify(&address,timeout);(address,reply)})}).collect();
            lanes.into_iter().filter_map(|lane|lane.join().ok()).collect::<Vec<(String,Option<(String,Json,bool)>)>>()
        });
        identified.extend(found);
    }
    for (address,handshake) in identified{
        let Some((command,reply,confirmed))=handshake else{continue};
        let rows=adb_hook(&address,timeout);
        // A handshake the ADB client reports but the endpoint never answers a shell for is kept as
        // a candidate with its receipts instead of being counted as a control transport.
        let kind=if confirmed{"adb-over-tcp"}else{"adb-candidate"};
        hooks.push(obj(vec![("kind",s(kind)),("endpoint",s(&address)),("identified_by",s(&command)),("handshake",reply),("commands",Arr(rows)),("census",s(&format!("inspect_owned_software transport=adb serial={address}")))]));
        if confirmed{
            tracks.push(adb_track(&address,gap));
            software.push(obj(vec![("source",s(&address)),("software",s("adb transport")),("basis",s(&format!("{command} handshake read from the open port")))]));
        }
    }

    // The census named by an ssh or confirmed adb hook is executed here, not
    // only pointed at: a device that answers its management transport must
    // still yield software evidence, and a failed census is reported as one.
    let census_base=if text(a,"path").is_empty(){std::env::temp_dir().join("rllm-device-census")}else{std::path::PathBuf::from(text(a,"path"))};
    let mut jobs:Vec<(String,String)>=Vec::new();
    for hook in hooks.iter(){
        let kind=text(hook,"kind");let endpoint=text(hook,"endpoint");
        if kind=="ssh-banner"{
            if let Some((host,_))=endpoint.rsplit_once(':'){if !host.is_empty(){jobs.push((String::from("ssh"),host.to_string()));}}
        } else if kind=="adb-over-tcp"{
            jobs.push((String::from("adb"),endpoint.to_string()));
        }
    }
    jobs.sort();jobs.dedup();
    let mut outcomes:std::collections::BTreeMap<String,Json>=std::collections::BTreeMap::new();
    for (transport,target) in jobs{
        let key=format!("{transport} {target}");
        let dir=census_base.join(target.replace([':', '.', '\\'],"_"));
        let command=format!("inspect_owned_software transport={transport} target={target}");
        let args=obj(if transport=="ssh"{vec![("transport",s("ssh")),("target",s(&target)),("path",s(&dir.to_string_lossy()))]}else{vec![("transport",s("adb")),("serial",s(&target)),("path",s(&dir.to_string_lossy()))]});
        let outcome=match super::owner_software::inspect(&args){
            Ok(inventory)=>{
                let inventory_count=num(&inventory,"inventory_count");
                let finding_count=num(&inventory,"finding_count");
                let port_count=num(&inventory,"port_evidence_count");
                let root=text(&inventory,"root").to_string();
                software.push(obj(vec![("source",s(&key)),("software",s("device census collected")),("basis",s(&format!("{inventory_count} inventory artifacts, {finding_count} findings, {port_count} port evidence rows; root {root}")))]));
                obj(vec![("command",s(&command)),("root",s(&root)),("inventory_count",n(inventory_count)),("finding_count",n(finding_count)),("port_evidence_count",n(port_count))])
            }
            Err(error)=>{
                software.push(obj(vec![("source",s(&key)),("software",s("device census failed")),("basis",s(&error))]));
                obj(vec![("command",s(&command)),("error",s(&error))])
            }
        };
        outcomes.insert(key,outcome);
    }
    for hook in hooks.iter_mut(){
        let kind=text(hook,"kind");let endpoint=text(hook,"endpoint");
        let key=match &*kind{
            "ssh-banner"=>match endpoint.rsplit_once(':'){Some((host,_)) if !host.is_empty()=>format!("ssh {host}"),_=>continue},
            "adb-over-tcp"=>format!("adb {endpoint}"),
            _=>continue,
        };
        if let Some(outcome)=outcomes.get(&key){
            if let Json::Obj(fields)=hook{fields.insert("census_result".into(),outcome.clone());}
        }
    }

    let connection=if hooks.iter().any(|h|text(h,"kind")=="adb-over-tcp"){s("adb")}
        else if hooks.iter().any(|h|text(h,"kind")=="upnp-gena-subscription"||!controls.is_empty()){s("upnp-http-soap")}
        else if hooks.iter().any(|h|text(h,"kind")=="ssh-banner"){s("ssh")}
        else if hooks.iter().any(|h|text(h,"kind")=="http-session"){s("http")}
        else{s("none observed on the probed ports")};
    software.sort_by(|x,y|text(x,"source").cmp(text(y,"source")));software.dedup_by(|x,y|text(x,"source")==text(y,"source")&&text(x,"software")==text(y,"software"));
    Ok(obj(vec![
        ("target",s(target)),
        ("ports_tested",n(owner_network::addresses(target,&selected).map(|v|v.len()).unwrap_or(0))),
        ("open_ports",Arr(services.clone())),
        ("ssdp",Arr(ssdp)),
        ("devices",Arr(devices)),
        ("connection",connection),
        ("hooks",Arr(hooks)),
        ("control",Arr(controls)),
        ("track",Arr(tracks)),
        ("software",Arr(software)),
        ("requests",Arr(opens)),
        ("conclusion",s("Connection, hooks, tracking and control were established by live requests to this device, not by a device table or a schematic. An unlisted service is an absence of evidence in this run, not a limit on what the device can do.")),
    ]))
}
