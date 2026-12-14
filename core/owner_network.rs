//! Network service discovery for software investigations, independent of schematics.
use super::{Json,Json::*,Result,obj,s};
use super::rea_owned::*;
use std::{net::{TcpStream,SocketAddr,ToSocketAddrs,UdpSocket,Ipv4Addr},io::{Read,Write},time::{Duration,Instant},sync::{Mutex,atomic::{AtomicUsize,Ordering}}};

pub(super) fn ports(a:&Json)->Result<Vec<u16>>{
    let supplied=text(a,"ports");let value=if supplied.is_empty(){"22,23,80,443,445,554,1900,5555,6666,6667,6668,8001,8002,8008,8009,8080,8443,9000,9999"}else{supplied};
    let mut out=Vec::new();for item in value.split(','){if let Some((l,r))=item.split_once('-'){let l:u16=l.trim().parse().map_err(|_|"Invalid starting port")?;let r:u16=r.trim().parse().map_err(|_|"Invalid ending port")?;out.extend(l..=r);}else{out.push(item.trim().parse().map_err(|_|"Invalid port")?);}}out.sort();out.dedup();Ok(out)
}
pub(super) fn addresses(target:&str,ports:&[u16])->Result<Vec<SocketAddr>>{
    let mut addresses=Vec::new();
    if let Some((ip,bits))=target.split_once('/'){
        let ip:Ipv4Addr=ip.parse().map_err(|_|"CIDR requires an IPv4 address")?;let bits:u32=bits.parse().map_err(|_|"Invalid CIDR prefix")?;if bits>32{return Err("IPv4 prefix exceeds 32".into());}
        let mask=if bits==0{0}else{u32::MAX<<(32-bits)};let start=u32::from(ip)&mask;let end=start|!mask;
        for host in start..=end{for &port in ports{addresses.push(SocketAddr::from((Ipv4Addr::from(host),port)));}}
    }else if !target.is_empty(){for &port in ports{addresses.extend((target,port).to_socket_addrs().map_err(|e|e.to_string())?);}}
    Ok(addresses)
}
pub(super) fn scan(target:&str,ports:&[u16],timeout:Duration)->Vec<Json>{
    let addresses=addresses(target,ports).unwrap_or_default();
    let index=AtomicUsize::new(0);let rows=Mutex::new(Vec::new());
    std::thread::scope(|scope|{for _ in 0..64{let (addresses,index,rows)=(&addresses,&index,&rows);scope.spawn(move||loop{let i=index.fetch_add(1,Ordering::Relaxed);let Some(&address)=addresses.get(i)else{break;};if let Some(row)=probe(address,timeout){rows.lock().unwrap().push(row);}});}});
    let mut rows=rows.into_inner().unwrap();rows.sort_by_key(|r|text(r,"address").to_string());rows
}
pub(super) fn ssdp(timeout:Duration,st:&str,peers:&[String])->Vec<Json>{
    let mut rows=Vec::new();
    if let Ok(socket)=UdpSocket::bind("0.0.0.0:0") {
        let _=socket.set_read_timeout(Some(timeout));
        // A gateway or NAS that ignores the multicast group still replies when the same query is
        // sent straight to its address. The datagram goes to the peer but the HOST header keeps the
        // value the specification fixes, because devices answer 0 when it names them instead.
        let query=format!("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: {st}\r\n\r\n");
        let _=socket.send_to(query.as_bytes(),"239.255.255.250:1900");
        let mut peers:Vec<String>=peers.iter().filter(|p|!p.is_empty()).cloned().collect();peers.sort();peers.dedup();
        for peer in peers.iter().take(64){
            let _=socket.send_to(query.as_bytes(),(peer.as_str(),1900));
        }
        let start=Instant::now();let mut bytes=[0;65535];
        while start.elapsed()<Duration::from_secs(2){if let Ok((size,peer))=socket.recv_from(&mut bytes){rows.push(obj(vec![("peer",s(&peer.to_string())),("response",s(&String::from_utf8_lossy(&bytes[..size])))]));}}
    }
    rows
}
fn probe(addr:SocketAddr,timeout:Duration)->Option<Json>{
    let mut socket=TcpStream::connect_timeout(&addr,timeout).ok()?;let _=socket.set_read_timeout(Some(timeout.max(Duration::from_millis(1500))));let _=socket.set_write_timeout(Some(timeout));
    let mut bytes=vec![0;65536];let mut count=0;
    // Devices on a LAN (televisions and streaming boxes in particular) answer a 1.1 request and
    // stay silent on a 1.0 one, so the probe asks the way a client actually speaks.
    if matches!(addr.port(),80|8001|8008|8080|9000|9999){let request=format!("GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",addr.ip());let _=socket.write_all(request.as_bytes());}
    if addr.port()!=5555 && addr.port()!=443 && addr.port()!=8443 && addr.port()!=8002 && addr.port()!=8009 {while count<bytes.len(){match socket.read(&mut bytes[count..]){Ok(0)|Err(_)=>break,Ok(n)=>count+=n}}}
    bytes.truncate(count);let banner=String::from_utf8_lossy(&bytes);let service=if banner.starts_with("SSH-"){"ssh"}else if banner.starts_with("HTTP/"){"http"}else if addr.port()==5555{"adb candidate"}else if addr.port()==23{"telnet candidate"}else if matches!(addr.port(),6666|6667|6668){"tuya-lan candidate"}else{"open TCP"};
    Some(obj(vec![("address",s(&addr.to_string())),("port",n(addr.port())),("service",s(service)),("banner",s(&banner)),("banner_sha256",s(&digest(&bytes)))]))
}
pub fn discover(a:&Json)->Result<Json>{
    let timeout=Duration::from_millis(if num(a,"timeout_ms")==0{400}else{num(a,"timeout_ms")});let target=text(a,"target");let selected=ports(a)?;
    let tested=addresses(target,&selected)?.len();
    let rows=scan(target,&selected,timeout);
    // Any answered port identifies a live device, so every one of them gets the unicast query;
    // requiring the SSDP port to be open first hides devices whose responder is UDP-only.
    let mut peers:Vec<String>=rows.iter().map(|r|text(r,"address").rsplit_once(':').map(|(h,_)|h.to_string()).unwrap_or_default()).filter(|h|!h.is_empty()).collect();peers.sort();peers.dedup();
    let ssdp=if target.is_empty()||get(a,"ssdp")==&Bool(true)||!peers.is_empty(){ssdp(timeout,"ssdp:all",&peers)}else{vec![]};
    Ok(obj(vec![("target",s(target)),("ports_tested",n(tested)),("services",Arr(rows)),("ssdp",Arr(ssdp)),("next",s("Use discovered SSH or ADB management transport for software, process, firmware and persistence census. Banners and SSDP identify candidate services; collection receipts establish the device software."))]))
}
/// Address, port and service name from a discover() document.
/// Does not open a socket and does not change discover, scan or ssdp.
/// Banners stay out of the copy an inventory insert stores.
pub fn inventory_rows(document:&Json)->Json{
    let services:Vec<Json>=arr(get(document,"services")).iter().map(|row|obj(vec![("address",s(text(row,"address"))),("port",n(num(row,"port"))),("service",s(text(row,"service")))])).collect();
    let peers:Vec<Json>=arr(get(document,"ssdp")).iter().map(|row|obj(vec![("peer",s(text(row,"peer")))])).collect();
    obj(vec![("target",s(text(document,"target"))),("services",Arr(services)),("ssdp",Arr(peers))])
}
