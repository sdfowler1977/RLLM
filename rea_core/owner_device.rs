//! Native local-network discovery and owner-operated HTTP device control.
use crate::{obj, s, Json, Result};
use crate::Json::*;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

pub const TOOLS: &[&str] = &[
    "discover_local_devices",
    #[cfg(any(windows, target_os = "linux"))]
    "discover_usb_devices",
    #[cfg(any(windows, target_os = "linux"))]
    "device_serial_exchange",
    "device_http_request", "device_tcp_exchange", "device_udp_exchange",
];
const MAX_REPLY: usize = 4 * 1024 * 1024;
const MAX_DISCOVERY_RESPONSES: usize = 512;

pub fn call(tool: &str, args: &Json) -> Result<Json> {
    match tool {
        "discover_local_devices" => discover(args),
        #[cfg(any(windows, target_os = "linux"))]
        "discover_usb_devices" => discover_usb(),
        #[cfg(any(windows, target_os = "linux"))]
        "device_serial_exchange" => serial_exchange(args),
        "device_http_request" => http_request(args),
        "device_tcp_exchange" => tcp_exchange(args),
        "device_udp_exchange" => udp_exchange(args),
        _ => Err(format!("Unknown tool {tool}")),
    }
}

#[cfg(any(windows, target_os = "linux"))]
fn discover_usb() -> Result<Json> {
    let (devices, unavailable) = crate::application::device::usb_devices();
    let count = devices.len();
    let records = devices.into_iter().take(512).map(|d| obj(vec![
        ("name", s(&d.name)), ("manufacturer", s(&d.manufacturer)), ("hardware_id", s(&d.hardware_id)),
        ("vid", s(&d.vid)), ("pid", s(&d.pid)), ("serial", s(&d.serial)),
        ("instance_path", s(&d.instance_path)), ("devpath", s(&d.devpath)),
        ("serial_ports", Arr(d.serial_ports.iter().map(|p| s(p)).collect())),
    ])).collect();
    let mut fields = vec![("devices", Arr(records)), ("device_count", Num(count.to_string())), ("response_limit", Num("512".into()))];
    if let Some(message) = unavailable { fields.push(("unavailable", s(&message))); }
    Ok(obj(fields))
}

#[cfg(any(windows, target_os = "linux"))]
fn serial_exchange(args: &Json) -> Result<Json> {
    let port = text(args, "port").trim();
    if port.is_empty() || port.chars().any(|c| c == '\0' || c == '\r' || c == '\n') { return Err("the port argument must be a serial port path without control characters".into()); }
    let baud = number_arg(args, "baud", 115200);
    if baud == 0 || baud > u32::MAX as u64 { return Err("the baud argument must be a positive 32-bit number".into()); }
    let timeout_ms = number_arg(args, "timeout_ms", 1000).clamp(50, 10000);
    let max_read = number_arg(args, "max_read_bytes", 65536).clamp(1, 65536) as usize;
    let payload = text(args, "payload").as_bytes();
    if payload.len() > 65536 { return Err("the payload argument exceeds 64 KiB".into()); }
    let response = serial::exchange(port, baud as u32, timeout_ms, max_read, payload).map_err(|e| format!("serial exchange failed: {e}"))?;
    Ok(obj(vec![("port", s(port)), ("baud", Num(baud.to_string())), ("response_utf8", s(&String::from_utf8_lossy(&response))), ("response_hex", s(&hex(&response))), ("response_bytes", Num(response.len().to_string()))]))
}

#[cfg(target_os = "linux")]
mod serial {
    use std::fs::OpenOptions;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::raw::{c_int, c_uint};
    use std::time::{Duration, Instant};
    #[repr(C)] struct Termios { iflag:c_uint, oflag:c_uint, cflag:c_uint, lflag:c_uint, line:u8, cc:[u8;32], ispeed:c_uint, ospeed:c_uint }
    #[repr(C)] struct PollFd { fd:c_int, events:i16, revents:i16 }
    unsafe extern "C" { fn ioctl(fd:c_int, request:std::os::raw::c_ulong, ...) -> c_int; fn poll(fds:*mut PollFd, count:usize, timeout:c_int)->c_int; }
    fn wait(fd:c_int, events:i16, deadline:Instant)->std::io::Result<bool>{
        loop {
            let remaining=deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero(){return Ok(false);}
            let millis=remaining.as_millis().saturating_add(u128::from(remaining.subsec_nanos()%1_000_000!=0)).min(c_int::MAX as u128) as c_int;
            let mut descriptor=PollFd{fd,events,revents:0};
            let result=unsafe{poll(&mut descriptor,1,millis)};
            if result>0{return Ok(descriptor.revents & (events|0x08|0x10)!=0);}
            if result==0{return Ok(false);}
            let error=std::io::Error::last_os_error();
            if error.kind()!=std::io::ErrorKind::Interrupted{return Err(error);}
        }
    }
    fn speed(baud:u32)->Option<u32>{Some(match baud{50=>1,75=>2,110=>3,134=>4,150=>5,200=>6,300=>7,600=>8,1200=>9,1800=>10,2400=>11,4800=>12,9600=>13,19200=>14,38400=>15,57600=>4097,115200=>4098,230400=>4099,_=>return None})}
    pub fn exchange(port:&str,baud:u32,timeout:u64,max:usize,payload:&[u8])->std::io::Result<Vec<u8>>{
        let speed=speed(baud).ok_or_else(||std::io::Error::new(std::io::ErrorKind::InvalidInput,"unsupported Linux baud rate"))?;
        let mut file=OpenOptions::new().read(true).write(true).custom_flags(0x800).open(port)?; let fd=file.as_raw_fd(); let deadline=Instant::now()+Duration::from_millis(timeout); let mut t=Termios{iflag:0,oflag:0,cflag:0,lflag:0,line:0,cc:[0;32],ispeed:0,ospeed:0};
        if unsafe{ioctl(fd,0x5401,&mut t)}<0{return Err(std::io::Error::last_os_error());}
        t.iflag=0;t.oflag=0;t.lflag=0;t.cflag=0x00000800|0x00000080|0x00000030;t.cc[5]=0;t.cc[6]=0;t.ispeed=speed;t.ospeed=speed;
        if unsafe{ioctl(fd,0x5402,&t)}<0{return Err(std::io::Error::last_os_error());}
        let mut written=0;
        while written<payload.len(){
            if deadline.saturating_duration_since(Instant::now()).is_zero(){return Err(std::io::Error::new(std::io::ErrorKind::TimedOut,"serial write timed out"));}
            match file.write(&payload[written..]){
                Ok(0)=>return Err(std::io::Error::new(std::io::ErrorKind::WriteZero,"serial write returned zero")),
                Ok(count)=>{written+=count;if deadline.saturating_duration_since(Instant::now()).is_zero(){return Err(std::io::Error::new(std::io::ErrorKind::TimedOut,"serial write timed out"));}},
                Err(error) if error.kind()==std::io::ErrorKind::Interrupted=>{if deadline.saturating_duration_since(Instant::now()).is_zero(){return Err(std::io::Error::new(std::io::ErrorKind::TimedOut,"serial write timed out"));}continue;},
                Err(error) if error.kind()==std::io::ErrorKind::WouldBlock=>{if !wait(fd,0x04,deadline)?{return Err(std::io::Error::new(std::io::ErrorKind::TimedOut,"serial write timed out"));}},
                Err(error)=>return Err(error),
            }
        }
        file.flush()?;
        let mut response=vec![0u8;max];let mut received=0;
        while received<max {
            if !wait(fd,0x01,deadline)?{break;}
            match file.read(&mut response[received..]){
                Ok(0)=>break,
                Ok(count)=>received+=count,
                Err(error) if error.kind()==std::io::ErrorKind::Interrupted=>continue,
                Err(error) if error.kind()==std::io::ErrorKind::WouldBlock=>continue,
                Err(error)=>return Err(error),
            }
        }
        response.truncate(received);Ok(response)
    }
}

#[cfg(windows)]
mod serial {
    use std::fs::OpenOptions; use std::io::{Read,Write}; use std::os::windows::io::AsRawHandle; use std::time::Duration;
    #[repr(C)] struct Dcb { length:u32, baud:u32, flags:u32, reserved:u16, xon_limit:u16, xoff_limit:u16, byte_size:u8, parity:u8, stop_bits:u8, xon_char:i8, xoff_char:i8, error_char:i8, eof_char:i8, evt_char:i8, reserved1:u16 }
    #[repr(C)] struct Timeouts { read_interval:u32, read_multiplier:u32, read_constant:u32, write_multiplier:u32, write_constant:u32 }
    #[link(name="kernel32")] unsafe extern "system" { fn GetCommState(handle:isize,dcb:*mut Dcb)->i32; fn SetCommState(handle:isize,dcb:*const Dcb)->i32; fn SetCommTimeouts(handle:isize,timeouts:*const Timeouts)->i32; }
    pub fn exchange(port:&str,baud:u32,timeout:u64,max:usize,payload:&[u8])->std::io::Result<Vec<u8>>{
        let path=if port.starts_with("\\\\.\\") {port.to_owned()} else if port.to_ascii_uppercase().starts_with("COM") {format!("\\\\.\\{port}")} else {port.to_owned()};
        let mut file=OpenOptions::new().read(true).write(true).open(path)?;let handle=file.as_raw_handle() as isize;let mut dcb=Dcb{length:std::mem::size_of::<Dcb>() as u32,baud,flags:1,reserved:0,xon_limit:0,xoff_limit:0,byte_size:8,parity:0,stop_bits:0,xon_char:0,xoff_char:0,error_char:0,eof_char:0,evt_char:0,reserved1:0};
        if unsafe{GetCommState(handle,&mut dcb)}==0{return Err(std::io::Error::last_os_error());} dcb.baud=baud;dcb.byte_size=8;dcb.parity=0;dcb.stop_bits=0;
        if unsafe{SetCommState(handle,&dcb)}==0{return Err(std::io::Error::last_os_error());}let timeouts=Timeouts{read_interval:timeout.min(u32::MAX as u64) as u32,read_multiplier:0,read_constant:timeout.min(u32::MAX as u64) as u32,write_multiplier:0,write_constant:timeout.min(u32::MAX as u64) as u32};
        if unsafe{SetCommTimeouts(handle,&timeouts)}==0{return Err(std::io::Error::last_os_error());}file.write_all(payload)?;file.flush()?;std::thread::sleep(Duration::from_millis(timeout.min(200)));let mut response=vec![0u8;max];let count=file.read(&mut response)?;response.truncate(count);Ok(response)
    }
}

fn value<'a>(args: &'a Json, key: &str) -> Option<&'a Json> {
    match args { Obj(map) => map.get(key), _ => None }
}
fn text<'a>(args: &'a Json, key: &str) -> &'a str {
    value(args, key).and_then(|v| v.text().ok()).unwrap_or("")
}
fn number_arg(args: &Json, key: &str, default: u64) -> u64 {
    value(args, key).and_then(|v| match v { Json::Num(n) | Json::Str(n) => n.parse::<u64>().ok(), _ => None }).unwrap_or(default)
}

/// Read a TCP or UDP port. The advertised schemas declare the port as an
/// integer, so a JSON number is the shape a conforming client sends; a decimal
/// string is accepted as well.
fn port_arg(args: &Json) -> Result<u16> {
    let port = value(args, "port")
        .and_then(|v| match v { Json::Num(n) | Json::Str(n) => n.trim().parse::<u64>().ok(), _ => None })
        .filter(|port| (1..=65535).contains(port))
        .ok_or("port must be a number from 1 to 65535")?;
    Ok(port as u16)
}

/// Join and query both multicast groups on every usable local IPv4 interface.
/// `wait_ms` accepts a JSON number or decimal string and is clamped to 100..=8000.
fn discover(args: &Json) -> Result<Json> {
    let wait_ms = number_arg(args, "wait_ms", 1200).clamp(100, 8000);
    let interfaces = local_ipv4_interfaces();
    let mdns_group = Ipv4Addr::new(224, 0, 0, 251);
    let ssdp_group = Ipv4Addr::new(239, 255, 255, 250);
    let mut mdns_sockets = Vec::new();
    let mut mdns6_socket = None;
    let mut ssdp_sockets = Vec::new();
    let mut joined = Vec::new();
    for interface in interfaces.iter().copied().filter(|ip| !ip.is_loopback()) {
        if let Ok(socket) = bind_multicast(interface, 5353, mdns_group) { mdns_sockets.push((socket,interface)); joined.push(interface); }
        if let Ok(socket) = bind_multicast(interface, 1900, ssdp_group) { ssdp_sockets.push((socket,interface)); if !joined.contains(&interface) { joined.push(interface); } }
    }
    let ipv6_interfaces = local_ipv6_interfaces();
    let mdns6_group = Ipv6Addr::new(0xff02,0,0,0,0,0,0,0xfb);
    if !ipv6_interfaces.is_empty() { mdns6_socket = bind_multicast_v6(&ipv6_interfaces, mdns6_group).ok(); }
    if mdns6_socket.is_none() { mdns6_socket = bind_multicast_v6(&[0], mdns6_group).ok(); }
    if mdns_sockets.is_empty() {
        let socket=bind_multicast(Ipv4Addr::UNSPECIFIED,0,mdns_group).map_err(|e|format!("mDNS multicast socket: {e}"))?;
        mdns_sockets.push((socket,Ipv4Addr::UNSPECIFIED)); joined.push(Ipv4Addr::UNSPECIFIED);
    }
    if ssdp_sockets.is_empty() {
        let socket=bind_multicast(Ipv4Addr::UNSPECIFIED,1900,ssdp_group).map_err(|e|format!("SSDP multicast socket: {e}"))?;
        ssdp_sockets.push((socket,Ipv4Addr::UNSPECIFIED)); if !joined.contains(&Ipv4Addr::UNSPECIFIED) { joined.push(Ipv4Addr::UNSPECIFIED); }
    }
    let types = [
        "_services._dns-sd._udp.local", "_http._tcp.local", "_googlecast._tcp.local",
        "_samsungmsf._tcp.local", "_smartthings._tcp.local", "_adb._tcp.local",
        "_ssh._tcp.local", "_smb._tcp.local", "_printer._tcp.local", "_ipp._tcp.local",
        "_hap._tcp.local", "_airplay._tcp.local", "_raop._tcp.local",
        "_companion-link._tcp.local", "_androidtvremote2._tcp.local", "_androidtvremote._tcp.local",
    ];
    let query = mdns_query(&types);
    let search = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n";
    for (mdns, _) in &mdns_sockets {
        let _ = mdns.send_to(&query, SocketAddrV4::new(mdns_group, 5353));
    }
    if let Some(mdns) = &mdns6_socket {
        for index in ipv6_interfaces.iter().copied().chain(if ipv6_interfaces.is_empty() { Some(0) } else { None }) {
            let _ = mdns.send_to(&query, SocketAddrV6::new(mdns6_group, 5353, 0, index));
        }
    }
    for (ssdp, _) in &ssdp_sockets {
        let _ = ssdp.send_to(search, SocketAddrV4::new(ssdp_group, 1900));
    }
    let deadline = Instant::now() + Duration::from_millis(wait_ms);
    let mut found = Vec::new();
    let mut buf = [0u8; 65535];
    let mut followed_types = std::collections::HashSet::new();
    while Instant::now() < deadline && found.len() < MAX_DISCOVERY_RESPONSES {
        for (sock, protocol) in mdns_sockets.iter().map(|(s,_)|(s,"mdns")).chain(mdns6_socket.iter().map(|s|(s,"mdns"))).chain(ssdp_sockets.iter().map(|(s,_)|(s,"ssdp"))) {
            if found.len() >= MAX_DISCOVERY_RESPONSES { break; }
            if let Ok((n, peer)) = sock.recv_from(&mut buf) {
                if protocol == "mdns" {
                    if peer.port() != 5353 { continue; }
                    let records = parse_mdns(&buf[..n], peer);
                    for record in &records {
                        if text(record, "name") == "_services._dns-sd._udp.local" && text(record, "rrtype") == "PTR" {
                            let service_type = text(record, "target");
                            if !service_type.is_empty() && followed_types.insert(service_type.to_owned()) {
                                let follow = mdns_query(&[service_type]);
                                for (mdns, _) in &mdns_sockets {
                                    let _ = mdns.send_to(&follow, SocketAddrV4::new(mdns_group, 5353));
                                }
                                if let Some(mdns) = &mdns6_socket {
                                    for index in ipv6_interfaces.iter().copied().chain(if ipv6_interfaces.is_empty() { Some(0) } else { None }) {
                                        let _ = mdns.send_to(&follow, SocketAddrV6::new(mdns6_group, 5353, 0, index));
                                    }
                                }
                            }
                        }
                    }
                    found.extend(records);
                } else if let Some(record) = parse_ssdp(&buf[..n], peer) { found.push(record); }
            }
        }
    }
    found.truncate(MAX_DISCOVERY_RESPONSES);
    let count = found.len();
    // The census runs per discovery: every remote-access job the discovery
    // stated is verified with a real connection before the output leaves, so
    // the result carries what each job answered and never what it merely
    // announced. The census is bounded by its own budget and is read-only.
    let census_rows = census(&found, CENSUS_BUDGET_MS);
    let census_count = census_rows.len();
    Ok(obj(vec![
        ("discovery", s("mDNS IPv4/IPv6 + SSDP multicast (M-SEARCH + NOTIFY)")),
        ("wait_ms", Num(wait_ms.to_string())),
        ("interfaces", Arr(joined.iter().map(|ip| s(&ip.to_string())).collect())),
        ("response_limit", Num(MAX_DISCOVERY_RESPONSES.to_string())),
        ("responses", Arr(found)), ("response_count", Num(count.to_string())),
        ("census", Arr(census_rows)), ("census_count", Num(census_count.to_string())),
    ]))
}

/// The service types whose discovered records become census jobs: the two
/// remote-access services a device announces. These are protocol names, not
/// product names.
const CENSUS_SERVICES: [&str; 2] = ["_ssh._tcp.local", "_adb._tcp.local"];

/// The wall-clock budget one census gets, in milliseconds. The census is
/// bounded so a discovery never blocks on a device that does not answer.
const CENSUS_BUDGET_MS: u64 = 4000;

/// The census service a record name announces, when it announces one.
fn census_service(name: &str) -> Option<&'static str> {
    CENSUS_SERVICES.iter().copied().find(|service| name.ends_with(service))
}

/// Read a numeric field as its text, whether the record carries it as a
/// number or as a decimal string. The parsed records store ports as numbers.
fn num_text(item: &Json, key: &str) -> String {
    match value(item, key) {
        Some(Json::Num(raw)) | Some(Json::Str(raw)) => raw.trim().to_owned(),
        _ => String::new(),
    }
}

/// The census jobs a discovery states: one per remote-access service record.
/// A service record (SRV) names the port and the target host; an address
/// record the discovery states for that target turns the name into the
/// address the connection uses, and the target is kept as the stated fact.
/// Jobs are deduplicated and capped, so the census is bounded.
pub fn census_jobs(found: &[Json]) -> Vec<Json> {
    // The address records the discovery states, whatever they announce: an
    // address record names a host, and the SRV target is matched against it.
    let mut addresses: Vec<(String, String)> = Vec::new();
    for record in found {
        if !matches!(text(record, "rrtype"), "A" | "AAAA") {
            continue;
        }
        let name = text(record, "name").to_owned();
        let address = text(record, "address").to_owned();
        if address.is_empty() || addresses.len() >= 64 {
            continue;
        }
        if !addresses.iter().any(|(known_name, known_address)| *known_name == name && *known_address == address) {
            addresses.push((name, address));
        }
    }
    let mut jobs: Vec<Json> = Vec::new();
    for record in found {
        let name = text(record, "name");
        let Some(service) = census_service(&name) else { continue };
        if text(record, "rrtype") != "SRV" {
            continue;
        }
        let target = text(record, "target");
        if target.is_empty() {
            continue;
        }
        let port = num_text(record, "port").parse::<u64>().ok().filter(|port| (1..=65535).contains(port)).map(|port| port as u16).unwrap_or(0);
        if port == 0 {
            continue;
        }
        let host = addresses
            .iter()
            .find(|(record_name, _)| record_name == target || record_name.starts_with(&format!("{target}.")))
            .map(|(_, address)| address.clone())
            .unwrap_or_else(|| target.to_owned());
        let job = obj(vec![
            ("service", s(service)),
            ("host", s(&host)),
            ("target", s(target)),
            ("port", Num(port.to_string())),
        ]);
        let duplicate = jobs.iter().any(|existing| {
            text(existing, "service") == service
                && text(existing, "host") == host
                && num_text(existing, "port") == port.to_string()
        });
        if !duplicate {
            jobs.push(job);
        }
        if jobs.len() >= 32 {
            break;
        }
    }
    jobs
}

/// Verify one census job with a real connection. The probe is the engine's
/// own read-only connect probe; the row records what the connection answered.
fn verify_census_job(job: &Json, timeout_ms: u64) -> Json {
    let service = text(job, "service").to_owned();
    let host = text(job, "host").to_owned();
    let port = num_text(job, "port").parse::<u16>().unwrap_or(0);
    let answer = crate::access_engine::probe::connect(&host, port, timeout_ms);
    let verified = matches!(answer, crate::access_engine::probe::Connect::Open);
    obj(vec![
        ("service", s(&service)),
        ("host", s(&host)),
        ("port", Num(port.to_string())),
        ("verified", Bool(verified)),
        ("detail", s(&answer.detail())),
    ])
}

/// The census: every remote-access job the discovery stated, each verified
/// with a real connection inside the census budget. A job the budget
/// reaches is recorded as unverified with the reason, never counted as
/// answered. This is the census that runs per discovered job; the base
/// discovery recorded the announcements and ran nothing per job.
pub fn census(found: &[Json], budget_ms: u64) -> Vec<Json> {
    let deadline = Instant::now() + Duration::from_millis(budget_ms.max(1));
    let mut rows: Vec<Json> = Vec::new();
    for job in census_jobs(found) {
        let service = text(&job, "service").to_owned();
        let host = text(&job, "host").to_owned();
        let port = num_text(&job, "port").parse::<u16>().unwrap_or(0);
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            rows.push(obj(vec![
                ("service", s(&service)),
                ("host", s(&host)),
                ("port", Num(port.to_string())),
                ("verified", Bool(false)),
                ("detail", s("the census budget expired before the connection was made")),
            ]));
            continue;
        }
        rows.push(verify_census_job(&job, remaining.as_millis() as u64));
    }
    rows
}

fn bind_multicast_v6(interfaces: &[u32], group: Ipv6Addr) -> std::io::Result<UdpSocket> {
    let socket = bind_udp_v6(5353)?;
    for interface in interfaces { socket.join_multicast_v6(&group, *interface)?; }
    socket.set_multicast_loop_v6(false)?;
    set_multicast_hops_v6(&socket, 255)?;
    socket.set_read_timeout(Some(Duration::from_millis(100)))?;
    Ok(socket)
}

#[cfg(target_os = "linux")]
fn bind_udp_v6(port:u16)->std::io::Result<UdpSocket>{
    use std::os::fd::FromRawFd; use std::os::raw::{c_int,c_void};
    #[repr(C)] struct SockAddrIn6{family:u16,port:u16,flowinfo:u32,address:[u8;16],scope_id:u32}
    unsafe extern "C"{fn socket(domain:c_int,kind:c_int,protocol:c_int)->c_int;fn setsockopt(fd:c_int,level:c_int,name:c_int,value:*const c_void,len:u32)->c_int;fn bind(fd:c_int,address:*const c_void,len:u32)->c_int;fn close(fd:c_int)->c_int;}
    let fd=unsafe{socket(10,2,17)};if fd<0{return Err(std::io::Error::last_os_error());}let enabled:c_int=1;
    if unsafe{setsockopt(fd,1,2,&enabled as *const _ as *const c_void,std::mem::size_of_val(&enabled) as u32)}<0{let e=std::io::Error::last_os_error();unsafe{close(fd)};return Err(e);}
    let address=SockAddrIn6{family:10,port:port.to_be(),flowinfo:0,address:[0;16],scope_id:0};
    if unsafe{bind(fd,&address as *const _ as *const c_void,std::mem::size_of_val(&address) as u32)}<0{let e=std::io::Error::last_os_error();unsafe{close(fd)};return Err(e);}
    Ok(unsafe{UdpSocket::from_raw_fd(fd)})
}

#[cfg(target_os = "macos")]
fn bind_udp_v6(port:u16)->std::io::Result<UdpSocket>{
    use std::os::fd::FromRawFd; use std::os::raw::{c_int,c_void};
    #[repr(C)] struct SockAddrIn6{length:u8,family:u8,port:u16,flowinfo:u32,address:[u8;16],scope_id:u32}
    unsafe extern "C"{fn socket(domain:c_int,kind:c_int,protocol:c_int)->c_int;fn setsockopt(fd:c_int,level:c_int,name:c_int,value:*const c_void,len:u32)->c_int;fn bind(fd:c_int,address:*const c_void,len:u32)->c_int;fn close(fd:c_int)->c_int;}
    let fd=unsafe{socket(30,2,17)};if fd<0{return Err(std::io::Error::last_os_error());}let enabled:c_int=1;
    if unsafe{setsockopt(fd,0xffff,4,&enabled as *const _ as *const c_void,std::mem::size_of_val(&enabled) as u32)}<0{let e=std::io::Error::last_os_error();unsafe{close(fd)};return Err(e);}
    let address=SockAddrIn6{length:std::mem::size_of::<SockAddrIn6>() as u8,family:30,port:port.to_be(),flowinfo:0,address:[0;16],scope_id:0};
    if unsafe{bind(fd,&address as *const _ as *const c_void,std::mem::size_of_val(&address) as u32)}<0{let e=std::io::Error::last_os_error();unsafe{close(fd)};return Err(e);}
    Ok(unsafe{UdpSocket::from_raw_fd(fd)})
}

#[cfg(windows)]
fn bind_udp_v6(port:u16)->std::io::Result<UdpSocket>{
    use std::os::raw::{c_char,c_int,c_void};use std::os::windows::io::{FromRawSocket,RawSocket};
    #[repr(C)] struct SockAddrIn6{family:u16,port:u16,flowinfo:u32,address:[u8;16],scope_id:u32}
    #[link(name="Ws2_32")] unsafe extern "system"{fn socket(af:c_int,kind:c_int,protocol:c_int)->usize;fn setsockopt(sock:usize,level:c_int,name:c_int,value:*const c_char,len:c_int)->c_int;fn bind(sock:usize,address:*const c_void,len:c_int)->c_int;fn closesocket(sock:usize)->c_int;}
    drop(UdpSocket::bind((Ipv6Addr::UNSPECIFIED,0))?);let sock=unsafe{socket(23,2,17)};if sock==usize::MAX{return Err(std::io::Error::last_os_error());}let enabled:c_int=1;
    if unsafe{setsockopt(sock,0xffff,4,&enabled as *const _ as *const c_char,std::mem::size_of_val(&enabled) as c_int)}!=0{let e=std::io::Error::last_os_error();unsafe{closesocket(sock)};return Err(e);}
    let address=SockAddrIn6{family:23,port:port.to_be(),flowinfo:0,address:[0;16],scope_id:0};
    if unsafe{bind(sock,&address as *const _ as *const c_void,std::mem::size_of_val(&address) as c_int)}!=0{let e=std::io::Error::last_os_error();unsafe{closesocket(sock)};return Err(e);}
    Ok(unsafe{UdpSocket::from_raw_socket(sock as RawSocket)})
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn bind_udp_v6(port:u16)->std::io::Result<UdpSocket>{UdpSocket::bind((Ipv6Addr::UNSPECIFIED,port))}

fn set_multicast_hops_v6(socket: &UdpSocket, hops: u32) -> std::io::Result<()> {
    use std::os::raw::{c_int, c_void};
    #[cfg(unix)] use std::os::fd::AsRawFd;
    #[cfg(windows)] use std::os::windows::io::AsRawSocket;
    #[cfg(unix)] unsafe extern "C" { fn setsockopt(fd:c_int,level:c_int,name:c_int,value:*const c_void,len:u32)->c_int; }
    #[cfg(windows)] unsafe extern "system" { fn setsockopt(sock:usize,level:c_int,name:c_int,value:*const c_char,len:c_int)->c_int; }
    #[cfg(windows)] use std::os::raw::c_char;
    #[cfg(unix)] let result = unsafe { setsockopt(socket.as_raw_fd(), 41, 10, &hops as *const _ as *const c_void, std::mem::size_of_val(&hops) as u32) };
    #[cfg(windows)] let result = unsafe { setsockopt(socket.as_raw_socket() as usize, 41, 10, &hops as *const _ as *const c_char, std::mem::size_of_val(&hops) as c_int) };
    if result < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
}

fn bind_multicast(interface: Ipv4Addr, port: u16, group: Ipv4Addr) -> std::io::Result<UdpSocket> {
    let socket=bind_udp(interface,port)?;
    socket.join_multicast_v4(&group,&interface)?;
    set_multicast_if_v4(&socket,&interface)?;
    socket.set_read_timeout(Some(Duration::from_millis(100)))?;
    Ok(socket)
}

// This toolchain's std::net::UdpSocket does not expose set_multicast_if_v4;
// set the equivalent IP_MULTICAST_IF option directly on the same socket.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_multicast_if_v4(socket: &UdpSocket, interface: &Ipv4Addr) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::raw::{c_int, c_void};
    unsafe extern "C" { fn setsockopt(fd:c_int,level:c_int,name:c_int,value:*const c_void,len:u32)->c_int; }
    let address=u32::from_ne_bytes(interface.octets());
    if unsafe{setsockopt(socket.as_raw_fd(),0,32,&address as *const _ as *const c_void,std::mem::size_of_val(&address) as u32)}<0 {
        Err(std::io::Error::last_os_error())
    } else { Ok(()) }
}

#[cfg(target_os = "macos")]
fn set_multicast_if_v4(socket: &UdpSocket, interface: &Ipv4Addr) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::raw::{c_int, c_void};
    unsafe extern "C" { fn setsockopt(fd:c_int,level:c_int,name:c_int,value:*const c_void,len:u32)->c_int; }
    let address=u32::from_ne_bytes(interface.octets());
    if unsafe{setsockopt(socket.as_raw_fd(),0,9,&address as *const _ as *const c_void,std::mem::size_of_val(&address) as u32)}<0 {
        Err(std::io::Error::last_os_error())
    } else { Ok(()) }
}

#[cfg(windows)]
fn set_multicast_if_v4(socket: &UdpSocket, interface: &Ipv4Addr) -> std::io::Result<()> {
    use std::os::raw::{c_char, c_int, c_void};
    use std::os::windows::io::AsRawSocket;
    unsafe extern "system" { fn setsockopt(sock:usize,level:c_int,name:c_int,value:*const c_char,len:c_int)->c_int; }
    let address=u32::from_ne_bytes(interface.octets());
    if unsafe{setsockopt(socket.as_raw_socket() as usize,0,9,&address as *const _ as *const c_char,std::mem::size_of_val(&address) as c_int)}!=0 {
        Err(std::io::Error::last_os_error())
    } else { Ok(()) }
}

#[cfg(target_os = "linux")]
fn bind_udp(interface: Ipv4Addr, port: u16) -> std::io::Result<UdpSocket> {
    use std::os::fd::FromRawFd;
    use std::os::raw::{c_int, c_void};
    #[repr(C)] struct SockAddrIn { family:u16, port:u16, address:u32, zero:[u8;8] }
    unsafe extern "C" { fn socket(domain:c_int,kind:c_int,protocol:c_int)->c_int; fn setsockopt(fd:c_int,level:c_int,name:c_int,value:*const c_void,len:u32)->c_int; fn bind(fd:c_int,address:*const c_void,len:u32)->c_int; fn close(fd:c_int)->c_int; }
    let fd=unsafe{socket(2,2,0)};
    if fd<0{return Err(std::io::Error::last_os_error());}
    let enabled:c_int=1;
    if unsafe{setsockopt(fd,1,2,&enabled as *const _ as *const c_void,std::mem::size_of_val(&enabled) as u32)}<0 {
        let error=std::io::Error::last_os_error(); unsafe{close(fd)}; return Err(error);
    }
    let address=SockAddrIn{family:2,port:port.to_be(),address:u32::from_ne_bytes(interface.octets()),zero:[0;8]};
    if unsafe{bind(fd,&address as *const _ as *const c_void,std::mem::size_of_val(&address) as u32)}<0 {
        let error=std::io::Error::last_os_error(); unsafe{close(fd)}; return Err(error);
    }
    Ok(unsafe{UdpSocket::from_raw_fd(fd)})
}
#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
fn bind_udp(interface: Ipv4Addr, port: u16) -> std::io::Result<UdpSocket> { UdpSocket::bind((interface,port)) }

#[cfg(target_os = "macos")]
fn bind_udp(interface: Ipv4Addr, port: u16) -> std::io::Result<UdpSocket> {
    use std::os::raw::{c_int,c_void};
    use std::os::fd::FromRawFd;
    #[repr(C)] struct SockAddrIn { length:u8, family:u8, port:u16, address:u32, zero:[u8;8] }
    unsafe extern "C" { fn socket(domain:c_int,kind:c_int,protocol:c_int)->c_int; fn setsockopt(fd:c_int,level:c_int,name:c_int,value:*const c_void,len:u32)->c_int; fn bind(fd:c_int,address:*const c_void,len:u32)->c_int; fn close(fd:c_int)->c_int; }
    let fd=unsafe{socket(2,2,0)};if fd<0{return Err(std::io::Error::last_os_error());}
    let enabled:c_int=1;
    for option in [4,0x0200] {
        if unsafe{setsockopt(fd,0xffff,option,&enabled as *const _ as *const c_void,std::mem::size_of_val(&enabled) as u32)}<0{
            let error=std::io::Error::last_os_error();unsafe{close(fd)};return Err(error);
        }
    }
    let address=SockAddrIn{length:std::mem::size_of::<SockAddrIn>() as u8,family:2,port:port.to_be(),address:u32::from_ne_bytes(interface.octets()),zero:[0;8]};
    if unsafe{bind(fd,&address as *const _ as *const c_void,std::mem::size_of_val(&address) as u32)}<0{
        let error=std::io::Error::last_os_error();unsafe{close(fd)};return Err(error);
    }
    Ok(unsafe{UdpSocket::from_raw_fd(fd)})
}

#[cfg(windows)]
fn bind_udp(interface: Ipv4Addr, port: u16) -> std::io::Result<UdpSocket> {
    use std::os::raw::{c_int,c_void};
    use std::os::windows::io::{FromRawSocket,RawSocket};
    #[repr(C)] struct SockAddrIn { family:u16, port:u16, address:u32, zero:[u8;8] }
    #[link(name="Ws2_32")]
    unsafe extern "system" { fn socket(af:c_int,kind:c_int,protocol:c_int)->usize; fn setsockopt(sock:usize,level:c_int,name:c_int,value:*const c_char,len:c_int)->c_int; fn bind(sock:usize,address:*const c_void,len:c_int)->c_int; fn closesocket(sock:usize)->c_int; }
    use std::os::raw::c_char;
    // Initialize Winsock through std before opening the raw reusable socket.
    drop(UdpSocket::bind((Ipv4Addr::UNSPECIFIED,0))?);
    let sock=unsafe{socket(2,2,17)}; if sock==usize::MAX{return Err(std::io::Error::last_os_error());}
    let enabled:c_int=1;
    if unsafe{setsockopt(sock,0xffff,4,&enabled as *const _ as *const c_char,std::mem::size_of_val(&enabled) as c_int)}!=0 {
        let error=std::io::Error::last_os_error(); unsafe{closesocket(sock)}; return Err(error);
    }
    let address=SockAddrIn{family:2,port:port.to_be(),address:u32::from_ne_bytes(interface.octets()),zero:[0;8]};
    if unsafe{bind(sock,&address as *const _ as *const c_void,std::mem::size_of_val(&address) as c_int)}!=0 {
        let error=std::io::Error::last_os_error(); unsafe{closesocket(sock)}; return Err(error);
    }
    Ok(unsafe{UdpSocket::from_raw_socket(sock as RawSocket)})
}

fn mdns_query(types: &[&str]) -> Vec<u8> {
    // RFC 6762 multicast PTR questions use QCLASS IN (0x0001), not QU.
    let mut packet = vec![0, 0, 0, 0, (types.len() >> 8) as u8, types.len() as u8, 0, 0, 0, 0, 0, 0];
    for name in types {
        for label in name.split('.') { packet.push(label.len() as u8); packet.extend_from_slice(label.as_bytes()); }
        packet.push(0); packet.extend_from_slice(&12u16.to_be_bytes()); packet.extend_from_slice(&1u16.to_be_bytes());
    }
    packet
}

fn dns_name(packet: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new(); let mut pos = start; let mut next = None; let mut hops = 0;
    loop {
        let len = *packet.get(pos)? as usize;
        if len & 0xc0 == 0xc0 {
            let offset = (((len & 0x3f) << 8) | (*packet.get(pos + 1)? as usize)) as usize;
            if next.is_none() { next = Some(pos + 2); }
            pos = offset; hops += 1; if hops > 32 { return None; }
        } else if len == 0 {
            return Some((labels.join("."), next.unwrap_or(pos + 1)));
        } else {
            if len & 0xc0 != 0 || pos + 1 + len > packet.len() { return None; }
            labels.push(String::from_utf8_lossy(&packet[pos + 1..pos + 1 + len]).into_owned());
            pos += 1 + len;
        }
    }
}

fn parse_mdns(packet: &[u8], source: SocketAddr) -> Vec<Json> {
    if packet.len() < 12 { return Vec::new(); }
    let qd = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let an = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let ns = u16::from_be_bytes([packet[8], packet[9]]) as usize;
    let ar = u16::from_be_bytes([packet[10], packet[11]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        let Some((_, next)) = dns_name(packet, pos) else { return Vec::new() };
        pos = next.saturating_add(4); if pos > packet.len() { return Vec::new(); }
    }
    let mut records = Vec::new();
    for _ in 0..an.saturating_add(ns).saturating_add(ar).min(4096) {
        let Some((name, next)) = dns_name(packet, pos) else { break };
        pos = next; if pos + 10 > packet.len() { break; }
        let rrtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]); let ttl = u32::from_be_bytes([packet[pos + 4], packet[pos + 5], packet[pos + 6], packet[pos + 7]]);
        let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize; let start = pos + 10; let end = start.saturating_add(rdlen);
        if end > packet.len() { break; }
        let mut fields = vec![("name", s(&name)), ("rrtype", s(match rrtype { 1 => "A", 12 => "PTR", 16 => "TXT", 28 => "AAAA", 33 => "SRV", _ => "OTHER" })), ("ttl", Num(ttl.to_string()))];
        match rrtype {
            1 if rdlen == 4 => fields.push(("address", s(&Ipv4Addr::new(packet[start], packet[start+1], packet[start+2], packet[start+3]).to_string()))),
            28 if rdlen == 16 => { let mut bytes=[0u8;16]; bytes.copy_from_slice(&packet[start..end]); fields.push(("address", s(&std::net::Ipv6Addr::from(bytes).to_string()))); },
            12 => if let Some((target,_)) = dns_name(packet,start) { fields.push(("target",s(&target))); },
            33 if rdlen >= 7 => if let Some((target,_)) = dns_name(packet,start+6) { fields.push(("priority",Num(u16::from_be_bytes([packet[start],packet[start+1]]).to_string()))); fields.push(("weight",Num(u16::from_be_bytes([packet[start+2],packet[start+3]]).to_string()))); fields.push(("port",Num(u16::from_be_bytes([packet[start+4],packet[start+5]]).to_string()))); fields.push(("target",s(&target))); },
            16 => { let mut items=Vec::new(); let mut at=start; while at<end { let n=packet[at] as usize; at+=1; if at+n>end { break; } items.push(s(&String::from_utf8_lossy(&packet[at..at+n]))); at+=n; } fields.push(("txt",Arr(items))); },
            _ => {}
        }
        fields.push(("source", s(&source.to_string())));
        records.push(obj(fields)); pos=end;
    }
    records
}

fn parse_ssdp(data: &[u8], source: SocketAddr) -> Option<Json> {
    let text = String::from_utf8_lossy(data); let mut lines = text.lines();
    let request_line = lines.next().unwrap_or("").trim().to_owned();
    let mut headers = Vec::new();
    for line in lines {
        let Some((key, value)) = line.split_once(':') else { continue };
        let key = key.trim(); let value = value.trim(); if key.is_empty() { continue; }
        headers.push((key.to_ascii_lowercase(), s(value)));
    }
    let get = |name: &str| headers.iter().find(|(k,_)| k == name).map(|(_,v)| v.clone()).unwrap_or_else(|| s(""));
    Some(obj(vec![
        ("protocol", s("ssdp")), ("source", s(&source.to_string())), ("message", s(&request_line)),
        ("location", get("location")), ("st", get("st")), ("usn", get("usn")), ("server", get("server")),
        ("nts", get("nts")), ("nt", get("nt")),
        ("headers", Obj(headers.into_iter().collect())), ("advertisement", s(&text.chars().take(8192).collect::<String>())),
    ]))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn local_ipv6_interfaces() -> Vec<u32> {
    use std::os::raw::{c_char, c_int, c_uint, c_void};
    #[cfg(target_os = "linux")]
    #[repr(C)] struct IfAddrs { next:*mut IfAddrs, name:*mut c_char, flags:c_uint, addr:*mut SockAddr, netmask:*mut SockAddr, broad:*mut SockAddr, data:*mut c_void }
    #[cfg(target_os = "macos")]
    #[repr(C)] struct IfAddrs { next:*mut IfAddrs, name:*mut c_char, flags:c_uint, addr:*mut SockAddr, netmask:*mut SockAddr, destination:*mut SockAddr, data:*mut c_void }
    #[cfg(target_os = "linux")]
    #[repr(C)] struct SockAddr { family:u16, data:[u8;14] }
    #[cfg(target_os = "macos")]
    #[repr(C)] struct SockAddr { length:u8, family:u8, data:[u8;14] }
    unsafe extern "C" { fn getifaddrs(out:*mut *mut IfAddrs)->c_int; fn freeifaddrs(list:*mut IfAddrs); fn if_nametoindex(name:*const c_char)->c_uint; }
    let mut head=std::ptr::null_mut(); let mut out=Vec::new();
    if unsafe { getifaddrs(&mut head) } != 0 { return out; }
    let mut cur=head;
    while !cur.is_null() {
        let item=unsafe { &*cur };
        #[cfg(target_os = "linux")] let ipv6 = !item.addr.is_null() && unsafe { (*item.addr).family } == 10;
        #[cfg(target_os = "macos")] let ipv6 = !item.addr.is_null() && unsafe { (*item.addr).family } == 30;
        if item.flags & 1 != 0 && item.flags & 8 == 0 && ipv6 && !item.name.is_null() {
            let index=unsafe { if_nametoindex(item.name) };
            if index != 0 && !out.contains(&index) { out.push(index); }
        }
        cur=item.next;
    }
    unsafe { freeifaddrs(head) }; out
}

#[cfg(windows)]
fn local_ipv6_interfaces() -> Vec<u32> {
    use std::os::raw::{c_void, c_ulong};
    #[repr(C)] struct AdapterAddresses {
        length:u32, if_index:u32, next:*mut AdapterAddresses, adapter_name:*mut i8,
        first_unicast:*mut c_void, first_anycast:*mut c_void, first_multicast:*mut c_void,
        first_dns:*mut c_void, dns_suffix:*mut u16, description:*mut u16, friendly_name:*mut u16,
        physical_address:[u8;8], physical_address_length:u32, flags:u32, mtu:u32, if_type:u32,
        oper_status:u32, ipv6_if_index:u32,
    }
    #[link(name="iphlpapi")]
    unsafe extern "system" { fn GetAdaptersAddresses(family:u32,flags:u32,reserved:*mut c_void,addresses:*mut AdapterAddresses,size:*mut u32)->c_ulong; }
    let mut size=15000u32; let mut storage=vec![0u64;(size as usize+7)/8];
    let mut status=unsafe{GetAdaptersAddresses(23,0,std::ptr::null_mut(),storage.as_mut_ptr() as *mut AdapterAddresses,&mut size)};
    if status==111 { storage=vec![0u64;(size as usize+7)/8]; status=unsafe{GetAdaptersAddresses(23,0,std::ptr::null_mut(),storage.as_mut_ptr() as *mut AdapterAddresses,&mut size)}; }
    if status!=0 { return Vec::new(); }
    let mut out=Vec::new(); let mut adapter=storage.as_mut_ptr() as *mut AdapterAddresses;
    while !adapter.is_null() {
        let item=unsafe{&*adapter};
        if item.oper_status==1 && item.if_type!=24 && item.ipv6_if_index!=0 && !out.contains(&item.ipv6_if_index) { out.push(item.ipv6_if_index); }
        adapter=item.next;
    }
    out
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn local_ipv6_interfaces() -> Vec<u32> { vec![0] }

#[cfg(target_os = "linux")]
fn local_ipv4_interfaces() -> Vec<Ipv4Addr> {
    use std::os::raw::{c_char, c_int, c_uint, c_void};
    #[repr(C)] struct IfAddrs { next: *mut IfAddrs, name: *mut c_char, flags: c_uint, addr: *mut SockAddr, netmask: *mut SockAddr, broad: *mut SockAddr, data: *mut c_void }
    #[repr(C)] struct SockAddr { family: u16, data: [u8; 14] }
    unsafe extern "C" { fn getifaddrs(out: *mut *mut IfAddrs) -> c_int; fn freeifaddrs(list: *mut IfAddrs); }
    let mut head=std::ptr::null_mut(); let mut out=Vec::new();
    if unsafe { getifaddrs(&mut head) } != 0 { return out; }
    let mut cur=head;
    while !cur.is_null() {
        let item=unsafe { &*cur };
        if item.flags & 1 != 0 && item.flags & 8 == 0 && !item.addr.is_null() && unsafe { (*item.addr).family } == 2 {
            let sockaddr=unsafe { &*item.addr };
            let ip=&sockaddr.data[2..6];
            let addr=Ipv4Addr::new(ip[0],ip[1],ip[2],ip[3]); if !addr.is_unspecified() && !addr.is_loopback() && !out.contains(&addr) { out.push(addr); }
        }
        cur=item.next;
    }
    unsafe { freeifaddrs(head) }; out
}
#[cfg(target_os = "macos")]
fn local_ipv4_interfaces() -> Vec<Ipv4Addr> {
    use std::os::raw::{c_char,c_int,c_uint,c_void};
    #[repr(C)] struct IfAddrs { next:*mut IfAddrs, name:*mut c_char, flags:c_uint, addr:*mut SockAddr, netmask:*mut SockAddr, destination:*mut SockAddr, data:*mut c_void }
    #[repr(C)] struct SockAddr { length:u8, family:u8, data:[u8;14] }
    unsafe extern "C" { fn getifaddrs(out:*mut *mut IfAddrs)->c_int; fn freeifaddrs(list:*mut IfAddrs); }
    let mut head=std::ptr::null_mut();let mut out=Vec::new();
    if unsafe{getifaddrs(&mut head)}!=0{return out;}
    let mut cur=head;
    while !cur.is_null(){
        let item=unsafe{&*cur};
        if item.flags&1!=0&&item.flags&8==0&&!item.addr.is_null(){
            let address=unsafe{&*item.addr};
            if address.family==2{let b=&address.data[2..6];let ip=Ipv4Addr::new(b[0],b[1],b[2],b[3]);if !ip.is_unspecified()&&!ip.is_loopback()&&!out.contains(&ip){out.push(ip);}}
        }
        cur=item.next;
    }
    unsafe{freeifaddrs(head)};out
}
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn local_ipv4_interfaces() -> Vec<Ipv4Addr> { vec![Ipv4Addr::UNSPECIFIED] }

#[cfg(windows)]
fn local_ipv4_interfaces() -> Vec<Ipv4Addr> {
    use std::os::raw::{c_void, c_ulong};
    #[repr(C)] struct SockAddr { family:u16, data:[u8;14] }
    #[repr(C)] struct SocketAddress { address:*mut SockAddr, length:i32 }
    #[repr(C)] struct UnicastAddress { length:u32, flags:u32, next:*mut UnicastAddress, address:SocketAddress }
    #[repr(C)] struct AdapterAddresses {
        length:u32, if_index:u32, next:*mut AdapterAddresses, adapter_name:*mut i8,
        first_unicast:*mut UnicastAddress, first_anycast:*mut c_void, first_multicast:*mut c_void,
        first_dns:*mut c_void, dns_suffix:*mut u16, description:*mut u16, friendly_name:*mut u16,
        physical_address:[u8;8], physical_address_length:u32, flags:u32, mtu:u32, if_type:u32,
        oper_status:u32,
    }
    #[link(name="iphlpapi")]
    unsafe extern "system" { fn GetAdaptersAddresses(family:u32,flags:u32,reserved:*mut c_void,addresses:*mut AdapterAddresses,size:*mut u32)->c_ulong; }
    let mut size=15000u32;
    let mut storage=vec![0u64;(size as usize+7)/8];
    let mut status=unsafe{GetAdaptersAddresses(2,0,std::ptr::null_mut(),storage.as_mut_ptr() as *mut AdapterAddresses,&mut size)};
    if status==111 {
        storage=vec![0u64;(size as usize+7)/8];
        status=unsafe{GetAdaptersAddresses(2,0,std::ptr::null_mut(),storage.as_mut_ptr() as *mut AdapterAddresses,&mut size)};
    }
    if status!=0{return Vec::new();}
    let mut out=Vec::new(); let mut adapter=storage.as_mut_ptr() as *mut AdapterAddresses;
    while !adapter.is_null() {
        let item=unsafe{&*adapter};
        if item.oper_status==1 && item.if_type!=24 {
            let mut unicast=item.first_unicast;
            while !unicast.is_null() {
                let row=unsafe{&*unicast};
                if !row.address.address.is_null() && unsafe{(*row.address.address).family}==2 {
                    let sa=unsafe{&*row.address.address}; let b=&sa.data[2..6];
                    let ip=Ipv4Addr::new(b[0],b[1],b[2],b[3]);
                    if !ip.is_unspecified()&&!ip.is_loopback()&&!out.contains(&ip){out.push(ip);}
                }
                unicast=row.next;
            }
        }
        adapter=item.next;
    }
    out
}

/// A POSIX absolute path starts with "/". Serial port paths of Windows
/// devices ("COM1", "\\\\.\\COM1") are handled by the Windows serial path,
/// which normalizes them into the device namespace.
fn is_absolute_path(path: &str) -> bool {
    path.starts_with('/')
}

fn normalize_host(host: &str) -> Result<String> {
    let raw = host.strip_prefix('[').and_then(|v| v.strip_suffix(']')).unwrap_or(host);
    if raw.is_empty() || raw.chars().any(|c| c.is_control() || matches!(c, '@'|'/'|'\\'|'\r'|'\n')) || (raw.contains(':') && raw.parse::<std::net::Ipv6Addr>().is_err()) {
        return Err("the host argument must be a host name or IP address".into());
    }
    Ok(raw.to_owned())
}
fn authority_host(host: &str) -> String { if host.contains(':') { format!("[{host}]") } else { host.to_owned() } }
fn resolve(host: &str, port: u16) -> Result<SocketAddr> {
    (host,port).to_socket_addrs().map_err(|e|format!("device address resolution failed for {host}:{port}: {e}"))?.next().ok_or_else(||format!("the device host {host} has no address for port {port}"))
}

enum HttpStream { Clear(TcpStream), Tls(crate::tls_transport::TlsStream) }
impl Read for HttpStream { fn read(&mut self,b:&mut[u8])->std::io::Result<usize>{match self{Self::Clear(s)=>s.read(b),Self::Tls(s)=>s.read(b)}} }
impl Write for HttpStream { fn write(&mut self,b:&[u8])->std::io::Result<usize>{match self{Self::Clear(s)=>s.write(b),Self::Tls(s)=>s.write(b)}} fn flush(&mut self)->std::io::Result<()>{match self{Self::Clear(s)=>s.flush(),Self::Tls(s)=>s.flush()}} }

fn http_message_length(b:&[u8])->Option<usize>{
    let end=b.windows(4).position(|w|w==b"\r\n\r\n")?+4;
    let headers=String::from_utf8_lossy(&b[..end]).to_ascii_lowercase();
    if let Some(value)=headers.lines().skip(1).find_map(|line|line.trim_start().strip_prefix("content-length:").map(|v|v.trim())){return value.parse::<usize>().ok().map(|length|end+length);}
    if headers.lines().skip(1).any(|line|line.trim_start().starts_with("transfer-encoding:")&&line.contains("chunked")){return if b.len()>=5&&b[b.len()-5..]==*b"0\r\n\r\n"{Some(b.len())}else{None};}
    None
}

fn http_request(args: &Json) -> Result<Json> {
    let host=normalize_host(text(args,"host").trim())?;
    let port=port_arg(args)?;
    let method=text(args,"method").trim().to_ascii_uppercase(); let path=text(args,"path"); let body=text(args,"body");
    if !is_absolute_path(path) || path.chars().any(|c|c.is_control()||c.is_whitespace()) { return Err(format!("the path argument must be a POSIX absolute path without control characters or whitespace; received \"{path}\"")); }
    if !matches!(method.as_str(),"GET"|"POST"|"PUT"|"PATCH"|"DELETE"|"OPTIONS") { return Err(format!("the method argument must be GET, POST, PUT, PATCH, DELETE or OPTIONS; received \"{method}\"")); }
    if body.len()>MAX_REPLY { return Err("the body argument exceeds 4 MiB".into()); }
    let addr=resolve(&host,port)?; let tcp=TcpStream::connect_timeout(&addr,Duration::from_secs(5)).map_err(|e|format!("device connection to {host}:{port} failed: {e}"))?;
    let _=tcp.set_read_timeout(Some(Duration::from_secs(10))); let _=tcp.set_write_timeout(Some(Duration::from_secs(10)));
    let scheme=text(args,"scheme").trim().to_ascii_lowercase();
    let tls=matches!(value(args,"tls"),Some(Json::Bool(true))) || text(args,"tls").eq_ignore_ascii_case("true");
    let use_tls=if scheme.is_empty(){tls||port==443}else{scheme=="https"||tls};
    if !scheme.is_empty() && !matches!(scheme.as_str(),"http"|"https") { return Err("the scheme argument must be http or https".into()); }
    // The optional pinned-leaf trust option: the exact DER of the one
    // certificate the peer may present. The pin holds the peer to its exact
    // bytes instead of the system trust store; the validity window, the key
    // usage, the extended key usage and the server's signature over the
    // transcript stay on. A clear-text request has no peer certificate to
    // hold, so the pin is refused there rather than quietly ignored.
    let pinned=match value(args,"pinned_cert_pem") {
        Some(Json::Str(raw))=>{
            let raw=raw.trim();
            if raw.is_empty() { return Err("the pinned_cert_pem argument is empty".into()); }
            let certificates=crate::tls_client::certificate::parse_pem_certificates(raw).map_err(|e|format!("the pinned_cert_pem argument does not parse as a certificate: {e}"))?;
            Some(certificates.first().ok_or("the pinned_cert_pem argument carries no certificate")?.der.clone())
        }
        Some(Null)|None=>None,
        Some(other)=>return Err(format!("the pinned_cert_pem argument must be a string, got {}",other.string())),
    };
    if !use_tls && pinned.is_some() { return Err("the pinned_cert_pem argument holds the peer of an HTTPS request; this request is clear-text".into()); }
    let mut stream=if use_tls {
        match pinned {
            Some(der)=>HttpStream::Tls(crate::tls_transport::wrap_with_trust(tcp,&host,crate::tls_client::Trust::ExactLeaf(der)).map_err(|e|format!("HTTPS handshake failed: {e}"))?),
            None=>HttpStream::Tls(crate::tls_transport::wrap(tcp,&host).map_err(|e|format!("HTTPS handshake failed: {e}"))?),
        }
    } else { HttpStream::Clear(tcp) };
    let mut request=format!("{method} {path} HTTP/1.1\r\nHost: {}:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",authority_host(&host),body.len());
    if !body.is_empty(){request.push_str("Content-Type: application/json\r\n");}
    if let Some(Obj(headers))=value(args,"headers") { for (key,val) in headers.iter(){ let val=val.text().unwrap_or(""); if key.chars().any(|c|!(c.is_ascii_alphanumeric()||c=='-'))||val.chars().any(|c|c=='\r'||c=='\n'){return Err("the headers argument carries an invalid header key or value".into());} request.push_str(&format!("{key}: {val}\r\n")); } }
    request.push_str("\r\n"); stream.write_all(request.as_bytes()).and_then(|_|stream.write_all(body.as_bytes())).and_then(|_|stream.flush()).map_err(|e|format!("device request to {host}:{port} failed: {e}"))?;
    // Keep-alive devices answer without closing, so the message is read until its own length is satisfied.
    let mut response=Vec::new();let mut buf=[0u8;16384];
    loop{match stream.read(&mut buf){
        Ok(0)=>break,
        Ok(n)=>{response.extend_from_slice(&buf[..n]);if response.len()>MAX_REPLY{break}if let Some(need)=http_message_length(&response){if response.len()>=need{break}}},
        Err(e)=>{if response.is_empty(){return Err(format!("device response from {host}:{port} failed: {e}"))}break}
    }}
    if response.len()>MAX_REPLY{return Err(format!("the response from {host}:{port} exceeded 4 MiB"));}
    // A TLS answer carries the peer certificate chain the product's own
    // client verified; a clear-text answer reports no chain.
    let peer_certificates=match &stream{HttpStream::Tls(tls)=>crate::tls_client::peer_certificate_rows(&tls.peer_certificates()),HttpStream::Clear(_)=>Vec::new()};
    Ok(obj(vec![("address",s(&addr.to_string())),("scheme",s(if use_tls{"https"}else{"http"})),("response",s(&String::from_utf8_lossy(&response))),("tls_peer_certificates",if use_tls && !peer_certificates.is_empty(){Arr(peer_certificates)}else{Null})]))
}

fn endpoint(args:&Json)->Result<(String,u16,Vec<u8>,u64)>{
    let host=normalize_host(text(args,"host").trim())?; let port=port_arg(args)?;
    let payload=text(args,"payload").as_bytes().to_vec(); let timeout=number_arg(args,"timeout_ms",1000).clamp(50,10000);
    if payload.len()>65536{return Err("the payload argument exceeds 64 KiB".into());} Ok((host,port,payload,timeout))
}
fn tcp_exchange(args:&Json)->Result<Json>{
    let(host,port,payload,timeout)=endpoint(args)?;let addr=resolve(&host,port)?;
    let mut stream=TcpStream::connect_timeout(&addr,Duration::from_millis(timeout)).map_err(|e|format!("TCP connection to {host}:{port} failed: {e}"))?;
    let _=stream.set_read_timeout(Some(Duration::from_millis(timeout)));let _=stream.set_write_timeout(Some(Duration::from_millis(timeout)));
    stream.write_all(&payload).map_err(|e|format!("TCP write to {host}:{port} failed: {e}"))?;let mut response=vec![0u8;65536];let count=stream.read(&mut response).map_err(|e|format!("TCP response from {host}:{port} failed: {e}"))?;response.truncate(count);
    Ok(obj(vec![("address",s(&addr.to_string())),("response_utf8",s(&String::from_utf8_lossy(&response))),("response_hex",s(&hex(&response)))]))
}
fn udp_exchange(args:&Json)->Result<Json>{
    let(host,port,payload,timeout)=endpoint(args)?;let addr=resolve(&host,port)?;let bind=if addr.is_ipv4(){"0.0.0.0:0"}else{"[::]:0"};
    let socket=UdpSocket::bind(bind).map_err(|e|format!("UDP socket bind for {host}:{port} failed: {e}"))?;let _=socket.set_read_timeout(Some(Duration::from_millis(timeout)));
    socket.send_to(&payload,addr).map_err(|e|format!("UDP send to {host}:{port} failed: {e}"))?;let mut response=[0u8;65536];let(count,peer)=socket.recv_from(&mut response).map_err(|e|format!("UDP response from {host}:{port} failed: {e}"))?;
    Ok(obj(vec![("address",s(&peer.to_string())),("response_utf8",s(&String::from_utf8_lossy(&response[..count]))),("response_hex",s(&hex(&response[..count])))]))
}
fn hex(bytes:&[u8])->String{bytes.iter().map(|b|format!("{b:02x}")).collect()}

// ---------------------------------------------------------------------------
// Device-surface evaluation: the facts a device description states, joined
// against the description's own authority, labelled and concluded on.
// ---------------------------------------------------------------------------

/// Join a possibly-relative URL against the base URL, keeping the base's
/// scheme and authority. A reference that carries its own scheme and
/// authority is returned unchanged; a reference that starts with "//" takes
/// the base's scheme; a reference that starts with "/" resolves against the
/// base authority; any other reference resolves against the base's path
/// directory. A base without a scheme and authority, or an empty reference,
/// joins to nothing.
pub fn join_url(base: &str, relative: &str) -> Option<String> {
    let split = base.find("://")?;
    let scheme = &base[..split];
    let rest = &base[split + 3..];
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if scheme.is_empty() || authority.is_empty() || relative.is_empty() {
        return None;
    }
    if let Some(own) = relative.find("://") {
        let own_scheme = &relative[..own];
        let own_authority_end = relative[own + 3..].find('/').map(|at| own + 3 + at).unwrap_or(relative.len());
        if !own_scheme.is_empty() && own_authority_end > own + 3 {
            return Some(relative.to_owned());
        }
    }
    if let Some(stripped) = relative.strip_prefix("//") {
        return Some(format!("{scheme}://{stripped}"));
    }
    if let Some(path) = relative.strip_prefix('/') {
        return Some(format!("{scheme}://{authority}/{path}"));
    }
    let base_path = &rest[authority_end..];
    let directory = match base_path.rfind('/') {
        Some(at) => &base_path[..=at],
        None => "/",
    };
    Some(format!("{scheme}://{authority}{directory}{relative}"))
}

/// A service a device description names, with its endpoints joined against
/// the description's own authority so the device's address survives the join.
#[derive(Clone)]
pub struct UpnpService {
    pub service_type: String,
    pub control_url: Option<String>,
    pub event_url: Option<String>,
    pub scpd_url: Option<String>,
}

/// The device facts a description states. The field names are the common
/// names of a device description; no product is named here.
#[derive(Clone)]
pub struct UpnpDescription {
    pub friendly_name: Option<String>,
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub udn: Option<String>,
    pub services: Vec<UpnpService>,
}

fn description_value(text: &str, key: &str) -> Option<String> {
    let open = format!("<{key}>");
    let close = format!("</{key}>");
    let start = text.find(&open)? + open.len();
    let end = text.find(&close)?;
    if end <= start {
        return None;
    }
    let value = text[start..end].trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_owned())
    }
}

/// Parse a device description. The base URL is the description's own address;
/// every control, event and description endpoint the services name is joined
/// against it, so a relative endpoint keeps the device's authority. A text
/// that carries no device element parses to nothing.
pub fn parse_upnp_description(xml: &str, base_url: &str) -> Option<UpnpDescription> {
    if !xml.contains("<device") {
        return None;
    }
    let mut services = Vec::new();
    let mut rest = xml;
    while let Some(offset) = rest.find("<service>") {
        rest = &rest[offset + "<service>".len()..];
        let Some(end) = rest.find("</service>") else { break };
        let block = &rest[..end];
        rest = &rest[end + "</service>".len()..];
        let Some(service_type) = description_value(block, "serviceType") else { continue };
        services.push(UpnpService {
            service_type,
            control_url: description_value(block, "controlURL").and_then(|value| join_url(base_url, &value)),
            event_url: description_value(block, "eventSubURL").and_then(|value| join_url(base_url, &value)),
            scpd_url: description_value(block, "SCPDURL").and_then(|value| join_url(base_url, &value)),
        });
        if services.len() >= 16 {
            break;
        }
    }
    Some(UpnpDescription {
        friendly_name: description_value(xml, "friendlyName"),
        manufacturer: description_value(xml, "manufacturer"),
        model_name: description_value(xml, "modelName"),
        udn: description_value(xml, "UDN"),
        services,
    })
}

/// The action names a service control description states.
pub fn parse_scpd_actions(xml: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut rest = xml;
    while let Some(offset) = rest.find("<action>") {
        rest = &rest[offset + "<action>".len()..];
        let Some(end) = rest.find("</action>") else { break };
        let block = &rest[..end];
        rest = &rest[end + "</action>".len()..];
        if let Some(name) = description_value(block, "name") {
            if !names.contains(&name) {
                names.push(name);
            }
        }
        if names.len() >= 64 {
            break;
        }
    }
    names
}

/// Classify an action verb: a read verb observes the device, a command verb
/// changes it. The verbs are the common action prefixes of a device control
/// description; no product is named here.
pub fn action_class(verb: &str) -> &'static str {
    let lowered = verb.to_ascii_lowercase();
    for prefix in ["get", "list", "query", "read", "describe", "fetch", "status"] {
        if lowered.starts_with(prefix) {
            return "read";
        }
    }
    "command"
}

/// The connection label: a device whose control surface answered reads
/// upnp-http-soap; a device that only subscribes reads upnp-gena; a device
/// that confirmed nothing reads advertised.
pub fn connection_label(control_confirmed: bool, has_event: bool) -> &'static str {
    if control_confirmed {
        "upnp-http-soap"
    } else if has_event {
        "upnp-gena"
    } else {
        "advertised"
    }
}

/// The device facts the engine observed for one service: the description the
/// device stated, the address the description was read from, whether a
/// control endpoint answered a read-only confirmation, and the actions the
/// service control descriptions name.
#[derive(Clone)]
pub struct DeviceEvidence {
    pub description: UpnpDescription,
    pub base_url: String,
    pub control_confirmed: bool,
    pub confirmed_endpoints: usize,
    pub scpd_actions: Vec<(String, String)>,
}

/// One action an action preference ranks: its name, its class, and whether
/// the preference recommends it.
pub struct EvaluationAction {
    pub name: String,
    pub class: &'static str,
    pub recommended: bool,
}

/// The evaluation the plan renders from device evidence: the connection
/// label, the action preference, and a conclusion that states only what was
/// confirmed.
pub struct DeviceEvaluation {
    pub connection: &'static str,
    pub control_confirmed: bool,
    pub confirmed_endpoints: usize,
    pub description_url: String,
    pub actions: Vec<EvaluationAction>,
    pub conclusion: String,
}

impl DeviceEvidence {
    /// Render the evaluation under an action preference. The default
    /// preference is read-only: read verbs are recommended, command verbs
    /// appear only when the caller asks for command actions. The conclusion
    /// is conditional on confirmed evidence: it states how many control
    /// endpoints answered, and claims confirmation only when one did.
    pub fn evaluate(&self, allow_commands: bool) -> DeviceEvaluation {
        let has_event = self.description.services.iter().any(|service| service.event_url.is_some());
        let mut actions = Vec::new();
        for (_, name) in &self.scpd_actions {
            let class = action_class(name);
            let recommended = class == "read" || allow_commands;
            if !recommended && !allow_commands {
                continue;
            }
            actions.push(EvaluationAction { name: name.clone(), class, recommended });
        }
        let conclusion = if self.confirmed_endpoints > 0 {
            format!(
                "control confirmed on {} endpoint(s) by read-only observation; the device answers on a confirmed control surface",
                self.confirmed_endpoints
            )
        } else if self.description.services.is_empty() {
            "no control action was confirmed; the description states no service to confirm".to_owned()
        } else {
            "no control action was confirmed; the device advertises a surface that no read-only observation has confirmed".to_owned()
        };
        DeviceEvaluation {
            connection: connection_label(self.control_confirmed, has_event),
            control_confirmed: self.control_confirmed,
            confirmed_endpoints: self.confirmed_endpoints,
            description_url: self.base_url.clone(),
            actions,
            conclusion,
        }
    }
}

impl DeviceEvaluation {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("connection", s(self.connection)),
            ("control_confirmed", Bool(self.control_confirmed)),
            ("confirmed_endpoints", Num(self.confirmed_endpoints.to_string())),
            ("description_url", s(&self.description_url)),
            ("actions", Arr(self.actions.iter().map(|action| obj(vec![
                ("action", s(&action.name)),
                ("class", s(action.class)),
                ("recommended", Bool(action.recommended)),
            ])).collect())),
            ("conclusion", s(&self.conclusion)),
        ])
    }
}

/// Split a URL into its host, port and absolute path. A URL without a port
/// takes its scheme's default: 80 for http, 443 for https. A URL without a
/// path carries "/". A value without a scheme and authority is not a URL.
pub fn url_endpoint(url: &str) -> Option<(String, u16, String)> {
    let split = url.find("://")?;
    let scheme = &url[..split];
    let rest = &url[split + 3..];
    let default_port = if scheme == "https" { 443 } else { 80 };
    let (authority, path) = match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, "/"),
    };
    let authority = authority.split(['?', '#']).next().unwrap_or(authority);
    let (host, port) = match authority.rfind(':') {
        Some(at) if !authority[at + 1..].contains(']') => {
            (authority[..at].to_owned(), authority[at + 1..].parse::<u16>().unwrap_or(default_port))
        }
        _ => (authority.to_owned(), default_port),
    };
    let path = path.split(['?', '#']).next().unwrap_or(path);
    if host.is_empty() {
        return None;
    }
    Some((host, port, if path.starts_with('/') { path.to_owned() } else { format!("/{path}") }))
}

#[cfg(test)]
mod error_naming_tests {
    /// A failed argument is named back to the caller: the error carries the
    /// argument's own name and the value received, so the fix is unambiguous.
    /// The base errors named neither the argument nor the value.
    #[test]
    fn device_errors_name_the_argument() {
        let empty_host = crate::obj(vec![("port", crate::Json::Num("80".into()))]);
        let error = super::call("device_http_request", &empty_host).expect_err("an empty host fails");
        assert!(error.contains("host argument"), "the error must name the host argument: {error}");

        let bad_method = crate::obj(vec![
            ("host", crate::s("127.0.0.1")),
            ("port", crate::Json::Num("80".into())),
            ("path", crate::s("/")),
            ("method", crate::s("FETCH")),
        ]);
        let error = super::call("device_http_request", &bad_method).expect_err("an unknown method fails");
        assert!(error.contains("method argument"), "the error must name the method argument: {error}");
        assert!(error.contains("FETCH"), "the error must name the value received: {error}");

        let relative_path = crate::obj(vec![
            ("host", crate::s("127.0.0.1")),
            ("port", crate::Json::Num("80".into())),
            ("path", crate::s("upnp/desc.xml")),
        ]);
        let error = super::call("device_http_request", &relative_path).expect_err("a relative path fails");
        assert!(error.contains("path argument"), "the error must name the path argument: {error}");
        assert!(error.contains("upnp/desc.xml"), "the error must name the path received: {error}");
    }
}

#[cfg(test)]
mod device_evaluation_tests {
    use super::{
        action_class, connection_label, join_url, parse_scpd_actions, parse_upnp_description, url_endpoint,
        DeviceEvidence, UpnpDescription,
    };

    fn fixture_description() -> UpnpDescription {
        let xml = "<root><device><friendlyName>Fixture Device</friendlyName><manufacturer>Fixture</manufacturer>\
<modelName>FX-1</modelName><UDN>uuid:fixture-1</UDN><serviceList><service>\
<serviceType>urn:fixture:service:1</serviceType><serviceId>urn:fixture:serviceId:1</serviceId>\
<controlURL>/upnp/control/cm</controlURL><eventSubURL>/upnp/event/cm</eventSubURL>\
<SCPDURL>/upnp/cm.xml</SCPDURL></service></serviceList></device></root>";
        parse_upnp_description(xml, "http://192.168.4.34:8001/description.xml").expect("the fixture parses")
    }

    fn fixture_evidence(control_confirmed: bool, confirmed_endpoints: usize, scpd_actions: Vec<(String, String)>) -> DeviceEvidence {
        DeviceEvidence {
            description: fixture_description(),
            base_url: "http://192.168.4.34:8001/description.xml".to_owned(),
            control_confirmed,
            confirmed_endpoints,
            scpd_actions,
        }
    }

    /// The authority of the device survives every join: a control URL a
    /// description states relative still names the device that stated it.
    /// The base resolved relative references without keeping the authority.
    #[test]
    fn relative_url_join_keeps_the_authority() {
        assert_eq!(
            join_url("http://192.168.4.34:8001/description.xml", "/upnp/control/cm"),
            Some("http://192.168.4.34:8001/upnp/control/cm".to_owned())
        );
        assert_eq!(
            join_url("http://192.168.1.5:80/desc.xml", "control"),
            Some("http://192.168.1.5:80/control".to_owned())
        );
        assert_eq!(
            join_url("http://192.168.1.5:80/a/b/desc.xml", "../c"),
            Some("http://192.168.1.5:80/a/b/../c".to_owned())
        );
        assert_eq!(
            join_url("https://device.local/upnp/desc.xml", "/ctrl"),
            Some("https://device.local/ctrl".to_owned())
        );
        // A reference that carries its own authority keeps it.
        assert_eq!(
            join_url("http://192.168.4.34:8001/d.xml", "http://other:9/x"),
            Some("http://other:9/x".to_owned())
        );
        assert_eq!(
            join_url("http://192.168.4.34:8001/d.xml", "//other:9/x"),
            Some("http://other:9/x".to_owned())
        );
        // A base without a scheme and authority, or an empty reference,
        // joins to nothing.
        assert_eq!(join_url("description.xml", "/x"), None);
        assert_eq!(join_url("http://192.168.4.34:8001/d.xml", ""), None);
    }

    /// A description's relative endpoints keep the description's authority
    /// after parsing, and the device facts are read from the description.
    #[test]
    fn description_endpoints_keep_the_device_authority() {
        let description = fixture_description();
        assert_eq!(description.friendly_name.as_deref(), Some("Fixture Device"));
        assert_eq!(description.manufacturer.as_deref(), Some("Fixture"));
        assert_eq!(description.model_name.as_deref(), Some("FX-1"));
        assert_eq!(description.udn.as_deref(), Some("uuid:fixture-1"));
        let service = description.services.first().expect("the fixture names one service");
        assert_eq!(service.service_type, "urn:fixture:service:1");
        assert_eq!(service.control_url.as_deref(), Some("http://192.168.4.34:8001/upnp/control/cm"));
        assert_eq!(service.event_url.as_deref(), Some("http://192.168.4.34:8001/upnp/event/cm"));
        assert_eq!(service.scpd_url.as_deref(), Some("http://192.168.4.34:8001/upnp/cm.xml"));
    }

    /// A URL splits into the host, port and absolute path a probe uses; a
    /// URL without a port takes its scheme's default.
    #[test]
    fn urls_split_into_host_port_and_path() {
        assert_eq!(
            url_endpoint("http://192.168.4.34:8001/upnp/control/cm"),
            Some(("192.168.4.34".to_owned(), 8001, "/upnp/control/cm".to_owned()))
        );
        assert_eq!(
            url_endpoint("https://device.local/desc.xml"),
            Some(("device.local".to_owned(), 443, "/desc.xml".to_owned()))
        );
        assert_eq!(url_endpoint("not-a-url"), None);
    }

    /// The default action preference is read-only: read verbs are
    /// recommended, command verbs appear only when the caller asks for
    /// command actions. The base had no action preference at all.
    #[test]
    fn default_action_preference_is_read_only() {
        assert_eq!(action_class("GetDeviceStatus"), "read");
        assert_eq!(action_class("SetDeviceSetting"), "command");
        assert_eq!(action_class("ListPresets"), "read");
        assert_eq!(action_class("XAddDevice"), "command");
        let actions = vec![
            ("urn:fixture:service:1".to_owned(), "GetDeviceStatus".to_owned()),
            ("urn:fixture:service:1".to_owned(), "SetDeviceSetting".to_owned()),
            ("urn:fixture:service:1".to_owned(), "ListPresets".to_owned()),
        ];
        let evidence = fixture_evidence(false, 0, actions);
        let read_only = evidence.evaluate(false);
        assert_eq!(read_only.actions.len(), 2, "the default preference carries only read verbs");
        assert!(read_only.actions.iter().all(|action| action.class == "read"));
        assert!(read_only.actions.iter().all(|action| action.recommended));
        let requested = evidence.evaluate(true);
        assert_eq!(requested.actions.len(), 3, "command actions appear when the caller asks for them");
        assert!(requested.actions.iter().any(|action| action.class == "command"));
    }

    /// The connection label separates a confirmed control surface from a
    /// subscription-only surface and from an unconfirmed advertisement.
    #[test]
    fn connection_label_separates_confirmed_from_subscribed() {
        assert_eq!(connection_label(true, true), "upnp-http-soap");
        assert_eq!(connection_label(true, false), "upnp-http-soap");
        assert_eq!(connection_label(false, true), "upnp-gena");
        assert_eq!(connection_label(false, false), "advertised");
    }

    /// The conclusion states only what was confirmed: an unconfirmed surface
    /// never reads as a confirmed one.
    #[test]
    fn conclusion_is_conditional_on_confirmed_evidence() {
        let unconfirmed = fixture_evidence(false, 0, Vec::new());
        let evaluation = unconfirmed.evaluate(false);
        assert!(!evaluation.conclusion.contains("control confirmed"), "an unconfirmed surface must not read as confirmed: {}", evaluation.conclusion);
        assert!(evaluation.conclusion.contains("no control action was confirmed"));
        assert_eq!(evaluation.connection, "upnp-gena", "the fixture service states an event URL");

        let confirmed = fixture_evidence(true, 1, Vec::new());
        let evaluation = confirmed.evaluate(false);
        assert!(evaluation.conclusion.contains("control confirmed on 1 endpoint(s)"));
        assert_eq!(evaluation.connection, "upnp-http-soap");
    }

    /// The action names a service control description states are read, in
    /// order and without duplicates.
    #[test]
    fn scpd_action_names_are_read() {
        let xml = "<scpd><actionList><action><name>GetDeviceStatus</name></action>\
<action><name>SetDeviceSetting</name></action><action><name>GetDeviceStatus</name></action>\
</actionList></scpd>";
        let names = parse_scpd_actions(xml);
        assert_eq!(names, vec!["GetDeviceStatus".to_owned(), "SetDeviceSetting".to_owned()]);
    }

    /// A text that carries no device element parses to nothing.
    #[test]
    fn a_text_without_a_device_parses_to_nothing() {
        assert!(parse_upnp_description("<html><body>not a description</body></html>", "http://192.168.4.34:8001/x").is_none());
    }
}

#[cfg(test)]
mod census_tests {
    use super::{census, census_jobs, CENSUS_SERVICES};
    use crate::Json;
    use crate::Json::Num;
    use std::net::TcpListener;

    fn record(name: &str, rrtype: &str, extra: Vec<(&str, Json)>) -> Json {
        let mut fields = vec![("name", crate::s(name)), ("rrtype", crate::s(rrtype))];
        fields.extend(extra);
        crate::obj(fields)
    }

    fn srv(name: &str, target: &str, port: u16) -> Json {
        record(name, "SRV", vec![("target", crate::s(target)), ("port", Num(port.to_string()))])
    }

    fn address(name: &str, address: &str) -> Json {
        record(name, "A", vec![("address", crate::s(address))])
    }

    fn field(item: &Json, key: &str) -> String {
        match item.get(key) {
            Ok(Json::Num(raw)) | Ok(Json::Str(raw)) => raw.trim().to_owned(),
            _ => String::new(),
        }
    }

    /// The census jobs are built from the remote-access records a discovery
    /// states: an SRV record names the port and the target, and the address
    /// record the discovery states for the target becomes the address the
    /// job connects to. A record that announces no remote-access service
    /// states no job, and a repeated announcement states one job.
    #[test]
    fn census_jobs_are_built_from_remote_access_records() {
        let found = vec![
            srv("box._ssh._tcp.local", "box.local", 22),
            address("box.local", "192.168.4.50"),
            srv("phone._adb._tcp.local", "phone.local", 5555),
            srv("tv._http._tcp.local", "tv.local", 8001),
            srv("box._ssh._tcp.local", "box.local", 22),
        ];
        let jobs = census_jobs(&found);
        assert_eq!(jobs.len(), 2, "one job per distinct remote-access announcement: {jobs:?}");
        let ssh = jobs.iter().find(|job| field(job, "service") == "_ssh._tcp.local").expect("the ssh job");
        assert_eq!(field(ssh, "host"), "192.168.4.50", "the stated address record carries the connection");
        assert_eq!(field(ssh, "target"), "box.local", "the announced target is kept as the stated fact");
        assert_eq!(field(ssh, "port"), "22");
        let adb = jobs.iter().find(|job| field(job, "service") == "_adb._tcp.local").expect("the adb job");
        assert_eq!(field(adb, "host"), "phone.local", "a target without an address record stays the target");
        assert_eq!(field(adb, "port"), "5555");
        assert!(jobs.iter().all(|job| field(job, "service") != "_http._tcp.local"), "an http announcement states no job");
    }

    /// Every census job is verified with a real connection: the row carries
    /// what the connection answered. The base discovery recorded the
    /// announcements and ran no connection per job, so no row existed.
    #[test]
    fn census_verifies_each_job_with_a_real_connection() {
        let open = TcpListener::bind("127.0.0.1:0").expect("an open listener");
        let open_port = open.local_addr().expect("the listener address").port();
        std::thread::spawn(move || {
            for stream in open.incoming() {
                let _ = stream;
            }
        });
        let closed = TcpListener::bind("127.0.0.1:0").expect("a closed listener");
        let closed_port = closed.local_addr().expect("the listener address").port();
        drop(closed);
        let found = vec![
            srv("device._ssh._tcp.local", "127.0.0.1", open_port),
            srv("dormant._adb._tcp.local", "127.0.0.1", closed_port),
        ];
        let rows = census(&found, 2000);
        assert_eq!(rows.len(), 2, "one row per job: {rows:?}");
        let verified = |row: &Json| row.get("verified").ok().and_then(|value| match value { crate::Json::Bool(flag) => Some(*flag), _ => None });
        let open_row = rows.iter().find(|row| field(row, "port") == open_port.to_string()).expect("the open row");
        assert_eq!(verified(open_row), Some(true), "an accepted connection verifies the job");
        let closed_row = rows.iter().find(|row| field(row, "port") == closed_port.to_string()).expect("the closed row");
        assert_eq!(verified(closed_row), Some(false), "a refusal does not verify the job");
    }

    /// The census budget bounds the census: the first job spends the budget
    /// timing out, and the job the budget no longer reaches is recorded as
    /// unverified with the reason, never counted as answered.
    #[test]
    fn the_census_budget_bounds_the_census() {
        // 192.0.2.1 does not answer, so the first job spends its whole
        // one-millisecond budget timing out before the second job starts.
        let found = vec![
            srv("box._ssh._tcp.local", "192.0.2.1", 22),
            srv("dormant._adb._tcp.local", "192.0.2.1", 22),
        ];
        let rows = census(&found, 1);
        assert_eq!(rows.len(), 2, "one row per job");
        let last = rows.last().expect("a row per job");
        let verified = last.get("verified").ok().and_then(|value| match value { crate::Json::Bool(flag) => Some(*flag), _ => None });
        assert_eq!(verified, Some(false), "a job the budget no longer reaches is unverified");
        let detail = field(last, "detail");
        assert!(detail.contains("budget"), "the row names why it is unverified: {detail}");
    }

    /// The census service list is the two remote-access announcements; no
    /// product is named among them.
    #[test]
    fn the_census_services_are_protocol_names() {
        assert_eq!(CENSUS_SERVICES, ["_ssh._tcp.local", "_adb._tcp.local"]);
        assert_eq!(super::census_service("_ssh._tcp.local"), Some("_ssh._tcp.local"));
        assert_eq!(super::census_service("box._adb._tcp.local"), Some("_adb._tcp.local"));
        assert_eq!(super::census_service("tv._http._tcp.local"), None);
    }

    /// The production entry point carries the census: a discovery call
    /// answers with the census key and its count, so the census is part of
    /// the tool output and not an artifact beside it.
    #[test]
    fn the_discovery_output_carries_the_census() {
        let arguments = crate::obj(vec![("wait_ms", Num("150".to_owned()))]);
        let result = super::call("discover_local_devices", &arguments);
        let Ok(result) = result else {
            // A host with no usable multicast interface refuses the
            // discovery itself; that is the tool's own error, named.
            let error = result.expect_err("the discovery either answers or names its refusal");
            assert!(error.contains("multicast"), "the refusal names the multicast condition: {error}");
            return;
        };
        let census = result.get("census").expect("the discovery output carries the census");
        let count = result.get("census_count").expect("the discovery output carries the census count");
        assert!(matches!(census, crate::Json::Arr(_)), "the census is an array: {census:?}");
        assert!(matches!(count, crate::Json::Num(_)), "the census count is a number: {count:?}");
    }
}

#[cfg(test)]
mod posix_path_tests {
    use crate::Json;

    fn arguments(host: &str, port: u16, method: &str, path: &str) -> Json {
        crate::obj(vec![
            ("host", Json::Str(host.to_owned())),
            ("port", Json::Num(port.to_string())),
            ("method", Json::Str(method.to_owned())),
            ("path", Json::Str(path.to_owned())),
        ])
    }

    /// A POSIX absolute path is recognised as the device subject's request
    /// path: the call passes path validation and reaches the connection, and
    /// the error it answers with names the connection endpoint. The base
    /// refused nothing by name: its connection error named no endpoint.
    #[test]
    fn posix_absolute_paths_are_recognised() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a listener");
        let port = listener.local_addr().expect("the listener address").port();
        drop(listener);
        let error = super::call("device_http_request", &arguments("127.0.0.1", port, "GET", "/upnp/desc.xml"))
            .expect_err("a closed port refuses the connection");
        assert!(
            error.contains(&format!("127.0.0.1:{port}")),
            "the POSIX path passed validation and the error names the endpoint: {error}"
        );
        assert!(!error.contains("path argument"), "an absolute path is not refused: {error}");
    }

    /// A path that is not POSIX absolute is refused by name: the error names
    /// the path argument and the value received. A Windows-style path is not
    /// an HTTP request target, and the refusal says so.
    #[test]
    fn non_posix_paths_are_refused_by_name() {
        for path in ["upnp/desc.xml", "C:\\desc.xml", "\\\\server\\share\\desc.xml"] {
            let error = super::call("device_http_request", &arguments("127.0.0.1", 80, "GET", path))
                .expect_err("a relative or Windows path fails");
            assert!(error.contains("path argument"), "the error must name the path argument for {path}: {error}");
            assert!(error.contains(path), "the error must name the value received for {path}: {error}");
        }
    }
}

#[cfg(test)]
mod pinned_leaf_trust_tests {
    //! The generic pinned-leaf trust option on a non-TV channel.
    //!
    //! These tests drive the production call path of device_http_request
    //! over a real in-process TLS 1.3 fixture: a self-signed device
    //! certificate built by the product's own certificate builder,
    //! presented by the fixture server in core/tls_client.rs, and pinned
    //! by PEM text written to a real scratch/ fixture file and read back.
    //! The same request without the pin is refused by the system trust
    //! store, and a pin that is not the presented leaf is refused by name:
    //! the pin, not the environment, is what makes the request succeed.
    //! On the base the pin argument did not exist, so every one of these
    //! requests took the system-trust path and the pinned exchanges were
    //! impossible.

    use crate::tls_client::encoding::base64_encode;
    use crate::tls_client::trust_tests::{build_certificate, device_shape, now_seconds, test_key, TestServer};
    use std::net::TcpListener;

    /// The PEM text of one DER certificate, in the standard 64-column wire
    /// form the product's PEM parser reads.
    fn pem_of(der: &[u8]) -> String {
        let body = base64_encode(der);
        let mut lines: Vec<String> = Vec::new();
        for chunk in body.as_bytes().chunks(64) {
            lines.push(String::from_utf8_lossy(chunk).into_owned());
        }
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            lines.join("\n")
        )
    }

    /// This test family's own scratch directory under the worktree's
    /// scratch/ tree, named after the process so concurrent suite
    /// processes never share a fixture file.
    fn scratch_dir(tag: &str) -> std::path::PathBuf {
        let dir = crate::root_hygiene::designated_scratch(
            &std::env::current_dir().expect("the current directory"),
        )
        .join("gap71f")
        .join(format!("{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("the scratch directory");
        dir
    }

    /// The arguments of one HTTPS request to the fixture.
    fn https_arguments(port: u16, pin: &str) -> crate::Json {
        crate::obj(vec![
            ("host", crate::s("127.0.0.1")),
            ("port", crate::Json::Num(port.to_string())),
            ("method", crate::s("GET")),
            ("path", crate::s("/status")),
            ("scheme", crate::s("https")),
            ("pinned_cert_pem", crate::s(pin)),
        ])
    }

    /// The HTTP answer bytes of the fixture, with a marker body.
    fn http_answer(marker: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            marker.len(),
            marker
        )
        .into_bytes()
    }

    /// A non-TV channel takes the pinned-leaf trust option over a real TLS
    /// fixture: the production call completes a full HTTPS exchange against
    /// a self-signed leaf the system trust store does not know, and the
    /// answer carries the fixture's own marker. The pin is a real file
    /// under scratch/, written and read back.
    #[test]
    fn a_non_tv_channel_takes_pinned_leaf_trust_over_a_real_tls_fixture() {
        let now = now_seconds();
        let key = test_key();
        let certificate = build_certificate("device.lan", "device.lan", key, key, &device_shape(now));
        let pem = pem_of(&certificate);
        let dir = scratch_dir("pinned-leaf-trust");
        let pem_path = dir.join("leaf.pem");
        std::fs::write(&pem_path, pem.as_bytes()).expect("the pin fixture is written");
        let pin = std::fs::read_to_string(&pem_path).expect("the pin fixture is read back");

        let marker = "pinned-leaf-trust-fixture-marker";
        let server = TestServer::start_http(vec![certificate], http_answer(marker));
        let result = super::call("device_http_request", &https_arguments(server.port, &pin))
            .expect("the pinned HTTPS request completes");

        let response = match result.get("response") {
            Ok(crate::Json::Str(text)) => text.clone(),
            other => panic!("the result carries the response: {other:?}"),
        };
        assert!(response.contains(marker), "the fixture's own answer came back: {response}");
        match result.get("scheme") {
            Ok(crate::Json::Str(scheme)) => assert_eq!(scheme, "https", "the exchange is an HTTPS exchange"),
            other => panic!("the result carries the scheme: {other:?}"),
        }
        match result.get("tls_peer_certificates") {
            Ok(crate::Json::Arr(certificates)) => {
                assert!(!certificates.is_empty(), "the verified peer certificate is reported")
            }
            other => panic!("the result carries the peer certificate rows: {other:?}"),
        }
        let outcome = server.finish();
        assert!(matches!(outcome, Ok(Ok(()))), "the fixture server finished the exchange: {outcome:?}");
    }

    /// The control that makes the pin meaningful: the same request without
    /// the pin is refused, because the system trust store does not know the
    /// fixture's self-signed leaf. On the base this is the only behaviour
    /// the channel had — the pin argument did not exist, so every request
    /// took exactly this path.
    #[test]
    fn the_same_request_without_the_pin_is_refused_by_the_system_trust_store() {
        let now = now_seconds();
        let key = test_key();
        let certificate = build_certificate("device.lan", "device.lan", key, key, &device_shape(now));
        let server = TestServer::start_http(vec![certificate], http_answer("system-trust-control-fixture"));
        let arguments = crate::obj(vec![
            ("host", crate::s("127.0.0.1")),
            ("port", crate::Json::Num(server.port.to_string())),
            ("method", crate::s("GET")),
            ("path", crate::s("/status")),
            ("scheme", crate::s("https")),
        ]);
        let error = super::call("device_http_request", &arguments)
            .expect_err("the system trust store does not know the self-signed leaf");
        assert!(
            error.contains("HTTPS handshake failed"),
            "the refusal names the handshake: {error}"
        );
        let _ = server.finish();
    }

    /// A pin that is not the leaf the peer presents is refused by name: the
    /// second certificate carries a different random serial from the first,
    /// so the exact-leaf check fails while everything else about the
    /// exchange would have passed.
    #[test]
    fn a_pin_that_is_not_the_presented_leaf_is_refused_by_name() {
        let now = now_seconds();
        let key = test_key();
        let presented = build_certificate("device.lan", "device.lan", key, key, &device_shape(now));
        let pin = build_certificate("device.lan", "device.lan", key, key, &device_shape(now));
        assert_ne!(presented, pin, "the two certificates carry different random serials");
        let pin_pem = pem_of(&pin);
        let server = TestServer::start_http(vec![presented], http_answer("mismatch-pin-control-fixture"));
        let error = super::call("device_http_request", &https_arguments(server.port, &pin_pem))
            .expect_err("the mismatched pin is refused");
        assert!(
            error.contains("not the pinned certificate"),
            "the refusal names the pin mismatch: {error}"
        );
        let _ = server.finish();
    }

    /// The pin holds the peer of an HTTPS request: on a clear-text request
    /// it is refused rather than quietly ignored, because a clear-text
    /// request has no peer certificate to hold.
    #[test]
    fn pinned_cert_pem_on_a_clear_text_request_is_refused() {
        let now = now_seconds();
        let key = test_key();
        let certificate = build_certificate("device.lan", "device.lan", key, key, &device_shape(now));
        let pin_pem = pem_of(&certificate);
        let listener = TcpListener::bind("127.0.0.1:0").expect("a listener");
        let port = listener.local_addr().expect("the listener address").port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let _ = stream;
            }
        });
        let arguments = crate::obj(vec![
            ("host", crate::s("127.0.0.1")),
            ("port", crate::Json::Num(port.to_string())),
            ("method", crate::s("GET")),
            ("path", crate::s("/status")),
            ("scheme", crate::s("http")),
            ("pinned_cert_pem", crate::s(&pin_pem)),
        ]);
        let error = super::call("device_http_request", &arguments)
            .expect_err("the clear-text request refuses the pin");
        assert!(
            error.contains("clear-text"),
            "the refusal names the clear-text condition: {error}"
        );
    }
}
