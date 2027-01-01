//! Local network interfaces with the prefix length each one reports.
//!
//! The prefix comes from the operating system, never from an assumed subnet
//! size. Windows exposes the on-link prefix on every unicast address entry;
//! POSIX systems expose the netmask, whose population count is the prefix.

use crate::{obj, s, Json};
use crate::Json::*;
use std::net::Ipv4Addr;

/// The host candidates of one link, and how many the limit left out.
pub struct HostExpansion {
    /// The candidates that were taken.
    pub addresses: Vec<Ipv4Addr>,
    /// The candidates the limit left out.
    pub omitted: u64,
}

impl HostExpansion {
    fn empty() -> HostExpansion {
        HostExpansion { addresses: Vec::new(), omitted: 0 }
    }
}

pub struct Interface {
    pub name: String,
    pub description: String,
    pub index: u32,
    pub address: Ipv4Addr,
    pub prefix_length: u8,
    pub netmask: Ipv4Addr,
    pub gateway: Option<Ipv4Addr>,
    pub kind: &'static str,
    pub state: &'static str,
}

impl Interface {
    pub fn network(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.address) & u32::from(self.netmask))
    }

    pub fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.network()) | !u32::from(self.netmask))
    }

    /// Usable addresses on this link. A point-to-point or host route has none.
    pub fn host_count(&self) -> u64 {
        let host_bits = 32u32.saturating_sub(self.prefix_length as u32);
        if host_bits == 0 || host_bits >= 32 {
            return 0;
        }
        (1u64 << host_bits).saturating_sub(2)
    }

    /// The host candidates this link offers, at most `limit` of them.
    ///
    /// A link that advertises more addresses than the caller may hold is cut
    /// here rather than expanded in full, so a wide prefix costs memory in
    /// proportion to the limit and not in proportion to the prefix.
    pub fn host_addresses(&self, limit: u64) -> HostExpansion {
        let host_bits = 32u32.saturating_sub(self.prefix_length as u32);
        if host_bits == 0 || host_bits >= 32 {
            return HostExpansion::empty();
        }
        let first = u32::from(self.network()).wrapping_add(1);
        let last = u32::from(self.broadcast()).wrapping_sub(1);
        if last < first {
            return HostExpansion::empty();
        }
        let span = u64::from(last - first) + 1;
        let own = u32::from(self.address);
        // The address of the interface itself is never a candidate host.
        let candidates = span.saturating_sub(u64::from(own >= first && own <= last));
        let take = limit.min(candidates);
        let mut addresses = Vec::with_capacity(take as usize);
        let mut raw = first;
        while raw <= last && (addresses.len() as u64) < take {
            let address = Ipv4Addr::from(raw);
            if address != self.address {
                addresses.push(address);
            }
            match raw.checked_add(1) {
                Some(next) => raw = next,
                None => break,
            }
        }
        let omitted = candidates - (addresses.len() as u64);
        HostExpansion { addresses, omitted }
    }

    pub fn to_json(&self) -> Json {
        obj(vec![
            ("name", s(&self.name)),
            ("description", s(&self.description)),
            ("index", Num(self.index.to_string())),
            ("address", s(&self.address.to_string())),
            ("prefix_length", Num(self.prefix_length.to_string())),
            ("netmask", s(&self.netmask.to_string())),
            ("network", s(&self.network().to_string())),
            ("broadcast", s(&self.broadcast().to_string())),
            ("on_link_hosts", Num(self.host_count().to_string())),
            ("gateway", match self.gateway { Some(address) => s(&address.to_string()), None => Null }),
            ("kind", s(self.kind)),
            ("state", s(self.state)),
        ])
    }
}

fn kind_for(if_type: u32, name: &str, address: Ipv4Addr) -> &'static str {
    // An address from the loopback network settles the kind: the link is the
    // loopback link, whatever the system calls the interface and whatever
    // link-layer type the system reports for it. The name of the interface
    // is not a reliable signal, because the loopback link is named "lo" on
    // Linux and "lo0" on macOS, and an administrator may rename it.
    if address.is_loopback() {
        return "loopback";
    }
    match if_type {
        // The interface type is the IANA interface type. The software
        // loopback type is 24 in that registry; the loopback device of the
        // Linux kernel carries the link-layer type 772, which is a different
        // registry and never reaches this function.
        24 => "loopback",
        71 | 94 | 189 => "wireless",
        6 | 237 => "ethernet",
        131 => "tunnel",
        23 | 33 => "point-to-point",
        _ => {
            let lowered = name.to_ascii_lowercase();
            if lowered == "lo" || lowered.contains("loopback") {
                "loopback"
            } else if lowered.contains("wi-fi") || lowered.contains("wireless") {
                "wireless"
            } else if lowered.contains("ethernet") {
                "ethernet"
            } else if lowered.contains("tunnel") {
                "tunnel"
            } else {
                "other"
            }
        }
    }
}

fn state_for(oper_status: u32) -> &'static str {
    match oper_status {
        1 => "up",
        2 => "down",
        _ => "unknown",
    }
}

#[cfg(windows)]
fn wide_text(pointer: *mut u16) -> String {
    if pointer.is_null() {
        return String::new();
    }
    let mut units = Vec::new();
    unsafe {
        let mut at = pointer;
        while *at != 0 {
            units.push(*at);
            at = at.add(1);
        }
    }
    String::from_utf16_lossy(&units)
}

#[cfg(windows)]
pub fn local_interfaces() -> Vec<Interface> {
    use std::os::raw::{c_ulong, c_void};

    #[repr(C)]
    struct SockAddr {
        family: u16,
        data: [u8; 14],
    }
    #[repr(C)]
    struct SocketAddress {
        sockaddr: *mut SockAddr,
        length: i32,
    }
    #[repr(C)]
    struct UnicastAddress {
        length: u32,
        flags: u32,
        next: *mut UnicastAddress,
        address: SocketAddress,
        prefix_origin: u32,
        suffix_origin: u32,
        dad_state: u32,
        valid_lifetime: u32,
        preferred_lifetime: u32,
        lease_lifetime: u32,
        on_link_prefix_length: u8,
    }
    #[repr(C)]
    struct GatewayAddress {
        length: u32,
        flags: u32,
        next: *mut GatewayAddress,
        address: SocketAddress,
    }
    #[repr(C)]
    struct AdapterAddresses {
        length: u32,
        if_index: u32,
        next: *mut AdapterAddresses,
        adapter_name: *mut i8,
        first_unicast: *mut UnicastAddress,
        first_anycast: *mut c_void,
        first_multicast: *mut c_void,
        first_dns: *mut c_void,
        dns_suffix: *mut u16,
        description: *mut u16,
        friendly_name: *mut u16,
        physical_address: [u8; 8],
        physical_address_length: u32,
        flags: u32,
        mtu: u32,
        if_type: u32,
        oper_status: u32,
        ipv6_if_index: u32,
        zone_indices: [u32; 16],
        first_prefix: *mut c_void,
        transmit_link_speed: u64,
        receive_link_speed: u64,
        first_wins: *mut c_void,
        first_gateway: *mut GatewayAddress,
    }

    // The same system call is declared in another lane with a shorter
    // structure; both declarations name one system function.
    #[allow(clashing_extern_declarations)]
    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        #[link_name = "GetAdaptersAddresses"]
        fn get_adapters_addresses(
            family: u32,
            flags: u32,
            reserved: *mut c_void,
            addresses: *mut AdapterAddresses,
            size: *mut u32,
        ) -> c_ulong;
    }

    const AF_INET: u32 = 2;
    const ERROR_BUFFER_OVERFLOW: c_ulong = 111;
    const MAX_ADAPTER_ADDRESS_LENGTH: usize = 8;

    let mut size: u32 = 15000;
    let mut storage: Vec<u64>;
    let mut adapter: *mut AdapterAddresses;
    unsafe {
        let status = get_adapters_addresses(AF_INET, 0, std::ptr::null_mut(), std::ptr::null_mut(), &mut size);
        if status != ERROR_BUFFER_OVERFLOW {
            return Vec::new();
        }
        storage = vec![0u64; (size as usize + 7) / 8];
        adapter = storage.as_mut_ptr() as *mut AdapterAddresses;
        if get_adapters_addresses(AF_INET, 0, std::ptr::null_mut(), adapter, &mut size) != 0 {
            return Vec::new();
        }
    }

    let mut out = Vec::new();
    unsafe {
        while !adapter.is_null() {
            let row = &*adapter;
            let name = wide_text(row.friendly_name);
            let description = wide_text(row.description);
            let state = state_for(row.oper_status);
            let index = row.if_index;
            let mut gateway = None;
            let mut gate = row.first_gateway;
            while !gate.is_null() {
                let entry = &*gate;
                if !entry.address.sockaddr.is_null() {
                    let sa = &*entry.address.sockaddr;
                    if sa.family == 2 && sa.data.len() >= 6 {
                        gateway = Some(Ipv4Addr::new(sa.data[2], sa.data[3], sa.data[4], sa.data[5]));
                        break;
                    }
                }
                gate = entry.next;
            }
            let mut unicast = row.first_unicast;
            while !unicast.is_null() {
                let entry = &*unicast;
                if !entry.address.sockaddr.is_null() {
                    let sa = &*entry.address.sockaddr;
                    if sa.family == 2 && sa.data.len() >= 6 {
                        let address = Ipv4Addr::new(sa.data[2], sa.data[3], sa.data[4], sa.data[5]);
                        let prefix = entry.on_link_prefix_length;
                        let netmask = netmask_for(prefix);
                        out.push(Interface {
                            name: name.clone(),
                            description: description.clone(),
                            index,
                            address,
                            prefix_length: prefix.min(32),
                            netmask,
                            gateway,
                            kind: kind_for(row.if_type, &name, address),
                            state,
                        });
                    }
                }
                unicast = entry.next;
            }
            adapter = row.next;
        }
    }
    let _ = MAX_ADAPTER_ADDRESS_LENGTH;
    out
}

fn netmask_for(prefix: u8) -> Ipv4Addr {
    let bits = prefix.min(32) as u32;
    let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
    Ipv4Addr::from(mask)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn local_interfaces() -> Vec<Interface> {
    use std::os::raw::{c_char, c_int, c_uint, c_void};

    #[cfg(target_os = "linux")]
    #[repr(C)]
    struct IfAddrs {
        next: *mut IfAddrs,
        name: *mut c_char,
        flags: c_uint,
        addr: *mut SockAddr,
        netmask: *mut SockAddr,
        destination: *mut SockAddr,
        data: *mut c_void,
    }
    #[cfg(target_os = "macos")]
    #[repr(C)]
    struct IfAddrs {
        next: *mut IfAddrs,
        name: *mut c_char,
        flags: c_uint,
        addr: *mut SockAddr,
        netmask: *mut SockAddr,
        destination: *mut SockAddr,
        data: *mut c_void,
    }
    #[cfg(target_os = "linux")]
    #[repr(C)]
    struct SockAddr {
        family: u16,
        data: [u8; 14],
    }
    #[cfg(target_os = "macos")]
    #[repr(C)]
    struct SockAddr {
        length: u8,
        family: u8,
        data: [u8; 14],
    }

    unsafe extern "C" {
        fn getifaddrs(out: *mut *mut IfAddrs) -> c_int;
        fn freeifaddrs(list: *mut IfAddrs);
        fn if_nametoindex(name: *const c_char) -> c_uint;
    }

    let mut head: *mut IfAddrs = std::ptr::null_mut();
    unsafe {
        if getifaddrs(&mut head) != 0 {
            return Vec::new();
        }
    }
    let mut out: Vec<Interface> = Vec::new();
    unsafe {
        let mut current = head;
        while !current.is_null() {
            let item = &*current;
            let up = item.flags & 1 != 0;
            // The running flag says the link is operational: the kernel sets
            // it on a link that carries traffic. A link that is up and running
            // is a link this host reaches the network through, so it is the
            // link the survey reports. Read the other way round, the survey
            // reported the links that are up but idle and dropped every link
            // that was in use, the loopback link among them.
            let running = item.flags & 64 != 0;
            if up && running && !item.addr.is_null() && !item.netmask.is_null() {
                let address_struct = &*item.addr;
                let family = address_struct.family;
                #[cfg(target_os = "linux")]
                let family = if family == 2 { 2 } else { family };
                #[cfg(target_os = "macos")]
                let family = if family == 2 { 2 } else { family };
                if family == 2 {
                    let bytes = &address_struct.data[2..6];
                    let address = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
                    let mask_struct = &*item.netmask;
                    let mask_bytes = &mask_struct.data[2..6];
                    // The netmask is held in network byte order, the order the
                    // address is held in as well. Read as a little-endian
                    // number, the bytes of the mask are swapped: the prefix
                    // length stays right, because the count of the bits does
                    // not change, but the mask itself becomes another mask and
                    // with it the network and the broadcast of the link. A
                    // 172.17.0.1 on a 255.255.0.0 mask would then read as a
                    // 0.0.255.255 mask, and the host range of that link would
                    // run over the whole address space instead of over its own
                    // network.
                    let mask = u32::from_be_bytes([mask_bytes[0], mask_bytes[1], mask_bytes[2], mask_bytes[3]]);
                    let prefix = mask.count_ones() as u8;
                    let name = if item.name.is_null() {
                        String::new()
                    } else {
                        std::ffi::CStr::from_ptr(item.name).to_string_lossy().into_owned()
                    };
                    let index = if item.name.is_null() { 0 } else { if_nametoindex(item.name) };
                    let kind = kind_for(0, &name, address);
                    let state = if up { "up" } else { "down" };
                    let netmask = Ipv4Addr::from(mask);
                    out.push(Interface {
                        name,
                        description: String::new(),
                        index,
                        address,
                        prefix_length: prefix.min(32),
                        netmask,
                        gateway: None,
                        kind,
                        state,
                    });
                }
            }
            current = item.next;
        }
        freeifaddrs(head);
    }
    out
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub fn local_interfaces() -> Vec<Interface> {
    Vec::new()
}
