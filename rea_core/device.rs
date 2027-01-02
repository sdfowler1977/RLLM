//! General connected-device observation. Not tied to any one kind of hardware:
//! it enumerates what is attached to this host and writes a report file so
//! inspect/read/reconstruct and the recursive inquiry reason over it like any
//! other observation. On Windows it reads the live PnP device tree (which
//! includes USB); on other hosts it walks the system device tree. Enumeration is
//! read-only; it reports what it can see and names what it cannot, rather than
//! refusing.
use super::*;

#[derive(Clone, Debug)]
pub(crate) struct UsbDevice {
    pub name: String,
    pub manufacturer: String,
    pub hardware_id: String,
    pub vid: String,
    pub pid: String,
    pub serial: String,
    pub instance_path: String,
    pub devpath: String,
    pub serial_ports: Vec<String>,
}

pub(crate) fn usb_devices() -> (Vec<UsbDevice>, Option<String>) {
    #[cfg(windows)] { return win::present_usb_devices(); }
    #[cfg(target_os = "linux")] { return linux_usb_devices(); }
    #[cfg(not(any(windows, target_os = "linux")))] { (Vec::new(), Some("Native USB inventory is unavailable on this operating system.".into())) }
}

#[cfg(not(windows))]
fn linux_usb_devices() -> (Vec<UsbDevice>, Option<String>) {
    let entries = match fs::read_dir("/sys/bus/usb/devices") {
        Ok(entries) => entries,
        Err(error) => return (Vec::new(), Some(format!("Cannot read /sys/bus/usb/devices: {error}"))),
    };
    let mut devices = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let read = |field: &str| fs::read_to_string(path.join(field)).map(|value| value.trim().to_owned()).unwrap_or_default();
        let vid = read("idVendor");
        let pid = read("idProduct");
        if vid.is_empty() || pid.is_empty() { continue; }
        let instance = entry.file_name().to_string_lossy().into_owned();
        let mut serial_ports = Vec::new();
        if let Ok(nodes) = fs::read_dir("/sys/class/tty") {
            for node in nodes.flatten() {
                let name = node.file_name().to_string_lossy().into_owned();
                if !(name.starts_with("ttyUSB") || name.starts_with("ttyACM")) { continue; }
                let device_path = match fs::canonicalize(node.path().join("device")) { Ok(path) => path, Err(_) => continue };
                if device_path.starts_with(&path) { serial_ports.push(format!("/dev/{name}")); }
            }
        }
        serial_ports.sort(); serial_ports.dedup();
        let product = read("product");
        devices.push(UsbDevice {
            name: if product.is_empty() { instance.clone() } else { product },
            manufacturer: read("manufacturer"), hardware_id: format!("USB\\VID_{vid}&PID_{pid}"),
            vid, pid, serial: read("serial"), instance_path: path.to_string_lossy().into_owned(),
            devpath: read("devpath"), serial_ports,
        });
    }
    devices.sort_by(|a,b| a.instance_path.cmp(&b.instance_path));
    (devices, None)
}

pub(super) fn connected_text() -> String {
    enumerate(&|| false)
}

#[cfg(windows)]
fn enumerate(cancelled: &impl Fn() -> bool) -> String {
    let mut out = String::from("Device observation: connected devices (Windows PnP tree)\n\n");
    let devices = win::present_devices(cancelled);
    out.push_str(&format!("Devices present: {}\n\n", devices.len()));
    for (i, d) in devices.iter().enumerate() {
        out.push_str(&format!("[{}] {}\n", i + 1, d.name));
        if !d.manufacturer.is_empty() { out.push_str(&format!("    manufacturer: {}\n", d.manufacturer)); }
        if !d.hardware_id.is_empty() { out.push_str(&format!("    hardware id:  {}\n", d.hardware_id)); }
    }
    out
}

#[cfg(not(windows))]
fn enumerate(cancelled: &impl Fn() -> bool) -> String {
    let mut out = String::from("Device observation: connected devices (system device tree)\n\n");
    let mut count = 0usize;
    // USB devices as exposed by the kernel; use the same structured records
    // exported to the owner-device tools.
    let (devices, unavailable) = linux_usb_devices();
    if unavailable.is_none() {
        out.push_str("USB devices (/sys/bus/usb/devices):\n");
        for device in devices.iter().take_while(|_| !cancelled()) {
            count += 1;
            out.push_str(&format!("  {} {}:{} {} {}\n", device.instance_path, device.vid, device.pid, device.manufacturer, device.name));
        }
        out.push('\n');
    } else {
        out.push_str(&format!("{}\n\n", unavailable.unwrap()));
    }
    // Character devices commonly used for serial/attached hardware.
    if let Ok(entries) = fs::read_dir("/dev") {
        let mut serial = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("ttyUSB") || name.starts_with("ttyACM") || name.starts_with("ttyS") { serial.push(name); }
        }
        if !serial.is_empty() { serial.sort(); out.push_str(&format!("Serial devices (/dev): {}\n", serial.join(", "))); }
    }
    out.push_str(&format!("\nUSB devices listed: {count}\n"));
    out
}

#[cfg(windows)]
mod win {
    pub struct Device { pub name: String, pub manufacturer: String, pub hardware_id: String }

    fn usb_ids(hardware_id: &str) -> (String, String) {
        let upper = hardware_id.to_ascii_uppercase();
        let find = |needle: &str| upper.find(needle).and_then(|at| upper.get(at + needle.len()..at + needle.len() + 4)).map(str::to_owned).unwrap_or_default();
        (find("VID_"), find("PID_"))
    }

    #[repr(C)]
    struct Guid { d1: u32, d2: u16, d3: u16, d4: [u8; 8] }
    #[repr(C)]
    struct DevInfoData { cb_size: u32, class_guid: Guid, dev_inst: u32, reserved: usize }

    #[link(name = "setupapi")]
    extern "system" {
        fn SetupDiGetClassDevsW(class: *const Guid, enumerator: *const u16, parent: isize, flags: u32) -> isize;
        fn SetupDiEnumDeviceInfo(set: isize, index: u32, data: *mut DevInfoData) -> i32;
        fn SetupDiGetDeviceRegistryPropertyW(set: isize, data: *mut DevInfoData, property: u32, reg_type: *mut u32, buf: *mut u8, size: u32, required: *mut u32) -> i32;
        fn SetupDiGetDeviceInstanceIdW(set: isize, data: *mut DevInfoData, id: *mut u16, size: u32, required: *mut u32) -> i32;
        fn SetupDiDestroyDeviceInfoList(set: isize) -> i32;
    }

    const DIGCF_PRESENT: u32 = 0x2;
    const DIGCF_ALLCLASSES: u32 = 0x4;
    const SPDRP_DEVICEDESC: u32 = 0x0;
    const SPDRP_HARDWAREID: u32 = 0x1;
    const SPDRP_FRIENDLYNAME: u32 = 0xC;
    const SPDRP_MFG: u32 = 0xB;
    const INVALID_HANDLE: isize = -1;

    fn property(set: isize, data: *mut DevInfoData, id: u32, multi: bool) -> String {
        let mut buf = vec![0u8; 2048];
        let mut required = 0u32;
        let ok = unsafe { SetupDiGetDeviceRegistryPropertyW(set, data, id, std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32, &mut required) };
        if ok == 0 { return String::new(); }
        let len = (required as usize / 2).min(buf.len() / 2);
        let units: Vec<u16> = (0..len).map(|i| u16::from_le_bytes([buf[i * 2], buf[i * 2 + 1]])).collect();
        if multi {
            // REG_MULTI_SZ: null-separated list, double-null terminated.
            units.split(|u| *u == 0).filter(|s| !s.is_empty()).map(|s| String::from_utf16_lossy(s)).collect::<Vec<_>>().join("; ")
        } else {
            let end = units.iter().position(|u| *u == 0).unwrap_or(units.len());
            String::from_utf16_lossy(&units[..end])
        }
    }

    fn instance_path(set: isize, data: *mut DevInfoData) -> String {
        let mut buf = vec![0u16; 2048]; let mut required = 0u32;
        if unsafe { SetupDiGetDeviceInstanceIdW(set, data, buf.as_mut_ptr(), buf.len() as u32, &mut required) } == 0 { return String::new(); }
        let end = buf.iter().position(|v| *v == 0).unwrap_or(buf.len()); String::from_utf16_lossy(&buf[..end])
    }

    pub fn present_devices(cancelled: &impl Fn() -> bool) -> Vec<Device> {
        let mut devices = Vec::new();
        let set = unsafe { SetupDiGetClassDevsW(std::ptr::null(), std::ptr::null(), 0, DIGCF_PRESENT | DIGCF_ALLCLASSES) };
        if set == INVALID_HANDLE || set == 0 { return devices; }
        let mut index = 0u32;
        loop {
            if cancelled() || index > 65535 { break; }
            let mut data = DevInfoData { cb_size: std::mem::size_of::<DevInfoData>() as u32, class_guid: Guid { d1: 0, d2: 0, d3: 0, d4: [0; 8] }, dev_inst: 0, reserved: 0 };
            if unsafe { SetupDiEnumDeviceInfo(set, index, &mut data) } == 0 { break; }
            index += 1;
            let friendly = property(set, &mut data, SPDRP_FRIENDLYNAME, false);
            let name = if friendly.is_empty() { property(set, &mut data, SPDRP_DEVICEDESC, false) } else { friendly };
            if name.is_empty() { continue; }
            devices.push(Device {
                name,
                manufacturer: property(set, &mut data, SPDRP_MFG, false),
                hardware_id: property(set, &mut data, SPDRP_HARDWAREID, true),
            });
        }
        unsafe { SetupDiDestroyDeviceInfoList(set) };
        devices
    }

    pub fn present_usb_devices() -> (Vec<super::UsbDevice>, Option<String>) {
        let mut devices = Vec::new();
        let set = unsafe { SetupDiGetClassDevsW(std::ptr::null(), std::ptr::null(), 0, DIGCF_PRESENT | DIGCF_ALLCLASSES) };
        if set == INVALID_HANDLE || set == 0 { return (devices, Some("Windows SetupAPI could not enumerate present devices.".into())); }
        let mut index = 0u32;
        loop {
            if index > 65535 { break; }
            let mut data = DevInfoData { cb_size: std::mem::size_of::<DevInfoData>() as u32, class_guid: Guid { d1: 0, d2: 0, d3: 0, d4: [0; 8] }, dev_inst: 0, reserved: 0 };
            if unsafe { SetupDiEnumDeviceInfo(set, index, &mut data) } == 0 { break; }
            index += 1;
            let hardware_id = property(set, &mut data, SPDRP_HARDWAREID, true);
            let instance = instance_path(set, &mut data);
            let usb = hardware_id.split("; ").chain(std::iter::once(instance.as_str())).any(|id| {
                let upper = id.to_ascii_uppercase(); upper.starts_with("USB\\") || upper.starts_with("USBSTOR\\")
            });
            if !usb { continue; }
            let friendly = property(set, &mut data, SPDRP_FRIENDLYNAME, false);
            let name = if friendly.is_empty() { property(set, &mut data, SPDRP_DEVICEDESC, false) } else { friendly };
            let (vid, pid) = usb_ids(&hardware_id);
            let serial = instance.rsplit('\\').next().unwrap_or("").to_owned();
            devices.push(super::UsbDevice { name, manufacturer: property(set, &mut data, SPDRP_MFG, false), hardware_id, vid, pid, serial, instance_path: instance, devpath: String::new(), serial_ports: Vec::new() });
        }
        unsafe { SetupDiDestroyDeviceInfoList(set) };
        (devices, None)
    }
}

