//! The USB protocol model recovered from a capture.
//!
//! Every fact in this model is an observation of the capture: endpoints are
//! the endpoint addresses the URBs travel, transfer types are the types the
//! capture labels, control requests are the setup packets that were sent,
//! and the payload structure is inferred from the payload bytes themselves.
//! Nothing is defaulted: a fact the capture does not carry is absent and the
//! model says so.
//!
//! The one inference rule that is not a pure observation is the
//! setup-to-data attribution: a control data record travels after its setup
//! record (in USBPcap as a later stage packet, in usbmon as the completion
//! of the submission), and this model attributes the next data record of a
//! control transfer to the most recent setup packet. The rule is stated on
//! the protocol report so a reader can judge it.

use super::capture::{CaptureFacts, Setup, Urb};

/// One endpoint as observed in the capture.
#[derive(Clone, Debug)]
pub struct EndpointModel {
    /// The endpoint address byte, direction bit included.
    pub address: u8,
    pub number: u8,
    pub direction_in: bool,
    /// isochronous, interrupt, control or bulk.
    pub transfer_type: String,
    /// Transfers observed: every USBPcap URB record of the endpoint, or the
    /// usbmon submissions of it.
    pub transfers: u64,
    /// Records of this endpoint that carried payload bytes.
    pub data_samples: u64,
    pub data_bytes: u64,
    pub min_payload_len: Option<u64>,
    pub max_payload_len: Option<u64>,
    /// The payload structure, for a non-control endpoint with at least two
    /// payload samples.
    pub payload: Option<PayloadStructure>,
}

/// The structure inferred from the payload bytes of one endpoint.
#[derive(Clone, Debug)]
pub struct PayloadStructure {
    pub samples: u64,
    pub fixed_length: Option<u64>,
    /// The bytes identical across every sample, from offset 0.
    pub constant_prefix: Vec<u8>,
    pub counter: Option<CounterFacts>,
    pub crc: Option<CrcFacts>,
    /// The offsets whose bytes are not identical across every sample.
    pub varying_offsets: Vec<u64>,
    pub varying_offsets_total: u64,
}

#[derive(Clone, Debug)]
pub struct CounterFacts {
    pub offset: u64,
    pub width: u64,
    /// True when every sample's value is strictly greater than the previous.
    pub monotonic_increasing: bool,
    pub first: u64,
    pub last: u64,
}

#[derive(Clone, Debug)]
pub struct CrcFacts {
    /// CRC-16/XMODEM, CRC-16/CCITT-FALSE, CRC-16/ARC, CRC-32 or CRC-32C.
    pub algorithm: String,
    /// The offset of the check bytes within each payload.
    pub offset: u64,
    /// The width of the check bytes, 2 or 4.
    pub width: u64,
    /// The samples the check matched, out of the samples checked.
    pub coverage: u64,
}

/// One control request as observed in the capture.
#[derive(Clone, Debug)]
pub struct ControlRequestModel {
    pub bm_request_type: u8,
    pub b_request: u8,
    pub direction_in: bool,
    /// standard, class or vendor.
    pub request_type: &'static str,
    /// The standard request name, for a standard request.
    pub standard_name: Option<&'static str>,
    pub observations: u64,
    /// The wValue observations, first seen order, bounded.
    pub w_values: Vec<u16>,
    pub w_indices: Vec<u16>,
    pub w_lengths: Vec<u16>,
    pub frames: Vec<u64>,
}

/// One endpoint descriptor recovered from a configuration descriptor.
#[derive(Clone, Debug)]
pub struct EndpointDescriptor {
    pub address: u8,
    pub attributes: u8,
    pub max_packet_size: u16,
    pub interval: u8,
}

/// The configuration descriptor recovered from the capture.
#[derive(Clone, Debug)]
pub struct ConfigDescriptor {
    pub value: u8,
    pub total_length: u16,
    pub interfaces: u8,
    pub max_power_ma: u8,
    pub endpoints: Vec<EndpointDescriptor>,
}

/// One recovered descriptor string.
#[derive(Clone, Debug)]
pub struct DescriptorString {
    pub index: u16,
    pub text: String,
}

/// The device facts recovered from descriptor responses.
#[derive(Clone, Debug)]
pub struct DeviceFacts {
    pub vendor_id: Option<u16>,
    pub vendor_id_frame: Option<u64>,
    pub product_id: Option<u16>,
    pub product_id_frame: Option<u64>,
    pub bcd_usb: Option<u16>,
    pub device_class: Option<u8>,
    pub device_subclass: Option<u8>,
    pub device_protocol: Option<u8>,
    pub max_packet_size0: Option<u8>,
    pub num_configurations: Option<u8>,
    pub configuration: Option<ConfigDescriptor>,
    pub strings: Vec<DescriptorString>,
}

/// One step of the observed enumeration sequence.
#[derive(Clone, Debug)]
pub struct EnumEvent {
    pub frame: u64,
    pub action: String,
}

/// The polling facts of one interrupt endpoint.
#[derive(Clone, Debug)]
pub struct InterruptFacts {
    pub endpoint: u8,
    pub samples: u64,
    /// The median period between consecutive polls, in whole milliseconds.
    pub median_period_ms: Option<u64>,
    /// The observed periods, in milliseconds, bounded.
    pub periods_ms: Vec<u64>,
}

/// One attributed control data stage: the setup it answers and the bytes.
struct Attribution {
    setup: Setup,
    frame: u64,
    data: Vec<u8>,
}

/// The full protocol model of one capture.
pub struct ProtocolModel {
    pub capture_path: String,
    pub capture_sha256: String,
    pub capture_format: String,
    pub capture_linktype: u16,
    pub capture_linktype_name: String,
    pub capture_packets: u64,
    pub capture_urbs: u64,
    /// The first payload sample per endpoint, the frame template source.
    pub templates: Vec<(u8, Vec<u8>)>,
    pub device: DeviceFacts,
    pub endpoints: Vec<EndpointModel>,
    pub control_requests: Vec<ControlRequestModel>,
    pub enumeration: Vec<EnumEvent>,
    pub interrupt: Vec<InterruptFacts>,
    pub gaps: Vec<String>,
}

const STANDARD_REQUEST_NAMES: &[(u8, &str)] = &[
    (0x00, "GET_STATUS"),
    (0x01, "CLEAR_FEATURE"),
    (0x03, "SET_FEATURE"),
    (0x05, "SET_ADDRESS"),
    (0x06, "GET_DESCRIPTOR"),
    (0x07, "SET_DESCRIPTOR"),
    (0x08, "GET_CONFIGURATION"),
    (0x09, "SET_CONFIGURATION"),
    (0x0A, "GET_INTERFACE"),
    (0x0B, "SET_INTERFACE"),
    (0x0C, "SYNCH_FRAME"),
];

fn standard_name(b_request: u8) -> Option<&'static str> {
    STANDARD_REQUEST_NAMES
        .iter()
        .find(|(code, _)| *code == b_request)
        .map(|(_, name)| *name)
}

fn request_type_name(bm_request_type: u8) -> &'static str {
    match (bm_request_type & 0x60) >> 5 {
        1 => "class",
        2 => "vendor",
        _ => "standard",
    }
}

/// Build the protocol model from the recovered URB records.
pub fn build(facts: &CaptureFacts) -> ProtocolModel {
    let mut gaps = facts.gaps.clone();
    let attributions = attribute_control_data(&facts.urbs, &mut gaps);
    let device = recover_device(&attributions, &mut gaps);
    let mut endpoints = endpoint_models(&facts, &mut gaps);
    let control_requests = control_request_models(&facts.urbs);
    let enumeration = enumeration_events(&facts.urbs);
    let interrupt = interrupt_facts(&facts.urbs);
    let mut templates = Vec::new();
    for endpoint in &mut endpoints {
        if endpoint.transfer_type == "control" || endpoint.data_samples < 2 {
            continue;
        }
        let samples = payload_samples(&facts.urbs, endpoint.address);
        endpoint.payload = infer_payload_structure(&samples);
    }
    for address in &addresses_of(facts) {
        if let Some(sample) = first_payload_sample(&facts.urbs, *address) {
            templates.push((*address, sample));
        }
    }
    ProtocolModel {
        capture_path: facts.path.clone(),
        capture_sha256: facts.sha256.clone(),
        capture_format: facts.format.clone(),
        capture_linktype: facts.linktype,
        capture_linktype_name: facts.linktype_name.clone(),
        capture_packets: facts.packets,
        capture_urbs: facts.urbs.len() as u64,
        templates,
        device,
        endpoints,
        control_requests,
        enumeration,
        interrupt,
        gaps,
    }
}

fn addresses_of(facts: &CaptureFacts) -> Vec<u8> {
    let mut addresses: Vec<u8> = Vec::new();
    for urb in &facts.urbs {
        if !addresses.contains(&urb.endpoint) {
            addresses.push(urb.endpoint);
        }
    }
    addresses
}

fn first_payload_sample(urbs: &[Urb], endpoint: u8) -> Option<Vec<u8>> {
    urbs.iter()
        .find(|urb| urb.endpoint == endpoint && urb.transfer != 2 && !urb.data.is_empty())
        .map(|urb| urb.data.clone())
}

/// Attribute each control data record to the setup packet it answers: the
/// most recent setup of a control transfer. A record that carries both a
/// setup and data (a USBPcap setup packet with a bundled data stage) keeps
/// its own data.
fn attribute_control_data(urbs: &[Urb], gaps: &mut Vec<String>) -> Vec<Attribution> {
    let mut out = Vec::new();
    let mut current: Option<(Setup, u64)> = None;
    for urb in urbs {
        if urb.transfer != 2 {
            continue;
        }
        if urb.setup.is_some() {
            if !urb.data.is_empty() {
                out.push(Attribution { setup: urb_setup(urb), frame: urb.frame, data: urb.data.clone() });
            }
            current = Some((urb_setup(urb), urb.frame));
        } else if !urb.data.is_empty() {
            match &current {
                Some((setup, frame)) => {
                    out.push(Attribution { setup: setup.clone(), frame: *frame, data: urb.data.clone() });
                }
                None => gaps.push(format!(
                    "frame {} carries control data with no preceding setup packet; the data is not attributed.",
                    urb.frame
                )),
            }
        }
    }
    out
}

fn urb_setup(urb: &Urb) -> Setup {
    urb.setup.clone().expect("a setup record was checked")
}

/// Recover the device, configuration and string descriptors from the
/// attributed GET_DESCRIPTOR data stages.
fn recover_device(attributions: &[Attribution], gaps: &mut Vec<String>) -> DeviceFacts {
    let mut device = DeviceFacts {
        vendor_id: None,
        vendor_id_frame: None,
        product_id: None,
        product_id_frame: None,
        bcd_usb: None,
        device_class: None,
        device_subclass: None,
        device_protocol: None,
        max_packet_size0: None,
        num_configurations: None,
        configuration: None,
        strings: Vec::new(),
    };
    for attribution in attributions {
        let setup = &attribution.setup;
        if setup.b_request != 0x06 {
            continue;
        }
        let descriptor_type = setup.w_value >> 8;
        let descriptor_index = (setup.w_value & 0xFF) as u16;
        let data = &attribution.data;
        match descriptor_type {
            1 => {
                if data.len() < 18 {
                    gaps.push(format!(
                        "frame {} carries a {}-byte device descriptor response; the 18-byte layout does not fit.",
                        attribution.frame,
                        data.len()
                    ));
                    continue;
                }
                device.bcd_usb = Some(u16::from_le_bytes([data[2], data[3]]));
                device.device_class = Some(data[4]);
                device.device_subclass = Some(data[5]);
                device.device_protocol = Some(data[6]);
                device.max_packet_size0 = Some(data[7]);
                device.vendor_id = Some(u16::from_le_bytes([data[8], data[9]]));
                device.vendor_id_frame = Some(attribution.frame);
                device.product_id = Some(u16::from_le_bytes([data[10], data[11]]));
                device.product_id_frame = Some(attribution.frame);
                device.num_configurations = Some(data[17]);
            }
            2 => {
                if data.len() < 9 {
                    gaps.push(format!(
                        "frame {} carries a {}-byte configuration descriptor response; the 9-byte header does not fit.",
                        attribution.frame,
                        data.len()
                    ));
                    continue;
                }
                let total_length = u16::from_le_bytes([data[2], data[3]]);
                // The 9-byte configuration header: bNumInterfaces at 4,
                // bConfigurationValue at 5, bMaxPower at 8 (USB spec 9.6.6).
                // bMaxPower counts in 2 mA units, so the milliamphere figure
                // is the recovered byte doubled.
                let interfaces = data[4];
                let value = data[5];
                let max_power_ma = data[8].saturating_mul(2);
                let mut config = ConfigDescriptor {
                    value,
                    total_length,
                    interfaces,
                    max_power_ma,
                    endpoints: Vec::new(),
                };
                let limit = (total_length as usize).min(data.len());
                let mut offset = 9usize;
                let mut steps = 0usize;
                while offset < limit && steps < 64 {
                    steps += 1;
                    let descriptor_length = data[offset] as usize;
                    if descriptor_length < 2 || offset + descriptor_length > data.len() {
                        gaps.push(format!(
                            "frame {} carries a configuration descriptor tree that ends at byte {offset}.",
                            attribution.frame
                        ));
                        break;
                    }
                    match data[offset + 1] {
                        4 => {}
                        5 => {
                            if descriptor_length >= 7 {
                                config.endpoints.push(EndpointDescriptor {
                                    address: data[offset + 2],
                                    attributes: data[offset + 3],
                                    max_packet_size: u16::from_le_bytes([data[offset + 4], data[offset + 5]]),
                                    // bInterval is the last byte of the 7-byte
                                    // endpoint descriptor, at offset + 6.
                                    interval: data[offset + 6],
                                });
                            }
                        }
                        _ => {}
                    }
                    offset += descriptor_length;
                }
                device.configuration = Some(config);
            }
            3 => {
                if data.len() < 2 {
                    continue;
                }
                let length = data[0] as usize;
                if length < 2 || data.len() < length {
                    gaps.push(format!(
                        "frame {} carries a {}-byte string descriptor response with a length field of {length}.",
                        attribution.frame,
                        data.len()
                    ));
                    continue;
                }
                let mut text = String::new();
                let mut cursor = 2usize;
                let mut units = 0usize;
                while cursor + 1 < length && units < 256 {
                    units += 1;
                    let unit = u16::from_le_bytes([data[cursor], data[cursor + 1]]);
                    cursor += 2;
                    match char::from_u32(u32::from(unit)) {
                        Some(c) => text.push(c),
                        None => text.push('\u{fffd}'),
                    }
                }
                device.strings.push(DescriptorString { index: descriptor_index, text });
            }
            _ => {}
        }
    }
    device
}

/// The endpoint table: every endpoint address the URBs travel, with the
/// transfer type the capture labels.
fn endpoint_models(facts: &CaptureFacts, gaps: &mut Vec<String>) -> Vec<EndpointModel> {
    let mut addresses: Vec<u8> = Vec::new();
    for urb in &facts.urbs {
        if !addresses.contains(&urb.endpoint) {
            addresses.push(urb.endpoint);
        }
    }
    let mut models = Vec::new();
    for address in addresses {
        let rows: Vec<&Urb> = facts.urbs.iter().filter(|urb| urb.endpoint == address).collect();
        let transfer_names: Vec<String> = rows
            .iter()
            .filter(|urb| urb.transfer < 4)
            .map(|urb| match urb.transfer {
                0 => "isochronous",
                1 => "interrupt",
                2 => "control",
                _ => "bulk",
            })
            .map(String::from)
            .collect();
        let transfer_type = transfer_names.first().cloned().unwrap_or_else(|| "unknown".into());
        if transfer_names.iter().skip(1).any(|name| name != &transfer_type) {
            gaps.push(format!(
                "endpoint {address:#04x} carries more than one transfer type in the capture; the first observed is kept."
            ));
        }
        let is_usbmon = facts.linktype == 189 || facts.linktype == 220;
        let transfers = if transfer_type == "control" {
            // One control transfer per setup packet; the data and status
            // stage records of the same transfer are not separate transfers.
            rows.iter().filter(|urb| urb.setup.is_some()).count() as u64
        } else if is_usbmon {
            rows.iter().filter(|urb| urb.urb_type == Some('S')).count() as u64
        } else {
            rows.len() as u64
        };
        let data_rows: Vec<&Urb> = rows.iter().copied().filter(|urb| !urb.data.is_empty()).collect();
        let lengths: Vec<u64> = data_rows.iter().map(|urb| urb.data.len() as u64).collect();
        models.push(EndpointModel {
            address,
            number: address & 0x7F,
            direction_in: address & 0x80 != 0,
            transfer_type,
            transfers,
            data_samples: data_rows.len() as u64,
            data_bytes: lengths.iter().sum(),
            min_payload_len: if lengths.is_empty() { None } else { Some(*lengths.iter().min().unwrap()) },
            max_payload_len: if lengths.is_empty() { None } else { Some(*lengths.iter().max().unwrap()) },
            payload: None,
        });
    }
    models
}

/// The payload bytes seen on one endpoint, in capture order.
fn payload_samples(urbs: &[Urb], endpoint: u8) -> Vec<Vec<u8>> {
    urbs.iter()
        .filter(|urb| urb.endpoint == endpoint && urb.transfer != 2 && !urb.data.is_empty())
        .map(|urb| urb.data.clone())
        .collect()
}

/// The control request inventory: every distinct setup packet observed.
fn control_request_models(urbs: &[Urb]) -> Vec<ControlRequestModel> {
    let mut models: Vec<ControlRequestModel> = Vec::new();
    for urb in urbs {
        let Some(setup) = &urb.setup else { continue };
        if let Some(existing) = models.iter_mut().find(|model| {
            model.bm_request_type == setup.bm_request_type && model.b_request == setup.b_request
        }) {
            existing.observations += 1;
            push_bounded(&mut existing.w_values, setup.w_value);
            push_bounded(&mut existing.w_indices, setup.w_index);
            push_bounded(&mut existing.w_lengths, setup.w_length);
            if existing.frames.len() < 64 {
                existing.frames.push(urb.frame);
            }
            continue;
        }
        let is_standard = (setup.bm_request_type & 0x60) >> 5 == 0;
        models.push(ControlRequestModel {
            bm_request_type: setup.bm_request_type,
            b_request: setup.b_request,
            direction_in: setup.bm_request_type & 0x80 != 0,
            request_type: request_type_name(setup.bm_request_type),
            standard_name: if is_standard { standard_name(setup.b_request) } else { None },
            observations: 1,
            w_values: vec![setup.w_value],
            w_indices: vec![setup.w_index],
            w_lengths: vec![setup.w_length],
            frames: vec![urb.frame],
        });
    }
    models
}

fn push_bounded(list: &mut Vec<u16>, value: u16) {
    if !list.contains(&value) && list.len() < 16 {
        list.push(value);
    }
}

/// The enumeration sequence in capture order: every control setup packet as
/// one human-readable step.
fn enumeration_events(urbs: &[Urb]) -> Vec<EnumEvent> {
    let mut events = Vec::new();
    for urb in urbs {
        if events.len() >= 64 {
            break;
        }
        let Some(setup) = &urb.setup else { continue };
        let action = match (setup.bm_request_type & 0x60) >> 5 {
            0 => match setup.b_request {
                0x05 => format!("SET_ADDRESS to device address {}", setup.w_value),
                0x06 => format!(
                    "GET_DESCRIPTOR type {} index {}",
                    setup.w_value >> 8,
                    setup.w_value & 0xFF
                ),
                0x09 => format!("SET_CONFIGURATION value {}", setup.w_value),
                0x08 => "GET_CONFIGURATION".to_string(),
                _ => format!(
                    "standard request {:#04x}/{:#04x}",
                    setup.bm_request_type, setup.b_request
                ),
            },
            1 => format!(
                "class request {:#04x}/{:#04x} wValue {:#06x}",
                setup.bm_request_type, setup.b_request, setup.w_value
            ),
            _ => format!(
                "vendor request {:#04x}/{:#04x} wValue {:#06x} wIndex {:#06x} wLength {}",
                setup.bm_request_type, setup.b_request, setup.w_value, setup.w_index, setup.w_length
            ),
        };
        events.push(EnumEvent { frame: urb.frame, action });
    }
    events
}

/// The polling facts of every interrupt endpoint: the median period between
/// consecutive polls, from the capture timestamps.
fn interrupt_facts(urbs: &[Urb]) -> Vec<InterruptFacts> {
    let mut out = Vec::new();
    let mut addresses: Vec<u8> = Vec::new();
    for urb in urbs {
        if urb.transfer == 1 && !addresses.contains(&urb.endpoint) {
            addresses.push(urb.endpoint);
        }
    }
    for address in addresses {
        let direction_in = address & 0x80 != 0;
        let stamps: Vec<u128> = urbs
            .iter()
            .filter(|urb| urb.endpoint == address && urb.transfer == 1 && urb.from_device == direction_in)
            .filter_map(|urb| urb.ts_ns)
            .collect();
        let mut periods: Vec<u64> = Vec::new();
        for pair in stamps.windows(2) {
            if pair[1] > pair[0] {
                periods.push(((pair[1] - pair[0]) / 1_000_000) as u64);
            }
        }
        let median = if periods.is_empty() {
            None
        } else {
            let mut sorted = periods.clone();
            sorted.sort_unstable();
            Some(sorted[sorted.len() / 2])
        };
        out.push(InterruptFacts {
            endpoint: address,
            samples: stamps.len() as u64,
            median_period_ms: median,
            periods_ms: periods.into_iter().take(32).collect(),
        });
    }
    out
}

/// Infer the structure of one endpoint's payload bytes: a constant prefix,
/// a monotonic counter window, a trailing checksum, and the varying offsets.
/// The trailing checksum is only reported for a fixed-length payload, where
/// one offset represents every sample's check bytes.
fn infer_payload_structure(samples: &[Vec<u8>]) -> Option<PayloadStructure> {
    if samples.len() < 2 {
        return None;
    }
    let min_len = samples.iter().map(|sample| sample.len()).min().unwrap_or(0);
    let fixed_length = if samples.iter().all(|sample| sample.len() == min_len) {
        Some(min_len as u64)
    } else {
        None
    };
    let mut constant_prefix: Vec<u8> = Vec::new();
    'prefix: for offset in 0..min_len.min(16) {
        let byte = samples[0][offset];
        if samples.iter().all(|sample| sample[offset] == byte) {
            constant_prefix.push(byte);
        } else {
            break 'prefix;
        }
    }
    let counter = infer_counter(samples, min_len);
    let crc = fixed_length.and_then(|length| infer_crc(samples, length as usize));
    let mut varying_offsets = Vec::new();
    let mut varying_total = 0u64;
    for offset in 0..min_len {
        let byte = samples[0][offset];
        if samples.iter().any(|sample| sample[offset] != byte) {
            varying_total += 1;
            if varying_offsets.len() < 32 {
                varying_offsets.push(offset as u64);
            }
        }
    }
    Some(PayloadStructure {
        samples: samples.len() as u64,
        fixed_length,
        constant_prefix,
        counter,
        crc,
        varying_offsets,
        varying_offsets_total: varying_total,
    })
}

/// A strictly increasing window of 1, 2 or 4 little-endian bytes at the
/// earliest offset where one exists; the widest window at the earliest
/// offset wins.
fn infer_counter(samples: &[Vec<u8>], min_len: usize) -> Option<CounterFacts> {
    for width in [2usize, 4usize, 1usize] {
        for offset in 0..min_len.saturating_sub(width) {
            // Little-endian within the window: the byte at `offset` is the
            // least significant, matching the order the emitted driver writes
            // the counter back and the order the trailing checksum is read.
            let read = |sample: &Vec<u8>| -> u64 {
                let mut value = 0u64;
                for index in 0..width {
                    value |= (sample[offset + index] as u64) << (8 * index);
                }
                value
            };
            let values: Vec<u64> = samples.iter().map(read).collect();
            if values.windows(2).all(|pair| pair[1] > pair[0]) {
                return Some(CounterFacts {
                    offset: offset as u64,
                    width: width as u64,
                    monotonic_increasing: true,
                    first: values.first().copied().unwrap_or(0),
                    last: values.last().copied().unwrap_or(0),
                });
            }
        }
    }
    None
}

/// The trailing check bytes: the first algorithm whose checksum matches
/// every checked sample. Only meaningful for a fixed-length payload, where
/// `length` is that fixed length.
fn infer_crc(samples: &[Vec<u8>], length: usize) -> Option<CrcFacts> {
    for (algorithm, width, check) in crc_candidates() {
        if length < width {
            continue;
        }
        let mut coverage = 0u64;
        let mut checked = 0u64;
        for sample in samples {
            if sample.len() != length {
                continue;
            }
            checked += 1;
            let body = &sample[..sample.len() - width];
            let trailing = &sample[sample.len() - width..];
            let expected = check(body);
            let observed: u64 = trailing
                .iter()
                .enumerate()
                .map(|(index, byte)| (*byte as u64) << (8 * index))
                .sum();
            if observed == expected {
                coverage += 1;
            }
        }
        if checked >= 2 && coverage == checked {
            return Some(CrcFacts {
                algorithm: algorithm.to_string(),
                offset: (length - width) as u64,
                width: width as u64,
                coverage,
            });
        }
    }
    None
}

fn crc16(data: &[u8], poly: u16, init: u16, reflected: bool) -> u64 {
    let mut crc = init;
    for &byte in data {
        if reflected {
            crc ^= byte as u16;
            for _ in 0..8 {
                crc = if crc & 1 != 0 { (crc >> 1) ^ poly } else { crc >> 1 };
            }
        } else {
            crc ^= (byte as u16) << 8;
            for _ in 0..8 {
                crc = if crc & 0x8000 != 0 { (crc << 1) ^ poly } else { crc << 1 };
            }
        }
    }
    crc as u64
}

fn crc32(data: &[u8], poly: u32, init: u32) -> u64 {
    let mut crc = init;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ poly } else { crc >> 1 };
        }
    }
    (crc ^ 0xFFFF_FFFF) as u64
}

/// The candidate checksums in reporting order, each with its width and a
/// checker over the body bytes.
fn crc_candidates() -> Vec<(&'static str, usize, fn(&[u8]) -> u64)> {
    vec![
        ("CRC-16/XMODEM", 2, |data| crc16(data, 0x1021, 0x0000, false)),
        ("CRC-16/CCITT-FALSE", 2, |data| crc16(data, 0x1021, 0xFFFF, false)),
        ("CRC-16/ARC", 2, |data| crc16(data, 0xA001, 0x0000, true)),
        ("CRC-32", 4, |data| crc32(data, 0xEDB8_8320, 0xFFFF_FFFF)),
        ("CRC-32C", 4, |data| crc32(data, 0x82F6_3B78, 0xFFFF_FFFF)),
    ]
}