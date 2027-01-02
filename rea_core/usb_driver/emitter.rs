//! The emitted artifacts and the build proof.
//!
//! Three files are written into the artifact directory: the Linux kernel
//! module source, its Kbuild makefile, and the protocol report that records
//! every recovered fact and the inference rules behind it. Every protocol
//! value in the emitted source comes from the capture; a value the capture
//! does not carry is named as not recovered rather than filled in.
//!
//! The build proof compiles the emitted source against the running kernel's
//! build tree with make. When the tree is absent or make is absent, the
//! proof names the toolchain gate honestly instead of claiming a build.

use super::model::ProtocolModel;
use std::path::Path;

/// One written artifact.
pub struct Artifact {
    pub name: String,
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
}

/// The outcome of compiling the emitted module.
pub struct BuildProof {
    /// "compiled", "toolchain-gate" or "failed".
    pub status: String,
    pub kernel_release: String,
    pub kernel_build_dir: String,
    pub kernel_build_dir_present: bool,
    pub command: String,
    pub exit_code: Option<i64>,
    pub module_path: Option<String>,
    pub module_sha256: Option<String>,
    pub module_bytes: Option<u64>,
    pub detail: String,
}

const DRIVER_SOURCE_NAME: &str = "rea_usb_driver.c";
const MAKEFILE_NAME: &str = "Makefile";
const REPORT_NAME: &str = "PROTOCOL.md";
const MODULE_OBJECT: &str = "rea_usb_driver";

/// Write the three artifacts into `out_dir`, which is created when absent.
/// The capture itself is never written.
pub fn emit(model: &ProtocolModel, out_dir: &Path) -> Result<Vec<Artifact>, String> {
    std::fs::create_dir_all(out_dir)
        .map_err(|error| format!("the artifact directory cannot be created: {error}"))?;
    let mut artifacts = Vec::new();
    for (name, contents) in [
        (DRIVER_SOURCE_NAME, driver_source(model)),
        (MAKEFILE_NAME, makefile_source().to_string()),
        (REPORT_NAME, protocol_report(model)),
    ] {
        let path = out_dir.join(name);
        std::fs::write(&path, contents.as_bytes())
            .map_err(|error| format!("{} cannot be written: {error}", path.display()))?;
        artifacts.push(Artifact {
            name: name.to_string(),
            path: path.to_string_lossy().into_owned(),
            sha256: crate::tls_keylog::sha256_hex(contents.as_bytes()),
            bytes: contents.len() as u64,
        });
    }
    Ok(artifacts)
}

/// The Kbuild makefile of the emitted module. The standard idiom: the kernel
/// build tree is named by KDIR, which the build proof also passes explicitly.
fn makefile_source() -> &'static str {
    "obj-m += rea_usb_driver.o\n\
     \n\
     KDIR ?= /lib/modules/$(shell uname -r)/build\n\
     \n\
     all:\n\
     \t$(MAKE) -C $(KDIR) M=$(CURDIR) modules\n\
     \n\
     clean:\n\
     \t$(MAKE) -C $(KDIR) M=$(CURDIR) clean\n"
}

/// Compile the emitted module with make against the kernel build tree.
pub fn build_proof(out_dir: &Path) -> BuildProof {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|text| text.trim().to_string())
        .unwrap_or_default();
    let kernel_dir = if release.is_empty() {
        String::new()
    } else {
        format!("/lib/modules/{release}/build")
    };
    let command = format!("make -C {} KDIR={}", out_dir.display(), kernel_dir);
    if release.is_empty() {
        return BuildProof {
            status: "toolchain-gate".into(),
            kernel_release: String::new(),
            kernel_build_dir: kernel_dir,
            kernel_build_dir_present: false,
            command,
            exit_code: None,
            module_path: None,
            module_sha256: None,
            module_bytes: None,
            detail: "the kernel release is not readable (/proc/sys/kernel/osrelease)".into(),
        };
    }
    if !std::path::Path::new(&kernel_dir).is_dir() {
        let detail = format!(
            "no kernel build tree at {kernel_dir}: the kernel headers for the running kernel are not installed"
        );
        return BuildProof {
            status: "toolchain-gate".into(),
            kernel_release: release,
            kernel_build_dir: kernel_dir,
            kernel_build_dir_present: false,
            command,
            exit_code: None,
            module_path: None,
            module_sha256: None,
            module_bytes: None,
            detail,
        };
    }
    let output = match std::process::Command::new("make")
        .arg("-C")
        .arg(out_dir)
        .arg(format!("KDIR={kernel_dir}"))
        .output()
    {
        Ok(output) => output,
        Err(error) => {
            return BuildProof {
                status: "toolchain-gate".into(),
                kernel_release: release,
                kernel_build_dir: kernel_dir,
                kernel_build_dir_present: true,
                command,
                exit_code: None,
                module_path: None,
                module_sha256: None,
                module_bytes: None,
                detail: format!("make cannot be started: {error}"),
            };
        }
    };
    let exit_code = output.status.code().map(|code| code as i64);
    if output.status.success() {
        let module_path = out_dir.join(format!("{MODULE_OBJECT}.ko"));
        if let Ok(bytes) = std::fs::read(&module_path) {
            let detail = format!(
                "the emitted module compiled against kernel {release} ({} bytes)",
                bytes.len()
            );
            return BuildProof {
                status: "compiled".into(),
                kernel_release: release,
                kernel_build_dir: kernel_dir,
                kernel_build_dir_present: true,
                command,
                exit_code,
                module_path: Some(module_path.to_string_lossy().into_owned()),
                module_sha256: Some(crate::tls_keylog::sha256_hex(&bytes)),
                module_bytes: Some(bytes.len() as u64),
                detail,
            };
        }
        return BuildProof {
            status: "failed".into(),
            kernel_release: release,
            kernel_build_dir: kernel_dir,
            kernel_build_dir_present: true,
            command,
            exit_code,
            module_path: None,
            module_sha256: None,
            module_bytes: None,
            detail: format!(
                "make exited 0 but {} does not exist",
                module_path.to_string_lossy()
            ),
        };
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let tail: String = stderr
        .chars()
        .rev()
        .take(4096)
        .collect::<Vec<char>>()
        .into_iter()
        .rev()
        .collect();
    BuildProof {
        status: "failed".into(),
        kernel_release: release,
        kernel_build_dir: kernel_dir,
        kernel_build_dir_present: true,
        command,
        exit_code,
        module_path: None,
        module_sha256: None,
        module_bytes: None,
        detail: format!(
            "make exited {}: {}",
            exit_code.map_or_else(|| "signal".into(), |code| code.to_string()),
            tail.trim()
        ),
    }
}

// ---------------------------------------------------------------------------
// The module source.
// ---------------------------------------------------------------------------

/// The module source, built from the recovered protocol model.
pub fn driver_source(model: &ProtocolModel) -> String {
    let mut out = String::new();
    out.push_str(&header_comment(model));
    out.push_str(&includes_comment());
    out.push_str(&identity_defines(model));
    out.push_str(&vendor_request_defines(model));
    out.push_str(&endpoint_defines(model));
    out.push_str(&crc_functions(model));
    out.push_str(&state_struct(model));
    out.push_str(&frame_builders(model));
    out.push_str(&transfer_functions(model));
    out.push_str(&vendor_helpers(model));
    out.push_str(&probe_disconnect(model));
    out.push_str(&driver_tail(model));
    out
}

fn header_comment(model: &ProtocolModel) -> String {
    let mut out = String::new();
    out.push_str("/* rea_usb_driver.c - Linux kernel module synthesized from a USB capture.\n");
    out.push_str(" *\n");
    out.push_str(" * Every protocol fact in this file was recovered from one capture;\n");
    out.push_str(" * the capture is the only source of these values. A fact the capture\n");
    out.push_str(" * does not carry is named as not recovered rather than filled in.\n");
    out.push_str(" *\n");
    out.push_str(&format!(" * capture:     {}\n", model.capture_path));
    out.push_str(&format!(" * sha256:      {}\n", model.capture_sha256));
    out.push_str(&format!(
        " * container:   {} (link type {}, {})\n",
        model.capture_format, model.capture_linktype, model.capture_linktype_name
    ));
    out.push_str(&format!(" * packets:     {}\n", model.capture_packets));
    out.push_str(" */\n\n");
    out
}

fn includes_comment() -> &'static str {
    "#include <linux/module.h>\n\
     #include <linux/kernel.h>\n\
     #include <linux/init.h>\n\
     #include <linux/slab.h>\n\
     #include <linux/string.h>\n\
     #include <linux/usb.h>\n\n"
}

fn identity_defines(model: &ProtocolModel) -> String {
    let mut out = String::new();
    out.push_str("/* Device identity, recovered from the GET_DESCRIPTOR device response. */\n");
    match (model.device.vendor_id, model.device.product_id) {
        (Some(vendor), Some(product)) => {
            let frame = model
                .device
                .vendor_id_frame
                .map_or_else(|| "?".to_string(), |frame| frame.to_string());
            out.push_str(&format!(
                "#define REA_VENDOR_ID  0x{vendor:04x}u\t/* recovered, capture frame {frame} */\n"
            ));
            out.push_str(&format!("#define REA_PRODUCT_ID 0x{product:04x}u\n\n"));
        }
        _ => {
            out.push_str("/* The device descriptor was not recovered in this capture; the\n");
            out.push_str(" * identity macros are absent and the id table below is empty. */\n\n");
        }
    }
    out
}

fn vendor_request_defines(model: &ProtocolModel) -> String {
    let vendor: Vec<&super::model::ControlRequestModel> = model
        .control_requests
        .iter()
        .filter(|request| request.request_type == "vendor")
        .collect();
    if vendor.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    out.push_str("/* Vendor control requests observed in the capture. */\n");
    for request in &vendor {
        let values: Vec<String> = request
            .w_values
            .iter()
            .map(|value| format!("0x{value:04x}"))
            .collect();
        out.push_str(&format!(
            "#define REA_VENDOR_REQUEST_{:02X}u 0x{:02X}u /* {:#04x}/{:#02x}, observed wValue {} */\n",
            request.b_request,
            request.b_request,
            request.bm_request_type,
            request.b_request,
            values.join(", ")
        ));
    }
    out.push('\n');
    out
}

fn endpoint_defines(model: &ProtocolModel) -> String {
    let mut out = String::new();
    out.push_str("/* Endpoint addresses and transfer facts, recovered from the URBs. */\n");
    for endpoint in &model.endpoints {
        if endpoint.transfer_type == "control" {
            continue;
        }
        let direction = if endpoint.direction_in { "IN" } else { "OUT" };
        out.push_str(&format!(
            "#define REA_EP_{:02x}u 0x{:02x}u /* {} {}, {} transfers, {} payload records */\n",
            endpoint.address,
            endpoint.address,
            direction,
            endpoint.transfer_type,
            endpoint.transfers,
            endpoint.data_samples
        ));
    }
    for endpoint in data_endpoints(model) {
        // Every interrupt endpoint needs the define, in both directions:
        // the transfer functions reference it for interrupt IN and OUT alike.
        if endpoint.transfer_type != "interrupt" {
            continue;
        }
        let interval = interrupt_interval(model, endpoint.address);
        match interval {
            Some((value, source)) => out.push_str(&format!(
                "#define REA_INT_INTERVAL_{:02x}u {value}u /* recovered: {source} */\n",
                endpoint.address
            )),
            None => out.push_str(&format!(
                "#define REA_INT_INTERVAL_{:02x}u 1u /* not recovered: the default */\n",
                endpoint.address
            )),
        }
    }
    out.push('\n');
    out
}

/// The interrupt polling interval: the descriptor's bInterval when the
/// configuration descriptor was recovered, else the median polling period
/// the capture's timestamps show.
fn interrupt_interval(model: &ProtocolModel, address: u8) -> Option<(u64, String)> {
    if let Some(config) = &model.device.configuration {
        if let Some(descriptor) = config.endpoints.iter().find(|d| d.address == address) {
            if descriptor.interval > 0 {
                return Some((
                    descriptor.interval as u64,
                    format!("configuration descriptor bInterval {}", descriptor.interval),
                ));
            }
        }
    }
    if let Some(facts) = model.interrupt.iter().find(|facts| facts.endpoint == address) {
        if let Some(period) = facts.median_period_ms {
            return Some((period, format!("median polling period, {} samples", facts.samples)));
        }
    }
    None
}

fn crc_functions(model: &ProtocolModel) -> String {
    let mut emitted: Vec<String> = Vec::new();
    for endpoint in &model.endpoints {
        if let Some(payload) = &endpoint.payload {
            if let Some(crc) = &payload.crc {
                if !emitted.contains(&crc.algorithm) {
                    emitted.push(crc.algorithm.clone());
                }
            }
        }
    }
    if emitted.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    out.push_str("/* Checksums recovered from the payload bytes. Each function is the\n");
    out.push_str(" * bitwise form of the algorithm the capture's trailing bytes match. */\n");
    for algorithm in &emitted {
        match algorithm.as_str() {
            "CRC-16/XMODEM" => out.push_str(&crc16_function("rea_crc16_xmodem", "0x1021", "0x0000", false)),
            "CRC-16/CCITT-FALSE" => out.push_str(&crc16_function("rea_crc16_ccitt_false", "0x1021", "0xFFFF", false)),
            "CRC-16/ARC" => out.push_str(&crc16_function("rea_crc16_arc", "0xA001", "0x0000", true)),
            "CRC-32" => out.push_str(&crc32_function("rea_crc32", "0xEDB88320")),
            "CRC-32C" => out.push_str(&crc32_function("rea_crc32c", "0x82F63B78")),
            _ => {}
        }
    }
    out.push('\n');
    out
}

fn crc16_function(name: &str, poly: &str, init: &str, reflected: bool) -> String {
    let mut out = String::new();
    // __maybe_unused: a checksum recovered on an IN endpoint only has no
    // frame builder to call it, and the kernel build would warn on the
    // unused static.
    out.push_str(&format!(
        "static u16 __maybe_unused {name}(const u8 *data, size_t len)\n{{\n\tu16 crc = {init};\n\tsize_t i;\n\tsize_t j;\n\n"
    ));
    out.push_str("\tfor (i = 0; i < len; i++) {\n");
    if reflected {
        out.push_str("\t\tcrc ^= data[i];\n\t\tfor (j = 0; j < 8; j++) {\n");
        out.push_str(&format!("\t\t\tcrc = (crc & 1) ? ((crc >> 1) ^ {poly}) : (crc >> 1);\n\t\t}}\n"));
    } else {
        out.push_str("\t\tcrc ^= (u16)data[i] << 8;\n\t\tfor (j = 0; j < 8; j++) {\n");
        out.push_str(&format!(
            "\t\t\tcrc = (crc & 0x8000u) ? ((u16)((crc << 1) ^ {poly})) : (u16)(crc << 1);\n\t\t}}\n"
        ));
    }
    out.push_str("\t}\n\treturn crc;\n}\n\n");
    out
}

fn crc32_function(name: &str, poly: &str) -> String {
    format!(
        "static u32 __maybe_unused {name}(const u8 *data, size_t len)\n{{\n\tu32 crc = 0xFFFFFFFFu;\n\tsize_t i;\n\tsize_t j;\n\n\tfor (i = 0; i < len; i++) {{\n\t\tcrc ^= data[i];\n\t\tfor (j = 0; j < 8; j++) {{\n\t\t\tcrc = (crc & 1) ? ((crc >> 1) ^ {poly}) : (crc >> 1);\n\t\t}}\n\t}}\n\treturn crc ^ 0xFFFFFFFFu;\n}}\n\n"
    )
}

fn data_endpoints(model: &ProtocolModel) -> Vec<&super::model::EndpointModel> {
    model
        .endpoints
        .iter()
        .filter(|endpoint| endpoint.transfer_type != "control")
        .collect()
}

/// The buffer size of one endpoint: the largest payload the capture shows,
/// or the descriptor's maximum packet size when no payload was seen.
fn buffer_size(model: &ProtocolModel, endpoint: &super::model::EndpointModel) -> usize {
    let observed = endpoint.max_payload_len.unwrap_or(0) as usize;
    let descriptor = model
        .device
        .configuration
        .as_ref()
        .and_then(|config| config.endpoints.iter().find(|d| d.address == endpoint.address))
        .map(|descriptor| descriptor.max_packet_size as usize)
        .unwrap_or(0);
    observed.max(descriptor).max(1)
}

fn state_struct(model: &ProtocolModel) -> String {
    let mut out = String::new();
    out.push_str("/* The driver state: one URB and one buffer per recovered data endpoint. */\n");
    out.push_str("struct rea_gadget_state {\n");
    out.push_str("\tstruct usb_device *udev;\n");
    for endpoint in data_endpoints(model) {
        let tag = format!("{:02x}", endpoint.address);
        if endpoint.direction_in {
            let size = buffer_size(model, endpoint);
            out.push_str(&format!(
                "\t/* endpoint {:#04x} {} {} */\n",
                endpoint.address,
                if endpoint.direction_in { "IN" } else { "OUT" },
                endpoint.transfer_type
            ));
            out.push_str(&format!("\tstruct urb *in_urb_{tag};\n"));
            out.push_str(&format!("\tu8 in_buf_{tag}[{size}];\n"));
        } else {
            let size = frame_size(model, endpoint);
            out.push_str(&format!(
                "\t/* endpoint {:#04x} OUT {} */\n",
                endpoint.address, endpoint.transfer_type
            ));
            out.push_str(&format!("\tstruct urb *out_urb_{tag};\n"));
            out.push_str(&format!("\tu8 out_frame_{tag}[{size}];\n"));
            out.push_str(&format!("\tu32 out_counter_{tag};\n"));
        }
    }
    out.push_str("};\n\n");
    out
}

/// The frame size of one OUT endpoint: the recorded payload length when the
/// capture shows one, else the buffer size.
fn frame_size(model: &ProtocolModel, endpoint: &super::model::EndpointModel) -> usize {
    match model
        .templates
        .iter()
        .find(|(address, _)| *address == endpoint.address)
    {
        Some((_, sample)) if !sample.is_empty() => sample.len(),
        _ => buffer_size(model, endpoint),
    }
}

fn frame_builders(model: &ProtocolModel) -> String {
    let mut out = String::new();
    let mut any = false;
    for endpoint in data_endpoints(model) {
        if endpoint.direction_in {
            continue;
        }
        let sample = match model
            .templates
            .iter()
            .find(|(address, _)| *address == endpoint.address)
        {
            Some((_, sample)) if !sample.is_empty() => sample.clone(),
            _ => continue,
        };
        any = true;
        let tag = format!("{:02x}", endpoint.address);
        let size = sample.len();
        out.push_str(&format!(
            "/* The recovered {} frame layout ({size} bytes), from the URB data records:\n",
            endpoint.transfer_type
        ));
        if let Some(payload) = &endpoint.payload {
            let prefix: Vec<String> = payload.constant_prefix.iter().map(|byte| format!("{byte:02x}")).collect();
            out.push_str(&format!(" *   constant prefix {} at offset 0;\n", prefix.join(" ")));
            if let Some(counter) = &payload.counter {
                out.push_str(&format!(
                    " *   counter at offset {}, width {} bytes, rising by one per frame;\n",
                    counter.offset, counter.width
                ));
            }
            if let Some(crc) = &payload.crc {
                out.push_str(&format!(
                    " *   trailing {} at offset {}, over the preceding {} bytes.\n",
                    crc.algorithm, crc.offset, crc.offset
                ));
            }
            out.push_str(" * The template below is the first frame the capture recorded; the\n");
            out.push_str(" * counter window and the checksum are recomputed on every send.\n");
        } else {
            out.push_str(" * No frame structure was inferred; the template is the first frame\n");
            out.push_str(" * the capture recorded, sent as-is.\n");
        }
        out.push_str(" */\n");
        // Each byte carries the 0x prefix: a bare "0a" is an invalid C integer
        // constant (octal zero then a stray "a") and "b8" is a bare identifier.
        let bytes: Vec<String> = sample.iter().map(|byte| format!("0x{byte:02x}")).collect();
        out.push_str(&format!(
            "static const u8 rea_out_template_{tag}[{size}] = {{\n\t{}\n}};\n\n",
            bytes.join(", ")
        ));
        out.push_str(&format!(
            "static int rea_build_out_frame_{tag}(struct rea_gadget_state *state)\n{{\n\tmemcpy(state->out_frame_{tag}, rea_out_template_{tag}, {size});\n"
        ));
        if let Some(payload) = &endpoint.payload {
            if let Some(counter) = &payload.counter {
                let offset = counter.offset as usize;
                let width = counter.width as usize;
                // Little-endian within the window, the order the inference
                // reads the captured counter in.
                for index in 0..width {
                    let shift = 8 * index;
                    out.push_str(&format!(
                        "\tstate->out_frame_{tag}[{}] = (u8)(state->out_counter_{tag} >> {shift});\n",
                        offset + index
                    ));
                }
            }
            if let Some(crc) = &payload.crc {
                let offset = crc.offset as usize;
                let width = crc.width as usize;
                let (call, ty) = match crc.algorithm.as_str() {
                    "CRC-16/XMODEM" => ("rea_crc16_xmodem(state->out_frame_", "u16"),
                    "CRC-16/CCITT-FALSE" => ("rea_crc16_ccitt_false(state->out_frame_", "u16"),
                    "CRC-16/ARC" => ("rea_crc16_arc(state->out_frame_", "u16"),
                    "CRC-32" => ("rea_crc32(state->out_frame_", "u32"),
                    "CRC-32C" => ("rea_crc32c(state->out_frame_", "u32"),
                    _ => ("", "u64"),
                };
                if !call.is_empty() {
                    // The call prefixes already end in "out_frame_", so the tag
                    // joins directly; an extra underscore would name a member
                    // (out_frame__02) the state struct does not carry.
                    out.push_str(&format!("\t{{\n\t\t{ty} checksum = {call}{tag}, {offset});\n"));
                    for index in 0..width {
                        let shift = 8 * index;
                        out.push_str(&format!(
                            "\t\tstate->out_frame_{tag}[{}] = (u8)(checksum >> {shift});\n",
                            offset + index
                        ));
                    }
                    out.push_str("\t}\n");
                }
            }
        }
        out.push_str("\treturn 0;\n}\n\n");
    }
    if any {
        out
    } else {
        String::new()
    }
}

fn transfer_functions(model: &ProtocolModel) -> String {
    let mut out = String::new();
    for endpoint in data_endpoints(model) {
        let tag = format!("{:02x}", endpoint.address);
        let direction = if endpoint.direction_in { "IN" } else { "OUT" };
        out.push_str(&format!(
            "/* Endpoint {:#04x}: {} {} submission. */\n",
            endpoint.address, endpoint.transfer_type, direction
        ));
        if endpoint.direction_in {
            let size = buffer_size(model, endpoint);
            let (pipe, number) = pipe_macro(endpoint);
            out.push_str(&format!(
                "static void rea_in_complete_{tag}(struct urb *urb)\n{{\n\tint rc;\n\n"
            ));
            out.push_str(&format!(
                "\tdev_dbg(&urb->dev->dev, \"rea: endpoint {:#04x} transfer complete (%d bytes, status %d), resubmitting\\n\",\n\t\turb->actual_length, urb->status);\n",
                endpoint.address
            ));
            out.push_str("\tif (urb->status)\n\t\treturn;\n");
            out.push_str("\trc = usb_submit_urb(urb, GFP_KERNEL);\n");
            out.push_str("\tif (rc)\n\t\tdev_err(&urb->dev->dev, \"rea: endpoint resubmit failed (%d)\\n\", rc);\n");
            out.push_str("}\n\n");
            out.push_str(&format!(
                "static int rea_submit_in_{tag}(struct usb_device *udev, struct rea_gadget_state *state)\n{{\n\tstruct urb *urb;\n\n"
            ));
            out.push_str("\turb = usb_alloc_urb(0, GFP_KERNEL);\n\tif (!urb)\n\t\treturn -ENOMEM;\n");
            if endpoint.transfer_type == "interrupt" {
                out.push_str(&format!(
                    "\tusb_fill_int_urb(urb, udev, {pipe}(udev, {number}), state->in_buf_{tag}, {size},\n\t\t      rea_in_complete_{tag}, state, REA_INT_INTERVAL_{tag}u);\n"
                ));
            } else {
                out.push_str(&format!(
                    "\tusb_fill_bulk_urb(urb, udev, {pipe}(udev, {number}), state->in_buf_{tag}, {size},\n\t\t      rea_in_complete_{tag}, state);\n"
                ));
            }
            out.push_str(&format!("\tstate->in_urb_{tag} = urb;\n"));
            out.push_str("\treturn usb_submit_urb(urb, GFP_KERNEL);\n}\n\n");
        } else {
            let size = frame_size(model, endpoint);
            let (pipe, number) = pipe_macro(endpoint);
            out.push_str(&format!(
                "/* The completion handler advances the recovered counter and resubmits,\n * matching the rising counter in the capture. */\n"
            ));
            out.push_str(&format!(
                "static void rea_out_complete_{tag}(struct urb *urb)\n{{\n\tstruct rea_gadget_state *state = urb->context;\n\tint rc;\n\n"
            ));
            out.push_str("\tif (urb->status)\n\t\treturn;\n");
            out.push_str(&format!("\tstate->out_counter_{tag}++;\n"));
            out.push_str(&format!("\trea_build_out_frame_{tag}(state);\n"));
            out.push_str("\trc = usb_submit_urb(urb, GFP_KERNEL);\n");
            out.push_str("\tif (rc)\n\t\tdev_err(&urb->dev->dev, \"rea: endpoint resubmit failed (%d)\\n\", rc);\n");
            out.push_str("}\n\n");
            out.push_str(&format!(
                "static int rea_submit_out_{tag}(struct usb_device *udev, struct rea_gadget_state *state)\n{{\n\tstruct urb *urb;\n\n"
            ));
            out.push_str("\turb = usb_alloc_urb(0, GFP_KERNEL);\n\tif (!urb)\n\t\treturn -ENOMEM;\n");
            if endpoint.transfer_type == "interrupt" {
                out.push_str(&format!(
                    "\tusb_fill_int_urb(urb, udev, {pipe}(udev, {number}), state->out_frame_{tag}, {size},\n\t\t\t   rea_out_complete_{tag}, state, REA_INT_INTERVAL_{tag}u);\n"
                ));
            } else {
                out.push_str(&format!(
                    "\tusb_fill_bulk_urb(urb, udev, {pipe}(udev, {number}), state->out_frame_{tag}, {size},\n\t\t\t   rea_out_complete_{tag}, state);\n"
                ));
            }
            out.push_str(&format!("\tstate->out_urb_{tag} = urb;\n"));
            out.push_str("\treturn usb_submit_urb(urb, GFP_KERNEL);\n}\n\n");
        }
    }
    out
}

fn pipe_macro(endpoint: &super::model::EndpointModel) -> (String, u8) {
    let number = endpoint.address & 0x7F;
    let pipe = match endpoint.transfer_type.as_str() {
        "interrupt" => format!("usb_{}intpipe", if endpoint.direction_in { "rcv" } else { "snd" }),
        "isochronous" => format!("usb_{}isocpipe", if endpoint.direction_in { "rcv" } else { "snd" }),
        _ => format!("usb_{}bulkpipe", if endpoint.direction_in { "rcv" } else { "snd" }),
    };
    (pipe, number)
}

fn vendor_helpers(model: &ProtocolModel) -> String {
    let vendor: Vec<&super::model::ControlRequestModel> = model
        .control_requests
        .iter()
        .filter(|request| request.request_type == "vendor")
        .collect();
    if vendor.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    out.push_str("/* Helpers for the vendor control requests the capture recorded. Each\n");
    out.push_str(" * carries the observed request type and request code; the one-second\n");
    out.push_str(" * timeout is the synthesis default, named as such. */\n");
    for request in &vendor {
        let code = request.b_request;
        // __maybe_unused: the helper is the synthesis surface for an observed
        // vendor request; nothing in the module calls it yet, and the kernel
        // build would warn on the unused static.
        if request.direction_in {
            out.push_str(&format!(
                "static int __maybe_unused rea_vendor_request_{code:02x}(struct usb_device *udev, u16 w_value,\n\t\t\t\t\t    u16 w_index, u8 *buffer, size_t length)\n{{\n\treturn usb_control_msg(udev, usb_rcvctrlpipe(udev, 0), {code:#02x},\n\t\t\t    {:#04x}, w_value, w_index, buffer, length, 1000);\n}}\n\n",
                request.bm_request_type
            ));
        } else {
            out.push_str(&format!(
                "static int __maybe_unused rea_vendor_request_{code:02x}(struct usb_device *udev, u16 w_value, u16 w_index)\n{{\n\treturn usb_control_msg(udev, usb_sndctrlpipe(udev, 0), {code:#02x},\n\t\t\t    {:#04x}, w_value, w_index, NULL, 0, 1000);\n}}\n\n",
                request.bm_request_type
            ));
        }
    }
    out
}

fn probe_disconnect(model: &ProtocolModel) -> String {
    let mut out = String::new();
    out.push_str("static int rea_gadget_probe(struct usb_interface *interface,\n");
    out.push_str("\t\t\t\t      const struct usb_device_id *id)\n{\n");
    out.push_str("\tstruct usb_device *udev = interface_to_usbdev(interface);\n");
    out.push_str("\tstruct rea_gadget_state *state;\n\tint rc;\n\n");
    out.push_str("\tstate = kzalloc(sizeof(*state), GFP_KERNEL);\n");
    out.push_str("\tif (!state)\n\t\treturn -ENOMEM;\n\tstate->udev = udev;\n\tusb_set_intfdata(interface, state);\n\n");
    let endpoints: Vec<&super::model::EndpointModel> = data_endpoints(model)
        .into_iter()
        .filter(|endpoint| frame_has_data(model, endpoint))
        .collect();
    for endpoint in &endpoints {
        let tag = format!("{:02x}", endpoint.address);
        if endpoint.direction_in {
            out.push_str(&format!("\trc = rea_submit_in_{tag}(udev, state);\n"));
        } else {
            // The frame builder exists only when the capture recorded a frame
            // for this endpoint; without one the zeroed buffer is submitted.
            let has_template = model
                .templates
                .iter()
                .any(|(address, sample)| *address == endpoint.address && !sample.is_empty());
            if has_template {
                // Start the counter at the first value the capture recorded,
                // so the emitted frames carry the captured counter sequence.
                if let Some(counter) = &endpoint.payload.as_ref().and_then(|payload| payload.counter.as_ref()) {
                    if counter.first <= u32::MAX as u64 {
                        let first = counter.first;
                        out.push_str(&format!("\tstate->out_counter_{tag} = {first}u;\n"));
                    }
                }
                out.push_str(&format!("\trea_build_out_frame_{tag}(state);\n"));
            }
            out.push_str(&format!("\trc = rea_submit_out_{tag}(udev, state);\n"));
        }
        out.push_str("\tif (rc)\n\t\tgoto err;\n");
    }
    if model.device.vendor_id.is_some() && model.device.product_id.is_some() {
        // The kernel format consumes the id-table macros through %04x; baking
        // the hex into the literal while still passing the arguments would
        // leave -Wformat-extra-args.
        out.push_str("\tdev_info(&udev->dev, \"rea: synthesized gadget bound (vendor %04x, product %04x)\\n\",\n\t\t REA_VENDOR_ID, REA_PRODUCT_ID);\n");
    } else {
        out.push_str("\tdev_info(&udev->dev, \"rea: synthesized gadget bound (identity not recovered)\\n\");\n");
    }
    out.push_str("\treturn 0;\n\nerr:\n");
    kill_urbs(&mut out, &endpoints);
    out.push_str("\tusb_set_intfdata(interface, NULL);\n\tkfree(state);\n\treturn rc;\n}\n\n");
    out.push_str("static void rea_gadget_disconnect(struct usb_interface *interface)\n{\n");
    out.push_str("\tstruct rea_gadget_state *state = usb_get_intfdata(interface);\n\n");
    out.push_str("\tif (!state)\n\t\treturn;\n");
    kill_urbs(&mut out, &endpoints);
    out.push_str("\tusb_set_intfdata(interface, NULL);\n\tkfree(state);\n}\n\n");
    out
}

fn frame_has_data(model: &ProtocolModel, endpoint: &super::model::EndpointModel) -> bool {
    endpoint.data_samples > 0
        || model
            .device
            .configuration
            .as_ref()
            .map(|config| config.endpoints.iter().any(|d| d.address == endpoint.address))
            .unwrap_or(false)
}

fn kill_urbs(out: &mut String, endpoints: &[&super::model::EndpointModel]) {
    for endpoint in endpoints {
        let tag = format!("{:02x}", endpoint.address);
        if endpoint.direction_in {
            out.push_str(&format!("\tusb_kill_urb(state->in_urb_{tag});\n"));
        } else {
            out.push_str(&format!("\tusb_kill_urb(state->out_urb_{tag});\n"));
        }
    }
}

fn driver_tail(model: &ProtocolModel) -> String {
    let mut out = String::new();
    out.push_str("static const struct usb_device_id rea_gadget_ids[] = {\n");
    if model.device.vendor_id.is_some() && model.device.product_id.is_some() {
        out.push_str("\t{ USB_DEVICE(REA_VENDOR_ID, REA_PRODUCT_ID) },\t/* recovered from the capture */\n");
    } else {
        out.push_str("\t/* The device descriptor was not recovered; the table is empty. */\n");
    }
    out.push_str("\t{ }\n};\n\n");
    out.push_str("MODULE_DEVICE_TABLE(usb, rea_gadget_ids);\n\n");
    out.push_str("static struct usb_driver rea_gadget_driver = {\n");
    out.push_str("\t.name\t\t= \"rea-usb-gadget\",\n");
    out.push_str("\t.probe\t\t= rea_gadget_probe,\n");
    out.push_str("\t.disconnect\t= rea_gadget_disconnect,\n");
    out.push_str("\t.id_table\t= rea_gadget_ids,\n};\n\n");
    out.push_str("module_usb_driver(rea_gadget_driver);\n\n");
    out.push_str("MODULE_LICENSE(\"GPL\");\n");
    out.push_str("MODULE_DESCRIPTION(\"Linux driver for the captured USB gadget, synthesized from the capture protocol model\");\n");
    out
}

// ---------------------------------------------------------------------------
// The protocol report.
// ---------------------------------------------------------------------------

/// The protocol report: every recovered fact, the inference rules, and the
/// build proof placeholder the caller fills after compiling.
pub fn protocol_report(model: &ProtocolModel) -> String {
    let mut out = String::new();
    out.push_str("# USB protocol report\n\n");
    out.push_str("Every fact below is an observation of one capture. The capture is the\n");
    out.push_str("only source of these values; nothing is defaulted.\n\n");
    out.push_str("## Capture\n\n");
    out.push_str(&format!("- path: `{}`\n", model.capture_path));
    out.push_str(&format!("- sha256: `{}`\n", model.capture_sha256));
    out.push_str(&format!(
        "- container: {} (link type {}, {})\n",
        model.capture_format, model.capture_linktype, model.capture_linktype_name
    ));
    out.push_str(&format!("- packets dissected: {}\n", model.capture_packets));
    out.push_str(&format!("- URB records recovered: {}\n", model.capture_urbs));
    out.push_str("\n## Inference rules\n\n");
    out.push_str("- Endpoint facts are the endpoint addresses, transfer types and payload\n");
    out.push_str("  bytes the URB records carry; no endpoint is invented.\n");
    out.push_str("- A control data record is attributed to the most recent setup packet of\n");
    out.push_str("  the same control transfer (USBPcap stage packets, usbmon submissions\n");
    out.push_str("  and completions).\n");
    out.push_str("- The payload counter is the earliest strictly increasing window of 2,\n");
    out.push_str("  4 or 1 little-endian bytes; the widest window at the earliest offset\n");
    out.push_str("  wins.\n");
    out.push_str("- The trailing checksum is the first of CRC-16/XMODEM, CRC-16/CCITT-\n");
    out.push_str("  FALSE, CRC-16/ARC, CRC-32 and CRC-32C that matches every checked\n");
    out.push_str("  sample; it is reported only for a fixed-length payload.\n");
    out.push_str("- The interrupt polling period is the median of the observed periods\n");
    out.push_str("  between consecutive polls, from the capture timestamps.\n\n");
    out.push_str("## Device\n\n");
    match (model.device.vendor_id, model.device.product_id) {
        (Some(vendor), Some(product)) => {
            out.push_str(&format!("- vendor:product = {vendor:04x}:{product:04x}\n"));
        }
        _ => out.push_str("- vendor:product = not recovered\n"),
    }
    if let Some(bcd) = model.device.bcd_usb {
        out.push_str(&format!("- bcdUSB = {bcd:04x}\n"));
    }
    if let Some(class) = model.device.device_class {
        out.push_str(&format!(
            "- class/subclass/protocol = {class:#04x}/{subclass:#04x}/{protocol:#04x}\n",
            subclass = model.device.device_subclass.unwrap_or(0),
            protocol = model.device.device_protocol.unwrap_or(0),
        ));
    }
    for text in &model.device.strings {
        out.push_str(&format!("- string descriptor {}: {}\n", text.index, text.text));
    }
    if let Some(config) = &model.device.configuration {
        out.push_str(&format!(
            "- configuration {}: {} bytes, {} interface(s), {} mA\n",
            config.value, config.total_length, config.interfaces, config.max_power_ma
        ));
        for descriptor in &config.endpoints {
            out.push_str(&format!(
                "-   endpoint descriptor {:#04x}: attributes {:#04x}, max packet {}, interval {}\n",
                descriptor.address, descriptor.attributes, descriptor.max_packet_size, descriptor.interval
            ));
        }
    } else {
        out.push_str("- configuration descriptor: not recovered\n");
    }
    out.push_str("\n## Endpoints\n\n");
    for endpoint in &model.endpoints {
        out.push_str(&format!(
            "### {:#04x} ({} {})\n\n",
            endpoint.address,
            if endpoint.direction_in { "IN" } else { "OUT" },
            endpoint.transfer_type
        ));
        out.push_str(&format!(
            "- transfers observed: {}\n",
            endpoint.transfers
        ));
        out.push_str(&format!("- payload records: {}\n", endpoint.data_samples));
        out.push_str(&format!("- payload bytes: {}\n", endpoint.data_bytes));
        if let (Some(min), Some(max)) = (endpoint.min_payload_len, endpoint.max_payload_len) {
            out.push_str(&format!("- payload length range: {min}..{max}\n"));
        }
        if let Some(payload) = &endpoint.payload {
            out.push_str("- inferred payload structure:\n");
            let prefix: Vec<String> = payload.constant_prefix.iter().map(|byte| format!("{byte:02x}")).collect();
            out.push_str(&format!("  - constant prefix: {}\n", prefix.join(" ")));
            out.push_str(&format!("  - fixed length: {}\n", payload.fixed_length.map_or_else(|| "not fixed".to_string(), |length| length.to_string())));
            if let Some(counter) = &payload.counter {
                out.push_str(&format!(
                    "  - counter: offset {}, width {}, monotonic increasing, {} .. {}\n",
                    counter.offset, counter.width, counter.first, counter.last
                ));
            }
            if let Some(crc) = &payload.crc {
                out.push_str(&format!(
                    "  - checksum: {} at offset {}, width {}, coverage {}/{}\n",
                    crc.algorithm, crc.offset, crc.width, crc.coverage, payload.samples
                ));
            }
            out.push_str(&format!(
                "  - varying offsets ({} of {}): {}\n",
                payload.varying_offsets_total,
                payload.fixed_length.unwrap_or(0),
                payload
                    .varying_offsets
                    .iter()
                    .map(|offset| offset.to_string())
                    .collect::<Vec<String>>()
                    .join(", ")
            ));
        }
        out.push('\n');
    }
    out.push_str("## Control requests\n\n");
    for request in &model.control_requests {
        let name = request
            .standard_name
            .map(|name| name.to_string())
            .unwrap_or_else(|| format!("{} request", request.request_type));
        out.push_str(&format!(
            "### {:#04x}/{:#04x} ({name})\n\n",
            request.bm_request_type, request.b_request
        ));
        out.push_str(&format!("- direction: {}\n", if request.direction_in { "device to host" } else { "host to device" }));
        out.push_str(&format!("- observations: {}\n", request.observations));
        out.push_str(&format!(
            "- wValue: {}\n",
            request
                .w_values
                .iter()
                .map(|value| format!("{value:#06x}"))
                .collect::<Vec<String>>()
                .join(", ")
        ));
        out.push_str(&format!(
            "- wIndex: {}\n",
            request
                .w_indices
                .iter()
                .map(|value| format!("{value:#06x}"))
                .collect::<Vec<String>>()
                .join(", ")
        ));
        out.push_str(&format!(
            "- wLength: {}\n",
            request
                .w_lengths
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<String>>()
                .join(", ")
        ));
        out.push_str(&format!("- frames: {}\n", request.frames.iter().map(|f| f.to_string()).collect::<Vec<String>>().join(", ")));
        out.push('\n');
    }
    out.push_str("## Enumeration sequence\n\n");
    for event in &model.enumeration {
        out.push_str(&format!("- frame {}: {}\n", event.frame, event.action));
    }
    out.push_str("\n## Interrupt polling\n\n");
    if model.interrupt.is_empty() {
        out.push_str("No interrupt endpoint was observed.\n");
    }
    for facts in &model.interrupt {
        out.push_str(&format!("- endpoint {:#04x}: {} timestamped samples", facts.endpoint, facts.samples));
        match facts.median_period_ms {
            Some(period) => out.push_str(&format!(", median period {period} ms")),
            None => out.push_str(", no period inferred"),
        }
        out.push('\n');
        if !facts.periods_ms.is_empty() {
            out.push_str(&format!(
                "  - observed periods (ms): {}\n",
                facts
                    .periods_ms
                    .iter()
                    .map(|period| period.to_string())
                    .collect::<Vec<String>>()
                    .join(", ")
            ));
        }
    }
    if !model.gaps.is_empty() {
        out.push_str("\n## Gaps\n\n");
        for gap in &model.gaps {
            out.push_str(&format!("- {gap}\n"));
        }
    }
    out
}