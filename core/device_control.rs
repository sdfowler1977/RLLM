//! RLLM-owned live device-control tool namespace.
//!
//! evaluate_device, inspect_owned_software, usb_replay, playbook install/list, and
//! vendor playbooks (`tuya_*`, `samsung_tv_*`, `lg_tv_*`) live here. `rea_owned`
//! keeps thin compatibility aliases so MCP catalog and legacy callers stay stable.

use super::rea_owned::{get, text};
use super::{obj, s, Json, Result};
use super::Json::*;

/// Owner metadata for live RLLM device-control tools.
pub const OWNER_RLLM_DEVICE: &str = "rllm-device";

/// Live device-control tools owned by RLLM (compatibility aliases under `rea`).
/// Vendor playbook tools (`tuya_*`, `samsung_tv_*`, `lg_tv_*`) also match via prefix.
pub const RLLM_DEVICE_TOOLS: &[&str] = &[
    "evaluate_device",
    "inspect_owned_software",
    "usb_replay",
    "install_playbook",
    "list_playbooks",
];

const DEVICE_TOOL_DEFS: &[(&str, &str)] = &[
    (
        "usb_replay",
        "Replay an inferred packet through a native generated Rust driver; retain transfer result and device response.",
    ),
    (
        "inspect_owned_software",
        "Census software, firmware, unwanted components and back-door indicators from a dump or live local/ADB/SSH device. action remove, disable, quarantine or enable executes changes derived from discoveries, then repeats census; select narrows the change to a discovered evidence path. No package-name input needed.",
    ),
    (
        "evaluate_device",
        "Evaluate a device on the network and actually connect, hook, track and control it: SSDP/UPnP description and SCPD read, SOAP action invocation, GENA event subscription, HTTP session, ADB-over-TCP and SSH hooks, plus state tracking. No schematic or device table required.",
    ),
    (
        "install_playbook",
        "Install a previously figured-out device playbook into the recursive learned-tool registry so later turns can reuse it.",
    ),
    (
        "list_playbooks",
        "List learned/installed device playbooks currently registered for this process.",
    ),
];

/// True when `name` is an RLLM live device-control tool (including vendor playbooks).
pub fn is_rllm_device_tool(name: &str) -> bool {
    RLLM_DEVICE_TOOLS.contains(&name)
        || name.starts_with("tuya_")
        || name.starts_with("samsung_tv_")
        || name.starts_with("lg_tv_")
}

/// Owner namespace for a built-in or playbook tool name.
pub fn tool_owner(name: &str) -> &'static str {
    if is_rllm_device_tool(name) {
        OWNER_RLLM_DEVICE
    } else {
        "rea"
    }
}

/// True when this namespace owns dispatch for `name`.
pub fn owns(name: &str) -> bool {
    is_rllm_device_tool(name)
}

fn required(keys: &[&str]) -> Json {
    Arr(keys.iter().map(|key| s(key)).collect())
}

/// Shared property bag matching the historical `rea_owned` shared schema so
/// install_playbook / list_playbooks still expose the same inputSchema shape.
fn shared_schema() -> Json {
    obj(vec![
        ("type", s("object")),
        ("additionalProperties", Bool(true)),
        (
            "properties",
            obj(vec![
                (
                    "path",
                    obj(vec![
                        ("type", s("string")),
                        (
                            "description",
                            s("Capture, HAR, dump or collection output path (for example captures/session.pcapng)"),
                        ),
                    ]),
                ),
                ("action", obj(vec![("type", s("string"))])),
                (
                    "select",
                    obj(vec![
                        ("type", s("string")),
                        (
                            "description",
                            s("Change only findings whose reported evidence path contains this string"),
                        ),
                    ]),
                ),
                (
                    "source",
                    obj(vec![
                        ("type", s("string")),
                        (
                            "description",
                            s("USB capture interface, e.g. usbmon1 or USBPcap1"),
                        ),
                    ]),
                ),
                (
                    "backend",
                    obj(vec![
                        ("type", s("string")),
                        ("description", s("dumpcap or USBPcapCMD installed backend")),
                    ]),
                ),
                ("seconds", obj(vec![("type", s("integer"))])),
                ("marks", obj(vec![("type", s("string"))])),
                ("frame", obj(vec![("type", s("integer"))])),
                ("timestamp", obj(vec![("type", s("number"))])),
                (
                    "values",
                    obj(vec![(
                        "description",
                        s("Numeric observation array for marks; CSV string for replay"),
                    )]),
                ),
                ("report", obj(vec![("type", s("string"))])),
                (
                    "driver",
                    obj(vec![
                        ("type", s("string")),
                        ("description", s("Output standalone Rust source path")),
                    ]),
                ),
                ("hex", obj(vec![("type", s("string"))])),
                ("vid", obj(vec![("type", s("string"))])),
                ("pid", obj(vec![("type", s("string"))])),
                ("source_origin", obj(vec![("type", s("string"))])),
                ("driver_binary", obj(vec![("type", s("string"))])),
                (
                    "transport",
                    obj(vec![
                        ("type", s("string")),
                        (
                            "description",
                            s("Replay: usb or fixture. Owner collection: dump, local, adb or ssh"),
                        ),
                    ]),
                ),
                ("target", obj(vec![("type", s("string"))])),
                (
                    "serial",
                    obj(vec![
                        ("type", s("string")),
                        (
                            "description",
                            s("Optional ADB serial; empty selects adb's default device"),
                        ),
                    ]),
                ),
                (
                    "ports",
                    obj(vec![
                        ("type", s("string")),
                        (
                            "description",
                            s("Comma-separated TCP ports/ranges, e.g. 1-65535"),
                        ),
                    ]),
                ),
                ("timeout_ms", obj(vec![("type", s("integer"))])),
                ("expect_hex", obj(vec![("type", s("string"))])),
                ("read_endpoint", obj(vec![("type", s("integer"))])),
                ("vid_pid", obj(vec![("type", s("string"))])),
                ("interface", obj(vec![("type", s("integer"))])),
                ("counter", obj(vec![("type", s("integer"))])),
                ("source_root", obj(vec![("type", s("string"))])),
                (
                    "trace",
                    obj(vec![
                        ("type", s("string")),
                        (
                            "description",
                            s("HTTP send-boundary events JSON with request bytes and source stack"),
                        ),
                    ]),
                ),
                (
                    "location",
                    obj(vec![
                        ("type", s("string")),
                        (
                            "description",
                            s("UPnP description URL to evaluate directly"),
                        ),
                    ]),
                ),
                (
                    "poll_ms",
                    obj(vec![
                        ("type", s("integer")),
                        (
                            "description",
                            s("Gap between the two control calls used for tracking, and how long a GENA subscription listens"),
                        ),
                    ]),
                ),
                (
                    "subscribe",
                    obj(vec![
                        ("type", s("boolean")),
                        (
                            "description",
                            s("Set false to skip the GENA event subscription probe"),
                        ),
                    ]),
                ),
            ]),
        ),
    ])
}

fn input_schema(name: &str, shared: &Json) -> Json {
    let (fields, mandatory): (&[&str], &[&str]) = match name {
        "usb_replay" => (
            &[
                "driver_binary",
                "action",
                "values",
                "counter",
                "transport",
                "vid_pid",
                "target",
                "expect_hex",
                "read_endpoint",
                "interface",
            ],
            &["driver_binary"],
        ),
        "inspect_owned_software" => (
            &["path", "transport", "target", "serial", "action", "select"],
            &["path"],
        ),
        "evaluate_device" => (
            &[
                "target",
                "ports",
                "timeout_ms",
                "poll_ms",
                "subscribe",
                "location",
                "path",
            ],
            &["target"],
        ),
        // Historical behavior: playbook tools expose the full shared schema.
        "install_playbook" | "list_playbooks" => return shared.clone(),
        _ => return shared.clone(),
    };
    let properties = get(shared, "properties");
    let selected = fields
        .iter()
        .map(|&key| (key, get(properties, key).clone()))
        .collect();
    obj(vec![
        ("type", s("object")),
        ("additionalProperties", Bool(true)),
        ("properties", obj(selected)),
        ("required", required(mandatory)),
    ])
}

/// One built-in device-control catalog row (no learned/vendor entries).
pub fn definition_for(name: &str) -> Option<Json> {
    let shared = shared_schema();
    DEVICE_TOOL_DEFS.iter().find(|(n, _)| *n == name).map(|(name, description)| {
        obj(vec![
            ("name", s(*name)),
            ("description", s(*description)),
            ("inputSchema", input_schema(name, &shared)),
            ("owner", s(OWNER_RLLM_DEVICE)),
        ])
    })
}

/// Catalog entries for RLLM device-control tools plus vendor playbook tools.
pub fn definitions() -> Vec<Json> {
    let mut tools: Vec<Json> = DEVICE_TOOL_DEFS
        .iter()
        .filter_map(|(name, _)| definition_for(name))
        .collect();
    for entry in super::learned_tools::catalog() {
        let name = text(&entry, "name").to_string();
        let mut row = entry;
        if let Obj(fields) = &mut row {
            fields.insert("owner".into(), s(tool_owner(&name)));
        }
        tools.push(row);
    }
    tools
}

/// Alias for [`definitions`].
pub fn catalog() -> Vec<Json> {
    definitions()
}

/// Dispatch an RLLM device-control tool. Returns `None` when `name` is not owned here,
/// or when a vendor-prefixed name has no matching learned playbook tool (same as
/// origin/main `learned_tools::run` fallthrough returning `None`).
pub fn run(name: &str, a: &Json) -> Option<Result<Json>> {
    if !owns(name) {
        return None;
    }
    match name {
        "usb_replay" => Some(super::usb_protocol::run(name, a)),
        "inspect_owned_software" => Some(super::owner_software::inspect(a)),
        "evaluate_device" => Some(super::owner_control::evaluate(a)),
        "install_playbook" => Some(super::learned_tools::install(
            &text(a, "name"),
            &text(a, "description"),
        )),
        "list_playbooks" => Some(Ok(obj(vec![("playbooks", super::learned_tools::list())]))),
        other => match super::learned_tools::run(other, a) {
            Some(result) => Some(result),
            None => None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owns_device_tools_and_vendor_prefixes() {
        assert!(owns("evaluate_device"));
        assert!(owns("inspect_owned_software"));
        assert!(owns("usb_replay"));
        assert!(owns("install_playbook"));
        assert!(owns("list_playbooks"));
        assert!(owns("tuya_control"));
        assert!(owns("samsung_tv_key"));
        assert!(owns("lg_tv_power"));
        assert!(!owns("binary_decode"));
        assert!(!owns("usb_analyze"));
        assert_eq!(tool_owner("evaluate_device"), OWNER_RLLM_DEVICE);
        assert_eq!(tool_owner("binary_decode"), "rea");
    }

    #[test]
    fn definitions_list_device_tools_with_rllm_device_owner() {
        let listed = definitions();
        for name in RLLM_DEVICE_TOOLS {
            let row = listed
                .iter()
                .find(|entry| text(entry, "name") == *name)
                .unwrap_or_else(|| panic!("missing {name}"));
            assert_eq!(text(row, "owner"), OWNER_RLLM_DEVICE);
        }
        let vendor = listed
            .iter()
            .find(|entry| text(entry, "name").starts_with("tuya_"))
            .expect("vendor playbook tools from learned catalog");
        assert_eq!(text(vendor, "owner"), OWNER_RLLM_DEVICE);
    }

    #[test]
    fn run_list_playbooks_through_device_control() {
        let result = run("list_playbooks", &obj(vec![]))
            .expect("device_control owns list_playbooks")
            .expect("list_playbooks succeeds");
        assert!(matches!(get(&result, "playbooks"), Arr(_)));
    }

    #[test]
    fn run_returns_none_for_unknown_names() {
        assert!(run("not_a_device_tool", &obj(vec![])).is_none());
        assert!(run("tuya_not_a_real_tool", &obj(vec![])).is_none());
        assert!(run("samsung_tv_not_a_real_tool", &obj(vec![])).is_none());
        assert!(run("lg_tv_not_a_real_tool", &obj(vec![])).is_none());
    }
}
