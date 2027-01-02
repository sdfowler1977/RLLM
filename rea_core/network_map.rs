//! The network-wide map: every saved per-device map merged into one row set.
//!
//! The owner's stated goal is mapping the entire network, so the network map
//! is a first-class surface, not a report. It is derived: the per-device maps
//! are the single source of truth and the merge reads them, so a device that
//! is mapped is in the network map the moment it is saved and a device whose
//! map was corrected reads corrected. Saving a map also writes a snapshot of
//! the merge beside the maps so the merged document can be inspected as a
//! file; the snapshot is never read back as authority.
//!
//! Each row carries the device, its address, its kind, its access method and
//! when it was last verified. The access method is the top-ranked option of
//! the device's own map under the unconstrained ranking, with the protocol,
//! transport, port and auth method named so a query can list the devices that
//! share one access method.
//!
//! Nothing here probes, connects or sends. It reads documents and merges them.

use crate::device_map;
use crate::access_engine::knowledge;
use crate::iot_plan::{self, Constraints};
use crate::study::provenance::utc_timestamp;
use crate::{obj, s, Json};
use crate::Json::*;

/// The tools this lane publishes for the network map.
pub const TOOLS: &[&str] = &["read_network_map"];

/// The stable format name of the merged network map document.
pub const FORMAT: &str = "rea-network-map";

/// The revision of the merged document shape.
pub const FORMAT_REVISION: u64 = 1;

/// The byte ceiling of the snapshot document.
const MAX_NETWORK_MAP_BYTES: usize = 1024 * 1024;

/// One device row of the network map.
#[derive(Clone, Debug)]
pub struct NetworkDevice {
    pub device: String,
    pub address: String,
    pub kind: String,
    pub access_method: AccessMethod,
    pub last_verified: Option<String>,
    pub updated_at: String,
    pub ports_open: usize,
    pub prior_art_sources: usize,
    pub commands_recorded: usize,
}

/// The access method of one device, as its own map ranks it.
#[derive(Clone, Debug, Default)]
pub struct AccessMethod {
    /// The full label: protocol over transport/port, with the auth method.
    pub label: String,
    pub protocol: String,
    pub transport: String,
    pub port: Option<u16>,
    pub secure: bool,
    pub auth_method: String,
}

impl AccessMethod {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("label", s(&self.label)),
            ("protocol", s(&self.protocol)),
            ("transport", s(&self.transport)),
            ("port", self.port.map(|port| Num(port.to_string())).unwrap_or(Null)),
            ("secure", Bool(self.secure)),
            ("auth_method", s(&self.auth_method)),
        ])
    }
}

impl NetworkDevice {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("device", s(&self.device)),
            ("address", s(&self.address)),
            ("kind", s(&self.kind)),
            ("access_method", self.access_method.to_json()),
            (
                "last_verified",
                match &self.last_verified {
                    Some(at) => s(at),
                    None => Null,
                },
            ),
            ("updated_at", s(&self.updated_at)),
            ("ports_open", Num(self.ports_open.to_string())),
            ("prior_art_sources", Num(self.prior_art_sources.to_string())),
            ("commands_recorded", Num(self.commands_recorded.to_string())),
        ])
    }
}

/// The merged network map.
#[derive(Clone, Debug)]
pub struct NetworkMap {
    pub updated_at: String,
    pub devices: Vec<NetworkDevice>,
    pub unreadable: Vec<String>,
}

impl NetworkMap {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("format", s(FORMAT)),
            ("format_revision", Num(FORMAT_REVISION.to_string())),
            ("updated_at", s(&self.updated_at)),
            ("device_count", Num(self.devices.len().to_string())),
            ("devices", Arr(self.devices.iter().map(NetworkDevice::to_json).collect())),
            ("unreadable_maps", Arr(self.unreadable.iter().map(|name| s(name)).collect())),
            (
                "statement",
                s("one row per saved device map, merged from the per-device maps when this document was built"),
            ),
        ])
    }
}

/// The access method of one device map: the top-ranked option under the
/// unconstrained ranking, with the auth method recorded beside it.
fn access_method_of(map: &device_map::DeviceMap) -> AccessMethod {
    let ranked = iot_plan::rank(map, &Constraints::default());
    let auth_method = map.auth.method.clone();
    let Some(top) = ranked.first() else {
        return AccessMethod { auth_method, ..AccessMethod::default() };
    };
    let protocol = top.option.name.clone();
    let transport = top.transport.clone();
    let mut label = protocol.clone();
    if label.is_empty() {
        label = "unnamed-protocol".to_owned();
    }
    if !transport.is_empty() {
        match top.port {
            Some(port) => label.push_str(&format!(" over {transport}/{port}")),
            None => label.push_str(&format!(" over {transport}")),
        }
    }
    if let (Some(port), true) = (top.port, transport.is_empty()) {
        label.push_str(&format!(" on port {port}"));
    }
    if top.secure {
        label.push_str(" secured");
    }
    if !auth_method.is_empty() {
        label.push_str(&format!(" with {auth_method}"));
    }
    AccessMethod {
        label,
        protocol,
        transport,
        port: top.port,
        secure: top.secure,
        auth_method,
    }
}

/// The merge over every saved map. Unreadable files are named, never dropped
/// silently and never fatal.
pub fn merged() -> NetworkMap {
    let (maps, unreadable) = device_map::all();
    let devices = maps
        .iter()
        .map(|map| {
            let last_verified = map
                .probes_run
                .iter()
                .map(|run| run.at.clone())
                .filter(|at| !at.is_empty())
                .max();
            NetworkDevice {
                device: map.device.clone(),
                address: map.address.clone(),
                kind: map.kind.clone(),
                access_method: access_method_of(map),
                last_verified,
                updated_at: map.updated_at.clone(),
                ports_open: map.ports.iter().filter(|port| port.state == "open").count(),
                prior_art_sources: map.prior_art.len(),
                commands_recorded: map.commands.len(),
            }
        })
        .collect();
    NetworkMap { updated_at: utc_timestamp(), devices, unreadable }
}

/// Merge and write the snapshot beside the device maps.
pub fn refresh() -> Result<NetworkMap, String> {
    let map = merged();
    let path = device_map::network_map_path();
    knowledge::write_document(&path, &map.to_json(), MAX_NETWORK_MAP_BYTES)
        .map_err(|reason| format!("the network map snapshot was not written: {reason}"))?;
    Ok(map)
}

/// A short summary for a writer's reply: where the snapshot is and how many
/// devices the merge now holds.
pub fn snapshot_summary() -> Json {
    let map = merged();
    obj(vec![
        ("path", s(&device_map::network_map_path().display().to_string())),
        ("device_count", Num(map.devices.len().to_string())),
        ("updated_at", s(&map.updated_at)),
        ("unreadable_maps", Arr(map.unreadable.iter().map(|name| s(name)).collect())),
    ])
}

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "read_network_map" => read_network_map(args),
        other => Err(format!("{other} is not provided by the network map lane")),
    }
}

/// Read the merged map, optionally narrowed to one kind or one access method.
fn read_network_map(args: &Json) -> Result<Json, String> {
    let filter_kind = text_argument(args, "kind").map(|value| value.to_ascii_lowercase());
    let filter_method = text_argument(args, "access_method").map(|value| value.to_ascii_lowercase());
    let map = merged();
    let total = map.devices.len();
    let matched: Vec<NetworkDevice> = map
        .devices
        .iter()
        .filter(|device| match &filter_kind {
            Some(kind) => device.kind.to_ascii_lowercase() == *kind,
            None => true,
        })
        .filter(|device| match &filter_method {
            Some(method) => method_matches(&device.access_method, method),
            None => true,
        })
        .cloned()
        .collect();
    let mut fields = vec![
        ("store", s(&device_map::map_root().display().to_string())),
        ("snapshot", s(&device_map::network_map_path().display().to_string())),
        ("device_count", Num(total.to_string())),
        ("matched", Num(matched.len().to_string())),
        ("updated_at", s(&map.updated_at)),
        ("devices", Arr(matched.iter().map(NetworkDevice::to_json).collect())),
        ("unreadable_maps", Arr(map.unreadable.iter().map(|name| s(name)).collect())),
    ];
    if let Some(kind) = &filter_kind {
        fields.push(("kind_filter", s(kind)));
    }
    if let Some(method) = &filter_method {
        fields.push(("access_method_filter", s(method)));
    }
    Ok(obj(fields))
}

/// A query by access method matches the full label, the protocol name, or the
/// auth method of the option, because a caller names whichever part it knows.
fn method_matches(method: &AccessMethod, wanted: &str) -> bool {
    method.label.to_ascii_lowercase() == wanted
        || (!method.protocol.is_empty() && method.protocol.to_ascii_lowercase() == wanted)
        || (!method.auth_method.is_empty() && method.auth_method.to_ascii_lowercase() == wanted)
}

fn text_argument(args: &Json, key: &str) -> Option<String> {
    match args.get(key) {
        Ok(value) => match value.text() {
            Ok(text) => {
                let trimmed = text.trim().to_owned();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed)
                }
            }
            Err(_) => None,
        },
        Err(_) => None,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::MutexGuard;

    struct FixtureRoot {
        _gate: MutexGuard<'static, ()>,
        path: PathBuf,
    }

    impl FixtureRoot {
        fn new(name: &str) -> FixtureRoot {
            let gate = crate::perf::REA_DATA_DIR_TEST_LOCK
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            let path = crate::root_hygiene::test_fixture_root(&format!("iotmap-network-{name}"));
            let _ = std::fs::remove_dir_all(&path);
            std::env::set_var("REA_DATA_DIR", &path);
            FixtureRoot { _gate: gate, path }
        }
    }

    impl Drop for FixtureRoot {
        fn drop(&mut self) {
            std::env::remove_var("REA_DATA_DIR");
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    /// A number as an answer carries it: the decimal text of a JSON number, or
    /// the same digits written as text.
    fn number_of(answer: &Json, key: &str) -> String {
        match answer.get(key) {
            Ok(Num(raw)) | Ok(Str(raw)) => raw.clone(),
            Ok(other) => panic!("{key} is not a number: {other:?}"),
            Err(_) => panic!("{key} is absent from the answer"),
        }
    }

    fn tv_map() -> Json {
        obj(vec![
            ("device", s("fixture-tv")),
            ("kind", s("tv")),
            ("address", s("127.0.0.1")),
            (
                "protocols",
                Arr(vec![
                    obj(vec![
                        ("name", s("fixture-json")),
                        ("port", Num("8443".into())),
                        ("transport", s("tcp")),
                        ("secure", Bool(true)),
                        ("pairing_prompt", Bool(false)),
                    ]),
                    obj(vec![
                        ("name", s("fixture-ir")),
                        ("port", Num("8080".into())),
                        ("transport", s("tcp")),
                        ("secure", Bool(false)),
                        ("pairing_prompt", Bool(true)),
                    ]),
                ]),
            ),
            (
                "ports",
                Arr(vec![obj(vec![
                    ("port", Num("8443".into())),
                    ("transport", s("tcp")),
                    ("state", s("open")),
                    ("banner", s("")),
                ])]),
            ),
            (
                "auth",
                obj(vec![
                    ("method", s("token")),
                    ("how_obtained", s("minted by the service")),
                ]),
            ),
            (
                "probes_run",
                Arr(vec![obj(vec![
                    ("probe", s("probe_device_ports")),
                    ("target", s("127.0.0.1")),
                    ("at", s("2026-12-23T01:02:03Z")),
                    ("result", s("1 open, 1 closed")),
                ])]),
            ),
        ])
    }

    fn light_map() -> Json {
        obj(vec![
            ("device", s("fixture-light")),
            ("kind", s("light")),
            ("address", s("127.0.0.1")),
            (
                "protocols",
                Arr(vec![obj(vec![
                    ("name", s("fixture-bulb")),
                    ("port", Num("55443".into())),
                    ("transport", s("tcp")),
                    ("secure", Bool(false)),
                    ("pairing_prompt", Bool(false)),
                ])]),
            ),
            (
                "ports",
                Arr(vec![obj(vec![
                    ("port", Num("55443".into())),
                    ("transport", s("tcp")),
                    ("state", s("open")),
                    ("banner", s("")),
                ])]),
            ),
            (
                "auth",
                obj(vec![
                    ("method", s("shared key")),
                    ("how_obtained", s("the key is printed on the device label")),
                ]),
            ),
        ])
    }

    #[test]
    fn two_device_kinds_merge_into_one_network_map() {
        let _root = FixtureRoot::new("merge");
        device_map::save_device_map_for_test(&tv_map()).expect("the tv map saves");
        device_map::save_device_map_for_test(&light_map()).expect("the light map saves");
        let read = read_network_map(&obj(vec![])).expect("the network map answers");
        assert_eq!(number_of(&read, "device_count"), "2");
        let devices = read.get("devices").unwrap().array().unwrap();
        let tv = devices.iter().find(|row| row.get("device").unwrap().text().unwrap() == "fixture-tv").unwrap();
        assert_eq!(tv.get("kind").unwrap().text().unwrap(), "tv");
        assert_eq!(tv.get("address").unwrap().text().unwrap(), "127.0.0.1");
        assert_eq!(tv.get("last_verified").unwrap().text().unwrap(), "2026-12-23T01:02:03Z");
        let method = tv.get("access_method").unwrap();
        assert_eq!(method.get("protocol").unwrap().text().unwrap(), "fixture-json");
        assert_eq!(number_of(&method, "port"), "8443");
        assert_eq!(method.get("auth_method").unwrap().text().unwrap(), "token");
        let light = devices.iter().find(|row| row.get("device").unwrap().text().unwrap() == "fixture-light").unwrap();
        assert_eq!(light.get("kind").unwrap().text().unwrap(), "light");
        assert_eq!(light.get("last_verified").unwrap(), &Null, "a device with no probe on record is not dressed up as verified");
        // The snapshot written by the save holds the same two devices.
        let snapshot = knowledge::read_document(&device_map::network_map_path(), MAX_NETWORK_MAP_BYTES)
            .expect("the snapshot is on disk");
        assert_eq!(number_of(&snapshot, "device_count"), "2");
    }

    #[test]
    fn a_query_lists_devices_by_access_method_and_by_kind() {
        let _root = FixtureRoot::new("query");
        device_map::save_device_map_for_test(&tv_map()).expect("the tv map saves");
        device_map::save_device_map_for_test(&light_map()).expect("the light map saves");
        let by_protocol = read_network_map(&obj(vec![("access_method", s("fixture-bulb"))]))
            .expect("the query answers");
        assert_eq!(number_of(&by_protocol, "matched"), "1");
        let row = by_protocol.get("devices").unwrap().array().unwrap()[0].clone();
        assert_eq!(row.get("device").unwrap().text().unwrap(), "fixture-light");
        let by_label = read_network_map(&obj(vec![("access_method", s("fixture-json over tcp/8443 secured with token"))]))
            .expect("the label query answers");
        assert_eq!(number_of(&by_label, "matched"), "1");
        let by_auth = read_network_map(&obj(vec![("access_method", s("shared key"))]))
            .expect("the auth query answers");
        assert_eq!(number_of(&by_auth, "matched"), "1");
        let by_kind = read_network_map(&obj(vec![("kind", s("tv"))])).expect("the kind query answers");
        assert_eq!(number_of(&by_kind, "matched"), "1");
        let nothing = read_network_map(&obj(vec![("access_method", s("no-such-method"))]))
            .expect("an unmatched query answers with zero rather than inventing a device");
        assert_eq!(number_of(&nothing, "matched"), "0");
        assert_eq!(number_of(&nothing, "device_count"), "2");
    }

    #[test]
    fn a_device_mapped_later_is_in_the_network_map_without_a_second_step() {
        let _root = FixtureRoot::new("grows");
        device_map::save_device_map_for_test(&tv_map()).expect("the tv map saves");
        let first = read_network_map(&obj(vec![])).expect("the map answers");
        assert_eq!(number_of(&first, "device_count"), "1");
        device_map::save_device_map_for_test(&light_map()).expect("the light map saves");
        let second = read_network_map(&obj(vec![])).expect("the map answers");
        assert_eq!(number_of(&second, "device_count"), "2");
    }
}
