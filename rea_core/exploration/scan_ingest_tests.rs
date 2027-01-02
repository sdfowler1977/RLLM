//! The GAP-4 A4 tests: one named end-to-end test per obligation, driven
//! through the production call path — the lane's `call()` dispatch over
//! the journal write API and the typed fold — plus the cap and refusal
//! halves of the closure bar. Each test gets its own data root through
//! the journal thread-local override (the tests.rs harness discipline),
//! so parallel tests never share journals.
//!
//! Every report fixture is written inside the test's own data root, which
//! is the confinement root ingest_scan_report resolves report paths
//! against; the readback runs through the sibling production tools
//! (scope_list_untested_assets, explore_nodes, explore_node,
//! explore_overview), never through the journal file directly.

use super::journal;
use crate::Json;
use crate::plist::{obj, s};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

// ---------------------------------------------------------------------------
// Harness scaffolding — same shape as gap4_tests.rs: each test gets its
// own data root (pid + thread + counter + nanos) via the journal
// thread-local override; the guard clears the override on drop.
// ---------------------------------------------------------------------------

struct TestDataRoot {
    dir: PathBuf,
}

impl Drop for TestDataRoot {
    fn drop(&mut self) {
        journal::set_test_data_root(None);
    }
}

fn root_dir() -> TestDataRoot {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "rea-exploration-scan-ingest-{}-{:?}-{}-{}",
        std::process::id(),
        std::thread::current().id(),
        NEXT.fetch_add(1, Ordering::Relaxed),
        nanos
    ));
    std::fs::create_dir_all(&dir).expect("the harness root could not be created");
    // Thread-local only: do not set_var REA_DATA_DIR (that is process-wide
    // and would steal a sibling test's root).
    journal::set_test_data_root(Some(dir.clone()));
    TestDataRoot { dir }
}

/// Write one report fixture under the test's data root and return its
/// path relative to that root — the shape ingest_scan_report takes.
fn write_report(root: &Path, relative: &str, bytes: &[u8]) -> String {
    let path = root.join(relative);
    std::fs::create_dir_all(path.parent().expect("a report path carries a parent"))
        .expect("the reports directory could not be created");
    std::fs::write(&path, bytes).expect("the report fixture could not be written");
    relative.to_owned()
}

// ---------------------------------------------------------------------------
// Assertion helpers.
// ---------------------------------------------------------------------------

fn text(value: &Json, key: &str) -> String {
    value
        .get(key)
        .unwrap_or_else(|error| panic!("the response carries no {key}: {error}"))
        .text()
        .unwrap_or_else(|error| panic!("the {key} field is not text: {error}"))
        .to_owned()
}

fn num(value: &Json, key: &str) -> i64 {
    match value.get(key) {
        Ok(Json::Num(raw)) => raw.parse::<i64>().unwrap_or_else(|error| {
            panic!("the {key} field is not a whole number: {error}")
        }),
        Ok(other) => panic!("the {key} field is not a number: {other:?}"),
        Err(error) => panic!("the response carries no {key}: {error}"),
    }
}

/// The nested counter fields of the ingest response (assets.added and
/// friends): one nested object read, never a flat guess.
fn counter(response: &Json, group: &str, field: &str) -> i64 {
    let group_value = response
        .get(group)
        .unwrap_or_else(|error| panic!("the ingest response carries no {group}: {error}"));
    match group_value.get(field) {
        Ok(Json::Num(raw)) => raw.parse::<i64>().unwrap_or_else(|error| {
            panic!("the {group}.{field} field is not a whole number: {error}")
        }),
        Ok(other) => panic!("the {group}.{field} field is not a number: {other:?}"),
        Err(error) => panic!("the {group} block carries no {field}: {error}"),
    }
}

fn call(tool: &str, args: Json) -> Json {
    super::call(tool, &args)
        .unwrap_or_else(|error| panic!("{tool} failed: {error}"))
}

fn call_err(tool: &str, args: Json) -> String {
    match super::call(tool, &args) {
        Ok(value) => panic!("{tool} must refuse, but returned {value:?}"),
        Err(error) => error,
    }
}

/// The asset rows of one object as the production readback presents them.
fn untested_assets(object_id: &str) -> Vec<Json> {
    let response = call(
        "scope_list_untested_assets",
        obj(vec![("object_id", s(object_id))]),
    );
    match response.get("assets") {
        Ok(Json::Arr(rows)) => rows.clone(),
        other => panic!("the asset readback carries no list: {other:?}"),
    }
}

/// The node id of the first node whose id carries the given prefix, read
/// through the production node list.
fn first_node_with_prefix(object_id: &str, prefix: &str) -> String {
    let response = call("explore_nodes", obj(vec![("object_id", s(object_id))]));
    let nodes = match response.get("nodes") {
        Ok(Json::Arr(nodes)) => nodes,
        other => panic!("the node readback carries no list: {other:?}"),
    };
    for node in nodes {
        let node_id = text(node, "node_id");
        if node_id.starts_with(prefix) {
            return node_id;
        }
    }
    panic!("no node with the prefix {prefix:?} was ingested");
}

// ---------------------------------------------------------------------------
// The fixtures.
// ---------------------------------------------------------------------------

/// One nmap -oX report: an up host with two open ports (https and ssh)
/// and one filtered port, plus a down host the up-status filter drops.
const NMAP_REPORT: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -oX - 192.0.2.10 192.0.2.11" version="7.94">
<host><status state="up" reason="syn-ack" reason_ttl="64"/>
<address addr="192.0.2.10" addrtype="ipv4"/>
<hostnames><hostname name="web.example.com" type="user"/></hostnames>
<ports><port protocol="tcp" portid="443"><state state="open" reason="syn-ack" reason_ttl="64"/><service name="https" product="nginx" version="1.25" method="probed" conf="10"><cpe>cpe:/a:nginx:nginx:1.25</cpe></service></port>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack" reason_ttl="64"/><service name="ssh" product="OpenSSH" version="9.6" method="probed" conf="10"/></port>
<port protocol="tcp" portid="3306"><state state="filtered" reason="no-response" reason_ttl="0"/><service name="mysql" method="table" conf="3"/></port>
</ports>
</host>
<host><status state="down" reason="no-response"/>
<address addr="192.0.2.11" addrtype="ipv4"/>
</host>
</nmaprun>
"#;

/// One nuclei JSONL report: one well-formed result with a mixed-case
/// severity, one line whose host field is a number, one with no host.
const NUCLEI_REPORT: &str = concat!(
    "{\"template-id\":\"http-title\",\"host\":\"https://app.example.com\",\"matched-at\":\"https://app.example.com/admin\",\"matcher-name\":\"Welcome\",\"extracted-results\":[\"Welcome\"],\"info\":{\"name\":\"HTTP Title\",\"severity\":\"MEDIUM\"}}\n",
    "{\"template-id\":\"bad-type-line\",\"host\":123,\"matched-at\":\"https://x.example.com/\",\"matcher-name\":\"m\",\"info\":{\"name\":\"n\",\"severity\":\"low\"}}\n",
    "{\"template-id\":\"no-host\",\"host\":\"\",\"matched-at\":\"\",\"matcher-name\":\"m\",\"info\":{\"name\":\"n\",\"severity\":\"low\"}}\n",
);

/// One httpx JSONL report: one service probe with technologies.
const HTTPX_REPORT: &str = concat!(
    "{\"url\":\"https://app.example.com/admin\",\"status_code\":200,\"title\":\"Admin\",\"tech\":[\"nginx\"],\"webserver\":\"nginx\",\"content_length\":1234,\"host\":\"app.example.com\",\"ip\":\"93.184.216.34\",\"tls\":{\"version\":\"TLS1.3\"}}\n",
);

/// A complete ffuf JSON report: three results, all on one host.
const FFUF_REPORT: &str = concat!(
    "{\"commandLine\":\"ffuf -w words.txt -u https://app.example.com/FUZZ\",\"results\":[",
    "{\"url\":\"https://app.example.com/admin\",\"status\":200,\"length\":2145,\"words\":120,\"lines\":300},",
    "{\"url\":\"https://app.example.com/login\",\"status\":302,\"length\":0,\"words\":0,\"lines\":0},",
    "{\"url\":\"https://app.example.com/xyz\",\"status\":404,\"length\":99,\"words\":5,\"lines\":6}",
    "],\"config\":{}}",
);

/// The same ffuf report cut short inside the third result.
const FFUF_CUT_SHORT: &str = concat!(
    "{\"commandLine\":\"ffuf -w words.txt -u https://app.example.com/FUZZ\",\"results\":[",
    "{\"url\":\"https://app.example.com/admin\",\"status\":200,\"length\":2145,\"words\":120,\"lines\":300},",
    "{\"url\":\"https://app.example.com/login\",\"status\":302,\"length\":0,\"words\":0,\"lines\":0},",
    "{\"url\":\"https://app.example.com/xyz\",\"status\":404,\"length\":99,\"words\":5,\"li",
);

// ---------------------------------------------------------------------------
// The nmap production path: hosts, ports, per-row provenance, findings.
// ---------------------------------------------------------------------------

#[test]
fn the_nmap_report_ingests_hosts_and_ports_with_per_row_provenance() {
    let _root = root_dir();
    let object_id = "gap4a4-nmap";
    let report = NMAP_REPORT.as_bytes();
    let digest = crate::plist::sha256(report);
    let path = write_report(&_root.dir, "reports/nmap.xml", report);

    let response = call(
        "ingest_scan_report",
        obj(vec![
            ("object_id", s(object_id)),
            ("format", s("nmap-xml")),
            ("path", s(&path)),
        ]),
    );
    assert_eq!(text(&response, "object"), object_id);
    assert_eq!(text(&response, "format"), "nmap-xml");
    assert_eq!(text(&response, "parser"), "nmap-xml-v1");
    assert_eq!(text(&response, "source_digest"), digest);
    // The up host counts; the down host is an event the up-status filter
    // drops before it can name a host.
    assert_eq!(num(&response, "events"), 2);
    assert_eq!(num(&response, "hosts"), 1);
    assert_eq!(num(&response, "ports"), 2);
    assert_eq!(num(&response, "urls"), 1);
    assert_eq!(counter(&response, "assets", "added"), 3);
    assert_eq!(counter(&response, "assets", "skipped"), 0);
    assert_eq!(counter(&response, "findings", "added"), 1);
    assert_eq!(num(&response, "skipped"), 0);
    assert_eq!(num(&response, "over_cap"), 0);
    assert!(!matches!(
        response.get("truncated"),
        Ok(Json::Bool(true))
    ));

    // The production readback: three asset rows (the ip and the two
    // services), each carrying the ingest provenance of this report.
    let assets = untested_assets(object_id);
    assert_eq!(assets.len(), 3, "the ip asset and the two service assets must be present");
    for asset in &assets {
        let host = text(asset, "host");
        let source = asset
            .get("source")
            .expect("every ingested asset carries its provenance");
        assert_eq!(text(source, "digest"), digest, "the provenance of {host} must name this report");
        assert_eq!(text(source, "parser"), "nmap-xml-v1");
        assert!(num(source, "at_ms") > 0, "the provenance of {host} must carry an arrival time");
    }
    let ip_asset = assets
        .iter()
        .find(|asset| text(asset, "host") == "192.0.2.10")
        .expect("the ip asset row");
    let ip_attributes: Vec<String> = match ip_asset.get("attributes") {
        Ok(Json::Arr(items)) => items
            .iter()
            .map(|item| item.text().expect("an attribute is text").to_owned())
            .collect(),
        other => panic!("the ip asset carries no attribute list: {other:?}"),
    };
    assert!(
        ip_attributes.iter().any(|attribute| attribute == "open:443/tcp"),
        "the ip asset must carry the open port 443/tcp, got {ip_attributes:?}"
    );
    assert!(
        ip_attributes.iter().any(|attribute| attribute == "open:22/tcp"),
        "the ip asset must carry the open port 22/tcp, got {ip_attributes:?}"
    );
    assert!(
        ip_attributes
            .iter()
            .any(|attribute| attribute == "bound-domain:web.example.com"),
        "the ip asset must carry the user-bound name, got {ip_attributes:?}"
    );
    let https_asset = assets
        .iter()
        .find(|asset| text(asset, "host") == "192.0.2.10:443")
        .expect("the https service asset row");
    let https_attributes: Vec<String> = match https_asset.get("attributes") {
        Ok(Json::Arr(items)) => items
            .iter()
            .map(|item| item.text().expect("an attribute is text").to_owned())
            .collect(),
        other => panic!("the service asset carries no attribute list: {other:?}"),
    };
    assert!(
        https_attributes
            .iter()
            .any(|attribute| attribute == "url:https://192.0.2.10:443"),
        "the https service asset must carry its web URL, got {https_attributes:?}"
    );

    // The finding row: an observation node whose note carries the
    // host's payload as quoted data, with the ingest tag as evidence.
    let node_id = first_node_with_prefix(object_id, "scan-");
    let detail = call("explore_node", obj(vec![
        ("object_id", s(object_id)),
        ("node_id", s(&node_id)),
    ]));
    assert!(matches!(detail.get("found"), Ok(Json::Bool(true))));
    let node = detail.get("node").expect("the node detail");
    assert_eq!(text(node, "kind"), "observation");
    let note = text(node, "note");
    assert!(
        note.contains("nmap: host 192.0.2.10 has 2 open ports: 443/tcp, 22/tcp"),
        "the finding note must carry the host summary, got {note:?}"
    );
    assert!(
        note.contains("nmap-xml-v1") && note.contains(&digest),
        "the finding note must carry the parser and the source digest, got {note:?}"
    );
    let evidence: Vec<String> = match node.get("evidence") {
        Ok(Json::Arr(items)) => items
            .iter()
            .map(|item| item.text().expect("an evidence link is text").to_owned())
            .collect(),
        other => panic!("the node carries no evidence list: {other:?}"),
    };
    assert!(
        evidence.contains(&format!("scan-ingest:{digest}")),
        "the finding must carry this report's ingest tag, got {evidence:?}"
    );
}

// ---------------------------------------------------------------------------
// Idempotency: a re-ingest of the same report adds no rows.
// ---------------------------------------------------------------------------

#[test]
fn re_ingesting_the_same_report_adds_no_rows() {
    let _root = root_dir();
    let object_id = "gap4a4-idempotent";
    let report = NMAP_REPORT.as_bytes();
    let digest = crate::plist::sha256(report);
    let path = write_report(&_root.dir, "reports/nmap.xml", report);
    let args = obj(vec![
        ("object_id", s(object_id)),
        ("format", s("nmap-xml")),
        ("path", s(&path)),
    ]);

    let first = call("ingest_scan_report", args.clone());
    assert_eq!(counter(&first, "assets", "added"), 3);
    assert_eq!(counter(&first, "findings", "added"), 1);
    let first_chain = first.get("chain").expect("the first chain view");
    let rows_after_first = num(first_chain, "rows");

    // The second call over the same bytes: every asset already carries
    // this report's digest and every finding already carries the ingest
    // tag, so nothing is written and the journal does not grow.
    let second = call("ingest_scan_report", args);
    assert_eq!(text(&second, "source_digest"), digest);
    assert_eq!(counter(&second, "assets", "added"), 0);
    assert_eq!(counter(&second, "assets", "skipped"), 3);
    assert_eq!(counter(&second, "findings", "added"), 0);
    assert_eq!(counter(&second, "findings", "skipped"), 1);
    assert_eq!(num(&second, "over_cap"), 0);

    // The journal did not grow: the second response names the same row
    // count and the same chain head as the first.
    let second_chain = second.get("chain").expect("the second chain view");
    assert_eq!(num(second_chain, "rows"), rows_after_first);
    assert_eq!(
        text(second_chain, "head"),
        text(first_chain, "head"),
        "a no-op ingest must leave the chain head unchanged"
    );

    // The fold is unchanged: the same asset rows, the same node, the
    // same journal row count and chain head as after the first ingest.
    let assets = untested_assets(object_id);
    assert_eq!(assets.len(), 3);
    let overview = call("explore_overview", obj(vec![("object_id", s(object_id))]));
    let counts = overview.get("counts").expect("the overview counts");
    assert_eq!(num(counts, "nodes"), 1, "the second ingest must add no node");
    let inventory = overview.get("inventory").expect("the overview inventory");
    assert_eq!(num(inventory, "assets"), 3, "the second ingest must add no asset");
}

// ---------------------------------------------------------------------------
// The nuclei production path: typed extraction, severity normalization,
// bad lines counted.
// ---------------------------------------------------------------------------

#[test]
fn the_nuclei_report_ingests_typed_results_and_counts_bad_lines() {
    let _root = root_dir();
    let object_id = "gap4a4-nuclei";
    let report = NUCLEI_REPORT.as_bytes();
    let digest = crate::plist::sha256(report);
    let path = write_report(&_root.dir, "reports/nuclei.jsonl", report);

    let response = call(
        "ingest_scan_report",
        obj(vec![
            ("object_id", s(object_id)),
            ("format", s("nuclei-jsonl")),
            ("path", s(&path)),
        ]),
    );
    assert_eq!(text(&response, "parser"), "nuclei-jsonl-v1");
    assert_eq!(text(&response, "source_digest"), digest);
    // One good line, two bad ones: the typed extraction skips them, it
    // never hides them.
    assert_eq!(num(&response, "events"), 1);
    assert_eq!(num(&response, "hosts"), 1);
    assert_eq!(num(&response, "urls"), 1);
    assert_eq!(counter(&response, "assets", "added"), 1);
    assert_eq!(counter(&response, "findings", "added"), 1);
    assert_eq!(num(&response, "skipped"), 2);

    // The asset is for the scanned target: the URL target becomes a
    // service asset carrying the URL.
    let assets = untested_assets(object_id);
    assert_eq!(assets.len(), 1);
    assert_eq!(text(&assets[0], "host"), "app.example.com");
    let attributes: Vec<String> = match assets[0].get("attributes") {
        Ok(Json::Arr(items)) => items
            .iter()
            .map(|item| item.text().expect("an attribute is text").to_owned())
            .collect(),
        other => panic!("the asset carries no attribute list: {other:?}"),
    };
    assert!(
        attributes
            .iter()
            .any(|attribute| attribute == "url:https://app.example.com"),
        "the nuclei target asset must carry the scanned URL, got {attributes:?}"
    );

    // The finding row carries the typed result; the severity is
    // normalized to the bounded vocabulary.
    let node_id = first_node_with_prefix(object_id, "scan-");
    let detail = call("explore_node", obj(vec![
        ("object_id", s(object_id)),
        ("node_id", s(&node_id)),
    ]));
    let node = detail.get("node").expect("the node detail");
    let note = text(node, "note");
    assert!(
        note.contains("http-title") && note.contains("severity medium"),
        "the finding note must carry the template id and the normalized severity, got {note:?}"
    );
    assert!(
        note.contains("unverified scanner result"),
        "an ingested scanner result is a CANDIDATE, never a verified fact, got {note:?}"
    );
}

// ---------------------------------------------------------------------------
// The httpx production path: the service asset carries url, status,
// length, title, technologies and the resolved IP.
// ---------------------------------------------------------------------------

#[test]
fn the_httpx_report_ingests_service_assets() {
    let _root = root_dir();
    let object_id = "gap4a4-httpx";
    let report = HTTPX_REPORT.as_bytes();
    let digest = crate::plist::sha256(report);
    let path = write_report(&_root.dir, "reports/httpx.jsonl", report);

    let response = call(
        "ingest_scan_report",
        obj(vec![
            ("object_id", s(object_id)),
            ("format", s("httpx-jsonl")),
            ("path", s(&path)),
        ]),
    );
    assert_eq!(text(&response, "parser"), "httpx-jsonl-v1");
    assert_eq!(text(&response, "source_digest"), digest);
    assert_eq!(num(&response, "events"), 1);
    assert_eq!(num(&response, "hosts"), 1);
    assert_eq!(num(&response, "urls"), 1);
    assert_eq!(counter(&response, "assets", "added"), 1);
    assert_eq!(counter(&response, "findings", "added"), 1);

    let assets = untested_assets(object_id);
    assert_eq!(assets.len(), 1);
    assert_eq!(text(&assets[0], "host"), "app.example.com");
    let attributes: Vec<String> = match assets[0].get("attributes") {
        Ok(Json::Arr(items)) => items
            .iter()
            .map(|item| item.text().expect("an attribute is text").to_owned())
            .collect(),
        other => panic!("the asset carries no attribute list: {other:?}"),
    };
    for expected in [
        "url:https://app.example.com/admin",
        "status:200",
        "length:1234",
        "title:Admin",
        "tech:nginx",
        "ip:93.184.216.34",
    ] {
        assert!(
            attributes.iter().any(|attribute| attribute == expected),
            "the httpx service asset must carry {expected:?}, got {attributes:?}"
        );
    }
    let source = assets[0].get("source").expect("the provenance");
    assert_eq!(text(source, "digest"), digest);
    assert_eq!(text(source, "parser"), "httpx-jsonl-v1");

    let node_id = first_node_with_prefix(object_id, "scan-");
    let detail = call("explore_node", obj(vec![
        ("object_id", s(object_id)),
        ("node_id", s(&node_id)),
    ]));
    let node = detail.get("node").expect("the node detail");
    let note = text(node, "note");
    assert!(
        note.contains("httpx: https://app.example.com/admin responded with status 200"),
        "the finding note must carry the probe summary, got {note:?}"
    );
}

// ---------------------------------------------------------------------------
// The ffuf production path: the whole-file read, the host-keyed asset
// merge, and the cut-short recovery.
// ---------------------------------------------------------------------------

#[test]
fn the_ffuf_report_ingests_results_and_recovers_a_cut_short_file() {
    let _root = root_dir();
    let object_id = "gap4a4-ffuf";
    let report = FFUF_REPORT.as_bytes();
    let digest = crate::plist::sha256(report);
    let path = write_report(&_root.dir, "reports/ffuf.json", report);

    let response = call(
        "ingest_scan_report",
        obj(vec![
            ("object_id", s(object_id)),
            ("format", s("ffuf-json")),
            ("path", s(&path)),
        ]),
    );
    assert_eq!(text(&response, "parser"), "ffuf-json-v1");
    assert_eq!(text(&response, "source_digest"), digest);
    // Three results on one host: the host-keyed asset is written once
    // (the lane's idempotency convention) and every result becomes its
    // own candidate finding.
    assert_eq!(num(&response, "events"), 3);
    assert_eq!(num(&response, "hosts"), 1);
    assert_eq!(num(&response, "urls"), 3);
    assert_eq!(counter(&response, "assets", "added"), 1);
    assert_eq!(counter(&response, "assets", "skipped"), 2);
    assert_eq!(counter(&response, "findings", "added"), 3);
    assert!(!matches!(response.get("truncated"), Ok(Json::Bool(true))));

    let assets = untested_assets(object_id);
    assert_eq!(assets.len(), 1);
    let attributes: Vec<String> = match assets[0].get("attributes") {
        Ok(Json::Arr(items)) => items
            .iter()
            .map(|item| item.text().expect("an attribute is text").to_owned())
            .collect(),
        other => panic!("the asset carries no attribute list: {other:?}"),
    };
    assert!(
        attributes
            .iter()
            .any(|attribute| attribute == "url:https://app.example.com/admin"),
        "the ffuf asset must carry its first result URL, got {attributes:?}"
    );

    // The cut-short file: the recovery pass keeps the two complete
    // results read before the break and marks the result truncated.
    let cut_path = write_report(&_root.dir, "reports/ffuf-cut.json", FFUF_CUT_SHORT.as_bytes());
    let cut = call(
        "ingest_scan_report",
        obj(vec![
            ("object_id", s("gap4a4-ffuf-cut")),
            ("format", s("ffuf-json")),
            ("path", s(&cut_path)),
        ]),
    );
    assert_eq!(num(&cut, "events"), 2, "the two complete results must survive the cut");
    assert_eq!(counter(&cut, "findings", "added"), 2);
    assert!(
        matches!(cut.get("truncated"), Ok(Json::Bool(true))),
        "a cut-short report must be marked truncated"
    );
}

// ---------------------------------------------------------------------------
// The path confinement: absolute paths, parent steps, symlink components,
// missing files, directories and non-UTF-8 reports are refused.
// ---------------------------------------------------------------------------

#[test]
fn a_report_path_outside_the_data_root_is_refused() {
    let _root = root_dir();
    let object_id = "gap4a4-refusals";
    write_report(&_root.dir, "reports/inside.xml", NMAP_REPORT.as_bytes());

    // An absolute path: report paths are relative to the data root.
    let absolute = format!("/{}/reports/inside.xml", _root.dir.display());
    let error = call_err(
        "ingest_scan_report",
        obj(vec![
            ("object_id", s(object_id)),
            ("format", s("nmap-xml")),
            ("path", s(&absolute)),
        ]),
    );
    assert!(error.contains("absolute"), "the refusal must name the absolute path: {error}");

    // A parent step: the path must not climb out of the root.
    let error = call_err(
        "ingest_scan_report",
        obj(vec![
            ("object_id", s(object_id)),
            ("format", s("nmap-xml")),
            ("path", s("reports/../reports/inside.xml")),
        ]),
    );
    assert!(error.contains(".."), "the refusal must name the parent step: {error}");

    // A symlink component: even one that stays inside the root is
    // refused, the bytes must be the file's own.
    let outside = _root.dir.join("outside-target.xml");
    std::fs::write(&outside, NMAP_REPORT.as_bytes()).expect("the outside target");
    std::os::unix::fs::symlink(&outside, _root.dir.join("reports").join("linked.xml"))
        .expect("the symlink fixture");
    let error = call_err(
        "ingest_scan_report",
        obj(vec![
            ("object_id", s(object_id)),
            ("format", s("nmap-xml")),
            ("path", s("reports/linked.xml")),
        ]),
    );
    assert!(error.contains("symlink"), "the refusal must name the symlink: {error}");

    // A missing file and a directory are refused too.
    let error = call_err(
        "ingest_scan_report",
        obj(vec![
            ("object_id", s(object_id)),
            ("format", s("nmap-xml")),
            ("path", s("reports/missing.xml")),
        ]),
    );
    assert!(
        error.contains("could not be inspected"),
        "the refusal must name the missing file: {error}"
    );
    let error = call_err(
        "ingest_scan_report",
        obj(vec![
            ("object_id", s(object_id)),
            ("format", s("nmap-xml")),
            ("path", s("reports")),
        ]),
    );
    assert!(
        error.contains("not a regular file"),
        "the refusal must name the directory: {error}"
    );

    // A report that is not UTF-8 is refused before any parser runs.
    let binary_path = write_report(&_root.dir, "reports/binary.xml", &[0x61, 0xFF, 0xFE, 0x62]);
    let error = call_err(
        "ingest_scan_report",
        obj(vec![
            ("object_id", s(object_id)),
            ("format", s("nmap-xml")),
            ("path", s(&binary_path)),
        ]),
    );
    assert!(
        error.contains("not valid UTF-8"),
        "the refusal must name the encoding: {error}"
    );

    // The refused paths wrote nothing: the object carries no journal.
    let overview = call("explore_overview", obj(vec![("object_id", s(object_id))]));
    assert!(!matches!(overview.get("present"), Ok(Json::Bool(true))));
}

// ---------------------------------------------------------------------------
// The caps: an over-cap file is refused, an oversized JSONL line is
// counted and dropped, a non-nmap report under the nmap parser is
// refused, and an unknown format or scope is refused.
// ---------------------------------------------------------------------------

#[test]
fn the_report_caps_refuse_and_count_honestly() {
    let _root = root_dir();
    let object_id = "gap4a4-caps";

    // The file cap: a sparse file one byte over the 256 MiB bound is
    // refused before a single byte is read.
    let huge = _root.dir.join("reports").join("huge.xml");
    std::fs::create_dir_all(huge.parent().expect("the reports directory")).expect("mkdir");
    let file = std::fs::File::create(&huge).expect("the sparse fixture");
    file.set_len(super::scan_ingest::MAX_SCAN_REPORT_BYTES as u64 + 1)
        .expect("set_len");
    let error = call_err(
        "ingest_scan_report",
        obj(vec![
            ("object_id", s(object_id)),
            ("format", s("nmap-xml")),
            ("path", s("reports/huge.xml")),
        ]),
    );
    assert!(
        error.contains("exceeds the"),
        "the refusal must name the file cap: {error}"
    );

    // The line cap: a nuclei line over 64 KiB is counted in
    // oversized_lines and dropped, never parsed and never hidden.
    let mut long_line = String::from(
        "{\"template-id\":\"long\",\"host\":\"https://app.example.com\",\"matched-at\":\"https://app.example.com/\",\"matcher-name\":\"",
    );
    long_line.push_str(&"a".repeat(super::scan_ingest::MAX_SCAN_LINE_BYTES + 100));
    long_line.push_str("\",\"info\":{\"name\":\"n\",\"severity\":\"low\"}}\n");
    let long_path = write_report(&_root.dir, "reports/long.jsonl", long_line.as_bytes());
    let response = call(
        "ingest_scan_report",
        obj(vec![
            ("object_id", s(object_id)),
            ("format", s("nuclei-jsonl")),
            ("path", s(&long_path)),
        ]),
    );
    assert_eq!(num(&response, "oversized_lines"), 1);
    assert_eq!(num(&response, "events"), 0);
    assert_eq!(counter(&response, "assets", "added"), 0);
    assert_eq!(counter(&response, "findings", "added"), 0);

    // A report that is not nmap-xml under the nmap parser is refused.
    let plain_path = write_report(&_root.dir, "reports/plain.xml", b"not xml at all");
    let error = call_err(
        "ingest_scan_report",
        obj(vec![
            ("object_id", s(object_id)),
            ("format", s("nmap-xml")),
            ("path", s(&plain_path)),
        ]),
    );
    assert!(
        error.contains("no nmaprun element"),
        "the refusal must name the missing root: {error}"
    );

    // An unknown format and an unknown scope are refused.
    let error = call_err(
        "ingest_scan_report",
        obj(vec![
            ("object_id", s(object_id)),
            ("format", s("yaml")),
            ("path", s("reports/plain.xml")),
        ]),
    );
    assert!(error.contains("format must be one of"), "the refusal must name the vocabulary: {error}");
    let error = call_err(
        "ingest_scan_report",
        obj(vec![
            ("object_id", s(object_id)),
            ("format", s("nmap-xml")),
            ("path", s("reports/plain.xml")),
            ("scope_id", s("ghost-company")),
        ]),
    );
    assert!(
        error.contains("not a scope of object"),
        "the refusal must name the unknown scope: {error}"
    );
}