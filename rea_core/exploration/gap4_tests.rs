//! The GAP-4 A2/A5/A6 tests (GAPS §7.3): one named end-to-end test per
//! obligation, driven through the production call path — the lane's
//! `call()` dispatch over the journal write API and the typed fold — plus
//! the catalog and registration halves of the closure bar. The A6 hint
//! tests drive hint_add/task_hint_add over the journal; the A6 skill
//! tests drive skill_create/skill_update through the full §7.2
//! propose-then-apply cycle and the §7.3 history-recovery proof over the
//! skill store. Each test gets its own data root through the journal
//! thread-local override (the tests.rs harness discipline), so parallel
//! tests never share journals.

use super::journal;
use crate::Json;
use crate::plist::{obj, s, strings};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

// ---------------------------------------------------------------------------
// Harness scaffolding — same shape as tests.rs: each test gets its own
// data root (pid + thread + counter + nanos) via the journal thread-local
// override; the guard clears the override on drop.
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
        "rea-exploration-gap4-{}-{:?}-{}-{}",
        std::process::id(),
        std::thread::current().id(),
        NEXT.fetch_add(1, Ordering::Relaxed),
        nanos
    ));
    std::fs::create_dir_all(&dir).expect("the harness root could not be created");
    // Thread-local only: do not set_var REA_DATA_DIR (that is process-wide
    // and would steal the lattice harness root on a sibling test thread).
    journal::set_test_data_root(Some(dir.clone()));
    TestDataRoot { dir }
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

fn flag(value: &Json, key: &str) -> bool {
    matches!(
        value.get(key).unwrap_or_else(|error| panic!("the response carries no {key}: {error}")),
        Json::Bool(true)
    )
}

/// The count fields of the inventory and campaign tools are numbers
/// (Json::Num carries the digits as text, the codebase-wide convention).
fn num(value: &Json, key: &str) -> i64 {
    match value.get(key) {
        Ok(Json::Num(raw)) => raw.parse::<i64>().unwrap_or_else(|error| {
            panic!("the {key} field is not a whole number: {error}")
        }),
        Ok(other) => panic!("the {key} field is not a number: {other:?}"),
        Err(error) => panic!("the response carries no {key}: {error}"),
    }
}

fn is_null(value: &Json) -> bool {
    matches!(value, Json::Null)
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

// ---------------------------------------------------------------------------
// The closure bar: catalog entry + registration.
// ---------------------------------------------------------------------------

const GAP4_TOOLS: [&str; 12] = [
    "scope_add_company",
    "scope_list_companies",
    "scope_add_asset",
    "scope_delete_assets_by_host",
    "scope_list_untested_assets",
    "ingest_bbot_report",
    "ingest_scan_report",
    "intent_set",
    "intent_context",
    "goal_set",
    "goal_list",
    "planning_wait_publish",
];

/// The GAP-4 A6 write family: the hint pair over the journal and the
/// skill pair over the skill store.
const A6_TOOLS: [&str; 4] = ["hint_add", "task_hint_add", "skill_create", "skill_update"];

#[test]
fn the_catalog_carries_every_gap4_entry_with_a_bounded_schema() {
    let catalog: Json = crate::parse_within(include_str!("../mcp_catalog.json"), 4 * 1024 * 1024)
        .expect("the catalog must parse");
    let tools = match catalog.get("tools") {
        Ok(Json::Arr(tools)) => tools,
        other => panic!("the catalog carries no tools list: {other:?}"),
    };
    for name in GAP4_TOOLS.iter().chain(A6_TOOLS.iter()).copied() {
        let entry = tools
            .iter()
            .find(|tool| tool.get("name").ok().and_then(|value| value.text().ok()).as_deref() == Some(name))
            .unwrap_or_else(|| panic!("{name} is missing from the catalog"));
        let schema = entry
            .get("inputSchema")
            .unwrap_or_else(|error| panic!("{name} carries no inputSchema: {error}"));
        assert_eq!(text(schema, "type"), "object", "{name} schema must be an object");
        // Every tool of the lane carries the deadline knob and refuses
        // unknown arguments.
        let properties = match schema.get("properties") {
            Ok(Json::Obj(properties)) => properties,
            other => panic!("{name} schema carries no properties: {other:?}"),
        };
        assert!(
            properties.contains_key("native_command_timeout_ms"),
            "{name} must carry the deadline knob"
        );
        let additional = schema.get("additionalProperties");
        assert!(
            matches!(additional, Ok(Json::Bool(false))),
            "{name} schema must refuse unknown arguments"
        );
        assert!(
            entry.get("title").is_ok() && entry.get("description").is_ok(),
            "{name} must carry a title and a description"
        );
    }
}

#[test]
fn the_lane_registration_carries_every_gap4_name() {
    let tools: Vec<&str> = super::TOOLS.to_vec();
    for name in GAP4_TOOLS.iter().chain(A6_TOOLS.iter()).copied() {
        assert!(tools.contains(&name), "{name} must be registered by the lane");
    }
    // The lane is the exploration lane: its whole surface is the TOOLS
    // const. Re-pinned by the GAP-4 A3 lane, which extends the same list,
    // by the GAP-4 A6 lane, and by the GAP-4 A4 lane.
    assert_eq!(
        tools.len(),
        31,
        "the exploration lane carries 9 baseline + 11 GAP-4 A2/A5 + 1 GAP-4 A4 + 6 GAP-4 A3 + 4 GAP-4 A6 tools"
    );
    // Unknown tools are refused by the dispatch, never silently handled.
    assert!(super::call("not_a_gap4_tool", &obj(vec![])).is_err());
}

// ---------------------------------------------------------------------------
// A2: the device/asset inventory family.
// ---------------------------------------------------------------------------

#[test]
fn scope_add_company_creates_then_merges_the_scope_row() {
    let _root = root_dir();
    let id = "gap4-company";
    let first = call(
        "scope_add_company",
        obj(vec![
            ("object_id", s(id)),
            ("company", s("Example Corp")),
            ("entries", strings(&["example.com".to_owned(), "192.0.2.0/24".to_owned()])),
            ("reason", s("the campaign's primary target organisation")),
        ]),
    );
    assert_eq!(text(&first, "object"), id);
    assert!(flag(&first, "created"), "the first add creates the scope row");
    assert!(!flag(&first, "merged"));
    let scope = first.get("scope").unwrap();
    assert_eq!(text(scope, "scope_id"), "example-corp");
    assert_eq!(text(scope, "company"), "Example Corp");
    let entries = scope.get("entries").unwrap().array().unwrap();
    assert_eq!(entries.len(), 2);
    assert!(!first.get("digest").unwrap().text().unwrap().is_empty());
    assert!(first.get("chain").unwrap().get("chain_broken_at").is_ok());

    // Re-adding the same company merges: the entries union, the row is
    // not forked, and the report names the merge.
    let second = call(
        "scope_add_company",
        obj(vec![
            ("object_id", s(id)),
            ("company", s("Example Corp")),
            ("entries", strings(&["example.com".to_owned(), "api.example.org".to_owned()])),
            ("reason", s("the campaign's primary target organisation")),
        ]),
    );
    assert!(!flag(&second, "created"));
    assert!(flag(&second, "merged"), "the re-add merges into the existing row");
    let merged = second.get("scope").unwrap();
    let entries = merged.get("entries").unwrap().array().unwrap();
    assert_eq!(entries.len(), 3, "the entries union without duplicates");
    let listed = call("scope_list_companies", obj(vec![("object_id", s(id))]));
    assert_eq!(num(&listed, "total"), 1, "one company is one scope row");
}

/// scope_list_companies lists every scope row of an object with its
/// per-scope asset roll-up (total, tested, untested, retired), narrows
/// by the search term (company, scope id or entry), returns an empty
/// list for a term that matches nothing, and an absent object reads as
/// absent, never as an error.
#[test]
fn scope_list_companies_reports_roll_ups_and_narrows_by_search() {
    let _root = root_dir();
    let id = "gap4-list-companies";
    call(
        "scope_add_company",
        obj(vec![
            ("object_id", s(id)),
            ("company", s("Alpha Org")),
            ("entries", strings(&["alpha.example".to_owned()])),
            ("reason", s("the first organisation")),
        ]),
    );
    call(
        "scope_add_company",
        obj(vec![
            ("object_id", s(id)),
            ("company", s("Beta Org")),
            ("entries", strings(&["beta.example".to_owned()])),
            ("reason", s("the second organisation")),
        ]),
    );
    // Alpha holds one tested and one untested asset; Beta holds one
    // untested asset. The roll-up counts every dimension.
    call(
        "scope_add_asset",
        obj(vec![
            ("object_id", s(id)),
            ("host", s("host.alpha.tested.example")),
            ("scope_id", s("alpha-org")),
            ("evidence", strings(&["evidence://probe-1".to_owned()])),
        ]),
    );
    call(
        "scope_add_asset",
        obj(vec![
            ("object_id", s(id)),
            ("host", s("host.alpha.untested.example")),
            ("scope_id", s("alpha-org")),
        ]),
    );
    call(
        "scope_add_asset",
        obj(vec![
            ("object_id", s(id)),
            ("host", s("host.beta.untested.example")),
            ("scope_id", s("beta-org")),
        ]),
    );

    let all = call("scope_list_companies", obj(vec![("object_id", s(id))]));
    assert!(flag(&all, "present"));
    assert_eq!(num(&all, "total"), 2);
    let rows = all.get("companies").unwrap().array().unwrap();
    assert_eq!(rows.len(), 2);
    let row_with_scope = |scope_id: &str| {
        rows.iter()
            .find(|row| {
                row.get("scope")
                    .ok()
                    .and_then(|scope| scope.get("scope_id").ok())
                    .and_then(|scope_id| scope_id.text().ok())
                    == Some(scope_id)
            })
            .unwrap_or_else(|| panic!("the folded list carries no {scope_id:?} row"))
    };
    let alpha_assets = row_with_scope("alpha-org").get("assets").unwrap();
    assert_eq!(num(alpha_assets, "total"), 2);
    assert_eq!(num(alpha_assets, "tested"), 1);
    assert_eq!(num(alpha_assets, "untested"), 1);
    assert_eq!(num(alpha_assets, "retired"), 0);
    let beta_assets = row_with_scope("beta-org").get("assets").unwrap();
    assert_eq!(num(beta_assets, "total"), 1);
    assert_eq!(num(beta_assets, "tested"), 0);
    assert_eq!(num(beta_assets, "untested"), 1);
    assert_eq!(num(beta_assets, "retired"), 0);

    // The search narrows by company, by scope id or by entry; a term
    // that matches nothing returns an empty list, never an error.
    let by_company = call(
        "scope_list_companies",
        obj(vec![("object_id", s(id)), ("search", s("beta"))]),
    );
    assert_eq!(num(&by_company, "total"), 1, "the search narrows by company");
    let by_entry = call(
        "scope_list_companies",
        obj(vec![("object_id", s(id)), ("search", s("alpha.example"))]),
    );
    assert_eq!(num(&by_entry, "total"), 1, "the search narrows by entry");
    let none = call(
        "scope_list_companies",
        obj(vec![("object_id", s(id)), ("search", s("gamma"))]),
    );
    assert_eq!(num(&none, "total"), 0, "an unmatched term is an empty list");

    // An absent object reads as absent, never as an error.
    let absent = call(
        "scope_list_companies",
        obj(vec![("object_id", s("gap4-absent-list"))]),
    );
    assert!(!flag(&absent, "present"));
    assert_eq!(num(&absent, "total"), 0);
}

#[test]
fn scope_add_asset_requires_an_existing_company_and_upserts() {
    let _root = root_dir();
    let id = "gap4-asset";
    // An unknown scope is refused: the company must exist first.
    let error = call_err(
        "scope_add_asset",
        obj(vec![
            ("object_id", s(id)),
            ("host", s("host.example.com")),
            ("scope_id", s("no-such-company")),
        ]),
    );
    assert!(error.contains("add the company first"), "{error}");

    // An unbound asset is accepted: the scope binding is optional.
    let unbound = call(
        "scope_add_asset",
        obj(vec![("object_id", s(id)), ("host", s("HOST.Example.com"))]),
    );
    assert!(flag(&unbound, "created"));
    assert_eq!(
        text(unbound.get("asset").unwrap(), "host"),
        "host.example.com",
        "the host is normalized"
    );
    assert!(is_null(unbound.get("asset").unwrap().get("scope_id").unwrap()));

    // Bind it to the company, then upsert with new attributes and
    // evidence: the merge keeps both, the report names the upsert.
    call(
        "scope_add_company",
        obj(vec![
            ("object_id", s(id)),
            ("company", s("Example Corp")),
            ("reason", s("the target organisation")),
        ]),
    );
    let bound = call(
        "scope_add_asset",
        obj(vec![
            ("object_id", s(id)),
            ("host", s("host.example.com")),
            ("scope_id", s("example-corp")),
            ("attributes", strings(&["web".to_owned()])),
        ]),
    );
    assert!(flag(&bound, "upserted"));
    assert_eq!(text(bound.get("asset").unwrap(), "scope_id"), "example-corp");

    let upserted = call(
        "scope_add_asset",
        obj(vec![
            ("object_id", s(id)),
            ("host", s("host.example.com")),
            ("attributes", strings(&["api".to_owned()])),
            ("evidence", strings(&["evidence://probe-1".to_owned()])),
        ]),
    );
    assert!(flag(&upserted, "upserted"));
    let asset = upserted.get("asset").unwrap();
    let attributes = asset.get("attributes").unwrap().array().unwrap();
    assert_eq!(attributes.len(), 2, "the attributes merge");
    let evidence = asset.get("evidence").unwrap().array().unwrap();
    assert_eq!(evidence.len(), 1, "the evidence link lands on the row");
    assert!(!flag(asset, "retired"));
}

#[test]
fn scope_delete_assets_by_host_retires_the_host_and_its_children() {
    let _root = root_dir();
    let id = "gap4-delete";
    call(
        "scope_add_company",
        obj(vec![
            ("object_id", s(id)),
            ("company", s("Example Corp")),
            ("reason", s("the target organisation")),
        ]),
    );
    for host in ["example.com", "www.example.com", "api.example.com", "example.org"] {
        call(
            "scope_add_asset",
            obj(vec![
                ("object_id", s(id)),
                ("host", s(host)),
                ("scope_id", s("example-corp")),
            ]),
        );
    }
    let deleted = call(
        "scope_delete_assets_by_host",
        obj(vec![("object_id", s(id)), ("host", s("example.com"))]),
    );
    assert_eq!(num(&deleted, "retired_count"), 3, "the root retires its children");
    let retired = deleted.get("retired").unwrap().array().unwrap();
    let mut retired_hosts: Vec<String> = retired
        .iter()
        .map(|row| text(row, "host"))
        .collect();
    retired_hosts.sort();
    assert_eq!(retired_hosts, vec!["api.example.com", "example.com", "www.example.com"]);
    for row in retired {
        assert!(!text(row, "digest").is_empty(), "every tombstone carries its digest");
    }
    // The sibling survives, and the retired hosts leave the untested list.
    let untested = call("scope_list_untested_assets", obj(vec![("object_id", s(id))]));
    let hosts: Vec<String> = untested
        .get("assets")
        .unwrap()
        .array()
        .unwrap()
        .iter()
        .map(|row| text(row, "host"))
        .collect();
    assert_eq!(hosts, vec!["example.org"], "only the surviving host stays untested");
    // Deleting an already-retired host retires nothing further.
    let again = call(
        "scope_delete_assets_by_host",
        obj(vec![("object_id", s(id)), ("host", s("example.com"))]),
    );
    assert_eq!(num(&again, "retired_count"), 0);
}

#[test]
fn scope_list_untested_assets_pages_and_filters() {
    let _root = root_dir();
    let id = "gap4-untested";
    call(
        "scope_add_company",
        obj(vec![
            ("object_id", s(id)),
            ("company", s("Alpha Ltd")),
            ("reason", s("first target")),
        ]),
    );
    call(
        "scope_add_company",
        obj(vec![
            ("object_id", s(id)),
            ("company", s("Beta GmbH")),
            ("reason", s("second target")),
        ]),
    );
    // Two untested assets under alpha, one under beta, one tested asset.
    for host in ["a1.alpha.test", "a2.alpha.test", "b1.beta.test"] {
        call(
            "scope_add_asset",
            obj(vec![
                ("object_id", s(id)),
                ("host", s(host)),
                ("scope_id", s(if host.starts_with("b") { "beta-gmbh" } else { "alpha-ltd" })),
            ]),
        );
    }
    call(
        "scope_add_asset",
        obj(vec![
            ("object_id", s(id)),
            ("host", s("tested.alpha.test")),
            ("scope_id", s("alpha-ltd")),
            ("evidence", strings(&["evidence://done".to_owned()])),
        ]),
    );

    let all = call("scope_list_untested_assets", obj(vec![("object_id", s(id))]));
    assert_eq!(num(&all, "total"), 3, "the tested asset is not untested inventory");
    let first_page = all.get("assets").unwrap().array().unwrap();
    assert_eq!(first_page.len(), 3);
    // Ordered by host.
    let hosts: Vec<String> = first_page.iter().map(|row| text(row, "host")).collect();
    assert_eq!(hosts, vec!["a1.alpha.test", "a2.alpha.test", "b1.beta.test"]);

    // Scope filter.
    let scoped = call(
        "scope_list_untested_assets",
        obj(vec![("object_id", s(id)), ("scope_id", s("alpha-ltd"))]),
    );
    assert_eq!(num(&scoped, "total"), 2);

    // Host substring search.
    let searched = call(
        "scope_list_untested_assets",
        obj(vec![("object_id", s(id)), ("search", s("beta"))]),
    );
    assert_eq!(num(&searched, "total"), 1);

    // Pagination: one row per page, next offset points at the next page.
    let page = call(
        "scope_list_untested_assets",
        obj(vec![("object_id", s(id)), ("limit", crate::Json::Num("1".to_owned()))]),
    );
    assert_eq!(page.get("assets").unwrap().array().unwrap().len(), 1);
    assert_eq!(num(&page, "next_offset"), 1);
    let second = call(
        "scope_list_untested_assets",
        obj(vec![
            ("object_id", s(id)),
            ("offset", crate::Json::Num("1".to_owned())),
            ("limit", crate::Json::Num("1".to_owned())),
        ]),
    );
    assert_eq!(second.get("assets").unwrap().array().unwrap().len(), 1);
    assert_eq!(num(&second, "next_offset"), 2);
    let last = call(
        "scope_list_untested_assets",
        obj(vec![
            ("object_id", s(id)),
            ("offset", crate::Json::Num("2".to_owned())),
            ("limit", crate::Json::Num("1".to_owned())),
        ]),
    );
    assert_eq!(last.get("assets").unwrap().array().unwrap().len(), 1);
    assert!(is_null(last.get("next_offset").unwrap()), "the last page has no next offset");
}

#[test]
fn ingest_bbot_report_is_idempotent_and_binds_provenance() {
    let _root = root_dir();
    let id = "gap4-ingest";
    call(
        "scope_add_company",
        obj(vec![
            ("object_id", s(id)),
            ("company", s("Example Corp")),
            ("reason", s("the target organisation")),
        ]),
    );
    let report = _root.dir.join("report.jsonl");
    std::fs::write(
        &report,
        concat!(
            "{\"type\": \"DNS_NAME\", \"data\": \"example.com\", \"scope_distance\": 0}\n",
            "{\"type\": \"IP_ADDRESS\", \"data\": \"192.0.2.7\", \"scope_distance\": 0}\n",
            "{\"type\": \"OPEN_TCP_PORT\", \"data\": \"example.com:443\", \"scope_distance\": 0}\n",
            "{\"type\": \"URL\", \"data\": \"https://www.example.com/login\", \"scope_distance\": 0}\n",
            "{\"type\": \"DNS_NAME\", \"data\": \"out.example\", \"scope_distance\": 1}\n",
            "{\"type\": \"HTTP_SUCCESS\", \"data\": \"example.com/api\", \"scope_distance\": 0}\n",
            "{ broken json\n",
        ),
    )
    .unwrap();
    let source_digest = crate::plist::sha256(&std::fs::read(&report).unwrap());

    let ingested = call(
        "ingest_bbot_report",
        obj(vec![
            ("object_id", s(id)),
            ("path", s(report.to_str().unwrap())),
            ("scope_id", s("example-corp")),
        ]),
    );
    assert_eq!(text(&ingested, "source_digest"), source_digest);
    assert_eq!(num(ingested.get("assets").unwrap(), "added"), 4);
    assert_eq!(num(ingested.get("assets").unwrap(), "skipped"), 0);
    assert_eq!(num(ingested.get("findings").unwrap(), "added"), 2);
    assert_eq!(num(ingested.get("findings").unwrap(), "skipped"), 0);
    assert_eq!(num(&ingested, "skipped_lines"), 1, "the broken line is counted, not hidden");

    // The assets landed: untested inventory carries them with provenance.
    let untested = call("scope_list_untested_assets", obj(vec![("object_id", s(id))]));
    let assets = untested.get("assets").unwrap().array().unwrap();
    assert_eq!(assets.len(), 4);
    for row in assets {
        let source = row.get("source").unwrap();
        assert_eq!(text(&source, "digest"), source_digest, "the row carries the report's digest");
        assert_eq!(text(&source, "parser"), "bbot-jsonl-v1");
    }

    // The findings landed as observation nodes carrying the ingest tag.
    let nodes = call(
        "explore_nodes",
        obj(vec![("object_id", s(id)), ("kind", s("observation"))]),
    );
    assert_eq!(num(&nodes, "total"), 2);

    // Re-ingesting the same report adds nothing: the source digest is
    // the idempotency key.
    let reingested = call(
        "ingest_bbot_report",
        obj(vec![
            ("object_id", s(id)),
            ("path", s(report.to_str().unwrap())),
            ("scope_id", s("example-corp")),
        ]),
    );
    assert_eq!(num(reingested.get("assets").unwrap(), "added"), 0);
    assert_eq!(num(reingested.get("assets").unwrap(), "skipped"), 4);
    assert_eq!(num(reingested.get("findings").unwrap(), "added"), 0);
    assert_eq!(num(reingested.get("findings").unwrap(), "skipped"), 2);
    assert_eq!(num(&reingested, "skipped_lines"), 1);

    // A symlink is refused.
    let link = _root.dir.join("report-link.jsonl");
    std::os::unix::fs::symlink(&report, &link).unwrap();
    let error = call_err(
        "ingest_bbot_report",
        obj(vec![("object_id", s(id)), ("path", s(link.to_str().unwrap()))]),
    );
    assert!(error.contains("symlink"), "{error}");
}

// ---------------------------------------------------------------------------
// A5: the campaign-state family.
// ---------------------------------------------------------------------------

#[test]
fn intent_set_anchors_are_referential_and_the_header_follows() {
    let _root = root_dir();
    let id = "gap4-intent";
    journal::put_node(id, "objective-1", "objective", "active", "none", &[], None).unwrap();

    // An anchor the object does not carry is refused.
    let error = call_err(
        "intent_set",
        obj(vec![
            ("object_id", s(id)),
            ("goal", s("map the surface")),
            ("class", s("exploration")),
            ("anchors", strings(&["objective-1".to_owned(), "ghost-node".to_owned()])),
        ]),
    );
    assert!(error.contains("ghost-node"), "{error}");

    let declared = call(
        "intent_set",
        obj(vec![
            ("object_id", s(id)),
            ("goal", s("map the surface")),
            ("class", s("exploration")),
            ("anchors", strings(&["objective-1".to_owned()])),
        ]),
    );
    assert_eq!(text(declared.get("intent").unwrap(), "goal"), "map the surface");
    assert_eq!(text(declared.get("intent").unwrap(), "class"), "exploration");
    // The campaign header follows the intent.
    let campaign = declared.get("campaign").unwrap();
    assert_eq!(text(campaign, "intent"), "map the surface");
    assert_eq!(text(campaign, "goal"), "map the surface");
    assert_eq!(text(campaign, "state"), "open");
    assert!(!text(&declared, "intent_digest").is_empty());
    assert!(!text(&declared, "campaign_digest").is_empty());

    // The class vocabulary is bounded.
    let error = call_err(
        "intent_set",
        obj(vec![
            ("object_id", s(id)),
            ("goal", s("x")),
            ("class", s("not-a-class")),
        ]),
    );
    assert!(error.contains("not-a-class"), "{error}");

    // Re-declaring wins: the last intent row wins, the header follows.
    let redeclared = call(
        "intent_set",
        obj(vec![
            ("object_id", s(id)),
            ("goal", s("verify the surface")),
            ("class", s("verification")),
        ]),
    );
    assert_eq!(text(redeclared.get("intent").unwrap(), "goal"), "verify the surface");
    assert_eq!(text(redeclared.get("campaign").unwrap(), "intent"), "verify the surface");
}

#[test]
fn intent_context_reports_the_folded_intent_anchor_nodes_and_edges() {
    let _root = root_dir();
    let id = "gap4-intent-context";
    journal::put_node(id, "objective-1", "objective", "active", "none", &[], None).unwrap();
    journal::put_node(id, "task-1", "task", "open", "none", &[], None).unwrap();
    journal::add_edge(id, "objective-1", "task-1", "spawns").unwrap();
    call(
        "intent_set",
        obj(vec![
            ("object_id", s(id)),
            ("goal", s("map the surface")),
            ("class", s("exploration")),
            ("anchors", strings(&["objective-1".to_owned()])),
        ]),
    );

    let context = call("intent_context", obj(vec![("object_id", s(id))]));
    assert!(flag(&context, "present"));
    let intent = context.get("intent").unwrap();
    assert_eq!(text(intent, "goal"), "map the surface");
    assert_eq!(num(intent, "anchors_declared"), 1);
    let anchors = intent.get("anchors").unwrap().array().unwrap();
    assert_eq!(anchors.len(), 1);
    let anchor = &anchors[0];
    assert_eq!(text(anchor, "node_id"), "objective-1");
    assert_eq!(text(anchor, "kind"), "objective");
    let edges_out = anchor.get("edges_out").unwrap().array().unwrap();
    assert_eq!(edges_out.len(), 1, "the anchor's departures are named");
    assert_eq!(text(&edges_out[0], "to"), "task-1");
    assert_eq!(text(&edges_out[0], "relation"), "spawns");
    assert!(context.get("campaign").unwrap().get("goal").is_ok());

    // An object with no intent reads as intent null, never as an error.
    let absent = call("intent_context", obj(vec![("object_id", s("gap4-no-intent"))]));
    assert!(!flag(&absent, "present"));
    assert!(is_null(absent.get("intent").unwrap()));
}

#[test]
fn goal_set_replaces_the_list_and_goal_list_filters_and_pages() {
    let _root = root_dir();
    let id = "gap4-goals";
    let set = call(
        "goal_set",
        obj(vec![
            ("object_id", s(id)),
            (
                "goals",
                Json::Arr(vec![
                    obj(vec![
                        ("text", s("enumerate the live hosts")),
                        ("acceptance", strings(&["every host answered".to_owned()])),
                    ]),
                    obj(vec![
                        ("text", s("probe the web surface")),
                        ("state", s("open")),
                        ("evidence", strings(&["evidence://plan".to_owned()])),
                    ]),
                ]),
            ),
        ]),
    );
    assert_eq!(num(&set, "count"), 2);
    assert!(!text(&set, "digest").is_empty());

    let listed = call("goal_list", obj(vec![("object_id", s(id))]));
    assert_eq!(num(&listed, "total"), 2);
    let goals = listed.get("goals").unwrap().array().unwrap();
    assert_eq!(text(&goals[0], "text"), "enumerate the live hosts");
    assert_eq!(text(&goals[0], "state"), "open", "a goal defaults to open");
    assert_eq!(goals[0].get("acceptance").unwrap().array().unwrap().len(), 1);
    assert_eq!(text(&goals[1], "text"), "probe the web surface");

    // The state filter narrows by the bounded vocabulary.
    let done_filter = call(
        "goal_list",
        obj(vec![("object_id", s(id)), ("state", s("done"))]),
    );
    assert_eq!(num(&done_filter, "total"), 0);
    let error = call_err(
        "goal_list",
        obj(vec![("object_id", s(id)), ("state", s("retired"))]),
    );
    assert!(error.contains("retired"), "{error}");

    // A second goal_set REPLACES the list: the journal keeps the history,
    // the fold presents the new list.
    let replaced = call(
        "goal_set",
        obj(vec![
            ("object_id", s(id)),
            (
                "goals",
                Json::Arr(vec![obj(vec![("text", s("ship the report"))])]),
            ),
        ]),
    );
    assert_eq!(num(&replaced, "count"), 1);
    let after = call("goal_list", obj(vec![("object_id", s(id))]));
    assert_eq!(num(&after, "total"), 1);
    assert_eq!(text(&after.get("goals").unwrap().array().unwrap()[0], "text"), "ship the report");

    // A goal outside the state vocabulary is refused at the journal.
    let error = call_err(
        "goal_set",
        obj(vec![
            ("object_id", s(id)),
            (
                "goals",
                Json::Arr(vec![obj(vec![
                    ("text", s("bad state")),
                    ("state", s("sleeping")),
                ])]),
            ),
        ]),
    );
    assert!(error.contains("sleeping"), "{error}");

    // Pagination over the single-goal list.
    let page = call(
        "goal_list",
        obj(vec![("object_id", s(id)), ("limit", crate::Json::Num("1".to_owned()))]),
    );
    assert!(is_null(page.get("next_offset").unwrap()));
}

#[test]
fn planning_wait_publish_requires_live_referential_prerequisites() {
    let _root = root_dir();
    let id = "gap4-wait";
    journal::put_node(id, "task-blocked", "task", "blocked", "partial", &[], Some("waiting on the device")).unwrap();
    journal::put_node(id, "task-done", "task", "done", "covered", &[], None).unwrap();
    journal::put_node(id, "task-live", "task", "active", "none", &[], None).unwrap();

    // A done prerequisite is not a wait.
    let error = call_err(
        "planning_wait_publish",
        obj(vec![
            ("object_id", s(id)),
            ("prerequisites", strings(&["task-done".to_owned()])),
            ("reason", s("the work is finished")),
        ]),
    );
    assert!(error.contains("task-done"), "{error}");

    // A prerequisite the object does not carry is refused.
    let error = call_err(
        "planning_wait_publish",
        obj(vec![
            ("object_id", s(id)),
            ("prerequisites", strings(&["ghost-task".to_owned()])),
            ("reason", s("waiting")),
        ]),
    );
    assert!(error.contains("ghost-task"), "{error}");

    // An empty prerequisite list is refused: prose without a node is
    // not a wait.
    let error = call_err(
        "planning_wait_publish",
        obj(vec![
            ("object_id", s(id)),
            ("prerequisites", Json::Arr(vec![])),
            ("reason", s("waiting")),
        ]),
    );
    assert!(error.contains("at least one prerequisite"), "{error}");

    // The publish lands and reads back from the chain.
    let published = call(
        "planning_wait_publish",
        obj(vec![
            ("object_id", s(id)),
            ("prerequisites", strings(&["task-blocked".to_owned(), "task-live".to_owned()])),
            ("reason", s("the device hold and the live task gate the report")),
            ("revisit_condition", s("when either prerequisite reaches done")),
        ]),
    );
    let wait = published.get("published").unwrap();
    assert_eq!(wait.get("prerequisites").unwrap().array().unwrap().len(), 2);
    assert_eq!(text(wait, "reason"), "the device hold and the live task gate the report");
    assert_eq!(text(wait, "revisit_condition"), "when either prerequisite reaches done");
    let states = published.get("prerequisite_states").unwrap().array().unwrap();
    assert_eq!(text(&states[0], "node_id"), "task-blocked");
    assert_eq!(text(&states[0], "state"), "blocked");
    assert!(!text(&published, "digest").is_empty());

    // The overview names the published wait.
    let overview = call("explore_overview", obj(vec![("object_id", s(id))]));
    let wait_view = overview.get("planning_wait").unwrap();
    assert_eq!(
        text(wait_view, "reason"),
        "the device hold and the live task gate the report"
    );
    assert!(!is_null(wait_view.get("prerequisites").unwrap()));

    // Republishing replaces: the last published row wins.
    let republished = call(
        "planning_wait_publish",
        obj(vec![
            ("object_id", s(id)),
            ("prerequisites", strings(&["task-blocked".to_owned()])),
            ("reason", s("only the device hold remains")),
        ]),
    );
    let wait = republished.get("published").unwrap();
    assert_eq!(wait.get("prerequisites").unwrap().array().unwrap().len(), 1);
    assert!(is_null(wait.get("revisit_condition").unwrap()));
    let overview = call("explore_overview", obj(vec![("object_id", s(id))]));
    assert_eq!(
        text(overview.get("planning_wait").unwrap(), "reason"),
        "only the device hold remains"
    );
}

#[test]
fn the_overview_inventory_census_counts_every_dimension() {
    let _root = root_dir();
    let id = "gap4-overview";
    // Seed every dimension: a scope, two assets (one tested), a goal,
    // an intent and a published wait.
    call(
        "scope_add_company",
        obj(vec![
            ("object_id", s(id)),
            ("company", s("Example Corp")),
            ("entries", strings(&["example.com".to_owned()])),
            ("reason", s("the target organisation")),
        ]),
    );
    call(
        "scope_add_asset",
        obj(vec![("object_id", s(id)), ("host", s("a.example.com")), ("scope_id", s("example-corp"))]),
    );
    call(
        "scope_add_asset",
        obj(vec![
            ("object_id", s(id)),
            ("host", s("b.example.com")),
            ("scope_id", s("example-corp")),
            ("evidence", strings(&["evidence://probe".to_owned()])),
        ]),
    );
    call(
        "goal_set",
        obj(vec![
            ("object_id", s(id)),
            (
                "goals",
                Json::Arr(vec![obj(vec![("text", s("ship the report"))])]),
            ),
        ]),
    );
    call(
        "intent_set",
        obj(vec![("object_id", s(id)), ("goal", s("map the surface")), ("class", s("exploration"))]),
    );
    journal::put_node(id, "task-blocked", "task", "blocked", "none", &[], None).unwrap();
    call(
        "planning_wait_publish",
        obj(vec![
            ("object_id", s(id)),
            ("prerequisites", strings(&["task-blocked".to_owned()])),
            ("reason", s("the device hold gates the report")),
        ]),
    );

    let overview = call("explore_overview", obj(vec![("object_id", s(id))]));
    let inventory = overview.get("inventory").unwrap();
    assert_eq!(num(inventory, "scopes"), 1);
    assert_eq!(num(inventory, "assets"), 2);
    assert_eq!(num(inventory, "assets_retired"), 0);
    assert_eq!(num(inventory, "untested_assets"), 1);
    assert_eq!(num(inventory, "goals"), 1);
    assert!(flag(inventory, "intent_declared"));
    assert_eq!(text(overview.get("planning_wait").unwrap(), "reason"), "the device hold gates the report");

    // An absent object reads as absent: every dimension counts zero,
    // the intent is null, the wait is null.
    let absent = call("explore_overview", obj(vec![("object_id", s("gap4-absent"))]));
    assert!(!flag(&absent, "present"));
    let inventory = absent.get("inventory").unwrap();
    assert_eq!(num(inventory, "scopes"), 0);
    assert_eq!(num(inventory, "assets"), 0);
    assert_eq!(num(inventory, "untested_assets"), 0);
    assert_eq!(num(inventory, "goals"), 0);
    assert!(!flag(inventory, "intent_declared"));
    assert!(is_null(absent.get("planning_wait").unwrap()));
}

// ---------------------------------------------------------------------------
// A6: the hint pair over the campaign journal and the skill pair over the
// bounded skill store (§7.2 propose-then-apply, §7.3 history recovery).
// ---------------------------------------------------------------------------

/// The sha256 of one stored file, read from disk: the byte-level witness
/// the §7.2 refused/unapplied leg is measured against.
fn file_sha256(path: &std::path::Path) -> String {
    crate::plist::sha256(&std::fs::read(path).expect("the store file must be readable"))
}

/// The history path of one skill under this test's data root: the store's
/// own resolution (root + skills + name + history.jsonl), so the test
/// measures the bytes the product writes, not a copy.
fn skill_history_path(root: &TestDataRoot, skill: &str) -> PathBuf {
    root.dir.join("skills").join(skill).join("history.jsonl")
}

/// hint_add: the hint binds to a node the object carries, rides the
/// journal as a hashed append, accumulates, and the next explore_node of
/// the node carries it in its hints field. A node the object does not
/// carry is refused; an absent origin reads as null, never fabricated.
#[test]
fn hint_add_binds_to_a_node_and_the_next_node_read_carries_it() {
    let _root = root_dir();
    let id = "gap4-hint";
    journal::put_node(id, "task-1", "task", "active", "none", &[], None).unwrap();

    // The hint is referential: a node the object does not carry is
    // refused, and a hint never opens an object by itself.
    let error = call_err(
        "hint_add",
        obj(vec![
            ("object_id", s(id)),
            ("node_id", s("ghost-node")),
            ("text", s("check the TLS stack first")),
        ]),
    );
    assert!(error.contains("ghost-node"), "{error}");

    let added = call(
        "hint_add",
        obj(vec![
            ("object_id", s(id)),
            ("node_id", s("task-1")),
            ("text", s("check the TLS stack first")),
            ("origin", s("operator")),
            ("evidence", strings(&["evidence://probe-1".to_owned()])),
        ]),
    );
    assert_eq!(text(&added, "object"), id);
    assert_eq!(text(&added, "node_id"), "task-1");
    assert_eq!(text(&added, "node_kind"), "task");
    let hint = added.get("hint").unwrap();
    assert_eq!(text(hint, "anchor"), "task-1");
    assert_eq!(text(hint, "text"), "check the TLS stack first");
    assert_eq!(text(hint, "origin"), "operator");
    let evidence = hint.get("evidence").unwrap().array().unwrap();
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0].text().unwrap(), "evidence://probe-1");
    assert!(
        !text(&added, "digest").is_empty(),
        "the appended row's digest is the hint's identity"
    );
    let first_seq = num(hint, "seq");
    let chain = added.get("chain").unwrap();
    assert!(chain.get("chain_broken_at").is_ok(), "the report names the chain state");

    // The readback leg: the next explore_node of the node carries the
    // hint in its hints field, read back from the chain.
    let node = call(
        "explore_node",
        obj(vec![("object_id", s(id)), ("node_id", s("task-1"))]),
    );
    let hints = node.get("hints").unwrap().array().unwrap();
    assert_eq!(hints.len(), 1);
    assert_eq!(text(&hints[0], "text"), "check the TLS stack first");
    assert_eq!(text(&hints[0], "origin"), "operator");
    assert_eq!(text(&hints[0], "anchor"), "task-1");

    // Hints accumulate: a second hint appends a new row; the readback
    // carries both, in journal order, and the report carries the last.
    let second = call(
        "hint_add",
        obj(vec![
            ("object_id", s(id)),
            ("node_id", s("task-1")),
            ("text", s("and re-check after the rebuild")),
        ]),
    );
    let second_hint = second.get("hint").unwrap();
    assert!(
        is_null(second_hint.get("origin").unwrap()),
        "an absent origin reads as null, never a fabricated one"
    );
    let second_seq = num(second_hint, "seq");
    assert!(second_seq > first_seq, "the second hint appends after the first");
    let node = call(
        "explore_node",
        obj(vec![("object_id", s(id)), ("node_id", s("task-1"))]),
    );
    let hints = node.get("hints").unwrap().array().unwrap();
    assert_eq!(hints.len(), 2, "hints accumulate, never replace");
    assert_eq!(text(&hints[0], "text"), "check the TLS stack first");
    assert_eq!(text(&hints[1], "text"), "and re-check after the rebuild");
    assert_eq!(text(second_hint, "text"), "and re-check after the rebuild");
}

/// task_hint_add: the anchor must be a TASK node of the object, so the
/// task hint is never bound to an objective, branch, step or observation;
/// it rides the journal as a hashed append, and the task's next planning
/// read (explore_brief) carries it in its task_hints field.
#[test]
fn task_hint_add_binds_to_a_task_and_the_next_brief_carries_it() {
    let _root = root_dir();
    let id = "gap4-task-hint";
    journal::put_node(id, "objective-1", "objective", "active", "none", &[], None).unwrap();
    journal::put_node(id, "task-1", "task", "open", "none", &[], None).unwrap();

    // An objective node is not a task: the refusal names the kind.
    let error = call_err(
        "task_hint_add",
        obj(vec![
            ("object_id", s(id)),
            ("task_id", s("objective-1")),
            ("text", s("focus on the auth surface")),
        ]),
    );
    assert!(error.contains("objective"), "{error}");

    // An anchor the object does not carry is refused.
    let error = call_err(
        "task_hint_add",
        obj(vec![
            ("object_id", s(id)),
            ("task_id", s("ghost-task")),
            ("text", s("focus")),
        ]),
    );
    assert!(error.contains("ghost-task"), "{error}");

    let added = call(
        "task_hint_add",
        obj(vec![
            ("object_id", s(id)),
            ("task_id", s("task-1")),
            ("text", s("focus on the auth surface")),
            ("origin", s("orchestrator")),
            ("evidence", strings(&["evidence://plan".to_owned()])),
        ]),
    );
    assert_eq!(text(&added, "object"), id);
    assert_eq!(text(&added, "task_id"), "task-1");
    let hint = added.get("task_hint").unwrap();
    assert_eq!(text(hint, "anchor"), "task-1");
    assert_eq!(text(hint, "text"), "focus on the auth surface");
    assert_eq!(text(hint, "origin"), "orchestrator");
    let evidence = hint.get("evidence").unwrap().array().unwrap();
    assert_eq!(evidence[0].text().unwrap(), "evidence://plan");
    assert!(!text(&added, "digest").is_empty());

    // The readback leg: the task's next planning read carries the hint.
    let brief = call(
        "explore_brief",
        obj(vec![("object_id", s(id)), ("node_id", s("task-1"))]),
    );
    let task_hints = brief
        .get("brief")
        .unwrap()
        .get("task_hints")
        .unwrap()
        .array()
        .unwrap();
    assert_eq!(task_hints.len(), 1);
    assert_eq!(text(&task_hints[0], "text"), "focus on the auth surface");
    assert_eq!(text(&task_hints[0], "origin"), "orchestrator");

    // A task hint is not a node hint: the objective's own brief carries
    // no task hints, and the node's hint surface stays clean.
    let node_brief = call(
        "explore_brief",
        obj(vec![("object_id", s(id)), ("node_id", s("objective-1"))]),
    );
    let task_hints = node_brief
        .get("brief")
        .unwrap()
        .get("task_hints")
        .unwrap()
        .array()
        .unwrap();
    assert_eq!(task_hints.len(), 0);
    let node = call(
        "explore_node",
        obj(vec![("object_id", s(id)), ("node_id", s("task-1"))]),
    );
    let hints = node.get("hints").unwrap().array().unwrap();
    assert_eq!(hints.len(), 0, "a task hint never rides the node hint surface");
}

/// skill_create (§7.2 cycle, measured): the propose call validates and
/// returns a content-addressed token without touching the store; a
/// refused apply leaves the store byte-unchanged (sha256 before/after);
/// the apply writes the first version, verifies the readback against the
/// applied content, its content address and its version number, and the
/// token is spent. The name validation is the ARTEX create_skill rule.
#[test]
fn skill_create_propose_then_apply_writes_a_content_addressed_version() {
    let _root = root_dir();

    // The name rule: a lowercase letter first, then lowercase letters,
    // digits and hyphens only.
    let error = call_err(
        "skill_create",
        obj(vec![
            ("skill_name", s("Bad_Name")),
            ("description", s("Any description.")),
        ]),
    );
    assert!(error.contains("lowercase letter"), "{error}");
    let error = call_err(
        "skill_create",
        obj(vec![
            ("skill_name", s("tls probe")),
            ("description", s("Any description.")),
        ]),
    );
    assert!(error.contains("lowercase"), "{error}");

    // The propose call: validation lands, the token is issued, the store
    // is untouched. The content address is the sha256 of the rendered
    // document — the ARTEX SKILL.md frontmatter form, with no fabricated
    // skeleton when instructions are given.
    let description = "Probe a TLS endpoint and report the chain.";
    let instructions = "1. run the probe\n2. record the chain";
    let document = format!(
        "---\nname: tls-probe\ndescription: {description}\n---\n\n{instructions}"
    );
    let proposed = call(
        "skill_create",
        obj(vec![
            ("skill_name", s("tls-probe")),
            ("description", s(description)),
            ("instructions", s(instructions)),
        ]),
    );
    assert_eq!(text(&proposed, "mode"), "propose");
    assert_eq!(text(&proposed, "skill"), "tls-probe");
    let token = text(&proposed, "proposal_token");
    assert!(!token.is_empty());
    assert_eq!(
        text(&proposed, "content_digest"),
        crate::plist::sha256(document.as_bytes()),
        "the content address is the sha256 of the document the apply will write"
    );
    assert_eq!(num(&proposed, "content_bytes"), document.len() as i64);
    let store = proposed.get("store").unwrap();
    assert!(!flag(store, "present"), "the proposal does not create the store");
    assert_eq!(store.get("versions").unwrap().array().unwrap().len(), 0);

    // The store is byte-unchanged by the proposal and by a refused apply:
    // an unapplied proposal writes nothing (sha256 before/after).
    let history_path = skill_history_path(&_root, "tls-probe");
    assert!(!history_path.exists(), "the proposed skill has no stored bytes yet");
    let error = call_err(
        "skill_create",
        obj(vec![
            ("skill_name", s("tls-probe")),
            ("description", s(description)),
            ("instructions", s(instructions)),
            ("mode", s("apply")),
            ("proposal_token", s("not-a-live-token")),
        ]),
    );
    assert!(error.contains("unknown or already consumed"), "{error}");
    assert!(
        !history_path.exists(),
        "the refused apply leaves the store byte-unchanged"
    );

    // The store still reads the skill as absent (the proposal touched
    // nothing): an update against the name is refused.
    let error = call_err(
        "skill_update",
        obj(vec![
            ("skill_name", s("tls-probe")),
            ("content", s("anything")),
        ]),
    );
    assert!(error.contains("does not exist"), "{error}");

    // The apply: the token lands, the first version is written, the
    // verification readback matches the applied content, its content
    // address and its version number.
    let applied = call(
        "skill_create",
        obj(vec![
            ("skill_name", s("tls-probe")),
            ("description", s(description)),
            ("instructions", s(instructions)),
            ("mode", s("apply")),
            ("proposal_token", s(&token)),
        ]),
    );
    assert_eq!(text(&applied, "mode"), "apply");
    assert_eq!(num(&applied, "version"), 1);
    assert_eq!(
        text(&applied, "content_digest"),
        crate::plist::sha256(document.as_bytes())
    );
    assert!(!text(&applied, "row_digest").is_empty());
    // The bytes on disk now carry the applied content, and the stored
    // version's content address is the document's sha256. The stored
    // bytes are checked exactly: the history row's text field must equal
    // the applied document byte for byte.
    assert!(history_path.exists(), "the apply writes the store");
    let stored = std::fs::read_to_string(&history_path).unwrap();
    let row: Json = crate::parse(stored.trim()).expect("the stored history is one whole line");
    let body = row.get("body").unwrap();
    assert_eq!(
        body.get("text").unwrap().text().unwrap(),
        document,
        "the stored bytes carry the applied document exactly"
    );
    let store = applied.get("store").unwrap();
    assert!(flag(store, "present"));
    let versions = store.get("versions").unwrap().array().unwrap();
    assert_eq!(versions.len(), 1);
    assert_eq!(num(&versions[0], "version"), 1);
    assert_eq!(
        text(&versions[0], "content_digest"),
        crate::plist::sha256(document.as_bytes())
    );
    let current = store.get("current").unwrap();
    assert_eq!(num(current, "version"), 1);
    assert_eq!(
        text(current, "content_digest"),
        crate::plist::sha256(document.as_bytes())
    );

    // The token is spent and the skill is taken: a second apply of the
    // same token and a second create of the same skill are both refused.
    let error = call_err(
        "skill_create",
        obj(vec![
            ("skill_name", s("tls-probe")),
            ("description", s(description)),
            ("instructions", s(instructions)),
            ("mode", s("apply")),
            ("proposal_token", s(&token)),
        ]),
    );
    assert!(error.contains("already exists"), "{error}");
    let error = call_err(
        "skill_create",
        obj(vec![
            ("skill_name", s("tls-probe")),
            ("description", s(description)),
        ]),
    );
    assert!(error.contains("already exists"), "{error}");
}

/// skill_update (§7.2 + §7.3, measured): the rewrite runs the full
/// propose-then-apply cycle; an update that changes nothing is refused; a
/// refused apply leaves the stored bytes byte-unchanged (sha256
/// before/after); and after the rewrite the PREVIOUS version stays
/// recoverable — its stored bytes and content address remain in the hash
/// chain, measured by reloading the store, not asserted in a doc.
#[test]
fn skill_update_rewrites_and_the_previous_version_stays_recoverable() {
    let _root = root_dir();

    // Open v1 through the full §7.2 cycle.
    let description = "Audit a certificate chain.";
    let proposed = call(
        "skill_create",
        obj(vec![
            ("skill_name", s("chain-audit")),
            ("description", s(description)),
        ]),
    );
    let create_token = text(&proposed, "proposal_token");
    let v1_document = format!("---\nname: chain-audit\ndescription: {description}\n---\n");
    call(
        "skill_create",
        obj(vec![
            ("skill_name", s("chain-audit")),
            ("description", s(description)),
            ("mode", s("apply")),
            ("proposal_token", s(&create_token)),
        ]),
    );
    let v1_digest = crate::plist::sha256(v1_document.as_bytes());
    let history_path = skill_history_path(&_root, "chain-audit");
    let bytes_before = file_sha256(&history_path);

    // An update that changes nothing is refused, not recorded.
    let error = call_err(
        "skill_update",
        obj(vec![
            ("skill_name", s("chain-audit")),
            ("content", s(&v1_document)),
        ]),
    );
    assert!(error.contains("changes nothing"), "{error}");

    // The rewrite proposal: the previous version and its content address
    // are named, and the store still carries exactly one version.
    let new_content = format!("{v1_document}\nverify the root anchor and the expiry");
    let new_digest = crate::plist::sha256(new_content.as_bytes());
    let proposed = call(
        "skill_update",
        obj(vec![
            ("skill_name", s("chain-audit")),
            ("content", s(&new_content)),
        ]),
    );
    assert_eq!(text(&proposed, "mode"), "propose");
    assert_eq!(text(&proposed, "skill"), "chain-audit");
    assert_eq!(num(&proposed, "previous_version"), 1);
    assert_eq!(text(&proposed, "previous_content_digest"), v1_digest);
    assert_eq!(text(&proposed, "content_digest"), new_digest);
    let versions = proposed.get("store").unwrap().get("versions").unwrap().array().unwrap();
    assert_eq!(versions.len(), 1, "the proposal touches nothing");
    assert_eq!(file_sha256(&history_path), bytes_before, "bytes unchanged");

    // A refused apply leaves the stored bytes byte-unchanged.
    let error = call_err(
        "skill_update",
        obj(vec![
            ("skill_name", s("chain-audit")),
            ("content", s(&new_content)),
            ("mode", s("apply")),
            ("proposal_token", s("not-a-live-token")),
        ]),
    );
    assert!(error.contains("unknown or already consumed"), "{error}");
    assert_eq!(
        file_sha256(&history_path),
        bytes_before,
        "the refused apply leaves the store byte-unchanged"
    );

    // A token carries its tool: a live skill_create proposal cannot land
    // through skill_update. Two proposals are issued for the new skill
    // (both live while it is absent), the first applies to open v1, and
    // the second — still live — is spent against skill_update, which
    // refuses it by its tool binding.
    let cross = call(
        "skill_create",
        obj(vec![
            ("skill_name", s("cross-tool")),
            ("description", s("A skill whose token is spent on the wrong tool.")),
        ]),
    );
    let cross_first = text(&cross, "proposal_token");
    let cross_second = text(
        &call(
            "skill_create",
            obj(vec![
                ("skill_name", s("cross-tool")),
                ("description", s("A skill whose token is spent on the wrong tool.")),
            ]),
        ),
        "proposal_token",
    );
    assert_ne!(cross_first, cross_second, "two identical proposals carry distinct tokens");
    call(
        "skill_create",
        obj(vec![
            ("skill_name", s("cross-tool")),
            ("description", s("A skill whose token is spent on the wrong tool.")),
            ("mode", s("apply")),
            ("proposal_token", s(&cross_first)),
        ]),
    );
    let error = call_err(
        "skill_update",
        obj(vec![
            ("skill_name", s("cross-tool")),
            ("content", s("different content")),
            ("mode", s("apply")),
            ("proposal_token", s(&cross_second)),
        ]),
    );
    assert!(
        error.contains("carries a \"skill_create\" proposal"),
        "the refusal names the tool the token was issued for: {error}"
    );

    // The apply: version 2 lands, the report names the previous version
    // and its content address beside the new one.
    let update_token = text(&proposed, "proposal_token");
    let applied = call(
        "skill_update",
        obj(vec![
            ("skill_name", s("chain-audit")),
            ("content", s(&new_content)),
            ("mode", s("apply")),
            ("proposal_token", s(&update_token)),
        ]),
    );
    assert_eq!(text(&applied, "mode"), "apply");
    assert_eq!(num(&applied, "version"), 2);
    assert_eq!(num(&applied, "previous_version"), 1);
    assert_eq!(text(&applied, "previous_content_digest"), v1_digest);
    assert_eq!(text(&applied, "content_digest"), new_digest);
    assert!(!text(&applied, "row_digest").is_empty());
    assert_ne!(file_sha256(&history_path), bytes_before, "the apply wrote the store");

    // §7.3's recoverability leg, measured: both versions sit in the hash
    // chain, the previous version's stored bytes are recoverable, and the
    // chain is intact end to end.
    let history = super::skill_store::load("chain-audit").unwrap();
    assert_eq!(history.versions.len(), 2);
    assert_eq!(
        history.versions[0].content, v1_document,
        "the previous version's stored bytes stay recoverable after the rewrite"
    );
    assert_eq!(history.versions[0].content_digest, v1_digest);
    assert_eq!(history.versions[1].content, new_content);
    assert_eq!(history.versions[1].content_digest, new_digest);
    assert!(history.chain_broken_at.is_none(), "the chain is intact");
    assert!(history.corrupt_line.is_none());
    assert!(history.head.is_some());
    let report_versions = applied
        .get("store")
        .unwrap()
        .get("versions")
        .unwrap()
        .array()
        .unwrap();
    assert_eq!(report_versions.len(), 2);
    assert_eq!(num(&report_versions[0], "version"), 1);
    assert_eq!(text(&report_versions[0], "content_digest"), v1_digest);
    assert_eq!(num(&report_versions[1], "version"), 2);
    assert_eq!(text(&report_versions[1], "content_digest"), new_digest);
}