//! The lane's tests: the journal chain, the caps, the vocabulary and the
//! fail-open reads at the store level; the nine obligation tests (named
//! after their GAPS §6 items) land with their tools.

use super::{journal, object};
use crate::Json;
use crate::Json::{Null, Obj};
use crate::plist::{obj, s};
use std::path::PathBuf;

// ---------------------------------------------------------------------------
// Harness scaffolding — each test gets its own data root (pid + thread +
// counter + nanos) via the journal thread-local override so parallel tests
// never share journals through process-wide REA_DATA_DIR. The guard clears
// the override on drop so a later lattice (or other) test on this thread
// can rely on REA_DATA_DIR again.
// ---------------------------------------------------------------------------

struct TestDataRoot {
    dir: PathBuf,
}

impl Drop for TestDataRoot {
    fn drop(&mut self) {
        journal::set_test_data_root(None);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn root_dir() -> TestDataRoot {
    let dir = crate::root_hygiene::test_fixture_root("rea-exploration-whitebox");
    // Thread-local only: do not set_var REA_DATA_DIR (that is process-wide and
    // would steal the lattice harness root on a sibling test thread).
    journal::set_test_data_root(Some(dir.clone()));
    TestDataRoot { dir }
}

fn evidence(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| item.to_string()).collect()
}

// ---------------------------------------------------------------------------
// The chain.
// ---------------------------------------------------------------------------

#[test]
fn journal_chain_links_every_row_and_recomputes_its_digest() {
    let _root = root_dir();
    let id = "chain-links";
    let constraints = evidence(&["pure std only", "no background worker"]);
    journal::set_campaign(id, "map the surface", "persist what is found", "open", &constraints).unwrap();
    journal::put_node(id, "n1", "objective", "active", "partial", &evidence(&["evidence://a"]), Some("the campaign goal")).unwrap();
    journal::put_node(id, "n2", "task", "open", "none", &[], None).unwrap();
    journal::add_edge(id, "n1", "n2", "spawns").unwrap();

    let view = object::load(id).unwrap();
    assert!(view.present, "the planted object must read as present");
    assert_eq!(view.row_count, 4, "every planted row is chain-valid");
    let campaign = view.campaign.as_ref().expect("the campaign header must fold");
    assert_eq!(campaign.goal, "map the surface");
    assert_eq!(campaign.constraints.len(), 2);
    assert_eq!(view.nodes.len(), 2);
    assert_eq!(view.nodes["n1"].coverage, "partial");
    assert_eq!(view.nodes["n2"].note, None);
    assert_eq!(view.edges.len(), 1);
    assert_eq!(view.edges[0].relation, "spawns");
    assert!(view.head.is_some(), "the chain must carry a head");
    assert_eq!(view.chain_broken_at, None, "the fold re-derived every digest and prev link");
    assert_eq!(view.corrupt_line, None);
    assert!(!view.torn_tail);
}

#[test]
fn a_restated_row_breaks_the_chain_at_its_sequence() {
    let _root = root_dir();
    let id = "restated-row";
    journal::set_campaign(id, "goal", "intent", "open", &[]).unwrap();
    journal::put_node(id, "n1", "task", "open", "none", &[], None).unwrap();
    journal::put_node(id, "n2", "task", "open", "none", &[], None).unwrap();

    // Restate the first row's state by hand and leave its digest stale:
    // the digest cannot be restated to match, because it is recomputed
    // from the stored bytes.
    let path = journal::journal_path(id).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    let tampered = text.replacen("\"open\"", "\"done\"", 1);
    assert_ne!(tampered, text, "the tamper must change the bytes");
    std::fs::write(&path, tampered.as_bytes()).unwrap();

    let view = object::load(id).unwrap();
    assert_eq!(view.chain_broken_at, Some(1), "the break is named at the first row that cannot be re-derived");
    assert_eq!(view.row_count, 0, "nothing past the break is presented as if it could be linked");
    assert!(view.nodes.is_empty());
    assert!(view.campaign.is_none());
}

#[test]
fn journal_refuses_a_corrupt_middle_line() {
    let _root = root_dir();
    let id = "corrupt-middle";
    journal::put_node(id, "n1", "task", "open", "none", &[], None).unwrap();
    journal::put_node(id, "n2", "task", "open", "none", &[], None).unwrap();

    // Splice a shapeless line between the two rows, by hand: a chain
    // broken in the middle, which the write path refuses.
    let path = journal::journal_path(id).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    let mut lines: Vec<&str> = text.lines().collect();
    lines.insert(1, "{ not json at all");
    std::fs::write(&path, lines.join("\n") + "\n").unwrap();

    let error = journal::put_node(id, "n3", "task", "open", "none", &[], None).unwrap_err();
    assert!(error.contains("corrupt line"), "the write must refuse and name the break: {error}");

    let view = object::load(id).unwrap();
    assert_eq!(view.corrupt_line, Some(2), "the read names the corrupt line's position");
    assert_eq!(view.row_count, 2, "the linked rows around the hole still fold");
}

#[test]
fn a_torn_tail_is_repaired_and_the_chain_continues() {
    let _root = root_dir();
    let id = "torn-tail";
    journal::put_node(id, "n1", "task", "open", "none", &[], None).unwrap();

    // A process died mid-append: the file ends in a partial line.
    let path = journal::journal_path(id).unwrap();
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(b"{\"seq\":2,\"prev\":").unwrap();

    // The next write repairs the torn tail and appends cleanly.
    journal::put_node(id, "n2", "task", "open", "none", &[], None).unwrap();

    let view = object::load(id).unwrap();
    assert_eq!(view.row_count, 2, "the repaired chain carries both rows");
    assert!(!view.torn_tail, "the torn tail is rewritten away");
    assert_eq!(view.chain_broken_at, None);
    assert_eq!(view.nodes.len(), 2);
}

// ---------------------------------------------------------------------------
// The caps and the vocabulary.
// ---------------------------------------------------------------------------

#[test]
fn the_store_refuses_growth_beyond_the_named_caps() {
    let _root = root_dir();
    let id = "cap-bound";

    // Pre-fill the journal to the node cap with a direct chain build, so
    // the test is one pass and not MAX_NODES appends.
    let path = journal::journal_path(id).unwrap();
    let seed = journal::chain_seed("exploration-object", id);
    let mut rows: Vec<Json> = Vec::new();
    let mut head = seed;
    for index in 0..journal::MAX_NODES {
        let node_id = format!("node-{index:05}");
        let body = obj(vec![
            ("node_id", s(&node_id)),
            ("kind", s("task")),
            ("state", s("open")),
            ("coverage", s("none")),
            ("evidence", Json::Arr(Vec::new())),
            ("note", Null),
        ]);
        let mut row = obj(vec![
            ("seq", Json::Num((index + 1).to_string())),
            ("prev", s(&head)),
            ("op", s("node")),
            ("at_ms", Json::Num("1".to_string())),
            ("body", body),
        ]);
        let digest = journal::row_content_digest(&row).unwrap();
        if let Obj(fields) = &mut row {
            fields.insert("digest".to_string(), s(&digest));
        }
        head = digest;
        rows.push(row);
    }
    journal::rewrite_journal(&path, &rows).unwrap();

    // The cap bounds growth: one more node is refused.
    let error = journal::put_node(id, "one-too-many", "task", "open", "none", &[], None).unwrap_err();
    assert!(error.contains("would exceed the bound"), "the cap must refuse and say so: {error}");

    // An existing node id still upserts: the cap bounds growth, not change.
    journal::put_node(id, "node-00000", "task", "active", "partial", &[], None).unwrap();
    let view = object::load(id).unwrap();
    assert_eq!(view.row_count, journal::MAX_NODES + 1);
    assert_eq!(view.nodes["node-00000"].state, "active");
    assert_eq!(view.nodes.len(), journal::MAX_NODES, "the upsert changed a row, not the count");
}

#[test]
fn duplicate_edge_rows_fold_to_one_typed_edge() {
    let _root = root_dir();
    let id = "edge-dedup";
    journal::add_edge(id, "n1", "n2", "spawns").unwrap();
    journal::add_edge(id, "n1", "n2", "spawns").unwrap();
    journal::add_edge(id, "n2", "n3", "derived_from").unwrap();
    let view = object::load(id).unwrap();
    assert_eq!(view.edges.len(), 2, "the duplicate triple folds to one typed edge");
    assert_eq!(view.row_count, 3, "the chain still carries every appended row");
}

#[test]
fn the_vocabulary_refuses_a_term_outside_its_bounded_set() {
    let _root = root_dir();
    let id = "vocabulary";
    assert!(journal::put_node(id, "n1", "widget", "open", "none", &[], None).is_err(), "kind vocabulary");
    assert!(journal::put_node(id, "n1", "task", "sleeping", "none", &[], None).is_err(), "state vocabulary");
    assert!(journal::put_node(id, "n1", "task", "open", "mostly", &[], None).is_err(), "coverage vocabulary");
    assert!(journal::add_edge(id, "n1", "n2", "relates_to").is_err(), "relation vocabulary");
    assert!(journal::set_campaign(id, "goal", "intent", "sleeping", &[]).is_err(), "campaign state vocabulary");
}

#[test]
fn the_store_refuses_a_key_that_could_escape_the_root() {
    let _root = root_dir();
    assert!(journal::put_node("a/b", "n", "task", "open", "none", &[], None).is_err(), "a slash escapes");
    assert!(journal::put_node("..dots", "n", "task", "open", "none", &[], None).is_err(), "a leading dot escapes");
    assert!(journal::put_node("", "n", "task", "open", "none", &[], None).is_err(), "an empty key");
    assert!(journal::cancel_flag_path("a b").is_err(), "a space is outside the key set");
}

#[test]
fn an_absent_object_reads_as_absent_never_as_an_error() {
    let _root = root_dir();
    let view = object::load("never-planted").unwrap();
    assert!(!view.present);
    assert_eq!(view.row_count, 0);
    assert!(view.campaign.is_none());
    assert!(view.nodes.is_empty());
    assert!(view.edges.is_empty());
    assert!(view.head.is_none());
    assert_eq!(view.chain_broken_at, None);
}

// ---------------------------------------------------------------------------
// The obligation tests, named after their GAPS §6 items.
// ---------------------------------------------------------------------------

fn as_bool(value: &Json) -> bool {
    match value {
        crate::Json::Bool(flag) => *flag,
        other => panic!("expected a boolean, found {other:?}"),
    }
}

fn as_num(value: &Json) -> i64 {
    match value {
        crate::Json::Num(raw) => raw.parse::<i64>().expect("a whole number"),
        other => panic!("expected a number, found {other:?}"),
    }
}

#[test]
fn item_23_lease_status_reports_holders_scopes_and_expiry() {
    let _root = root_dir();
    let target = "item-23-lease";
    let now = journal::now_ms();
    // One acquisition and one release: the fold's last row wins the
    // current state, and the history keeps both rows in chain order.
    journal::append_lease_row(target, "lane-a", Some("the build lane"), "working", now - 60_000, now + 60_000).unwrap();
    journal::append_lease_row(target, "lane-a", Some("the build lane"), "completed", now - 60_000, now + 60_000).unwrap();

    // The tool runs end-to-end through the lane dispatch — the same call
    // the registered lane carries.
    let out = super::call("lease_status", &obj(vec![("target", s(target))])).unwrap();
    assert_eq!(out.get("target").unwrap().text().unwrap(), target);
    assert!(as_bool(out.get("present").unwrap()), "a planted target is present");
    let current = out.get("current").unwrap();
    assert_eq!(current.get("holder").unwrap().text().unwrap(), "lane-a");
    assert_eq!(current.get("scope").unwrap().text().unwrap(), "the build lane");
    assert_eq!(current.get("status").unwrap().text().unwrap(), "completed");
    assert!(!as_bool(current.get("active").unwrap()), "a completed lease is not active");
    assert!(!as_bool(current.get("expired").unwrap()));
    assert_eq!(as_num(current.get("acquired_ms").unwrap()), now - 60_000);
    assert_eq!(as_num(current.get("expires_ms").unwrap()), now + 60_000);

    assert_eq!(as_num(out.get("rows_total").unwrap()), 2);
    let rows = out.get("rows").unwrap().array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].get("status").unwrap().text().unwrap(), "working");
    assert_eq!(rows[1].get("status").unwrap().text().unwrap(), "completed");
    assert_eq!(as_num(rows[0].get("seq").unwrap()), 1);
    assert_eq!(as_num(rows[1].get("seq").unwrap()), 2);
    assert!(matches!(out.get("next_offset").unwrap(), crate::Json::Null));

    // A working lease whose term has lapsed reads as expired and inactive:
    // expiry is the release that needs no row.
    let lapsed = "item-23-lapsed";
    journal::append_lease_row(lapsed, "lane-b", None, "working", now - 120_000, now - 1).unwrap();
    let out = super::call("lease_status", &obj(vec![("target", s(lapsed))])).unwrap();
    assert!(as_bool(out.get("present").unwrap()));
    let current = out.get("current").unwrap();
    assert_eq!(current.get("status").unwrap().text().unwrap(), "working");
    assert!(as_bool(current.get("expired").unwrap()), "a lapsed term reads as expired");
    assert!(!as_bool(current.get("active").unwrap()));
    assert!(matches!(current.get("scope").unwrap(), crate::Json::Null), "a lease without a scope reads as none");
    assert_eq!(as_num(out.get("rows_total").unwrap()), 1);

    // The report is bounded: a one-row page points at the remainder.
    let paging = "item-23-paging";
    for holder in ["lane-a", "lane-b", "lane-c"] {
        journal::append_lease_row(paging, holder, None, "working", now, now + 60_000).unwrap();
    }
    let out = super::call("lease_status", &obj(vec![("target", s(paging)), ("limit", Json::Num("1".to_string()))])).unwrap();
    let rows = out.get("rows").unwrap().array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get("holder").unwrap().text().unwrap(), "lane-a");
    assert_eq!(as_num(out.get("next_offset").unwrap()), 1);
    let out = super::call("lease_status", &obj(vec![("target", s(paging)), ("offset", Json::Num("2".to_string()))])).unwrap();
    let rows = out.get("rows").unwrap().array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get("holder").unwrap().text().unwrap(), "lane-c");
    assert!(matches!(out.get("next_offset").unwrap(), crate::Json::Null));

    // The chain block names the condition of the chain it came from.
    let chain = out.get("chain").unwrap();
    assert!(chain.get("head").unwrap().text().is_ok(), "a folded chain carries a head");
    assert!(matches!(chain.get("corrupt_line").unwrap(), crate::Json::Null));
    assert!(!as_bool(chain.get("torn_tail").unwrap()));
    assert!(matches!(chain.get("chain_broken_at").unwrap(), crate::Json::Null));
}

#[test]
fn item_23_lease_status_reads_an_absent_target_as_absent() {
    let _root = root_dir();
    let out = super::call("lease_status", &obj(vec![("target", s("never-planted-23"))])).unwrap();
    assert!(!as_bool(out.get("present").unwrap()));
    assert!(matches!(out.get("current").unwrap(), crate::Json::Null));
    assert_eq!(as_num(out.get("rows_total").unwrap()), 0);
    assert_eq!(out.get("rows").unwrap().array().unwrap().len(), 0);
}

#[test]
fn item_23_lease_status_reports_a_broken_chain_at_its_sequence() {
    let _root = root_dir();
    // The lease journal is one shared file, so this test takes the chain
    // state deterministically: rewrite the journal to the empty prefix,
    // plant exactly two rows, and leave the store clean afterwards.
    let path = journal::lease_journal_path();
    journal::rewrite_journal(&path, &[]).unwrap();
    let target = "item-23-broken";
    let now = journal::now_ms();
    journal::append_lease_row(target, "lane-a", None, "working", now, now + 60_000).unwrap();
    journal::append_lease_row(target, "lane-a", None, "completed", now, now + 60_000).unwrap();

    // Restate the first row's holder by hand and leave its digest stale:
    // the fold re-derives the digest from the stored bytes and refuses.
    let text = std::fs::read_to_string(&path).unwrap();
    let tampered = text.replacen("\"lane-a\"", "\"lane-tampered\"", 1);
    assert_ne!(tampered, text, "the tamper must change the bytes");
    std::fs::write(&path, tampered.as_bytes()).unwrap();

    let out = super::call("lease_status", &obj(vec![("target", s(target))])).unwrap();
    let chain = out.get("chain").unwrap();
    assert_eq!(
        as_num(chain.get("chain_broken_at").unwrap()),
        1,
        "the break is named at the first row that cannot be re-derived"
    );
    assert_eq!(as_num(chain.get("rows").unwrap()), 0, "nothing past the break is presented as if it could be linked");
    assert!(matches!(out.get("current").unwrap(), crate::Json::Null));
    assert_eq!(out.get("rows").unwrap().array().unwrap().len(), 0);

    // Leave the store a clean chain for the tests that follow.
    journal::rewrite_journal(&path, &[]).unwrap();
}

#[test]
fn item_24_lease_wait_grants_a_free_target_and_the_grant_is_in_the_chain() {
    let _root = root_dir();
    let target = "item-24-grant";
    // A target with no chain-valid row reads as free: the wait grants at
    // once and the grant is the working row appended to the chain.
    let out = super::call("lease_wait", &obj(vec![
        ("target", s(target)),
        ("holder", s("lane-a")),
        ("wait_ms", Json::Num("500".to_string())),
    ])).unwrap();
    assert!(as_bool(out.get("granted").unwrap()), "a free target grants at once");
    assert!(matches!(out.get("reason").unwrap(), crate::Json::Null));
    let grant = out.get("grant").unwrap();
    assert!(!matches!(grant, crate::Json::Null), "the grant is the row read back from the chain");
    assert_eq!(grant.get("holder").unwrap().text().unwrap(), "lane-a");
    assert_eq!(grant.get("status").unwrap().text().unwrap(), "working");
    let acquired = as_num(grant.get("acquired_ms").unwrap());
    let expires = as_num(grant.get("expires_ms").unwrap());
    assert!(expires > acquired, "the grant carries the term it was given");
    assert!(as_num(out.get("waited_ms").unwrap()) < 400);

    // The grant is chain-valid and reads back through lease_status.
    let status = super::call("lease_status", &obj(vec![("target", s(target))])).unwrap();
    let current = status.get("current").unwrap();
    assert_eq!(current.get("holder").unwrap().text().unwrap(), "lane-a");
    assert_eq!(current.get("status").unwrap().text().unwrap(), "working");
    assert!(as_bool(current.get("active").unwrap()));
}

#[test]
fn item_24_lease_wait_exhausts_its_budget_on_a_held_target() {
    let _root = root_dir();
    let target = "item-24-held";
    let now = journal::now_ms();
    // A held term far into the future: the wait spends its budget and
    // reports the named reason, never a silent pass.
    journal::append_lease_row(target, "lane-b", Some("the other lane"), "working", now, now + 600_000).unwrap();
    let out = super::call("lease_wait", &obj(vec![
        ("target", s(target)),
        ("holder", s("lane-a")),
        ("wait_ms", Json::Num("80".to_string())),
        ("ttl_ms", Json::Num("5000".to_string())),
    ])).unwrap();
    assert!(!as_bool(out.get("granted").unwrap()));
    assert!(matches!(out.get("grant").unwrap(), crate::Json::Null));
    assert_eq!(out.get("reason").unwrap().text().unwrap(), "wait_budget_exhausted");
    let waited = as_num(out.get("waited_ms").unwrap());
    assert!(waited >= 60, "the wait spent its budget before reporting: {waited}");
    assert!(waited < 2000, "the wait is bounded: {waited}");
    // The holder named in the chain is the one that holds.
    let current = out.get("current").unwrap();
    assert_eq!(current.get("holder").unwrap().text().unwrap(), "lane-b");
    assert!(as_bool(current.get("active").unwrap()));
    assert_eq!(current.get("scope").unwrap().text().unwrap(), "the other lane");
}

#[test]
fn item_24_lease_wait_expiry_frees_a_lapsed_held_term() {
    let _root = root_dir();
    let target = "item-24-lapsed";
    let now = journal::now_ms();
    // A held term that lapsed before the call: expiry is the release that
    // needs no row, so the wait grants at once.
    journal::append_lease_row(target, "lane-b", None, "working", now - 200_000, now - 1).unwrap();
    let out = super::call("lease_wait", &obj(vec![
        ("target", s(target)),
        ("holder", s("lane-a")),
        ("wait_ms", Json::Num("500".to_string())),
    ])).unwrap();
    assert!(as_bool(out.get("granted").unwrap()), "a lapsed term frees the target");
    assert_eq!(out.get("grant").unwrap().get("holder").unwrap().text().unwrap(), "lane-a");
}

#[test]
fn item_24_lease_wait_consumes_its_cancel_flag() {
    let _root = root_dir();
    let target = "item-24-cancel";
    // The target is held far into the future; the writer's flag is already
    // down when the call starts. One cancel serves one wait: the waiter
    // observes the flag at its first wake, consumes it, and stops.
    let now = journal::now_ms();
    journal::append_lease_row(target, "lane-b", None, "working", now, now + 600_000).unwrap();
    let flag = journal::cancel_flag_path(target).unwrap();
    std::fs::create_dir_all(flag.parent().unwrap()).unwrap();
    std::fs::write(&flag, b"cancel").unwrap();
    let out = super::call("lease_wait", &obj(vec![
        ("target", s(target)),
        ("holder", s("lane-a")),
        ("wait_ms", Json::Num("5000".to_string())),
    ])).unwrap();
    assert!(!as_bool(out.get("granted").unwrap()));
    assert_eq!(out.get("reason").unwrap().text().unwrap(), "cancelled");
    assert!(!flag.is_file(), "the flag is consumed: one cancel serves one wait");
    // The consumed flag serves only this wait: a second wait past the
    // budget exhausts instead.
    let out = super::call("lease_wait", &obj(vec![
        ("target", s(target)),
        ("holder", s("lane-a")),
        ("wait_ms", Json::Num("60".to_string())),
    ])).unwrap();
    assert_eq!(out.get("reason").unwrap().text().unwrap(), "wait_budget_exhausted");
}

#[test]
fn item_24_lease_wait_wakes_on_a_same_process_release() {
    let root = root_dir();
    let dir = root.dir.clone();
    let target = "item-24-wake";
    let now = journal::now_ms();
    journal::append_lease_row(target, "lane-b", None, "working", now, now + 600_000).unwrap();
    // A same-process writer releases the lease while the waiter blocks.
    // The releaser must bind the same thread-local data root before appending.
    let releaser = std::thread::spawn(move || {
        journal::set_test_data_root(Some(dir));
        std::thread::sleep(std::time::Duration::from_millis(80));
        journal::append_lease_row(target, "lane-b", None, "completed", journal::now_ms(), journal::now_ms()).unwrap();
    });
    let out = super::call("lease_wait", &obj(vec![
        ("target", s(target)),
        ("holder", s("lane-a")),
        ("wait_ms", Json::Num("5000".to_string())),
    ])).unwrap();
    releaser.join().unwrap();
    assert!(as_bool(out.get("granted").unwrap()), "the release frees the waiter");
    let waited = as_num(out.get("waited_ms").unwrap());
    assert!(waited < 4000, "the waiter woke at the release, not at the budget end: {waited}");
    assert_eq!(out.get("grant").unwrap().get("holder").unwrap().text().unwrap(), "lane-a");
}

#[test]
fn item_24_lease_wait_requires_its_keys() {
    let _root = root_dir();
    let err = super::call("lease_wait", &obj(vec![("target", s("item-24-keys"))])).unwrap_err();
    assert!(err.contains("holder"), "the missing holder is named: {err}");
    let err = super::call("lease_wait", &obj(vec![("holder", s("lane-a"))])).unwrap_err();
    assert!(err.contains("target"), "the missing target is named: {err}");
}

#[test]
fn item_25_explore_overview_reports_counts_and_frontier_summary() {
    let _root = root_dir();
    let id = "item-25-overview";
    journal::set_campaign(id, "map the device surface", "persist what is found", "open", &evidence(&["no third party"])).unwrap();
    journal::put_node(id, "goal-1", "objective", "active", "partial", &evidence(&["evidence://a"]), Some("the campaign goal")).unwrap();
    journal::put_node(id, "task-1", "task", "open", "none", &[], None).unwrap();
    journal::put_node(id, "task-2", "task", "done", "none", &[], None).unwrap();
    journal::put_node(id, "branch-1", "branch", "paused", "none", &[], Some("waiting on the owner ruling")).unwrap();
    journal::add_edge(id, "goal-1", "task-1", "spawns").unwrap();
    journal::add_edge(id, "task-1", "branch-1", "derived_from").unwrap();

    // The tool runs end-to-end through the lane dispatch — the same call
    // the registered lane carries.
    let out = super::call("explore_overview", &obj(vec![("object_id", s(id))])).unwrap();
    assert_eq!(out.get("object").unwrap().text().unwrap(), id);
    assert!(as_bool(out.get("present").unwrap()), "a planted object is present");

    let campaign = out.get("campaign").unwrap();
    assert_eq!(campaign.get("goal").unwrap().text().unwrap(), "map the device surface");
    assert_eq!(campaign.get("intent").unwrap().text().unwrap(), "persist what is found");
    assert_eq!(campaign.get("state").unwrap().text().unwrap(), "open");
    assert_eq!(campaign.get("constraints").unwrap().array().unwrap().len(), 1);

    let counts = out.get("counts").unwrap();
    assert_eq!(as_num(counts.get("nodes").unwrap()), 4);
    let by_kind = counts.get("nodes_by_kind").unwrap();
    assert_eq!(as_num(by_kind.get("objective").unwrap()), 1);
    assert_eq!(as_num(by_kind.get("task").unwrap()), 2);
    assert_eq!(as_num(by_kind.get("branch").unwrap()), 1);
    assert_eq!(as_num(by_kind.get("step").unwrap()), 0, "every vocabulary term is reported, zero included");
    assert_eq!(as_num(by_kind.get("observation").unwrap()), 0);
    let by_state = counts.get("nodes_by_state").unwrap();
    assert_eq!(as_num(by_state.get("open").unwrap()), 1);
    assert_eq!(as_num(by_state.get("active").unwrap()), 1);
    assert_eq!(as_num(by_state.get("paused").unwrap()), 1);
    assert_eq!(as_num(by_state.get("done").unwrap()), 1);
    assert_eq!(as_num(by_state.get("blocked").unwrap()), 0);
    assert_eq!(as_num(by_state.get("dropped").unwrap()), 0);
    let by_coverage = counts.get("nodes_by_coverage").unwrap();
    assert_eq!(as_num(by_coverage.get("none").unwrap()), 3);
    assert_eq!(as_num(by_coverage.get("partial").unwrap()), 1);
    assert_eq!(as_num(by_coverage.get("covered").unwrap()), 0);
    assert_eq!(as_num(counts.get("edges").unwrap()), 2);
    let by_relation = counts.get("edges_by_relation").unwrap();
    assert_eq!(as_num(by_relation.get("spawns").unwrap()), 1);
    assert_eq!(as_num(by_relation.get("derived_from").unwrap()), 1);
    assert_eq!(as_num(by_relation.get("yields").unwrap()), 0);

    // The frontier: coverage none and still live work — task-1 (open) and
    // branch-1 (paused). goal-1 is partial; task-2 is done. Ordered by
    // node id: branch-1 before task-1.
    let frontier = out.get("frontier").unwrap();
    assert_eq!(as_num(frontier.get("uncovered").unwrap()), 2);
    let first = frontier.get("first").unwrap().array().unwrap();
    assert_eq!(first.len(), 2);
    assert_eq!(first[0].get("node_id").unwrap().text().unwrap(), "branch-1");
    assert_eq!(first[1].get("node_id").unwrap().text().unwrap(), "task-1");

    let continuations = out.get("continuations").unwrap();
    assert_eq!(as_num(continuations.get("paused").unwrap()), 1);

    let chain = out.get("chain").unwrap();
    assert_eq!(as_num(chain.get("rows").unwrap()), 7, "one campaign row, four node rows, two edge rows");
    assert!(chain.get("head").unwrap().text().is_ok(), "the chain carries a head");
    assert!(matches!(chain.get("chain_broken_at").unwrap(), crate::Json::Null));
    assert!(matches!(chain.get("corrupt_line").unwrap(), crate::Json::Null));
    assert!(!as_bool(chain.get("torn_tail").unwrap()));
}

#[test]
fn item_25_explore_overview_reads_an_absent_object_as_absent() {
    let _root = root_dir();
    let out = super::call("explore_overview", &obj(vec![("object_id", s("never-planted-25"))])).unwrap();
    assert!(!as_bool(out.get("present").unwrap()));
    assert!(matches!(out.get("campaign").unwrap(), crate::Json::Null));
    let counts = out.get("counts").unwrap();
    assert_eq!(as_num(counts.get("nodes").unwrap()), 0);
    assert_eq!(as_num(counts.get("edges").unwrap()), 0);
    assert_eq!(as_num(out.get("frontier").unwrap().get("uncovered").unwrap()), 0);
    assert_eq!(as_num(out.get("chain").unwrap().get("rows").unwrap()), 0);
}

#[test]
fn item_26_explore_nodes_pages_and_filters_the_node_list() {
    let _root = root_dir();
    let id = "item-26-nodes";
    journal::set_campaign(id, "goal", "intent", "open", &[]).unwrap();
    journal::put_node(id, "a-objective", "objective", "active", "partial", &evidence(&["evidence://a"]), None).unwrap();
    journal::put_node(id, "b-task-open", "task", "open", "none", &[], None).unwrap();
    journal::put_node(id, "c-task-done", "task", "done", "none", &[], None).unwrap();
    journal::put_node(id, "d-branch-paused", "branch", "paused", "none", &[], Some("blocked on the owner ruling")).unwrap();

    // The full listing: node-id order, every row carries the four
    // dimensions, and one page holds the whole list.
    let out = super::call("explore_nodes", &obj(vec![("object_id", s(id))])).unwrap();
    assert!(as_bool(out.get("present").unwrap()));
    assert_eq!(as_num(out.get("total").unwrap()), 4);
    let list = out.get("nodes").unwrap().array().unwrap();
    assert_eq!(list.len(), 4);
    assert_eq!(list[0].get("node_id").unwrap().text().unwrap(), "a-objective");
    assert_eq!(list[3].get("node_id").unwrap().text().unwrap(), "d-branch-paused");
    assert_eq!(list[0].get("kind").unwrap().text().unwrap(), "objective");
    assert_eq!(list[0].get("state").unwrap().text().unwrap(), "active");
    assert_eq!(list[0].get("coverage").unwrap().text().unwrap(), "partial");
    assert!(matches!(out.get("next_offset").unwrap(), crate::Json::Null), "the whole list fits one page");

    // A kind filter narrows the list to its rows.
    let out = super::call("explore_nodes", &obj(vec![("object_id", s(id)), ("kind", s("task"))])).unwrap();
    assert_eq!(as_num(out.get("total").unwrap()), 2);
    let list = out.get("nodes").unwrap().array().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].get("node_id").unwrap().text().unwrap(), "b-task-open");
    assert_eq!(list[1].get("node_id").unwrap().text().unwrap(), "c-task-done");

    // Paging over the filtered list: the first page is one row and points
    // at the second; the second page carries the last row and stops.
    let out = super::call("explore_nodes", &obj(vec![
        ("object_id", s(id)),
        ("kind", s("task")),
        ("limit", Json::Num("1".to_string())),
    ]))
    .unwrap();
    let list = out.get("nodes").unwrap().array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].get("node_id").unwrap().text().unwrap(), "b-task-open");
    assert_eq!(as_num(out.get("next_offset").unwrap()), 1);

    let out = super::call("explore_nodes", &obj(vec![
        ("object_id", s(id)),
        ("kind", s("task")),
        ("offset", Json::Num("1".to_string())),
        ("limit", Json::Num("1".to_string())),
    ]))
    .unwrap();
    let list = out.get("nodes").unwrap().array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].get("node_id").unwrap().text().unwrap(), "c-task-done");
    assert!(matches!(out.get("next_offset").unwrap(), crate::Json::Null));

    // The state and coverage filters compose.
    let out = super::call("explore_nodes", &obj(vec![
        ("object_id", s(id)),
        ("state", s("paused")),
        ("coverage", s("none")),
    ]))
    .unwrap();
    assert_eq!(as_num(out.get("total").unwrap()), 1);
    let list = out.get("nodes").unwrap().array().unwrap();
    assert_eq!(list[0].get("node_id").unwrap().text().unwrap(), "d-branch-paused");

    // A term outside the vocabulary is refused, and the refusal names the
    // dimension the caller got wrong.
    let error = super::call("explore_nodes", &obj(vec![("object_id", s(id)), ("kind", s("widget"))])).unwrap_err();
    assert!(error.contains("kind"), "the vocabulary refusal must name the dimension: {error}");

    // The chain view names the condition of the journal the list came from.
    assert!(out.get("chain").unwrap().get("head").unwrap().text().is_ok());
    assert!(matches!(out.get("chain").unwrap().get("chain_broken_at").unwrap(), crate::Json::Null));
}

#[test]
fn item_26_explore_nodes_reads_an_absent_object_as_absent() {
    let _root = root_dir();
    let out = super::call("explore_nodes", &obj(vec![("object_id", s("never-planted-26"))])).unwrap();
    assert!(!as_bool(out.get("present").unwrap()));
    assert_eq!(as_num(out.get("total").unwrap()), 0);
    assert_eq!(out.get("nodes").unwrap().array().unwrap().len(), 0);
    assert!(matches!(out.get("next_offset").unwrap(), crate::Json::Null));
}

#[test]
fn item_27_explore_node_reads_one_node_with_its_edges_and_finding_note() {
    let _root = root_dir();
    let id = "item-27-node";
    journal::set_campaign(id, "goal", "intent", "open", &[]).unwrap();
    journal::put_node(id, "goal-1", "objective", "active", "partial", &evidence(&["evidence://a", "evidence://b"]), Some("the campaign goal")).unwrap();
    journal::put_node(id, "task-1", "task", "active", "none", &[], None).unwrap();
    // Ruling 2: a finding binds to a node — the note carries the payload,
    // and this test is the family's acceptance surface for it: the node
    // reads its finding back through the wire tool.
    journal::put_node(
        id,
        "finding-1",
        "observation",
        "done",
        "covered",
        &evidence(&["evidence://c"]),
        Some("{\"finding\":\"port 8009 answers with a cast banner\",\"severity\":\"info\"}"),
    )
    .unwrap();
    journal::add_edge(id, "goal-1", "task-1", "spawns").unwrap();
    journal::add_edge(id, "task-1", "finding-1", "yields").unwrap();
    journal::add_edge(id, "goal-1", "finding-1", "derived_from").unwrap();

    let out = super::call("explore_node", &obj(vec![("object_id", s(id)), ("node_id", s("task-1"))])).unwrap();
    assert!(as_bool(out.get("present").unwrap()));
    assert!(as_bool(out.get("found").unwrap()));
    let node = out.get("node").unwrap();
    assert_eq!(node.get("node_id").unwrap().text().unwrap(), "task-1");
    assert_eq!(node.get("kind").unwrap().text().unwrap(), "task");
    assert_eq!(node.get("state").unwrap().text().unwrap(), "active");
    assert_eq!(node.get("coverage").unwrap().text().unwrap(), "none");
    assert_eq!(node.get("evidence").unwrap().array().unwrap().len(), 0);
    assert!(matches!(node.get("note").unwrap(), crate::Json::Null));
    assert!(as_num(node.get("seq").unwrap()) > 0, "the node names the chain row that folded it");

    // The edges arriving at and departing from the node, in the object
    // model's own from/to/relation vocabulary.
    let edges_in = out.get("edges_in").unwrap().array().unwrap();
    assert_eq!(edges_in.len(), 1);
    assert_eq!(edges_in[0].get("from").unwrap().text().unwrap(), "goal-1");
    assert_eq!(edges_in[0].get("to").unwrap().text().unwrap(), "task-1");
    assert_eq!(edges_in[0].get("relation").unwrap().text().unwrap(), "spawns");
    let edges_out = out.get("edges_out").unwrap().array().unwrap();
    assert_eq!(edges_out.len(), 1);
    assert_eq!(edges_out[0].get("from").unwrap().text().unwrap(), "task-1");
    assert_eq!(edges_out[0].get("to").unwrap().text().unwrap(), "finding-1");
    assert_eq!(edges_out[0].get("relation").unwrap().text().unwrap(), "yields");

    // Ruling 2: the finding payload reads back off its node's note.
    let out = super::call("explore_node", &obj(vec![("object_id", s(id)), ("node_id", s("finding-1"))])).unwrap();
    let node = out.get("node").unwrap();
    assert_eq!(node.get("kind").unwrap().text().unwrap(), "observation");
    assert_eq!(node.get("coverage").unwrap().text().unwrap(), "covered");
    assert_eq!(node.get("evidence").unwrap().array().unwrap().len(), 1);
    let note = node.get("note").unwrap().text().unwrap();
    assert!(note.contains("port 8009"), "the finding payload rides the node note: {note}");
    assert_eq!(out.get("edges_in").unwrap().array().unwrap().len(), 2);

    // A node the object does not carry reads as not found, never an error.
    let out = super::call("explore_node", &obj(vec![("object_id", s(id)), ("node_id", s("nope-27"))])).unwrap();
    assert!(as_bool(out.get("present").unwrap()));
    assert!(!as_bool(out.get("found").unwrap()));
    assert!(matches!(out.get("node").unwrap(), crate::Json::Null));
    assert_eq!(out.get("edges_in").unwrap().array().unwrap().len(), 0);
    assert_eq!(out.get("edges_out").unwrap().array().unwrap().len(), 0);

    // An absent object reads as absent.
    let out = super::call("explore_node", &obj(vec![("object_id", s("never-planted-27")), ("node_id", s("x"))])).unwrap();
    assert!(!as_bool(out.get("present").unwrap()));
    assert!(!as_bool(out.get("found").unwrap()));
    assert!(matches!(out.get("node").unwrap(), crate::Json::Null));
}

#[test]
fn item_27_explore_node_requires_both_keys() {
    let _root = root_dir();
    let error = super::call("explore_node", &obj(vec![("node_id", s("x"))])).unwrap_err();
    assert!(error.contains("object_id"), "the missing key must be named: {error}");
    let error = super::call("explore_node", &obj(vec![("object_id", s("item-27-node"))])).unwrap_err();
    assert!(error.contains("node_id"), "the missing key must be named: {error}");
}

#[test]
fn item_28_explore_edges_pages_and_filters_the_edge_list() {
    let _root = root_dir();
    let id = "item-28-edges";
    journal::set_campaign(id, "goal", "intent", "open", &[]).unwrap();
    journal::put_node(id, "n1", "objective", "active", "partial", &[], None).unwrap();
    journal::put_node(id, "n2", "task", "open", "none", &[], None).unwrap();
    journal::put_node(id, "n3", "task", "open", "none", &[], None).unwrap();
    journal::add_edge(id, "n1", "n2", "spawns").unwrap();
    journal::add_edge(id, "n2", "n3", "derived_from").unwrap();
    journal::add_edge(id, "n1", "n3", "yields").unwrap();

    // The full list, ordered by (from, to, relation).
    let out = super::call("explore_edges", &obj(vec![("object_id", s(id))])).unwrap();
    assert!(as_bool(out.get("present").unwrap()));
    assert_eq!(as_num(out.get("total").unwrap()), 3);
    let list = out.get("edges").unwrap().array().unwrap();
    assert_eq!(list.len(), 3);
    assert_eq!(list[0].get("from").unwrap().text().unwrap(), "n1");
    assert_eq!(list[0].get("to").unwrap().text().unwrap(), "n2");
    assert_eq!(list[0].get("relation").unwrap().text().unwrap(), "spawns");
    assert_eq!(list[1].get("from").unwrap().text().unwrap(), "n1");
    assert_eq!(list[1].get("to").unwrap().text().unwrap(), "n3");
    assert_eq!(list[1].get("relation").unwrap().text().unwrap(), "yields");
    assert_eq!(list[2].get("from").unwrap().text().unwrap(), "n2");
    assert_eq!(list[2].get("relation").unwrap().text().unwrap(), "derived_from");
    assert!(matches!(out.get("next_offset").unwrap(), crate::Json::Null));

    // The relation filter narrows the list to one kind.
    let out = super::call("explore_edges", &obj(vec![("object_id", s(id)), ("relation", s("yields"))])).unwrap();
    assert_eq!(as_num(out.get("total").unwrap()), 1);
    let list = out.get("edges").unwrap().array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].get("from").unwrap().text().unwrap(), "n1");
    assert_eq!(list[0].get("to").unwrap().text().unwrap(), "n3");

    // Paging over the full list: the first page is two rows and points at
    // the remainder; the second page carries the last row and stops.
    let out = super::call("explore_edges", &obj(vec![("object_id", s(id)), ("limit", Json::Num("2".to_string()))])).unwrap();
    let list = out.get("edges").unwrap().array().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(as_num(out.get("next_offset").unwrap()), 2);
    let out = super::call("explore_edges", &obj(vec![("object_id", s(id)), ("offset", Json::Num("2".to_string()))])).unwrap();
    let list = out.get("edges").unwrap().array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].get("from").unwrap().text().unwrap(), "n2");
    assert!(matches!(out.get("next_offset").unwrap(), crate::Json::Null));

    // A relation outside the vocabulary is refused with the dimension
    // named in the refusal.
    let error = super::call("explore_edges", &obj(vec![("object_id", s(id)), ("relation", s("relates_to"))])).unwrap_err();
    assert!(error.contains("relation"), "the vocabulary refusal must name the dimension: {error}");
}

#[test]
fn item_28_explore_edges_reads_an_absent_object_as_absent() {
    let _root = root_dir();
    let out = super::call("explore_edges", &obj(vec![("object_id", s("never-planted-28"))])).unwrap();
    assert!(!as_bool(out.get("present").unwrap()));
    assert_eq!(as_num(out.get("total").unwrap()), 0);
    assert_eq!(out.get("edges").unwrap().array().unwrap().len(), 0);
}

#[test]
fn item_29_explore_frontier_reports_the_uncovered_cells_ordered_and_bounded() {
    let _root = root_dir();
    let id = "item-29-frontier";
    journal::set_campaign(id, "goal", "intent", "open", &[]).unwrap();
    // On the frontier: coverage none and still live work.
    journal::put_node(id, "n2", "task", "open", "none", &[], None).unwrap();
    journal::put_node(id, "n4", "branch", "paused", "none", &[], Some("waiting on a ruling")).unwrap();
    journal::put_node(id, "n7", "task", "blocked", "none", &[], None).unwrap();
    // Off the frontier: partial coverage, done, covered, dropped.
    journal::put_node(id, "n1", "objective", "active", "partial", &[], None).unwrap();
    journal::put_node(id, "n3", "task", "done", "none", &[], None).unwrap();
    journal::put_node(id, "n5", "step", "active", "covered", &[], None).unwrap();
    journal::put_node(id, "n6", "observation", "dropped", "none", &[], None).unwrap();

    let out = super::call("explore_frontier", &obj(vec![("object_id", s(id))])).unwrap();
    assert!(as_bool(out.get("present").unwrap()));
    assert_eq!(as_num(out.get("uncovered").unwrap()), 3, "only coverage-none live cells are the frontier");
    let rows = out.get("rows").unwrap().array().unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].get("node_id").unwrap().text().unwrap(), "n2");
    assert_eq!(rows[1].get("node_id").unwrap().text().unwrap(), "n4");
    assert_eq!(rows[2].get("node_id").unwrap().text().unwrap(), "n7");
    assert_eq!(rows[1].get("state").unwrap().text().unwrap(), "paused");
    assert_eq!(rows[1].get("coverage").unwrap().text().unwrap(), "none");
    assert!(matches!(out.get("next_offset").unwrap(), crate::Json::Null));

    // The report is bounded: a one-row page points at the remainder.
    let out = super::call("explore_frontier", &obj(vec![("object_id", s(id)), ("limit", Json::Num("1".to_string()))])).unwrap();
    let rows = out.get("rows").unwrap().array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get("node_id").unwrap().text().unwrap(), "n2");
    assert_eq!(as_num(out.get("next_offset").unwrap()), 1);
    let out = super::call("explore_frontier", &obj(vec![("object_id", s(id)), ("offset", Json::Num("2".to_string()))])).unwrap();
    let rows = out.get("rows").unwrap().array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get("node_id").unwrap().text().unwrap(), "n7");
    assert!(matches!(out.get("next_offset").unwrap(), crate::Json::Null));

    // An object whose every cell is covered reports an empty frontier,
    // never an error — the report never refuses.
    let id2 = "item-29-frontier-covered";
    journal::set_campaign(id2, "goal", "intent", "open", &[]).unwrap();
    journal::put_node(id2, "x1", "task", "done", "covered", &[], None).unwrap();
    journal::put_node(id2, "x2", "step", "active", "partial", &[], None).unwrap();
    let out = super::call("explore_frontier", &obj(vec![("object_id", s(id2))])).unwrap();
    assert!(as_bool(out.get("present").unwrap()));
    assert_eq!(as_num(out.get("uncovered").unwrap()), 0);
    assert_eq!(out.get("rows").unwrap().array().unwrap().len(), 0);
}

#[test]
fn item_29_explore_frontier_reads_an_absent_object_as_absent() {
    let _root = root_dir();
    let out = super::call("explore_frontier", &obj(vec![("object_id", s("never-planted-29"))])).unwrap();
    assert!(!as_bool(out.get("present").unwrap()));
    assert_eq!(as_num(out.get("uncovered").unwrap()), 0);
    assert_eq!(out.get("rows").unwrap().array().unwrap().len(), 0);
}

#[test]
fn item_30_explore_continuations_lists_paused_branches_with_their_blocking_conditions() {
    let _root = root_dir();
    let id = "item-30-continuations";
    journal::set_campaign(id, "goal", "intent", "open", &[]).unwrap();
    journal::put_node(id, "goal-1", "objective", "active", "partial", &[], None).unwrap();
    journal::put_node(id, "branch-1", "branch", "paused", "none", &[], Some("waiting on the owner ruling")).unwrap();
    journal::put_node(id, "branch-2", "branch", "paused", "partial", &[], None).unwrap();
    journal::put_node(id, "task-1", "task", "active", "none", &[], None).unwrap();
    journal::add_edge(id, "goal-1", "branch-1", "spawns").unwrap();

    let out = super::call("explore_continuations", &obj(vec![("object_id", s(id))])).unwrap();
    assert!(as_bool(out.get("present").unwrap()));
    assert_eq!(as_num(out.get("paused").unwrap()), 2, "only paused nodes are continuations");
    let rows = out.get("rows").unwrap().array().unwrap();
    assert_eq!(rows.len(), 2);
    // Ordered by node id: branch-1 before branch-2.
    assert_eq!(rows[0].get("node_id").unwrap().text().unwrap(), "branch-1");
    assert_eq!(rows[0].get("note").unwrap().text().unwrap(), "waiting on the owner ruling");
    let spawned_by = rows[0].get("spawned_by").unwrap().array().unwrap();
    assert_eq!(spawned_by.len(), 1);
    assert_eq!(spawned_by[0].text().unwrap(), "goal-1");
    // A paused branch without a blocking condition reads as none, and
    // without a spawns edge it carries no parent.
    assert!(matches!(rows[1].get("note").unwrap(), crate::Json::Null));
    assert_eq!(rows[1].get("spawned_by").unwrap().array().unwrap().len(), 0);
    assert!(matches!(out.get("next_offset").unwrap(), crate::Json::Null));

    // The report is bounded: a one-row page points at the remainder.
    let out = super::call("explore_continuations", &obj(vec![("object_id", s(id)), ("limit", Json::Num("1".to_string()))])).unwrap();
    let rows = out.get("rows").unwrap().array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get("node_id").unwrap().text().unwrap(), "branch-1");
    assert_eq!(as_num(out.get("next_offset").unwrap()), 1);
}

#[test]
fn item_30_explore_continuations_reads_an_absent_object_as_absent() {
    let _root = root_dir();
    let out = super::call("explore_continuations", &obj(vec![("object_id", s("never-planted-30"))])).unwrap();
    assert!(!as_bool(out.get("present").unwrap()));
    assert_eq!(as_num(out.get("paused").unwrap()), 0);
    assert_eq!(out.get("rows").unwrap().array().unwrap().len(), 0);
}

#[test]
fn item_31_explore_brief_renders_the_per_task_brief_from_the_live_object() {
    let _root = root_dir();
    let id = "item-31-brief";
    journal::set_campaign(id, "map the device surface", "persist what is found", "open", &evidence(&["no third party"])).unwrap();
    journal::put_node(id, "goal-1", "objective", "active", "partial", &evidence(&["evidence://a"]), Some("the campaign goal")).unwrap();
    journal::put_node(id, "task-1", "task", "active", "partial", &evidence(&["evidence://b"]), Some("in progress")).unwrap();
    journal::put_node(id, "sibling-uncovered", "task", "open", "none", &[], None).unwrap();
    journal::put_node(id, "sibling-paused", "branch", "paused", "none", &[], Some("waiting on a ruling")).unwrap();
    journal::add_edge(id, "task-1", "sibling-uncovered", "yields").unwrap();

    let out = super::call("explore_brief", &obj(vec![("object_id", s(id)), ("node_id", s("task-1"))])).unwrap();
    assert!(as_bool(out.get("present").unwrap()));
    assert!(as_bool(out.get("found").unwrap()));
    let brief = out.get("brief").unwrap();
    let campaign = brief.get("campaign").unwrap();
    assert_eq!(campaign.get("goal").unwrap().text().unwrap(), "map the device surface");
    assert_eq!(campaign.get("intent").unwrap().text().unwrap(), "persist what is found");
    assert_eq!(campaign.get("state").unwrap().text().unwrap(), "open");
    assert_eq!(campaign.get("constraints").unwrap().array().unwrap().len(), 1);
    let task = brief.get("task").unwrap();
    assert_eq!(task.get("node_id").unwrap().text().unwrap(), "task-1");
    assert_eq!(task.get("state").unwrap().text().unwrap(), "active");
    assert_eq!(task.get("coverage").unwrap().text().unwrap(), "partial");
    assert_eq!(task.get("note").unwrap().text().unwrap(), "in progress");
    assert_eq!(task.get("evidence").unwrap().array().unwrap().len(), 1);
    let known = brief.get("known_state").unwrap();
    assert_eq!(as_num(known.get("uncovered_frontier").unwrap()), 2, "the open and paused uncovered siblings");
    assert_eq!(as_num(known.get("paused_continuations").unwrap()), 1);
    let edges = known.get("edges").unwrap().array().unwrap();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].get("to").unwrap().text().unwrap(), "sibling-uncovered");
    assert_eq!(edges[0].get("relation").unwrap().text().unwrap(), "yields");

    // The renderer reads the LIVE object: after the task changes, the
    // next brief reflects the change — not a stale one-shot emit.
    journal::put_node(id, "task-1", "task", "done", "covered", &[], None).unwrap();
    let out = super::call("explore_brief", &obj(vec![("object_id", s(id)), ("node_id", s("task-1"))])).unwrap();
    let brief = out.get("brief").unwrap();
    let task = brief.get("task").unwrap();
    assert_eq!(task.get("state").unwrap().text().unwrap(), "done");
    assert_eq!(task.get("coverage").unwrap().text().unwrap(), "covered");
    let known = brief.get("known_state").unwrap();
    assert_eq!(as_num(known.get("uncovered_frontier").unwrap()), 2, "the siblings are untouched by the upsert");

    // A task the object does not carry reads as not found, never an error.
    let out = super::call("explore_brief", &obj(vec![("object_id", s(id)), ("node_id", s("nope-31"))])).unwrap();
    assert!(as_bool(out.get("present").unwrap()));
    assert!(!as_bool(out.get("found").unwrap()));
    assert!(matches!(out.get("brief").unwrap(), crate::Json::Null));
}

#[test]
fn item_31_explore_brief_reads_an_absent_object_as_absent() {
    let _root = root_dir();
    let out = super::call("explore_brief", &obj(vec![("object_id", s("never-planted-31")), ("node_id", s("x"))])).unwrap();
    assert!(!as_bool(out.get("present").unwrap()));
    assert!(!as_bool(out.get("found").unwrap()));
    assert!(matches!(out.get("brief").unwrap(), crate::Json::Null));
}

#[test]
fn every_tool_the_lane_names_is_reachable_through_registered_lanes() {
    let lanes = crate::registered_lanes();
    assert!(!super::TOOLS.is_empty(), "the lane must carry its tools");
    for tool in super::TOOLS {
        assert!(
            lanes.iter().any(|lane| lane.tools.contains(tool)),
            "the lane names {tool} but no registered lane carries it; the tool is not reachable"
        );
    }
}

#[test]
fn list_objects_names_only_directories_that_carry_a_journal() {
    let _root = root_dir();
    journal::put_node("listed-one", "n", "task", "open", "none", &[], None).unwrap();
    journal::put_node("listed-two", "n", "task", "open", "none", &[], None).unwrap();
    let ids = journal::list_objects().unwrap();
    assert!(ids.contains(&"listed-one".to_string()));
    assert!(ids.contains(&"listed-two".to_string()));
    assert!(!ids.contains(&"listed-one.tmp".to_string()), "a torn temporary is not an object");
    assert!(!ids.iter().any(|id| id == "cancel"), "the cancel directory holds no journal");
}