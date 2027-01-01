//! The GAP-4 A3 closure-bar tests: every tool driven through the
//! production call path — the lane's `call()` dispatch over the journal
//! write API and the typed fold — plus the catalog and registration
//! halves of the closure bar. Each test gets its own data root through
//! the journal thread-local override (the gap4_tests harness
//! discipline), inside the project scratch rather than the system temp
//! directory, so parallel tests never share journals.
//!
//! The shell-session test proves ALL FIVE §7.1 bounds measured: the
//! addressable handle, the byte budget, the wall-clock budget, the
//! transcript bound and the evidence record on close.

use super::journal;
use crate::Json;
use crate::plist::{flag, obj, s, strings};
use std::path::PathBuf;

// ---------------------------------------------------------------------------
// Harness scaffolding — same shape as gap4_tests.rs: each test gets its
// own data root (pid + counter + nanos) via the journal thread-local
// override, inside the project scratch (root_hygiene::test_fixture_root);
// the guard clears the override and removes the root on drop.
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
    let dir = crate::root_hygiene::test_fixture_root("rea-gap4a3");
    // Thread-local only: do not set_var REA_DATA_DIR (that is process-wide
    // and would steal the lattice harness root on a sibling test thread).
    journal::set_test_data_root(Some(dir.clone()));
    TestDataRoot { dir }
}

// ---------------------------------------------------------------------------
// Assertion helpers (the gap4_tests shape).
// ---------------------------------------------------------------------------

fn text(value: &Json, key: &str) -> String {
    value
        .get(key)
        .unwrap_or_else(|error| panic!("the response carries no {key}: {error}"))
        .text()
        .unwrap_or_else(|error| panic!("the {key} field is not text: {error}"))
        .to_owned()
}

fn flag_of(value: &Json, key: &str) -> bool {
    matches!(
        value.get(key).unwrap_or_else(|error| panic!("the response carries no {key}: {error}")),
        Json::Bool(true)
    )
}

/// The count fields of the A3 tools are numbers (Json::Num carries the
/// digits as text, the codebase-wide convention).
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

fn sleep_millis(millis: u64) {
    std::thread::sleep(std::time::Duration::from_millis(millis));
}

// ---------------------------------------------------------------------------
// The closure bar: catalog entry + registration.
// ---------------------------------------------------------------------------

const GAP4A3_TOOLS: [&str; 6] = [
    "task_egress",
    "task_shell_open",
    "mcp_register",
    "mcp_update",
    "custom_tool_update",
    "task_bind_scope",
];

#[test]
fn the_catalog_carries_every_gap4a3_entry_with_a_bounded_schema() {
    let catalog: Json = crate::parse_within(include_str!("../mcp_catalog.json"), 4 * 1024 * 1024)
        .expect("the catalog must parse");
    let tools = match catalog.get("tools") {
        Ok(Json::Arr(tools)) => tools,
        other => panic!("the catalog carries no tools list: {other:?}"),
    };
    for name in GAP4A3_TOOLS {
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
fn the_lane_registration_carries_every_gap4a3_name() {
    let tools: Vec<&str> = super::TOOLS.to_vec();
    for name in GAP4A3_TOOLS {
        assert!(tools.contains(&name), "{name} must be registered by the lane");
    }
    // The lane is the exploration lane: its whole surface is the TOOLS
    // const — 9 baseline + 11 GAP-4 A2/A5 + 1 GAP-4 A4 + 6 GAP-4 A3 + 4
    // GAP-4 A6.
    assert_eq!(
        tools.len(),
        31,
        "the exploration lane carries 9 baseline + 11 GAP-4 A2/A5 + 1 GAP-4 A4 + 6 GAP-4 A3 + 4 GAP-4 A6 tools"
    );
    // Unknown tools are refused by the dispatch, never silently handled.
    assert!(super::call("not_a_gap4a3_tool", &obj(vec![])).is_err());
}

// ---------------------------------------------------------------------------
// task_egress.
// ---------------------------------------------------------------------------

#[test]
fn task_egress_reports_an_absent_policy_then_records_a_policy_and_a_decision() {
    let _root = root_dir();
    // An absent object reads as an absent policy, never as an error.
    let report = call("task_egress", obj(vec![("object_id", s("gap4a3-egress-absent"))]));
    assert!(is_null(report.get("policy").unwrap()), "an absent object carries no policy");
    assert_eq!(num(&report, "decision_total"), 0);

    let id = "gap4a3-egress";
    let written = call(
        "task_egress",
        obj(vec![
            ("object_id", s(id)),
            ("allowlist", strings(&["example.test".to_owned()])),
            (
                "proxy_chain",
                Json::Arr(vec![obj(vec![
                    ("class", s("socks5")),
                    ("endpoint", s("127.0.0.1:1080")),
                ])]),
            ),
            ("reason", s("the campaign's egress policy")),
        ]),
    );
    assert_eq!(text(&written, "object"), id);
    let policy = written.get("policy").unwrap();
    assert_eq!(text(policy, "reason"), "the campaign's egress policy");
    let allowlist = policy.get("allowlist").unwrap().array().unwrap();
    assert_eq!(allowlist.len(), 1);
    assert_eq!(allowlist[0].text().unwrap(), "example.test");
    let chain = policy.get("proxy_chain").unwrap().array().unwrap();
    assert_eq!(chain.len(), 1, "the proxy chain carries the one hop");
    assert_eq!(text(&chain[0], "class"), "socks5");
    assert_eq!(text(&chain[0], "endpoint"), "127.0.0.1:1080");
    assert!(!text(&written, "digest").is_empty());

    // The decision appends and the report pages it.
    let decided = call(
        "task_egress",
        obj(vec![
            ("object_id", s(id)),
            ("decision_target", s("example.test")),
            ("decision_outcome", s("allow")),
            ("decision_reason", s("the allowlist carries it")),
        ]),
    );
    assert_eq!(num(&decided, "decision_total"), 1);
    let decisions = decided.get("decisions").unwrap().array().unwrap();
    assert_eq!(decisions.len(), 1);
    assert_eq!(text(&decisions[0], "target"), "example.test");
    assert_eq!(text(&decisions[0], "outcome"), "allow");
    assert!(
        matches!(decisions[0].get("at_ms"), Ok(Json::Num(_))),
        "the decision carries the time it was appended"
    );

    // A pure report re-reads the folded policy and the decision from the
    // chain — the fold is the whole of it.
    let reported = call("task_egress", obj(vec![("object_id", s(id))]));
    assert_eq!(text(reported.get("policy").unwrap(), "reason"), "the campaign's egress policy");
    assert_eq!(num(&reported, "decision_total"), 1);

    // A proxy class outside the vocabulary is refused at the boundary.
    let error = call_err(
        "task_egress",
        obj(vec![
            ("object_id", s(id)),
            (
                "proxy_chain",
                Json::Arr(vec![obj(vec![
                    ("class", s("http")),
                    ("endpoint", s("127.0.0.1:8080")),
                ])]),
            ),
            ("reason", s("an out-of-vocabulary class")),
        ]),
    );
    assert!(
        error.contains("egress proxy class"),
        "the refusal must name the vocabulary: {error}"
    );
    // An out-of-vocabulary decision outcome is refused too.
    let error = call_err(
        "task_egress",
        obj(vec![
            ("object_id", s(id)),
            ("decision_target", s("other.test")),
            ("decision_outcome", s("maybe")),
            ("decision_reason", s("an out-of-vocabulary outcome")),
        ]),
    );
    assert!(
        error.contains("egress decision outcome"),
        "the refusal must name the vocabulary: {error}"
    );
}

// ---------------------------------------------------------------------------
// task_shell_open — ALL FIVE §7.1 bounds measured.
// ---------------------------------------------------------------------------

#[test]
fn task_shell_open_proves_every_section_7_1_bound() {
    let _root = root_dir();
    let id = "gap4a3-shell";

    // -- bound 1: the addressable handle ----------------------------------
    // A session id that names no live session is refused, never silently
    // opened; the opened session's handle addresses it.
    let error = call_err(
        "task_shell_open",
        obj(vec![("object_id", s(id)), ("session_id", s("shell-does-not-exist"))]),
    );
    assert!(error.contains("not live"), "a bogus handle must read as not live: {error}");

    // -- bound 2: the byte budget stops the stream ------------------------
    // The flooding child writes 1600 bytes; the budget of 64 stops the
    // reader stream at the budget (backpressure: the unread tail is not
    // claimed).
    let opened = call(
        "task_shell_open",
        obj(vec![
            ("object_id", s(id)),
            ("command", s("sh")),
            (
                "arguments",
                strings(&[
                    "-c".to_owned(),
                    "i=0; while [ $i -lt 200 ]; do printf abcdefgh; i=$((i+1)); done".to_owned(),
                ]),
            ),
            ("byte_budget", Json::Num("64".to_owned())),
        ]),
    );
    assert!(flag_of(&opened, "opened"), "the open report names the opened session");
    let session = opened.get("session").unwrap();
    let budget_session = text(session, "session_id");
    assert!(budget_session.starts_with("shell-"), "the handle carries the session prefix");
    // The three budgets are recorded on the open row: they are measured.
    assert_eq!(num(session, "byte_budget"), 64);
    assert!(num(session, "wall_clock_ms") >= 1);
    assert!(num(session, "transcript_bytes") >= 1);
    assert_eq!(text(session, "state"), "open");
    sleep_millis(400);
    let observed = call(
        "task_shell_open",
        obj(vec![("object_id", s(id)), ("session_id", s(&budget_session))]),
    );
    let session = observed.get("session").unwrap();
    assert_eq!(
        text(session, "state"),
        "exhausted",
        "the byte budget having stopped the stream is the exhausted state",
    );
    assert_eq!(num(session, "bytes_read"), 64, "the byte budget caps the claimed bytes");
    assert_eq!(num(session, "byte_budget"), 64);

    // -- bound 3: the wall-clock budget stops the session -----------------
    // The blocking child never writes; the deadline lapses at the next
    // observation and kills the session (the lease-term precedent: a term
    // lapses without a worker).
    let opened = call(
        "task_shell_open",
        obj(vec![
            ("object_id", s(id)),
            ("command", s("sh")),
            ("arguments", strings(&["-c".to_owned(), "read line".to_owned()])),
            ("wall_clock_ms", Json::Num("300".to_owned())),
        ]),
    );
    let deadline_session = text(opened.get("session").unwrap(), "session_id");
    assert_eq!(num(opened.get("session").unwrap(), "wall_clock_ms"), 300);
    sleep_millis(600);
    let observed = call(
        "task_shell_open",
        obj(vec![("object_id", s(id)), ("session_id", s(&deadline_session))]),
    );
    let session = observed.get("session").unwrap();
    assert_eq!(
        text(session, "state"),
        "expired",
        "the wall-clock deadline having lapsed is the expired state",
    );
    let exit = session.get("exit").unwrap();
    assert!(!is_null(exit), "the expired session carries its exit record");
    assert_eq!(text(exit, "state"), "killed");
    // Closing an expired session ends it with its evidence record.
    let closed = call(
        "task_shell_open",
        obj(vec![("object_id", s(id)), ("session_id", s(&deadline_session)), ("close", flag(true))]),
    );
    assert_eq!(text(&closed, "operation"), "close");
    let closed_session = closed.get("session").unwrap();
    assert_eq!(text(closed_session, "state"), "closed");
    assert_eq!(text(closed_session.get("exit").unwrap(), "state"), "killed");

    // -- bound 4: the transcript bound caps the record --------------------
    // The transcript of 32 bytes caps the stored record (the ellipsis
    // marks the cut); the byte budget stays under it.
    let opened = call(
        "task_shell_open",
        obj(vec![
            ("object_id", s(id)),
            ("command", s("sh")),
            (
                "arguments",
                strings(&[
                    "-c".to_owned(),
                    "i=0; while [ $i -lt 200 ]; do printf abcdefgh; i=$((i+1)); done".to_owned(),
                ]),
            ),
            ("transcript_bytes", Json::Num("32".to_owned())),
            ("byte_budget", Json::Num("4096".to_owned())),
        ]),
    );
    let transcript_session = text(opened.get("session").unwrap(), "session_id");
    assert_eq!(num(opened.get("session").unwrap(), "transcript_bytes"), 32);
    sleep_millis(400);
    let observed = call(
        "task_shell_open",
        obj(vec![("object_id", s(id)), ("session_id", s(&transcript_session))]),
    );
    let session = observed.get("session").unwrap();
    let transcript = text(session, "transcript");
    assert!(
        transcript.len() <= 32,
        "the transcript must stay under its bound: {} bytes",
        transcript.len()
    );
    assert!(transcript.ends_with("..."), "the bounded transcript marks the cut");

    // -- bound 5: the evidence record on close ----------------------------
    let closed = call(
        "task_shell_open",
        obj(vec![("object_id", s(id)), ("session_id", s(&transcript_session)), ("close", flag(true))]),
    );
    assert_eq!(text(&closed, "operation"), "close");
    let evidence_id = text(&closed, "evidence_id");
    assert!(evidence_id.starts_with("ev_"), "the close carries a content-addressed evidence id");
    let closed_session = closed.get("session").unwrap();
    assert_eq!(text(closed_session, "state"), "closed");
    let evidence = closed_session.get("evidence").unwrap().array().unwrap();
    assert_eq!(evidence.len(), 1, "the closed row carries the evidence link");
    assert_eq!(evidence[0].text().unwrap(), evidence_id);
    // The handle no longer addresses a live session: the journal carries
    // the closed record.
    let error = call_err(
        "task_shell_open",
        obj(vec![("object_id", s(id)), ("session_id", s(&transcript_session))]),
    );
    assert!(error.contains("not live"), "a closed handle reads as not live: {error}");
}

// ---------------------------------------------------------------------------
// mcp_register / mcp_update / custom_tool_update (GAPS §7.2).
// ---------------------------------------------------------------------------

#[test]
fn mcp_register_proposes_then_applies_and_refuses_a_second_apply() {
    let _root = root_dir();
    let id = "gap4a3-mcp";
    let proposal = call(
        "mcp_register",
        obj(vec![
            ("object_id", s(id)),
            ("server_id", s("lab-registry")),
            ("transport", s("stdio")),
            ("command", s("lab-registry-server")),
            ("arguments", strings(&["--lab".to_owned()])),
            ("enabled", flag(true)),
        ]),
    );
    assert_eq!(text(&proposal, "operation"), "propose");
    let token = text(&proposal, "proposal_token");
    assert_eq!(token.len(), 64, "the proposal token is the canonical digest");
    let server = proposal.get("server").unwrap();
    assert_eq!(text(server, "state"), "proposed", "the proposal is recorded, not applied");
    assert_eq!(text(server, "transport"), "stdio");
    assert_eq!(text(server, "command"), "lab-registry-server");

    // The apply takes the token ONLY: the payload is read back from the
    // journal, never restated.
    let applied = call(
        "mcp_register",
        obj(vec![("object_id", s(id)), ("proposal_token", s(&token))]),
    );
    assert_eq!(text(&applied, "operation"), "apply");
    let server = applied.get("server").unwrap();
    assert_eq!(text(server, "state"), "applied");
    assert_eq!(text(server, "transport"), "stdio");
    assert_eq!(text(server, "command"), "lab-registry-server");
    assert!(flag_of(server, "enabled"));
    let arguments = server.get("arguments").unwrap().array().unwrap();
    assert_eq!(arguments.len(), 1);
    assert_eq!(arguments[0].text().unwrap(), "--lab");

    // A second apply of the consumed token is refused: the applied row
    // cleared the pending proposal.
    let error = call_err(
        "mcp_register",
        obj(vec![("object_id", s(id)), ("proposal_token", s(&token))]),
    );
    assert!(error.contains("no pending"), "the consumed token reads as consumed: {error}");

    // An id that already carries an applied registration is refused:
    // mcp_update changes an applied registration.
    let error = call_err(
        "mcp_register",
        obj(vec![
            ("object_id", s(id)),
            ("server_id", s("lab-registry")),
            ("transport", s("stdio")),
            ("command", s("another-server")),
        ]),
    );
    assert!(
        error.contains("already carries an applied registration"),
        "the applied id points at mcp_update: {error}"
    );

    // A transport that decides the endpoint fields: an http server with a
    // command is refused at the journal boundary.
    let error = call_err(
        "mcp_register",
        obj(vec![
            ("object_id", s(id)),
            ("server_id", s("lab-http")),
            ("transport", s("http")),
            ("command", s("lab-http-server")),
            ("url", s("http://127.0.0.1:8931/mcp")),
        ]),
    );
    assert!(error.contains("carries no command"), "the transport decides the endpoint: {error}");
}

#[test]
fn mcp_update_changes_an_applied_registration_only() {
    let _root = root_dir();
    let id = "gap4a3-mcp-update";
    // An id that carries no applied registration is refused.
    let error = call_err(
        "mcp_update",
        obj(vec![
            ("object_id", s(id)),
            ("server_id", s("lab-registry")),
            ("transport", s("stdio")),
            ("command", s("lab-registry-server")),
        ]),
    );
    assert!(
        error.contains("carries no applied registration"),
        "the missing registration points at mcp_register: {error}"
    );
    // Register and apply first.
    let proposal = call(
        "mcp_register",
        obj(vec![
            ("object_id", s(id)),
            ("server_id", s("lab-registry")),
            ("transport", s("stdio")),
            ("command", s("lab-registry-server")),
        ]),
    );
    let token = text(&proposal, "proposal_token");
    call("mcp_register", obj(vec![("object_id", s(id)), ("proposal_token", s(&token))]));

    // The update proposes the new configuration over the applied one.
    let update = call(
        "mcp_update",
        obj(vec![
            ("object_id", s(id)),
            ("server_id", s("lab-registry")),
            ("transport", s("http")),
            ("url", s("http://127.0.0.1:8932/mcp")),
        ]),
    );
    assert_eq!(text(&update, "operation"), "propose");
    let update_token = text(&update, "proposal_token");
    assert_ne!(update_token, token, "the new proposal carries its own token");
    assert_eq!(text(update.get("server").unwrap(), "state"), "proposed");
    // The consumed register token does not come back: the pending slot
    // carries the new proposal only (the fold keeps applied and pending
    // apart, and the pending slot is keyed by server id).
    let error = call_err(
        "mcp_update",
        obj(vec![("object_id", s(id)), ("proposal_token", s(&token))]),
    );
    assert!(error.contains("no pending"), "the consumed token reads as consumed: {error}");

    let applied = call(
        "mcp_update",
        obj(vec![("object_id", s(id)), ("proposal_token", s(&update_token))]),
    );
    assert_eq!(text(&applied, "operation"), "apply");
    let server = applied.get("server").unwrap();
    assert_eq!(text(server, "state"), "applied");
    assert_eq!(text(server, "transport"), "http");
    assert_eq!(text(server, "url"), "http://127.0.0.1:8932/mcp");
    assert!(is_null(server.get("command").unwrap()), "the endpoint fields follow the transport");
}

#[test]
fn custom_tool_update_refuses_shipped_tools_and_applies_a_custom_spec() {
    let _root = root_dir();
    let id = "gap4a3-custom-tool";
    // The system-tool guard: a shipped catalog tool is not rewritten.
    let error = call_err(
        "custom_tool_update",
        obj(vec![
            ("object_id", s(id)),
            ("tool_id", s("explore_overview")),
            ("spec", obj(vec![("description", s("a rewrite of a shipped tool"))])),
        ]),
    );
    assert!(
        error.contains("shipped catalog tool"),
        "the shipped tool is guarded: {error}"
    );

    // A custom tool id proposes its persisted spec document.
    let proposal = call(
        "custom_tool_update",
        obj(vec![
            ("object_id", s(id)),
            ("tool_id", s("lab_custom_probe")),
            (
                "spec",
                obj(vec![
                    ("description", s("A lab probe spec.")),
                    ("parameters", obj(vec![("target", s("text"))])),
                ]),
            ),
        ]),
    );
    assert_eq!(text(&proposal, "operation"), "propose");
    let token = text(&proposal, "proposal_token");
    let spec = proposal.get("tool_spec").unwrap();
    assert_eq!(text(spec, "state"), "proposed");
    assert_eq!(text(spec, "tool_id"), "lab_custom_probe");
    assert_eq!(text(spec.get("spec").unwrap(), "description"), "A lab probe spec.");

    // The apply records the proposed spec as the applied one; the spec
    // document round-trips through the journal unchanged.
    let applied = call(
        "custom_tool_update",
        obj(vec![("object_id", s(id)), ("proposal_token", s(&token))]),
    );
    assert_eq!(text(&applied, "operation"), "apply");
    let spec = applied.get("tool_spec").unwrap();
    assert_eq!(text(spec, "state"), "applied");
    assert_eq!(text(spec.get("spec").unwrap(), "description"), "A lab probe spec.");
    let parameters = spec.get("spec").unwrap().get("parameters").unwrap();
    assert_eq!(text(parameters, "target"), "text");

    // A spec that is not an object is refused.
    let error = call_err(
        "custom_tool_update",
        obj(vec![
            ("object_id", s(id)),
            ("tool_id", s("lab_other_probe")),
            ("spec", Json::Num("7".to_owned())),
        ]),
    );
    assert!(error.contains("JSON object"), "the spec must be an object: {error}");
}

// ---------------------------------------------------------------------------
// task_bind_scope.
// ---------------------------------------------------------------------------

#[test]
fn task_bind_scope_persists_targets_and_re_adds_merge() {
    let _root = root_dir();
    let id = "gap4a3-bind";
    let bind = call(
        "task_bind_scope",
        obj(vec![
            ("object_id", s(id)),
            ("kind", s("device_class")),
            ("targets", strings(&["lab-probe-01".to_owned()])),
            ("reason", s("the campaign's device class")),
        ]),
    );
    assert_eq!(text(&bind, "object"), id);
    assert!(flag_of(&bind, "created"), "the first add creates the bind row");
    let bind_id = text(bind.get("bind").unwrap(), "bind_id");
    assert!(
        bind_id.starts_with("device_class-"),
        "the default bind id is content-addressed: {bind_id}"
    );
    assert_eq!(bind_id.len(), "device_class-".len() + 16);
    let targets = bind.get("bind").unwrap().get("targets").unwrap().array().unwrap();
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].text().unwrap(), "lab-probe-01");

    // Re-adding the same kind and targets resolves to the same bind id:
    // the row merges rather than forks (idempotent re-add).
    let again = call(
        "task_bind_scope",
        obj(vec![
            ("object_id", s(id)),
            ("kind", s("device_class")),
            ("targets", strings(&["lab-probe-01".to_owned()])),
            ("reason", s("the campaign's device class")),
        ]),
    );
    assert!(flag_of(&again, "merged"), "the re-add merges into the existing row");
    assert_eq!(text(again.get("bind").unwrap(), "bind_id"), bind_id);

    // An explicit bind id upserts by itself.
    let explicit = call(
        "task_bind_scope",
        obj(vec![
            ("object_id", s(id)),
            ("bind_id", s("lab-scope-explicit")),
            ("kind", s("root_domain")),
            ("targets", strings(&["example.test".to_owned()])),
            ("reason", s("an explicitly keyed bind")),
        ]),
    );
    assert!(flag_of(&explicit, "created"));
    assert_eq!(text(explicit.get("bind").unwrap(), "bind_id"), "lab-scope-explicit");

    // The plan evidence links compose with the plan tools.
    let linked = call(
        "task_bind_scope",
        obj(vec![
            ("object_id", s(id)),
            ("kind", s("ip")),
            ("targets", strings(&["192.0.2.0/24".to_owned()])),
            ("reason", s("the campaign's network scope")),
            ("plan_evidence", strings(&["ev_0000000000000000000000000000000000000000000000000000000000000000".to_owned()])),
        ]),
    );
    let plan_evidence = linked.get("bind").unwrap().get("plan_evidence").unwrap().array().unwrap();
    assert_eq!(plan_evidence.len(), 1);
    assert_eq!(
        plan_evidence[0].text().unwrap(),
        "ev_0000000000000000000000000000000000000000000000000000000000000000"
    );

    // An empty target set is refused: a bind that binds nothing is not a
    // bind.
    let error = call_err(
        "task_bind_scope",
        obj(vec![
            ("object_id", s(id)),
            ("kind", s("device_class")),
            ("targets", strings(&[])),
            ("reason", s("an empty target set")),
        ]),
    );
    assert!(error.contains("no targets"), "the empty target set is refused: {error}");

    // A kind outside the vocabulary is refused.
    let error = call_err(
        "task_bind_scope",
        obj(vec![
            ("object_id", s(id)),
            ("kind", s("widget")),
            ("targets", strings(&["anything".to_owned()])),
            ("reason", s("an out-of-vocabulary kind")),
        ]),
    );
    assert!(error.contains("scope bind kind"), "the refusal must name the vocabulary: {error}");
}