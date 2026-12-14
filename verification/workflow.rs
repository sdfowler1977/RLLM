//! Verification twin for the stored workflow graph.
//!
//! The Json helpers live once in this file. Child modules take them with
//! `use super::*`. Do not define another `s()` in a child; that would shadow
//! this helper. The included wrapper and the permission function are the ones
//! the program runs.
#![allow(dead_code)]

#[derive(Clone, Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(JsonObject),
}
use Json::*;
type Result<T> = std::result::Result<T, String>;
type JsonField = (String, Json);

#[derive(Clone, Debug, Default, PartialEq)]
struct JsonObject(Vec<JsonField>);

impl JsonObject {
    fn get(&self, key: &str) -> Option<&Json> {
        self.0.iter().find(|(name, _)| name == key).map(|(_, value)| value)
    }
    fn insert(&mut self, key: String, value: Json) -> Option<Json> {
        if let Some((_, slot)) = self.0.iter_mut().find(|(name, _)| *name == key) {
            return Some(std::mem::replace(slot, value));
        }
        self.0.push((key, value));
        None
    }
    fn keys(&self) -> impl Iterator<Item = &String> {
        self.0.iter().map(|(key, _)| key)
    }
    fn iter(&self) -> impl Iterator<Item = (&String, &Json)> {
        self.0.iter().map(|(key, value)| (key, value))
    }
}

impl FromIterator<JsonField> for JsonObject {
    fn from_iter<I: IntoIterator<Item = JsonField>>(fields: I) -> Self {
        let mut out: Vec<JsonField> = fields.into_iter().collect();
        out.sort_by(|left, right| left.0.cmp(&right.0));
        out.dedup_by(|later, earlier| {
            if later.0 != earlier.0 {
                return false;
            }
            std::mem::swap(&mut later.1, &mut earlier.1);
            true
        });
        Self(out)
    }
}

fn obj(fields: Vec<(&str, Json)>) -> Json {
    Obj(fields.into_iter().map(|(key, value)| (key.into(), value)).collect())
}

fn s(value: &str) -> Json {
    Str(value.into())
}

fn quote(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch < ' ' => out.push_str(&format!("\\u{:04x}", ch as u32)),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

impl Json {
    fn text(&self) -> std::result::Result<&str, String> {
        match self {
            Str(value) => Ok(value),
            _ => Err("Expected text".into()),
        }
    }
    fn array(&self) -> std::result::Result<&Vec<Json>, String> {
        match self {
            Arr(value) => Ok(value),
            _ => Err("Expected array".into()),
        }
    }
    fn string(&self) -> String {
        match self {
            Null => "null".into(),
            Bool(value) => value.to_string(),
            Num(value) => value.clone(),
            Str(value) => quote(value),
            Arr(value) => format!("[{}]", value.iter().map(Json::string).collect::<Vec<_>>().join(",")),
            Obj(value) => format!(
                "{{{}}}",
                value.iter().map(|(key, item)| format!("{}:{}", quote(key), item.string())).collect::<Vec<_>>().join(",")
            ),
        }
    }
}

fn get<'a>(value: &'a Json, key: &str) -> &'a Json {
    if let Obj(fields) = value {
        fields.get(key).unwrap_or(&Null)
    } else {
        &Null
    }
}
fn text(value: &Json, key: &str) -> String {
    get(value, key).text().unwrap_or("").into()
}
fn boolean(value: &Json, key: &str) -> bool {
    get(value, key) == &Bool(true) || text(value, key) == "true"
}
fn number(value: &Json, key: &str) -> usize {
    match get(value, key) {
        Num(token) | Str(token) => token.parse().unwrap_or(0),
        _ => 0,
    }
}
fn put(value: &mut Json, key: &str, item: Json) {
    if let Obj(fields) = value {
        fields.insert(key.into(), item);
    }
}
fn array(value: &Json, key: &str) -> Vec<Json> {
    get(value, key).array().cloned().unwrap_or_default()
}
fn field_ui(key: &str, label: &str, value: &str, kind: &str) -> Json {
    obj(vec![("key", s(key)), ("label", s(label)), ("value", s(value)), ("kind", s(kind))])
}
fn button(label: &str, event: &str) -> Json {
    obj(vec![("label", s(label)), ("event", s(event))])
}
fn modal(title: &str, fields: Vec<Json>, buttons: Vec<Json>) -> Json {
    obj(vec![("title", s(title)), ("fields", Arr(fields)), ("buttons", Arr(buttons))])
}

#[path = "../core/workflow.rs"]
mod workflow;

#[path = "../core/permissions.rs"]
mod permissions;

#[path = "../core/risk_guard_model.rs"]
mod risk_guard_model;

pub(crate) use permissions::stands_down;

mod harness {
    use super::*;

    pub(super) fn tool_names() -> &'static [&'static str] {
        &["workflow", "list", "read", "search", "write", "web_search", "web_read"]
    }

    pub(super) fn route(st: &Json, _role: &str) -> Result<usize> {
        if array(st, "profiles").is_empty() {
            Err("No connection is selected".into())
        } else {
            Ok(0)
        }
    }
}

mod harness_rules {
    use super::*;

    pub(super) fn check(st: &Json, tool: &str, args: &Json, _model_origin: bool) -> Result<()> {
        permissions::check(st, tool)?;
        risk_guard::gate(st, tool, args)?;
        Ok(())
    }

    pub(super) fn readonly(tool: &str, args: &Json) -> bool {
        if tool == workflow::TOOL {
            return workflow::read_only(args);
        }
        matches!(tool, "list" | "read" | "search" | "inspect" | "compare" | "web_search")
            || (tool == "web_read" && get(args, "capture") == &Null)
    }

    pub(super) fn review_required(st: &Json, proposal: &Json) -> bool {
        permissions::requires_review(st, proposal)
    }
}

mod risk_guard {
    use super::*;

    pub(super) fn ordinary_tool_stands_down(permission_mode: &str) -> bool {
        risk_guard_model::ordinary_tool_stands_down(permission_mode)
    }

    pub(super) fn gate(st: &Json, tool: &str, args: &Json) -> Result<()> {
        let view = risk_guard_model::CallView {
            tool: tool.to_string(),
            path: text(args, "path"),
            url: text(args, "url"),
            content: text(args, "content"),
            action: text(args, "action"),
            name: text(args, "name"),
            readonly: harness_rules::readonly(tool, args),
            ..risk_guard_model::CallView::default()
        };
        let _verdict = risk_guard_model::assess(&view, &text(st, "root"), &[]);
        Ok(())
    }
}

mod interaction {
    use super::*;

    pub(super) fn connection_label(profile: &Json) -> String {
        let name = text(profile, "name");
        if name.trim().is_empty() { text(profile, "model") } else { name.trim().into() }
    }

    pub(super) fn choice(key: &str, label: &str, value: &str, items: &[(&str, &str)]) -> Json {
        let mut field = field_ui(key, label, value, "choice");
        put(
            &mut field,
            "options",
            Arr(items.iter().map(|(label, value)| obj(vec![("label", s(label)), ("value", s(value))])).collect()),
        );
        field
    }

    pub(super) fn locked(st: &Json) -> bool {
        boolean(st, "busy") || get(st, "pending") != &Null || get(st, "task_run") != &Null || boolean(st, "agent_running")
    }
}

mod search {
    use super::*;

    pub(super) fn automatic(st: &Json) -> bool {
        matches!(get(get(st, "web"), "search_without_review"), Null | Bool(true))
    }
}

mod rea_owned {
    use super::*;

    pub(crate) fn core_query(args: &Json) -> bool {
        if get(args, "args") != &Null {
            return false;
        }
        matches!(text(args, "action").as_str(), "list" | "catalog" | "schema")
    }
}

fn ready(mode: &str) -> Json {
    obj(vec![
        ("permission_mode", s(mode)),
        ("root", s("/home/owner/project")),
        ("agents", Arr(vec![obj(vec![("name", s("General"))])])),
    ])
}

fn node(id: &str, kind: &str, label: &str) -> Json {
    obj(vec![("id", s(id)), ("kind", s(kind)), ("label", s(label))])
}

fn edge(from: &str, to: &str, when: Option<&str>) -> Json {
    let mut row = obj(vec![("from", s(from)), ("to", s(to))]);
    if let Some(when) = when {
        put(&mut row, "when", s(when));
    }
    row
}

fn run_args(action: &str) -> Json {
    match action {
        "list" | "get" | "show" => obj(vec![("action", s(action))]),
        "start" => obj(vec![("action", s("start")), ("name", s("sample"))]),
        "step" => obj(vec![("action", s("step")), ("run", Num("1".into())), ("decision", s("allow"))]),
        _ => obj(vec![("action", s("create")), ("name", s("sample")), ("start", s("planner"))]),
    }
}

fn proposal(action: &str) -> Json {
    obj(vec![("tool", s(workflow::TOOL)), ("args", run_args(action))])
}

fn quiet(st: &Json) {
    assert_eq!(get(st, "dialog"), &Null);
    assert_eq!(get(st, "pending"), &Null);
    assert_ne!(text(st, "dialog"), "approval");
}

fn execute_ok(st: &mut Json, args: &Json) -> String {
    let result = workflow::execute(st, args, false).unwrap_or_else(|error| panic!("{error}"));
    quiet(st);
    result
}

fn stored_runs(st: &Json) -> Vec<Json> {
    array(get(st, "workflow_graph"), "runs")
}

#[test]
fn create_a_graph_with_agent_tool_and_condition_nodes() {
    let args = obj(vec![
        ("action", s("create")),
        ("name", s("sample")),
        ("start", s("planner")),
        ("nodes", Arr(vec![
            node("planner", "agent", "General"),
            node("gate", "condition", "gate"),
            node("reader", "tool", "read"),
        ])),
        ("edges", Arr(vec![
            edge("planner", "gate", None),
            edge("gate", "reader", Some("keep")),
            edge("gate", "planner", Some("again")),
        ])),
    ]);
    workflow::validate(&args).expect("a complete graph validates");
    let mut st = ready("yolo");
    let created = execute_ok(&mut st, &args);
    assert!(created.contains("\"pending\":false"), "{created}");
    assert!(created.contains("\"ask\":false"), "{created}");
    assert_eq!(text(get(&st, "workflow_graph"), "schema"), "1");
    let graphs = array(get(&st, "workflow_graph"), "graphs");
    assert_eq!(graphs.len(), 1);
    let nodes = array(&graphs[0], "nodes");
    assert!(nodes.iter().any(|item| text(item, "kind") == "agent" && text(item, "label") == "General"));
    assert!(nodes.iter().any(|item| text(item, "kind") == "tool" && text(item, "label") == "read"));
    assert!(nodes.iter().any(|item| text(item, "kind") == "condition"));
    execute_ok(&mut st, &obj(vec![("action", s("start")), ("name", s("sample"))]));
    execute_ok(&mut st, &obj(vec![("action", s("step")), ("run", Num("1".into()))]));
    let stepped = execute_ok(
        &mut st,
        &obj(vec![("action", s("step")), ("run", Num("1".into())), ("recorded", s("keep"))]),
    );
    assert!(stepped.contains("\"pending\":false"), "{stepped}");
    let run = &stored_runs(&st)[0];
    assert_eq!(get(run, "pending"), &Bool(false));
    assert_eq!(get(run, "ask"), &Bool(false));
    assert_eq!(text(run, "current"), "reader");
    assert_eq!(text(run, "recorded"), "keep");
    let dispatches = array(run, "dispatches");
    assert_eq!(text(&dispatches[0], "kind"), "agent");
    assert_eq!(text(&dispatches[0], "name"), "General");
}

#[test]
fn a_review_label_node_records_a_decision_and_does_not_set_pending_or_ask() {
    let args = obj(vec![
        ("action", s("create")),
        ("name", s("mark")),
        ("start", s("mark")),
        ("nodes", Arr(vec![node("mark", "review", "owner_note"), node("reader", "tool", "read")])),
        ("edges", Arr(vec![edge("mark", "reader", None)])),
    ]);
    let mut st = ready("yolo");
    execute_ok(&mut st, &args);
    execute_ok(&mut st, &obj(vec![("action", s("start")), ("name", s("mark"))]));
    let stepped = execute_ok(
        &mut st,
        &obj(vec![
            ("action", s("step")),
            ("run", Num("1".into())),
            ("decision", s("allow")),
            ("note", s("kept")),
        ]),
    );
    assert!(stepped.contains("\"pending\":false"), "{stepped}");
    assert!(stepped.contains("\"ask\":false"), "{stepped}");
    let run = &stored_runs(&st)[0];
    assert_eq!(get(run, "pending"), &Bool(false));
    assert_eq!(get(run, "ask"), &Bool(false));
    assert_eq!(text(run, "status"), "running");
    assert_eq!(text(run, "current"), "reader");
    let reviews = array(run, "reviews");
    assert_eq!(reviews.len(), 1);
    assert_eq!(text(&reviews[0], "node"), "mark");
    assert_eq!(text(&reviews[0], "decision"), "allow");
    assert_eq!(text(&reviews[0], "note"), "kept");
    quiet(&st);
    let followed = execute_ok(&mut st, &obj(vec![("action", s("step")), ("run", Num("1".into()))]));
    assert!(followed.contains("\"pending\":false"), "{followed}");
    let run = &stored_runs(&st)[0];
    assert_eq!(text(run, "status"), "finished");
    assert_eq!(get(run, "pending"), &Bool(false));
    assert_eq!(get(run, "ask"), &Bool(false));
    let dispatches = array(run, "dispatches");
    assert_eq!(text(dispatches.last().unwrap(), "kind"), "tool");
    assert_eq!(text(dispatches.last().unwrap(), "name"), "read");
    quiet(&st);
}

#[test]
fn an_invalid_edge_is_refused_with_err() {
    let args = obj(vec![
        ("action", s("create")),
        ("name", s("bad")),
        ("start", s("gate")),
        ("nodes", Arr(vec![node("gate", "condition", "gate")])),
        ("edges", Arr(vec![edge("gate", "missing", Some("keep"))])),
    ]);
    let err = workflow::validate(&args).expect_err("validate refuses a missing target");
    assert!(err.contains("missing"), "{err}");
    assert!(!err.to_lowercase().contains("pending"), "{err}");
    assert!(!err.contains("approval"), "{err}");
    let mut st = ready("review");
    let before = st.clone();
    let err = workflow::execute(&mut st, &args, false).expect_err("execute refuses a missing target");
    assert!(err.contains("missing"), "{err}");
    assert_eq!(st, before);
    quiet(&st);
    assert_eq!(get(&st, "workflow_graph"), &Null);
}

#[test]
fn yolo_stands_down_for_a_mutating_workflow_call() {
    assert!(!workflow::read_only(get(&proposal("create"), "args")));
    assert!(!workflow::read_only(get(&proposal("step"), "args")));
    assert!(workflow::read_only(get(&proposal("list"), "args")));
    assert!(risk_guard::ordinary_tool_stands_down("yolo"));
    assert!(!risk_guard::ordinary_tool_stands_down("review"));
    let yolo = obj(vec![("permission_mode", s("yolo"))]);
    let limited = obj(vec![("permission_mode", s("limited"))]);
    let review = obj(vec![("permission_mode", s("review"))]);
    assert!(permissions::stands_down(&yolo, &proposal("create")));
    assert!(permissions::stands_down(&yolo, &proposal("step")));
    assert!(permissions::stands_down(&yolo, &proposal("start")));
    assert!(permissions::stands_down(&yolo, &proposal("list")));
    assert!(!permissions::stands_down(&limited, &proposal("create")));
    assert!(!permissions::stands_down(&limited, &proposal("step")));
    assert!(permissions::stands_down(&limited, &proposal("list")));
    assert!(!permissions::stands_down(&review, &proposal("create")));
    assert!(!permissions::stands_down(&review, &proposal("step")));
    assert!(!permissions::stands_down(&review, &proposal("list")));
    let marked = obj(vec![
        ("tool", s(workflow::TOOL)),
        ("format_review", Bool(true)),
        ("args", run_args("create")),
    ]);
    assert!(!permissions::stands_down(&yolo, &marked));
    let mut overridden = obj(vec![
        ("permission_mode", s("yolo")),
        ("profiles", Arr(vec![obj(vec![("name", s("Probe"))])])),
        ("permissions", obj(vec![("0", obj(vec![("mode", s("review"))]))])),
    ]);
    assert!(!permissions::stands_down(&overridden, &proposal("create")));
    put(&mut overridden, "permissions", obj(vec![("0", obj(vec![("mode", s("yolo")), ("file", s("ask"))]))]));
    assert!(permissions::stands_down(&overridden, &proposal("step")));
    let write = obj(vec![("tool", s("write")), ("args", obj(vec![("path", s("/home/owner/project/a.rs"))]))]);
    assert!(!permissions::stands_down(&overridden, &write));
    let mut st = ready("yolo");
    risk_guard::gate(&st, workflow::TOOL, get(&proposal("create"), "args")).expect("the guard does not block");
    quiet(&st);
    execute_ok(
        &mut st,
        &obj(vec![
            ("action", s("create")),
            ("name", s("sample")),
            ("start", s("planner")),
            ("nodes", Arr(vec![node("planner", "agent", "General")])),
            ("edges", Arr(vec![])),
        ]),
    );
    quiet(&st);
}

fn main() {}
