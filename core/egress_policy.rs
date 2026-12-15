//! Owner list checked before an outbound dial. The default records the
//! decision and still dials. Enforce refuses only a host that is not listed.

use super::*;
use std::cell::RefCell;
use std::sync::Mutex;

#[path = "egress_policy_model.rs"]
mod model;

pub(crate) const TOOL: &str = "egress_policy";
pub(super) const REFERENCE: &str = "egress_policy(action,...) stores the owner outbound list. action status reads the mode and the recent decisions. action set takes mode record or enforce. action add takes kind host, suffix, cidr, or any, plus value. A suffix starts with a dot. any uses *. action remove takes kind and value. action judge takes host or destination and returns allowed or refused without dialing. Record mode never refuses. Enforce with no entries never refuses. Enforce with entries refuses a host that is not listed, except loopback. The refusal applies only to that dial. The call does not add a dialog.";

const KEY: &str = "egress_policy";

fn live() -> &'static Mutex<model::Book> {
    static LIVE: std::sync::OnceLock<Mutex<model::Book>> = std::sync::OnceLock::new();
    LIVE.get_or_init(|| Mutex::new(model::Book::open()))
}

thread_local! {
    static THREAD_BOOK: RefCell<Option<model::Book>> = RefCell::new(None);
}

fn publish(book: &model::Book) {
    if let Ok(mut guard) = live().lock() {
        *guard = book.clone();
    }
}

pub(crate) fn restore_open() {
    THREAD_BOOK.with(|slot| *slot.borrow_mut() = None);
    publish(&model::Book::open());
}

pub(crate) fn clear_thread_override() {
    THREAD_BOOK.with(|slot| *slot.borrow_mut() = None);
}

pub(crate) fn use_thread_override(mode: &str, entries: &[(&str, &str)]) {
    let mut book = model::Book::open();
    book.mode = model::Mode::parse(mode).unwrap_or(model::Mode::Record);
    for (kind, value) in entries {
        if let Some(kind) = model::Kind::parse(kind) {
            book.entries.push(model::Entry { kind, value: (*value).to_string() });
        }
    }
    THREAD_BOOK.with(|slot| *slot.borrow_mut() = Some(book));
}

pub(crate) fn before_dial(host: &str) -> std::result::Result<(), String> {
    let overridden = THREAD_BOOK.with(|slot| slot.borrow().clone());
    let decision = if let Some(book) = overridden {
        book.decide(host)
    } else {
        let mut guard = live().lock().unwrap_or_else(|err| err.into_inner());
        let decision = guard.decide(host);
        guard.remember(&decision);
        decision
    };
    if decision.refused { Err(decision.reason) } else { Ok(()) }
}

pub(super) fn admit(st: &Json, destination: &str) -> Result<()> {
    let book = load(st);
    let Some(host) = model::host_of(destination)? else { return Ok(()); };
    let decision = book.decide(&host);
    if decision.refused { Err(decision.reason) } else { Ok(()) }
}

fn load(st: &Json) -> model::Book {
    let stored = get(st, KEY);
    if stored == &Null {
        return model::Book::open();
    }
    let mut book = model::Book::open();
    book.mode = model::Mode::parse(&text(stored, "mode")).unwrap_or(model::Mode::Record);
    for row in array(stored, "entries") {
        let Some(kind) = model::Kind::parse(&text(&row, "kind")) else { continue };
        let value = text(&row, "value");
        if model::accept_entry(kind, &value).is_err() {
            continue;
        }
        if book.entries.len() >= model::MAX_ENTRIES {
            break;
        }
        book.entries.push(model::Entry { kind, value });
    }
    book
}

fn save(st: &mut Json, book: &model::Book) {
    let entries = book.entries.iter().map(|entry| obj(vec![("kind", s(entry.kind.as_str())), ("value", s(&entry.value))])).collect();
    let log = book.log.iter().map(decision_json).collect();
    put(st, KEY, obj(vec![
        ("mode", s(book.mode.as_str())),
        ("entries", Arr(entries)),
        ("log", Arr(log)),
    ]));
    publish(book);
}

fn decision_json(decision: &model::Decision) -> Json {
    obj(vec![
        ("host", s(&decision.host)),
        ("allowed", Bool(decision.allowed)),
        ("refused", Bool(decision.refused)),
        ("reason", s(&decision.reason)),
    ])
}

fn allowed_keys(action: &str) -> Result<&'static [&'static str]> {
    Ok(match action {
        "status" => &["action"],
        "set" => &["action", "mode"],
        "add" | "remove" => &["action", "kind", "value"],
        "judge" => &["action", "host", "destination"],
        _ => return Err("Choose status, set, add, remove, or judge for the egress list".into()),
    })
}

fn entry_of(args: &Json) -> Result<model::Entry> {
    let kind = model::Kind::parse(&text(args, "kind")).ok_or("kind must be host, suffix, cidr, or any")?;
    let value = text(args, "value");
    model::accept_entry(kind, &value)?;
    Ok(model::Entry { kind, value: value.trim().to_string() })
}

pub(super) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else { return Err("Egress list arguments must be an object".into()); };
    let action = text(args, "action");
    let allowed = allowed_keys(&action)?;
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected egress list arguments".into());
    }
    match action.as_str() {
        "set" => {
            if model::Mode::parse(&text(args, "mode")).is_none() {
                return Err("mode must be record or enforce".into());
            }
        }
        "add" | "remove" => {
            entry_of(args)?;
        }
        "judge" => {
            if get(args, "host") == &Null && get(args, "destination") == &Null {
                return Err("judge needs host or destination".into());
            }
            if get(args, "destination") != &Null {
                model::host_of(&text(args, "destination"))?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn read_only(args: &Json) -> bool {
    matches!(text(args, "action").as_str(), "status" | "judge")
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

pub(super) fn execute(st: &mut Json, args: &Json, model_origin: bool) -> Result<String> {
    validate(args)?;
    harness_rules::check(st, TOOL, args, model_origin)?;
    let mut book = load(st);
    let action = text(args, "action");
    let document = match action.as_str() {
        "status" => obj(vec![
            ("action", s("status")),
            ("mode", s(book.mode.as_str())),
            ("entries", Num(book.entries.len().to_string())),
            ("refuses", Bool(book.mode == model::Mode::Enforce && !book.entries.is_empty())),
            ("prompt", Bool(false)),
        ]),
        "set" => {
            book.mode = model::Mode::parse(&text(args, "mode")).unwrap_or(model::Mode::Record);
            save(st, &book);
            obj(vec![("action", s("set")), ("mode", s(book.mode.as_str())), ("prompt", Bool(false))])
        }
        "add" => {
            let entry = entry_of(args)?;
            if book.entries.len() >= model::MAX_ENTRIES && !book.entries.iter().any(|have| have.kind == entry.kind && have.value == entry.value) {
                return Err("egress list is full".into());
            }
            if let Some(have) = book.entries.iter_mut().find(|have| have.kind == entry.kind && have.value.eq_ignore_ascii_case(&entry.value)) {
                have.value = entry.value.clone();
            } else {
                book.entries.push(entry.clone());
            }
            save(st, &book);
            obj(vec![("action", s("add")), ("kind", s(entry.kind.as_str())), ("value", s(&entry.value)), ("prompt", Bool(false))])
        }
        "remove" => {
            let entry = entry_of(args)?;
            let before = book.entries.len();
            book.entries.retain(|have| !(have.kind == entry.kind && have.value.eq_ignore_ascii_case(&entry.value)));
            if book.entries.len() == before {
                return Err("egress entry was not found".into());
            }
            save(st, &book);
            obj(vec![("action", s("remove")), ("value", s(&entry.value)), ("prompt", Bool(false))])
        }
        "judge" => {
            let host = if get(args, "host") != &Null {
                text(args, "host")
            } else {
                model::host_of(&text(args, "destination"))?.unwrap_or_default()
            };
            let decision = book.decide(&host);
            book.remember(&decision);
            save(st, &book);
            let mut row = decision_json(&decision);
            if let Obj(fields) = &mut row {
                fields.insert("action".into(), s("judge"));
                fields.insert("prompt".into(), Bool(false));
            }
            row
        }
        _ => return Err("Choose status, set, add, remove, or judge for the egress list".into()),
    };
    Ok(document.string())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            restore_open();
        }
    }

    #[test]
    fn parity_egress_policy_refuses_only_an_unlisted_host_when_enforcing() {
        let _reset = Reset;
        let open = model::Book { mode: model::Mode::Enforce, ..model::Book::open() };
        assert!(!open.decide("203.0.113.9").refused);
        let mut state = obj(vec![("root", s("/home/owner/project"))]);
        execute(&mut state, &obj(vec![("action", s("add")), ("kind", s("host")), ("value", s("198.51.100.8"))]), false).unwrap();
        execute(&mut state, &obj(vec![("action", s("add")), ("kind", s("suffix")), ("value", s(".example.com"))]), false).unwrap();
        execute(&mut state, &obj(vec![("action", s("add")), ("kind", s("cidr")), ("value", s("198.51.100.0/24"))]), false).unwrap();
        let recorded = parse(&execute(&mut state, &obj(vec![("action", s("judge")), ("host", s("203.0.113.9"))]), false).unwrap()).unwrap();
        assert_eq!(get(&recorded, "refused"), &Bool(false));
        assert!(before_dial("203.0.113.9").is_ok());

        execute(&mut state, &obj(vec![("action", s("set")), ("mode", s("enforce"))]), false).unwrap();
        let refused = parse(&execute(&mut state, &obj(vec![("action", s("judge")), ("destination", s("https://203.0.113.9/index.html"))]), false).unwrap()).unwrap();
        assert_eq!(get(&refused, "refused"), &Bool(true));
        assert!(before_dial("203.0.113.9").is_err());
        assert!(before_dial("198.51.100.8").is_ok());
        assert!(before_dial("198.51.100.20").is_ok());
        assert!(before_dial("www.example.com").is_ok());
        assert!(before_dial("127.0.0.1").is_ok());
        assert!(admit(&state, "https://203.0.113.9/a").is_err());
        assert!(admit(&state, "https://198.51.100.8/a").is_ok());

        let mut pending = obj(vec![
            ("pending", obj(vec![
                ("tool", s("web_read")),
                ("args", obj(vec![("url", s("https://203.0.113.9/index.html"))])),
            ])),
            ("egress_policy", get(&state, "egress_policy").clone()),
        ]);
        let error = super::super::proposal(&mut pending, ".").unwrap_err();
        assert!(error.contains("allow list"), "{error}");
        assert!(get(&pending, "wire") == &Null);
    }
}
