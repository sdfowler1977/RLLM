//! Verification twin for bounded jobs on the live run book.
//!
//! The JSON helpers below are the ones `core/work_trace.rs` and
//! `core/interrupt_steer.rs` call. They are defined once, here, so neither
//! included file defines its own `s`.
#![allow(dead_code)]

use std::collections::BTreeMap;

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

#[derive(Clone, Debug, Default, PartialEq)]
struct JsonObject(BTreeMap<String, Json>);

impl JsonObject {
    fn get(&self, key: &str) -> Option<&Json> {
        self.0.get(key)
    }

    fn insert(&mut self, key: String, value: Json) -> Option<Json> {
        self.0.insert(key, value)
    }

    fn keys(&self) -> impl Iterator<Item = &String> {
        self.0.keys()
    }

    fn iter(&self) -> impl Iterator<Item = (&String, &Json)> {
        self.0.iter()
    }
}

impl FromIterator<(String, Json)> for JsonObject {
    fn from_iter<I: IntoIterator<Item = (String, Json)>>(fields: I) -> Self {
        let mut object = JsonObject(BTreeMap::new());
        for (key, value) in fields {
            object.insert(key, value);
        }
        object
    }
}

impl Json {
    fn get(&self, k: &str) -> Result<&Json> {
        if let Obj(o) = self {
            o.get(k).ok_or_else(|| format!("Missing {k}"))
        } else {
            Err("Expected object".into())
        }
    }
    fn text(&self) -> Result<&str> {
        if let Str(s) = self {
            Ok(s)
        } else {
            Err("Expected text".into())
        }
    }
    fn array(&self) -> Result<&Vec<Json>> {
        if let Arr(v) = self {
            Ok(v)
        } else {
            Err("Expected array".into())
        }
    }
    fn string(&self) -> String {
        match self {
            Null => "null".into(),
            Bool(b) => b.to_string(),
            Num(s) => s.clone(),
            Str(s) => quote(s),
            Arr(v) => format!("[{}]", v.iter().map(Json::string).collect::<Vec<_>>().join(",")),
            Obj(o) => format!(
                "{{{}}}",
                o.iter()
                    .map(|(k, v)| format!("{}:{}", quote(k), v.string()))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        }
    }
}

fn obj(fields: Vec<(&str, Json)>) -> Json {
    Obj(fields.into_iter().map(|(k, v)| (k.into(), v)).collect())
}

fn s(v: &str) -> Json {
    Str(v.into())
}

fn quote(v: &str) -> String {
    let mut out = String::from("\"");
    for c in v.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

fn get<'a>(j: &'a Json, k: &str) -> &'a Json {
    if let Obj(o) = j {
        o.get(k).unwrap_or(&Null)
    } else {
        &Null
    }
}

fn text(j: &Json, k: &str) -> String {
    get(j, k).text().unwrap_or("").into()
}

fn boolean(j: &Json, k: &str) -> bool {
    get(j, k) == &Bool(true) || text(j, k) == "true"
}

fn number(j: &Json, k: &str) -> usize {
    match get(j, k) {
        Num(n) | Str(n) => n.parse().unwrap_or(0),
        _ => 0,
    }
}

fn put(j: &mut Json, k: &str, v: Json) {
    if let Obj(o) = j {
        o.insert(k.into(), v);
    }
}

fn array(j: &Json, k: &str) -> Vec<Json> {
    get(j, k).array().cloned().unwrap_or_default()
}

fn chat(st: &Json) -> Json {
    array(st, "chats")
        .into_iter()
        .find(|c| text(c, "id") == text(st, "active"))
        .unwrap_or(Null)
}

fn replace_chat(st: &mut Json, c: Json) {
    let mut chats = array(st, "chats");
    if let Some(i) = chats.iter().position(|v| text(v, "id") == text(&c, "id")) {
        chats[i] = c;
    } else {
        chats.insert(0, c);
    }
    put(st, "chats", Arr(chats));
}

fn append(st: &mut Json, role: &str, content: &str) -> Result<()> {
    let mut c = chat(st);
    if c == Null {
        return Err("No active conversation".into());
    }
    let mut messages = array(&c, "messages");
    if messages.len() >= 2000 {
        return Err("Conversation has reached 2000 messages; start a new conversation.".into());
    }
    messages.push(obj(vec![("role", s(role)), ("content", s(content))]));
    put(&mut c, "messages", Arr(messages));
    replace_chat(st, c);
    Ok(())
}

/// Ordinary-tool branch of the product permission check. YOLO stands down.
/// Limited stands down only for a read. Review does not.
mod permissions {
    use super::*;

    pub fn stands_down(st: &Json, p: &Json) -> bool {
        if get(p, "tool") == &Null || boolean(p, "format_review") {
            return false;
        }
        let tool = text(p, "tool");
        match text(st, "permission_mode").as_str() {
            "yolo" => true,
            "limited" => {
                if tool == interrupt_steer::TOOL {
                    return interrupt_steer::read_only(get(p, "args"));
                }
                if work_trace::known(&tool) {
                    return work_trace::read_only(&tool);
                }
                false
            }
            _ => false,
        }
    }
}

fn stands_down(st: &Json, p: &Json) -> bool {
    if get(p, "tool") == &Null || boolean(p, "format_review") {
        return false;
    }
    let tool = text(p, "tool");
    let read = if tool == tool_job::TOOL {
        tool_job::read_only(get(p, "args"))
    } else if work_trace::known(&tool) {
        work_trace::read_only(&tool)
    } else {
        false
    };
    match text(st, "permission_mode").as_str() {
        "yolo" => true,
        "limited" => read,
        _ => false,
    }
}

mod harness_rules {
    use super::*;

    pub fn check(_st: &Json, _tool: &str, _args: &Json, _model_origin: bool) -> Result<()> {
        Ok(())
    }

    pub fn release_model_seat(st: &mut Json, seat_id: u64) -> bool {
        let mut seats = array(st, "harness_route_seats");
        let before = seats.len();
        seats.retain(|seat| get(seat, "id") != &Num(seat_id.to_string()));
        if before == seats.len() {
            return false;
        }
        put(st, "harness_route_seats", Arr(seats));
        true
    }
}

#[path = "../core/interrupt_steer.rs"]
mod interrupt_steer;

#[path = "../core/work_trace.rs"]
mod work_trace;

#[path = "../core/tool_job.rs"]
mod tool_job;

fn main() {}
