// Session object for a guardrail twin.
//
// The real wrappers are children of the application module. This file is
// the parent they expect: the session value they read and write, and the
// neighbor calls they already make. An empty session has no connection and
// no written rule. Nothing here opens a review, a pending call, or an ask.

type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(JsonObject),
}

#[derive(Clone, Debug, PartialEq)]
struct JsonObject(Vec<(String, Json)>);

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
}

impl FromIterator<(String, Json)> for JsonObject {
    fn from_iter<I: IntoIterator<Item = (String, Json)>>(fields: I) -> Self {
        let mut object = JsonObject(Vec::new());
        for (key, value) in fields {
            object.insert(key, value);
        }
        object
    }
}

use Json::*;

impl Json {
    fn text(&self) -> Result<&str> {
        match self {
            Str(value) => Ok(value),
            _ => Err("Expected text".into()),
        }
    }

    fn array(&self) -> Result<&Vec<Json>> {
        match self {
            Arr(values) => Ok(values),
            _ => Err("Expected array".into()),
        }
    }

    fn string(&self) -> String {
        match self {
            Null => "null".into(),
            Bool(value) => value.to_string(),
            Num(value) | Str(value) => value.clone(),
            Arr(values) => values.len().to_string(),
            Obj(object) => object.keys().count().to_string(),
        }
    }
}

fn get<'a>(value: &'a Json, key: &str) -> &'a Json {
    match value {
        Obj(object) => object.get(key).unwrap_or(&Null),
        _ => &Null,
    }
}

fn text(value: &Json, key: &str) -> String {
    get(value, key).text().unwrap_or("").to_string()
}

fn boolean(value: &Json, key: &str) -> bool {
    get(value, key) == &Bool(true) || text(value, key) == "true"
}

fn put(value: &mut Json, key: &str, item: Json) {
    if let Obj(object) = value {
        object.insert(key.to_string(), item);
    }
}

fn array(value: &Json, key: &str) -> Vec<Json> {
    get(value, key).array().cloned().unwrap_or_default()
}

fn obj(fields: Vec<(&str, Json)>) -> Json {
    Obj(fields.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
}

fn s(value: &str) -> Json {
    Str(value.to_string())
}

fn field_ui(_key: &str, _label: &str, _value: &str, _kind: &str) -> Json {
    Null
}

fn button(_label: &str, _event: &str) -> Json {
    Null
}

fn modal(_title: &str, _fields: Vec<Json>, _buttons: Vec<Json>) -> Json {
    Null
}

fn yolo_session() -> Json {
    obj(vec![("permission_mode", s("yolo"))])
}

fn review_session() -> Json {
    obj(vec![("permission_mode", s("review"))])
}

fn tool_call(tool: &str) -> Json {
    obj(vec![("tool", s(tool)), ("args", obj(vec![("action", s("status"))]))])
}

mod harness {
    use super::*;

    pub(super) fn route(_state: &Json, _role: &str) -> Result<usize> {
        Err("no connection".into())
    }
}

mod harness_rules {
    use super::*;

    pub(super) fn check(_state: &Json, _tool: &str, _args: &Json, _model_origin: bool) -> Result<()> {
        Ok(())
    }

    pub(super) fn review_required(_state: &Json, _call: &Json) -> bool {
        false
    }

    pub(super) fn readonly(_tool: &str, _args: &Json) -> bool {
        true
    }
}

mod risk_guard {
    /// Advisory only. Yolo stands down. This does not block and it does not ask.
    pub(super) fn ordinary_tool_stands_down(permission_mode: &str) -> bool {
        permission_mode == "yolo"
    }
}

mod search {
    use super::Json;

    pub(super) fn automatic(_state: &Json) -> bool {
        true
    }
}

mod interaction {
    use super::*;

    pub(super) fn connection_label(_profile: &Json) -> String {
        "this connection".into()
    }

    pub(super) fn choice(_key: &str, _label: &str, _value: &str, _options: &[(&str, &str)]) -> Json {
        Null
    }

    pub(super) fn locked(_state: &Json) -> bool {
        false
    }
}

mod rea_owned {
    use super::Json;

    pub fn core_query(_args: &Json) -> bool {
        false
    }
}
