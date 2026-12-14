// Session value helpers for a verification twin.
// The real wrappers are children of this file. They take these names with use super::*.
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
    fn new() -> Self {
        Self(Vec::new())
    }

    fn from_parsed_fields(mut fields: Vec<JsonField>) -> Result<Self> {
        // In-place sorting keeps large, unordered objects O(n log n) without
        // allocating scratch space or shifting the vector on every insertion.
        fields.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        if fields.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err("Duplicate JSON field".into());
        }
        Ok(Self(fields))
    }

    fn find(&self, key: &str) -> std::result::Result<usize, usize> {
        self.0.binary_search_by(|(name, _)| name.as_str().cmp(key))
    }

    fn get(&self, key: &str) -> Option<&Json> {
        self.find(key).ok().map(|index| &self.0[index].1)
    }

    fn get_mut(&mut self, key: &str) -> Option<&mut Json> {
        self.find(key).ok().map(|index| &mut self.0[index].1)
    }

    fn contains_key(&self, key: &str) -> bool {
        self.find(key).is_ok()
    }

    fn insert(&mut self, key: String, value: Json) -> Option<Json> {
        match self.find(&key) {
            Ok(index) => Some(std::mem::replace(&mut self.0[index].1, value)),
            Err(index) => {
                self.0.insert(index, (key, value));
                None
            }
        }
    }

    fn get_or_insert(&mut self, key: String, value: Json) -> &mut Json {
        let index = match self.find(&key) {
            Ok(index) => index,
            Err(index) => {
                self.0.insert(index, (key, value));
                index
            }
        };
        &mut self.0[index].1
    }

    fn remove(&mut self, key: &str) -> Option<Json> {
        self.find(key).ok().map(|index| self.0.remove(index).1)
    }

    fn retain(&mut self, mut keep: impl FnMut(&String, &mut Json) -> bool) {
        self.0.retain_mut(|(key, value)| keep(key, value));
    }

    fn len(&self) -> usize {
        self.0.len()
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn iter(&self) -> impl DoubleEndedIterator<Item = (&String, &Json)> + ExactSizeIterator {
        self.into_iter()
    }

    fn keys(&self) -> impl Iterator<Item = &String> {
        self.iter().map(|(key, _)| key)
    }

    fn values(&self) -> impl Iterator<Item = &Json> {
        self.iter().map(|(_, value)| value)
    }
}

impl FromIterator<JsonField> for JsonObject {
    fn from_iter<I: IntoIterator<Item = JsonField>>(fields: I) -> Self {
        let mut fields: Vec<_> = fields.into_iter().collect();
        fields.sort_by(|a, b| a.0.cmp(&b.0));
        // Stable sorting preserves input order for equal keys, so the last
        // value replaces the earlier ones as it does in BTreeMap.
        fields.dedup_by(|later, earlier| {
            if later.0 != earlier.0 {
                return false;
            }
            std::mem::swap(&mut later.1, &mut earlier.1);
            true
        });
        Self(fields)
    }
}

impl Extend<JsonField> for JsonObject {
    fn extend<I: IntoIterator<Item = JsonField>>(&mut self, fields: I) {
        for (key, value) in fields {
            self.insert(key, value);
        }
    }
}

impl IntoIterator for JsonObject {
    type Item = JsonField;
    type IntoIter = std::vec::IntoIter<JsonField>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a> IntoIterator for &'a JsonObject {
    type Item = (&'a String, &'a Json);
    type IntoIter = std::iter::Map<std::slice::Iter<'a, JsonField>, fn(&'a JsonField) -> Self::Item>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter().map(|(key, value)| (key, value))
    }
}

impl<'a> IntoIterator for &'a mut JsonObject {
    type Item = (&'a String, &'a mut Json);
    type IntoIter = std::iter::Map<std::slice::IterMut<'a, JsonField>, fn(&'a mut JsonField) -> Self::Item>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter_mut().map(|(key, value)| (&*key, value))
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
            Arr(v) => format!(
                "[{}]",
                v.iter().map(Json::string).collect::<Vec<_>>().join(",")
            ),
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
struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}
impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\n' | b'\r' | b'\t') {
            self.i += 1;
        }
    }
    fn take(&mut self, c: u8) -> bool {
        self.ws();
        if self.b.get(self.i) == Some(&c) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn hex(&mut self) -> Result<u32> {
        if self.i + 4 > self.b.len() {
            return Err("Short unicode escape".into());
        }
        let v = std::str::from_utf8(&self.b[self.i..self.i + 4]).map_err(|_| "Invalid unicode")?;
        self.i += 4;
        u32::from_str_radix(v, 16).map_err(|_| "Invalid unicode escape".into())
    }
    fn str(&mut self) -> Result<String> {
        if !self.take(b'"') {
            return Err("Expected quoted text".into());
        }
        let mut out = Vec::new();
        loop {
            let c = *self.b.get(self.i).ok_or("Unterminated text")?;
            self.i += 1;
            match c {
                b'"' => return String::from_utf8(out).map_err(|_| "Invalid UTF-8".into()),
                b'\\' => {
                    let e = *self.b.get(self.i).ok_or("Missing escape")?;
                    self.i += 1;
                    match e {
                        b'"' | b'\\' | b'/' => out.push(e),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(10),
                        b'r' => out.push(13),
                        b't' => out.push(9),
                        b'u' => {
                            let mut n = self.hex()?;
                            if (0xd800..=0xdbff).contains(&n) {
                                if self.b.get(self.i..self.i + 2) != Some(b"\\u") {
                                    return Err("Missing surrogate".into());
                                }
                                self.i += 2;
                                let low = self.hex()?;
                                if !(0xdc00..=0xdfff).contains(&low) {
                                    return Err("Invalid surrogate".into());
                                }
                                n = 0x10000 + ((n - 0xd800) << 10) + (low - 0xdc00);
                            }
                            let c = char::from_u32(n).ok_or("Invalid unicode scalar")?;
                            let mut buf = [0; 4];
                            out.extend(c.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err("Invalid escape".into()),
                    }
                }
                0..=31 => return Err("Unescaped control character".into()),
                _ => out.push(c),
            }
        }
    }
    fn value(&mut self, depth: usize) -> Result<Json> {
        if depth > 64 {
            return Err("JSON nesting limit exceeded".into());
        }
        self.ws();
        match self.b.get(self.i).copied() {
            Some(b'"') => Ok(Str(self.str()?)),
            Some(b'{') => {
                self.i += 1;
                let mut fields = Vec::new();
                if self.take(b'}') {
                    return Ok(Obj(JsonObject::new()));
                }
                loop {
                    let k = self.str()?;
                    if !self.take(b':') {
                        return Err("Missing colon".into());
                    }
                    let v = self.value(depth + 1)?;
                    fields.try_reserve(1).map_err(|_| "Insufficient memory to parse JSON object")?;
                    fields.push((k, v));
                    if self.take(b'}') {
                        break;
                    }
                    if !self.take(b',') {
                        return Err("Missing comma".into());
                    }
                }
                Ok(Obj(JsonObject::from_parsed_fields(fields)?))
            }
            Some(b'[') => {
                self.i += 1;
                let mut v = Vec::new();
                if self.take(b']') {
                    return Ok(Arr(v));
                }
                loop {
                    v.push(self.value(depth + 1)?);
                    if self.take(b']') {
                        break;
                    }
                    if !self.take(b',') {
                        return Err("Missing comma".into());
                    }
                }
                Ok(Arr(v))
            }
            Some(b't') => self.literal(b"true", Bool(true)),
            Some(b'f') => self.literal(b"false", Bool(false)),
            Some(b'n') => self.literal(b"null", Null),
            Some(b'-' | b'0'..=b'9') => {
                let start = self.i;
                if self.b[self.i] == b'-' {
                    self.i += 1;
                }
                match self.b.get(self.i) {
                    Some(b'0') => self.i += 1,
                    Some(b'1'..=b'9') => {
                        while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                            self.i += 1
                        }
                    }
                    _ => return Err("Invalid number".into()),
                }
                if self.b.get(self.i) == Some(&b'.') {
                    self.i += 1;
                    let n = self.i;
                    while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                        self.i += 1
                    }
                    if self.i == n {
                        return Err("Missing fraction".into());
                    }
                }
                if matches!(self.b.get(self.i), Some(b'e' | b'E')) {
                    self.i += 1;
                    if matches!(self.b.get(self.i), Some(b'+' | b'-')) {
                        self.i += 1
                    }
                    let n = self.i;
                    while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                        self.i += 1
                    }
                    if self.i == n {
                        return Err("Missing exponent".into());
                    }
                }
                Ok(Num(std::str::from_utf8(&self.b[start..self.i])
                    .unwrap()
                    .into()))
            }
            _ => Err("Invalid JSON value".into()),
        }
    }
    fn literal(&mut self, w: &[u8], v: Json) -> Result<Json> {
        if self.b.get(self.i..self.i + w.len()) != Some(w) {
            return Err("Invalid literal".into());
        }
        self.i += w.len();
        Ok(v)
    }
}
fn parse(text: &str) -> Result<Json> {
    if text.len() > 8 * 1024 * 1024 {
        return Err("JSON exceeds 8 MiB".into());
    }
    let mut p = Parser {
        b: text.as_bytes(),
        i: 0,
    };
    let v = p.value(0)?;
    p.ws();
    if p.i != p.b.len() {
        return Err("Trailing JSON data".into());
    }
    Ok(v)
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

fn sha256(bytes: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
        0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
        0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
        0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
        0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h = [0x6a09e667u32, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let blocks = (bytes.len() + 9 + 63) / 64;
    for block in 0..blocks {
        let mut data = [0u8; 64];
        for (i, v) in data.iter_mut().enumerate() {
            let index = block * 64 + i;
            *v = if index < bytes.len() {
                bytes[index]
            } else if index == bytes.len() {
                0x80
            } else if index >= blocks * 64 - 8 {
                ((bytes.len() as u64 * 8) >> ((blocks * 64 - 1 - index) * 8)) as u8
            } else {
                0
            };
        }
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(data[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut x] = h;
        for i in 0..64 {
            let t1 = x
                .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
                .wrapping_add((e & f) ^ (!e & g))
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let t2 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22)).wrapping_add((a & b) ^ (a & c) ^ (b & c));
            x = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (i, v) in [a, b, c, d, e, f, g, x].iter().enumerate() {
            h[i] = h[i].wrapping_add(*v);
        }
    }
    h.iter().map(|v| format!("{v:08x}")).collect()
}

fn quiet(st: &Json) {
    assert_eq!(get(st, "dialog"), &Null);
    assert_eq!(get(st, "pending"), &Null);
}

mod harness {
    use super::*;

    pub(super) fn route(st: &Json, _role: &str) -> Result<usize> {
        if array(st, "profiles").is_empty() {
            Err("No connection is selected".into())
        } else {
            Ok(0)
        }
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

mod risk_guard {
    use super::*;

    pub(super) fn ordinary_tool_stands_down(permission_mode: &str) -> bool {
        risk_guard_model::ordinary_tool_stands_down(permission_mode)
    }

    /// Advisory only. The verdict is recorded by the model and then dropped.
    /// This never returns Err and never writes a dialog or a pending call.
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
