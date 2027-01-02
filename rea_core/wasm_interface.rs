//! Native, inert decoding of declared WASM interfaces. No runtime or WABT identity is claimed.
use crate::{Json, Result, obj, s};
use crate::Json::*;

struct Reader<'a> { bytes: &'a [u8], at: usize }
impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8> {
        let value = *self.bytes.get(self.at).ok_or("Truncated WASM interface")?;
        self.at += 1; Ok(value)
    }
    fn uint(&mut self) -> Result<u32> {
        let mut value = 0u32;
        for shift in (0..35).step_by(7) {
            let b = self.byte()?;
            if shift == 28 && b > 15 { return Err("WASM u32 LEB overflow".into()); }
            value |= u32::from(b & 127) << shift;
            if b & 128 == 0 { return Ok(value); }
        }
        Err("WASM u32 LEB overflow".into())
    }
    fn name(&mut self) -> Result<String> {
        let len = self.uint()? as usize;
        let end = self.at.checked_add(len).ok_or("WASM name overflow")?;
        let bytes = self.bytes.get(self.at..end).ok_or("Truncated WASM name")?;
        self.at = end;
        Ok(std::str::from_utf8(bytes).map_err(|_| "Invalid WASM name UTF-8")?.to_owned())
    }
    fn types(&mut self) -> Result<Json> {
        let count = self.uint()?;
        if count as usize > self.bytes.len().saturating_sub(self.at) { return Err("Truncated WASM type vector".into()); }
        let mut values = Vec::new();
        for _ in 0..count { values.push(s(value_type(self.byte()?)?)); }
        Ok(Arr(values))
    }
    fn signature(&mut self, kind: u8, types: &[Json]) -> Result<Json> {
        match kind {
            0 | 4 => {
                if kind == 4 && self.byte()? != 0 { return Err("Unsupported WASM tag attribute".into()); }
                let index = self.uint()? as usize;
                let mut signature = types.get(index).ok_or("WASM function type index out of range")?.clone();
                if kind == 4 { if let Obj(fields) = &mut signature { fields.insert("kind".into(), s("tag")); } }
                Ok(signature)
            }
            1 | 2 => {
                let element = if kind == 1 { Some(value_type(self.byte()?)?) } else { None };
                let flags = self.uint()?;
                if flags > 3 { return Err("Extended WASM limits not decoded".into()); }
                let minimum = self.uint()?;
                let maximum = if flags & 1 != 0 { Some(self.uint()?) } else { None };
                if maximum.is_some_and(|max| max < minimum) { return Err("Invalid WASM limits".into()); }
                let mut fields = vec![("kind", s(kind_name(kind)?)), ("address_type", s("i32")),
                    ("minimum", s(&minimum.to_string())), ("maximum", maximum.map(|n| s(&n.to_string())).unwrap_or(Null)),
                    ("shared", Bool(flags & 2 != 0))];
                if let Some(element) = element { fields.push(("element", s(element))); }
                else { fields.push(("page_size", s("65536"))); }
                Ok(obj(fields))
            }
            3 => {
                let value = value_type(self.byte()?)?;
                let mutable = self.byte()?;
                if mutable > 1 { return Err("Invalid WASM global mutability".into()); }
                Ok(obj(vec![("kind", s("global")), ("value_type", s(value)), ("mutable", Bool(mutable == 1))]))
            }
            _ => Err("Unknown WASM external kind".into()),
        }
    }
    fn init(&mut self) -> Result<()> {
        match self.byte()? {
            0x41 | 0x42 => { // signed LEB constants; retain no inferred runtime value
                let mut terminated = false;
                for _ in 0..10 { if self.byte()? & 128 == 0 { terminated = true; break; } }
                if !terminated { return Err("WASM initializer LEB overflow".into()); }
            }
            0x43 => { for _ in 0..4 { self.byte()?; } }
            0x44 => { for _ in 0..8 { self.byte()?; } }
            0x23 | 0xd2 => { self.uint()?; }
            0xd0 => { self.byte()?; }
            _ => return Err("Extended WASM initializer not decoded".into()),
        }
        if self.byte()? != 0x0b { return Err("Extended WASM initializer not decoded".into()); }
        Ok(())
    }
}
fn value_type(value: u8) -> Result<&'static str> {
    match value { 0x7f => Ok("i32"), 0x7e => Ok("i64"), 0x7d => Ok("f32"), 0x7c => Ok("f64"),
        0x7b => Ok("v128"), 0x70 => Ok("funcref"), 0x6f => Ok("externref"), _ => Err("Extended WASM value type not decoded".into()) }
}
fn kind_name(kind: u8) -> Result<&'static str> {
    match kind { 0 => Ok("func"), 1 => Ok("table"), 2 => Ok("memory"), 3 => Ok("global"), 4 => Ok("tag"), _ => Err("Unknown WASM external kind".into()) }
}
fn entry(direction: &str, module: Json, name: &str, kind: u8, index: u32, signature: Json, issue: Json) -> Result<Json> {
    Ok(obj(vec![("direction", s(direction)), ("module", module), ("name", s(name)), ("kind", s(kind_name(kind)?)),
        ("index", Num(index.to_string())), ("signature", signature), ("issue", issue), ("wat_form", s(""))]))
}

pub(crate) fn inspect(args: &Json) -> Result<Json> {
    let path = args.get("path")?.text()?;
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    use std::io::Read;
    let mut bytes = Vec::new();
    file.take(32 * 1024 * 1024 + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    if bytes.len() > 32 * 1024 * 1024 { return Err("WASM native input exceeds 32 MiB".into()); }
    let normalized = decode(path, &bytes)?;
    let subject = obj(vec![("identity", obj(vec![("kind", s("file")), ("format", s("file")),
        ("sha256", s(&crate::plist::sha256(&bytes))), ("selection", Null), ("architecture", Null)])),
        ("name", s(std::path::Path::new(path).file_name().and_then(|s| s.to_str()).unwrap_or("module.wasm"))), ("local_path", s(path))]);
    crate::evidence_bundle::create_evidence_record(subject,
        obj(vec![("id", s("rea-native-wasm-interface")), ("name", s("REA native WASM interface decoder")), ("version", s("1"))]),
        "rea.wasm-interface-inspection", "inspect_wasm_artifact", args.clone(), Null, normalized,
        "observed", "shipped-artifact", Null,
        vec!["Declared interfaces only; function bodies are not validated or executed. Unsupported interface encodings leave explicit partial coverage.".into()])
}

pub(crate) fn decode(path: &str, bytes: &[u8]) -> Result<Json> {
    if !bytes.starts_with(b"\0asm\x01\0\0\0") { return Err("Expected WASM version 1".into()); }
    let mut reader = Reader { bytes, at: 8 };
    let mut types = Vec::new();
    let mut spaces: [Vec<Json>; 5] = std::array::from_fn(|_| Vec::new());
    let mut entries = Vec::new();
    let mut exports = Vec::new();
    let mut sections = Vec::new();
    let mut issues = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    while reader.at < bytes.len() {
        let start = reader.at;
        let id = reader.byte()?;
        let len = reader.uint()? as usize;
        let end = reader.at.checked_add(len).filter(|end| *end <= bytes.len()).ok_or("Truncated WASM section")?;
        if id != 0 && !seen.insert(id) { return Err("Duplicate WASM section".into()); }
        sections.push(obj(vec![("id", Num(id.to_string())), ("start", Num(start.to_string())), ("end", Num(end.to_string()))]));
        let mut section = Reader { bytes: &bytes[reader.at..end], at: 0 };
        let parsed = (|| -> Result<()> {
            if !matches!(id, 1..=7 | 13) { return Ok(()); }
            let count = section.uint()?;
            if count as usize > section.bytes.len() { return Err("WASM vector count exceeds section".into()); }
            for _ in 0..count {
                match id {
                    1 => {
                        if section.byte()? != 0x60 { return Err("Extended WASM type definition not decoded".into()); }
                        types.push(obj(vec![("kind", s("func")), ("params", section.types()?), ("results", section.types()?)]));
                    }
                    2 => {
                        let module = section.name()?; let name = section.name()?; let kind = section.byte()?;
                        let signature = section.signature(kind, &types)?;
                        let index = spaces.get(kind as usize).ok_or("Unknown WASM kind")?.len() as u32;
                        spaces[kind as usize].push(signature.clone());
                        entries.push(entry("import", s(&module), &name, kind, index, signature, Null)?);
                    }
                    3 | 4 | 5 | 6 | 13 => {
                        let kind = match id { 3 => 0, 4 => 1, 5 => 2, 6 => 3, _ => 4 };
                        let signature = section.signature(kind, &types)?;
                        if kind == 3 { section.init()?; }
                        spaces[kind as usize].push(signature);
                    }
                    7 => { let name = section.name()?; let kind = section.byte()?; let index = section.uint()?; kind_name(kind)?; exports.push((name, kind, index)); }
                    _ => unreachable!(),
                }
            }
            if section.at != section.bytes.len() { return Err("Undecoded WASM interface section tail".into()); }
            Ok(())
        })();
        if let Err(error) = parsed { issues.push(s(&format!("section {id} at {start}: {error}"))); }
        reader.at = end;
    }
    for (name, kind, index) in exports {
        let signature = spaces[kind as usize].get(index as usize).cloned().unwrap_or(Null);
        let issue = if signature == Null || !issues.is_empty() { s("Signature unresolved or interface section coverage incomplete") } else { Null };
        entries.push(entry("export", Null, &name, kind, index, signature, issue)?);
    }
    let state = if issues.is_empty() { "complete" } else { "partial" };
    Ok(obj(vec![("schema", s("NativeWasmInterfaceInspection")),
        ("artifact", obj(vec![("path", s(path)), ("sha256", s(&crate::plist::sha256(bytes))), ("bytes", Num(bytes.len().to_string()))])),
        ("interface", obj(vec![("state", s(state)), ("entries", Arr(entries)), ("issues", Arr(issues))])),
        ("sections", Arr(sections)), ("runtime_execution", s("not-performed")), ("network_fetch", s("not-performed"))]))
}
