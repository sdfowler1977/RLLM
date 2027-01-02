//! Swift symbol text.
//! A Mach-O underscore may precede `$s`.
//! Accepted forms are a class, struct, or enum; a function in a module;
//! and a function nested in one of those types.
//! Function bodies are `()`, one unlabeled or labeled parameter, a known-type
//! result, or the same known type as both result and unlabeled parameter.
//! `Ya` is async and `K` is throws. Anything else was not demangled.
#![cfg_attr(not(test), allow(dead_code))]

const EMPTY: &str = "(empty)";

/// Demangle one Swift symbol, or say that it was not demangled.
pub fn swift_symbol(name: &str) -> String {
    let shown = if name.is_empty() { EMPTY } else { name };
    match demangle(name) {
        Some(text) => format!("Swift symbol {shown} is {text}."),
        None => format!("Swift symbol {shown}. The symbol was not demangled."),
    }
}

fn demangle(name: &str) -> Option<String> {
    let bytes = name.as_bytes();
    let mut i = 0usize;
    if bytes.first() == Some(&b'_') {
        i = 1;
    }
    if bytes.get(i..)?.starts_with(b"$s") {
        i += 2;
    } else {
        return None;
    }
    let module = parse_module(bytes, &mut i)?;
    let first = parse_ident(bytes, &mut i)?;
    if matches!(bytes.get(i), Some(b'C' | b'V' | b'O')) {
        i += 1;
        let path = format!("{module}.{first}");
        if i == bytes.len() {
            return Some(path);
        }
        let func = parse_ident(bytes, &mut i)?;
        return render_function(bytes, &mut i, &path, &func);
    }
    render_function(bytes, &mut i, &module, &first)
}

fn render_function(bytes: &[u8], i: &mut usize, path: &str, name: &str) -> Option<String> {
    let start = *i;
    if let Some(text) = signature(bytes, i, path, name) {
        return Some(text);
    }
    *i = start;
    None
}

fn signature(bytes: &[u8], i: &mut usize, path: &str, name: &str) -> Option<String> {
    let start = *i;
    if let Some(text) = void_void(bytes, i, path, name) {
        return Some(text);
    }
    *i = start;
    if let Some(text) = unlabeled_param(bytes, i, path, name) {
        return Some(text);
    }
    *i = start;
    if let Some(text) = repeated_pair(bytes, i, path, name) {
        return Some(text);
    }
    *i = start;
    if let Some(text) = typed_result(bytes, i, path, name) {
        return Some(text);
    }
    *i = start;
    labeled_param(bytes, i, path, name)
}

fn void_void(bytes: &[u8], i: &mut usize, path: &str, name: &str) -> Option<String> {
    if bytes.get(*i..)?.starts_with(b"yy") {
        *i += 2;
        let (is_async, throws) = parse_tail(bytes, i)?;
        Some(render(path, name, &[], "()", is_async, throws))
    } else {
        None
    }
}

fn unlabeled_param(bytes: &[u8], i: &mut usize, path: &str, name: &str) -> Option<String> {
    if bytes.get(*i..)?.starts_with(b"yy") {
        *i += 2;
        let ty = parse_type(bytes, i)?;
        let param = inout_type(bytes, i, ty);
        let (is_async, throws) = parse_tail(bytes, i)?;
        Some(render(path, name, &[param], "()", is_async, throws))
    } else {
        None
    }
}

fn repeated_pair(bytes: &[u8], i: &mut usize, path: &str, name: &str) -> Option<String> {
    if bytes.get(*i) != Some(&b'y') || bytes.get(*i + 1) != Some(&b'S') {
        return None;
    }
    *i += 2;
    let count = parse_natural(bytes, i)?;
    if count != 2 {
        return None;
    }
    let kind = *bytes.get(*i)?;
    *i += 1;
    let ty = known_type(kind)?;
    let (is_async, throws) = parse_tail(bytes, i)?;
    Some(render(path, name, &[ty.to_string()], ty, is_async, throws))
}

fn typed_result(bytes: &[u8], i: &mut usize, path: &str, name: &str) -> Option<String> {
    let ty = parse_type(bytes, i)?;
    if bytes.get(*i) != Some(&b'y') {
        return None;
    }
    *i += 1;
    let (is_async, throws) = parse_tail(bytes, i)?;
    Some(render(path, name, &[], &ty, is_async, throws))
}

fn labeled_param(bytes: &[u8], i: &mut usize, path: &str, name: &str) -> Option<String> {
    let label = parse_ident(bytes, i)?;
    if bytes.get(*i) != Some(&b'y') {
        return None;
    }
    *i += 1;
    let ty = parse_type(bytes, i)?;
    let param = format!("{label}: {}", inout_type(bytes, i, ty));
    let (is_async, throws) = parse_tail(bytes, i)?;
    Some(render(path, name, &[param], "()", is_async, throws))
}

fn inout_type(bytes: &[u8], i: &mut usize, ty: String) -> String {
    if bytes.get(*i) == Some(&b'z') {
        *i += 1;
        format!("inout {ty}")
    } else {
        ty
    }
}

fn render(
    path: &str,
    name: &str,
    params: &[String],
    result: &str,
    is_async: bool,
    throws: bool,
) -> String {
    let mut text = format!("{path}.{name}({})", params.join(", "));
    if is_async {
        text.push_str(" async");
    }
    if throws {
        text.push_str(" throws");
    }
    text.push_str(" -> ");
    text.push_str(result);
    text
}

fn parse_tail(bytes: &[u8], i: &mut usize) -> Option<(bool, bool)> {
    let start = *i;
    let mut is_async = false;
    let mut throws = false;
    if bytes.get(*i) == Some(&b'Y') && bytes.get(*i + 1) == Some(&b'a') {
        is_async = true;
        *i += 2;
    }
    if bytes.get(*i) == Some(&b'K') {
        throws = true;
        *i += 1;
    }
    if bytes.get(*i) != Some(&b'F') || *i + 1 != bytes.len() {
        *i = start;
        return None;
    }
    *i += 1;
    Some((is_async, throws))
}

fn parse_type(bytes: &[u8], i: &mut usize) -> Option<String> {
    let start = *i;
    if bytes.get(*i) == Some(&b'S') {
        if bytes.get(*i + 1).is_some_and(|b| b.is_ascii_digit()) {
            return None;
        }
        if let Some(kind) = bytes.get(*i + 1).copied() {
            if let Some(name) = known_type(kind) {
                *i += 2;
                return Some(name.to_string());
            }
        }
    }
    match parse_nominal(bytes, i) {
        Some(text) => Some(text),
        None => {
            *i = start;
            None
        }
    }
}

fn parse_nominal(bytes: &[u8], i: &mut usize) -> Option<String> {
    let start = *i;
    let module = parse_module(bytes, i);
    let name = module.as_ref().and_then(|_| parse_ident(bytes, i));
    let kind_ok = matches!(bytes.get(*i), Some(b'C' | b'V' | b'O'));
    if let (Some(module), Some(name), true) = (module, name, kind_ok) {
        *i += 1;
        return Some(format!("{module}.{name}"));
    }
    *i = start;
    None
}

fn parse_module(bytes: &[u8], i: &mut usize) -> Option<String> {
    if bytes.get(*i) == Some(&b'S') && bytes.get(*i + 1) == Some(&b'o') {
        *i += 2;
        return Some("__C".to_string());
    }
    parse_ident(bytes, i)
}

fn parse_ident(bytes: &[u8], i: &mut usize) -> Option<String> {
    let start = *i;
    let len = parse_natural(bytes, i)?;
    if len == 0 || *i + len > bytes.len() {
        *i = start;
        return None;
    }
    let raw = &bytes[*i..*i + len];
    let ok = ident_start(raw[0]) && raw[1..].iter().copied().all(ident_cont);
    if !ok {
        *i = start;
        return None;
    }
    let text = std::str::from_utf8(raw).ok()?.to_string();
    *i += len;
    Some(text)
}

fn parse_natural(bytes: &[u8], i: &mut usize) -> Option<usize> {
    let start = *i;
    let first = bytes.get(*i).copied()?;
    if !first.is_ascii_digit() || first == b'0' {
        return None;
    }
    let mut n: usize = 0;
    let mut digits = 0usize;
    while let Some(b) = bytes.get(*i).copied().filter(|b| b.is_ascii_digit()) {
        digits += 1;
        if digits > 9 {
            *i = start;
            return None;
        }
        n = match n.checked_mul(10).and_then(|v| v.checked_add((b - b'0') as usize)) {
            Some(v) => v,
            None => {
                *i = start;
                return None;
            }
        };
        *i += 1;
    }
    Some(n)
}

fn known_type(kind: u8) -> Option<&'static str> {
    match kind {
        b'i' => Some("Swift.Int"),
        b'S' => Some("Swift.String"),
        b'b' => Some("Swift.Bool"),
        b'f' => Some("Swift.Float"),
        b'd' => Some("Swift.Double"),
        b'u' => Some("Swift.UInt"),
        _ => None,
    }
}

fn ident_start(b: u8) -> bool {
    b == b'_' || b.is_ascii_alphabetic()
}

fn ident_cont(b: u8) -> bool {
    b == b'_' || b == b'$' || b.is_ascii_alphanumeric()
}
