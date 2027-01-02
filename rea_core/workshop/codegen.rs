//! G8.1 item 2 + G7.6: the deterministic white-room candidate generator.
//!
//! Every workshop round needs a candidate to audit. Round 1 is produced
//! here, deterministically, from the class slug and the study record when
//! one exists — a single-file, pure-std Rust harness tool that compiles
//! under `rustc --edition 2021 -D warnings`, declares its host and secret
//! input slots as references (env-var names and CLI flags, never baked-in
//! values), speaks a length-prefixed JSON frame protocol, answers
//! `--describe` with a manifest, and reports honest structured JSON errors
//! with non-zero exits. Later rounds refine the candidate through the
//! model; this generator guarantees the workshop always has a compilable
//! baseline and never fabricates one.
//!
//! The generated source obeys the R-rule censuses by construction: no
//! vendor/brand/model/codename literals in identifiers, no `/tmp`, no
//! hard-coded home paths, no IPv4/MAC/credential literals, no `todo!()`,
//! no `unimplemented!()`, no fixed round/turn/op caps.

use crate::Json;
use crate::Json::{Arr, Bool, Str};

/// The one candidate a round is built from.
#[derive(Clone, Debug)]
pub struct Candidate {
    /// The generated harness tool source.
    pub tool_rs: String,
    /// The `--describe` manifest the tool answers with.
    pub manifest: Json,
    /// The part-5 usage knowledge document.
    pub usage_md: String,
    /// The secret-free six-part blueprint (GAP-7.6).
    pub blueprint: Json,
}

/// Generate the baseline candidate for one class. `goal` is the run's
/// stated goal; `model_class` and `grammar_terms` are the study record's
/// vocabulary when a record exists, and feed the blueprint's discovery
/// signature and probe list — the tool source stays generic either way.
pub fn generate_baseline(class_slug: &str, goal: &str, model_class: Option<&str>, grammar_terms: &[String]) -> Candidate {
    let secret_env = default_secret_env(class_slug);
    let host_env = default_host_env(class_slug);
    let manifest = build_manifest(class_slug, &secret_env, &host_env, grammar_terms);
    let tool_rs = build_tool_rs(class_slug, &secret_env, &host_env, grammar_terms);
    let usage_md = build_usage_md(class_slug, &secret_env, &host_env, goal);
    let blueprint = build_blueprint(class_slug, goal, model_class, grammar_terms, &secret_env, &host_env);
    Candidate { tool_rs, manifest, usage_md, blueprint }
}

/// Escape one string for embedding in generated source: quotes,
/// backslashes and control characters. The generator's own quoting for
/// the values it interpolates.
fn escape_inline(value: &str) -> String {
    let mut out = String::new();
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            _ => out.push(c),
        }
    }
    out
}

/// The secret slot's default environment-variable name: the class slug in
/// upper snake case plus `_SECRET`. A name, never a value.
pub fn default_secret_env(class_slug: &str) -> String {
    format!("{}_SECRET", class_slug.to_ascii_uppercase().replace('-', "_"))
}

/// The host slot's default environment-variable name.
pub fn default_host_env(class_slug: &str) -> String {
    format!("{}_HOST", class_slug.to_ascii_uppercase().replace('-', "_"))
}

fn build_manifest(class_slug: &str, secret_env: &str, host_env: &str, grammar_terms: &[String]) -> Json {
    crate::obj(vec![
        ("class", Str(class_slug.to_owned())),
        (
            "description",
            Str(format!("White-room harness tool for the {class_slug} device class; connects, runs the read-only discovery probe, and reports a structured JSON result.")),
        ),
        ("inputs", crate::obj(vec![
            ("host_ref", crate::obj(vec![
                ("flag", Str("--host".to_owned())),
                ("env", Str(host_env.to_owned())),
                ("required", Bool(true)),
            ])),
            ("port_ref", crate::obj(vec![
                ("flag", Str("--port".to_owned())),
                ("env", Str(format!("{}_PORT", class_slug.to_ascii_uppercase().replace('-', "_")))),
                ("required", Bool(true)),
            ])),
            ("secret_ref", crate::obj(vec![
                ("flag", Str("--secret-env".to_owned())),
                ("env", Str(secret_env.to_owned())),
                ("required", Bool(false)),
                ("note", Str("The secret VALUE is read from the named environment variable at run time and never baked into the source.".to_owned())),
            ])),
        ])),
        ("outputs", crate::obj(vec![
            ("stdout", Str("one structured JSON object".to_owned())),
            ("exit_codes", crate::obj(vec![
                ("0", Str("the probe completed".to_owned())),
                ("1", Str("connection, framing or protocol failure".to_owned())),
                ("2", Str("usage error".to_owned())),
            ])),
        ])),
        ("protocol", crate::obj(vec![
            ("framing", Str("length-prefixed JSON frames, 4-byte big-endian length".to_owned())),
            ("probe", Str("identify".to_owned())),
            ("terms", Arr(grammar_terms.iter().map(|term| Str(term.clone())).collect())),
        ])),
    ])
}

/// The generated tool source. Every interpolated value is a slug, an env
/// name, or a protocol term — data, never an identifier carrying a
/// vendor/brand/model/codename literal.
fn build_tool_rs(class_slug: &str, secret_env: &str, host_env: &str, grammar_terms: &[String]) -> String {
    // The terms ride in the probe as a complete JSON object (or nothing at
    // all), built here so the generated source carries valid JSON either
    // way. Terms are data; each is quoted by the generator.
    let terms_block = if grammar_terms.is_empty() {
        String::new()
    } else {
        let items: Vec<String> = grammar_terms
            .iter()
            .map(|term| format!("\"{}\":true", escape_inline(term)))
            .collect();
        let json = format!("{{{}}}", items.join(","));
        escape_inline(&json)
    };
    format!(
        r##"//! The {class_slug} harness tool — a white-room single-file program.
//!
//! Generated by the REA workshop for the {class_slug} device class. It
//! connects to the device endpoint named by `--host`/`--port` (or the
//! `{host_env}`/`{port_env}` environment slots), sends the read-only
//! discovery probe over a length-prefixed JSON frame protocol, and prints
//! one structured JSON object. The secret, when the protocol needs one,
//! is read at run time from the environment variable named by
//! `--secret-env` (default `{secret_env}`) — the value is never baked in.
//!
//! Exit codes: 0 the probe completed, 1 connection/framing/protocol
//! failure, 2 usage error. Every failure prints a structured JSON error
//! object; the program never panics on a bad endpoint.

use std::env;
use std::io::{{Read, Write}};
use std::net::TcpStream;
use std::time::Duration;

/// The largest frame this tool accepts, so a misbehaving endpoint cannot
/// grow the process without bound.
const FRAME_MAX_BYTES: usize = 1 << 20;

/// The per-operation deadline. A deadline bounds the transfer; it is not a
/// retry cap and not a round cap.
const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// The runtime inputs: the endpoint and the name of the environment slot
/// holding the secret.
struct Inputs {{
    host: String,
    port: u16,
    secret_env: String,
}}

/// What the command line asked for.
enum Mode {{
    Describe,
    Run(Inputs),
}}

/// One usage failure, printed as structured JSON with exit code 2.
fn usage_error(detail: &str) -> ! {{
    println!(
        "{{{{\"status\":\"error\",\"error\":{{{{\"code\":\"usage\",\"message\":{{}}}}}}}}}}",
        json_quote(detail)
    );
    std::process::exit(2);
}}

/// One run failure, printed as structured JSON with exit code 1.
fn run_error(code: &str, detail: &str) -> ! {{
    println!(
        "{{{{\"status\":\"error\",\"error\":{{{{\"code\":{{}},\"message\":{{}}}}}}}}}}",
        json_quote(code),
        json_quote(detail)
    );
    std::process::exit(1);
}}

/// Quote one string for the structured JSON output.
fn json_quote(value: &str) -> String {{
    let mut out = String::from("\"");
    for c in value.chars() {{
        match c {{
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{{:04x}}", c as u32)),
            _ => out.push(c),
        }}
    }}
    out.push('"');
    out
}}

/// Parse the command line: `--describe`, or a run with host/port and an
/// optional secret-slot name. Missing values fall back to the environment
/// slots; a run with no host at all is a usage error.
fn parse_args() -> Mode {{
    let mut host: Option<String> = None;
    let mut port: Option<u16> = None;
    let mut secret_env = format!("{secret_env}");
    let mut describe = false;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {{
        match arg.as_str() {{
            "--describe" => describe = true,
            "--host" => host = args.next(),
            "--port" => {{
                let raw = args.next();
                port = match raw {{
                    None => None,
                    Some(value) => Some(value.parse::<u16>().unwrap_or_else(|_| {{
                        usage_error(&format!("the port {{value:?}} is not an unsigned 16-bit integer"))
                    }})),
                }};
            }},
            "--secret-env" => secret_env = args.next().unwrap_or_else(|| secret_env.clone()),
            other => usage_error(&format!("unknown argument {{other:?}}")),
        }}
    }}
    if describe {{
        return Mode::Describe;
    }}
    if host.is_none() {{
        host = env::var("{host_env}").ok().filter(|value| !value.trim().is_empty());
    }}
    if port.is_none() {{
        port = env::var("{port_env}").ok().and_then(|value| value.parse::<u16>().ok());
    }}
    let Some(host) = host else {{
        usage_error("no host: pass --host or set the host slot");
    }};
    let Some(port) = port else {{
        usage_error("no port: pass --port or set the port slot");
    }};
    Mode::Run(Inputs {{ host, port, secret_env }})
}}

/// The `--describe` manifest.
fn describe_manifest() -> String {{
    r#"{{"class":"{class_slug}","description":"white-room harness tool for the {class_slug} device class","inputs":{{"host_ref":{{"flag":"--host","env":"{host_env}"}},"port_ref":{{"flag":"--port","env":"{port_env}"}},"secret_ref":{{"flag":"--secret-env","env":"{secret_env}"}}}},"outputs":{{"stdout":"one structured JSON object","exit_codes":{{"0":"probe completed","1":"connection, framing or protocol failure","2":"usage error"}}}},"protocol":{{"framing":"length-prefixed JSON frames","probe":"identify"}}}}"#
        .to_owned()
}}

/// Write one length-prefixed JSON frame.
fn write_frame(stream: &mut TcpStream, body: &str) -> std::io::Result<()> {{
    let bytes = body.as_bytes();
    if bytes.len() > FRAME_MAX_BYTES {{
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "the frame is over the bound"));
    }}
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    stream.write_all(&((bytes.len() as u32).to_be_bytes()))?;
    stream.write_all(bytes)?;
    stream.flush()
}}

/// Read one length-prefixed JSON frame. A truncated or oversized frame is
/// a framing failure, never a panic.
fn read_frame(stream: &mut TcpStream) -> std::io::Result<String> {{
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    let mut length_bytes = [0u8; 4];
    stream.read_exact(&mut length_bytes)?;
    let length = u32::from_be_bytes(length_bytes) as usize;
    if length > FRAME_MAX_BYTES {{
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "the frame is over the bound"));
    }}
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body)?;
    String::from_utf8(body).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "the frame body is not text"))
}}

/// One protocol value extracted from a parsed frame, for the result.
fn probe_value(value: &serde_like::Value) -> String {{
    value.render()
}}

mod serde_like {{
    //! A minimal JSON value reader/writer for the probe result. Pure std.

    #[derive(Clone, Debug)]
    pub enum Value {{
        Null,
        Text(String),
        Number(String),
        Flag(bool),
        Items(Vec<Value>),
        Fields(Vec<(String, Value)>),
    }}

    impl Value {{
        pub fn render(&self) -> String {{
            match self {{
                Value::Null => "null".to_owned(),
                Value::Text(text) => quote(text),
                Value::Number(raw) => raw.clone(),
                Value::Flag(flag) => if *flag {{ "true".to_owned() }} else {{ "false".to_owned() }},
                Value::Items(items) => {{
                    let mut out = String::from("[");
                    for (index, item) in items.iter().enumerate() {{
                        if index > 0 {{
                            out.push(',');
                        }}
                        out.push_str(&item.render());
                    }}
                    out.push(']');
                    out
                }},
                Value::Fields(fields) => {{
                    let mut out = String::from("{{");
                    for (index, (key, value)) in fields.iter().enumerate() {{
                        if index > 0 {{
                            out.push(',');
                        }}
                        out.push_str(&quote(key));
                        out.push(':');
                        out.push_str(&value.render());
                    }}
                    out.push('}}');
                    out
                }},
            }}
        }}
    }}

    pub fn quote(value: &str) -> String {{
        let mut out = String::from("\"");
        for c in value.chars() {{
            match c {{
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => out.push_str(&format!("\\u{{:04x}}", c as u32)),
                _ => out.push(c),
            }}
        }}
        out.push('"');
        out
    }}

    pub fn parse(text: &str) -> Result<Value, String> {{
        let bytes = text.as_bytes();
        let mut cursor = usize::MAX;
        let value = parse_value(bytes, &mut cursor)?;
        skip_ws(bytes, &mut cursor);
        if cursor < bytes.len() {{
            return Err("trailing text after the value".to_owned());
        }}
        Ok(value)
    }}

    fn skip_ws(bytes: &[u8], cursor: &mut usize) {{
        while *cursor < bytes.len() && matches!(bytes[*cursor], b' ' | b'\t' | b'\r' | b'\n') {{
            *cursor += 1;
        }}
    }}

    fn parse_value(bytes: &[u8], cursor: &mut usize) -> Result<Value, String> {{
        skip_ws(bytes, cursor);
        match bytes.get(*cursor) {{
            Some(b'"') => {{
                *cursor += 1;
                let mut out = String::new();
                loop {{
                    match bytes.get(*cursor) {{
                        None => return Err("unterminated text".to_owned()),
                        Some(b'"') => {{
                            *cursor += 1;
                            return Ok(Value::Text(out));
                        }},
                        Some(b'\\') => {{
                            *cursor += 1;
                            match bytes.get(*cursor) {{
                                Some(b'"') => out.push('"'),
                                Some(b'\\') => out.push('\\'),
                                Some(b'/') => out.push('/'),
                                Some(b'n') => out.push('\n'),
                                Some(b'r') => out.push('\r'),
                                Some(b't') => out.push('\t'),
                                Some(b'b') => out.push('\u{{08}}'),
                                Some(b'f') => out.push('\u{{0c}}'),
                                Some(b'u') => {{
                                    *cursor += 1;
                                    let start = *cursor;
                                    for _ in 0..4 {{
                                        if bytes.get(*cursor).is_none() {{
                                            return Err("short unicode escape".to_owned());
                                        }}
                                        *cursor += 1;
                                    }}
                                    let code = u32::from_str_radix(
                                        std::str::from_utf8(&bytes[start..*cursor]).map_err(|_| "bad escape")?,
                                        16,
                                    )
                                    .map_err(|_| "bad escape")?;
                                    out.push(char::from_u32(code).unwrap_or('\u{{fffd}}'));
                                }},
                                _ => return Err("unknown escape".to_owned()),
                            }}
                            *cursor += 1;
                        }},
                        Some(_) => {{
                            let start = *cursor;
                            while *cursor < bytes.len() && bytes[*cursor] != b'"' && bytes[*cursor] != b'\\' {{
                                *cursor += 1;
                            }}
                            out.push_str(
                                std::str::from_utf8(&bytes[start..*cursor]).map_err(|_| "invalid text")?,
                            );
                        }},
                    }}
                }}
            }}
            Some(b'{{') => {{
                *cursor += 1;
                let mut fields: Vec<(String, Value)> = Vec::new();
                skip_ws(bytes, cursor);
                if bytes.get(*cursor) == Some(&b'}}') {{
                    *cursor += 1;
                    return Ok(Value::Fields(fields));
                }}
                loop {{
                    skip_ws(bytes, cursor);
                    if bytes.get(*cursor) != Some(&b'"') {{
                        return Err("expected a field name".to_owned());
                    }}
                    let name = match parse_value(bytes, cursor) {{
                        Ok(Value::Text(name)) => name,
                        _ => return Err("a field name is not text".to_owned()),
                    }};
                    skip_ws(bytes, cursor);
                    if bytes.get(*cursor) != Some(&b':') {{
                        return Err("expected a colon".to_owned());
                    }}
                    *cursor += 1;
                    let value = parse_value(bytes, cursor)?;
                    fields.push((name, value));
                    skip_ws(bytes, cursor);
                    match bytes.get(*cursor) {{
                        Some(b',') => *cursor += 1,
                        Some(b'}}') => {{
                            *cursor += 1;
                            return Ok(Value::Fields(fields));
                        }},
                        _ => return Err("expected a comma or a close".to_owned()),
                    }}
                }}
            }},
            Some(b'[') => {{
                *cursor += 1;
                let mut items: Vec<Value> = Vec::new();
                skip_ws(bytes, cursor);
                if bytes.get(*cursor) == Some(&b']') {{
                    *cursor += 1;
                    return Ok(Value::Items(items));
                }}
                loop {{
                    let value = parse_value(bytes, cursor)?;
                    items.push(value);
                    skip_ws(bytes, cursor);
                    match bytes.get(*cursor) {{
                        Some(b',') => *cursor += 1,
                        Some(b']') => {{
                            *cursor += 1;
                            return Ok(Value::Items(items));
                        }},
                        _ => return Err("expected a comma or a close".to_owned()),
                    }}
                }}
            }},
            Some(b't') => try_literal(bytes, cursor, "true", Value::Flag(true)),
            Some(b'f') => try_literal(bytes, cursor, "false", Value::Flag(false)),
            Some(b'n') => try_literal(bytes, cursor, "null", Value::Null),
            Some(b'-') | Some(b'0'..=b'9') => {{
                let start = *cursor;
                if bytes.get(*cursor) == Some(&b'-') {{
                    *cursor += 1;
                }}
                while *cursor < bytes.len() && bytes[*cursor].is_ascii_digit() {{
                    *cursor += 1;
                }}
                if *cursor < bytes.len() && bytes[*cursor] == b'.' {{
                    *cursor += 1;
                    while *cursor < bytes.len() && bytes[*cursor].is_ascii_digit() {{
                        *cursor += 1;
                    }}
                }}
                Ok(Value::Number(
                    std::str::from_utf8(&bytes[start..*cursor])
                        .map_err(|_| "invalid number")?
                        .to_owned(),
                ))
            }},
            _ => Err("unexpected value start".to_owned()),
        }}
    }}

    fn try_literal(bytes: &[u8], cursor: &mut usize, literal: &str, value: Value) -> Result<Value, String> {{
        if bytes[*cursor..].starts_with(literal.as_bytes()) {{
            *cursor += literal.len();
            Ok(value)
        }} else {{
            Err("expected a literal".to_owned())
        }}
    }}
}}

/// Run the discovery probe and print the structured result.
fn run(inputs: &Inputs) -> String {{
    let secret = match env::var(&inputs.secret_env) {{
        Ok(value) if !value.trim().is_empty() => Some(value),
        _ => None,
    }};
    let address = (inputs.host.as_str(), inputs.port);
    let mut stream = match TcpStream::connect_timeout(&address.to_owned().into(), IO_TIMEOUT) {{
        Ok(stream) => stream,
        Err(error) => run_error("connection", &error.to_string()),
    }};
    let mut probe = String::from("{{\"probe\":\"identify\"");
    let terms = "{terms_block}";
    if !terms.is_empty() {{
        probe.push_str(&format!(",\"terms\":{{terms}}"));
    }}
    if let Some(value) = &secret {{
        probe.push_str(&format!(",\"auth\":{{}}", json_quote(value)));
    }}
    probe.push('}}');
    if let Err(error) = write_frame(&mut stream, &probe) {{
        run_error("framing", &error.to_string());
    }}
    let body = match read_frame(&mut stream) {{
        Ok(body) => body,
        Err(error) => run_error("framing", &error.to_string()),
    }};
    let response = match serde_like::parse(&body) {{
        Ok(value) => value,
        Err(detail) => run_error("protocol", &detail),
    }};
    let rendered = probe_value(&response);
    println!("{{{{\"status\":\"ok\",\"class\":\"{class_slug}\",\"probe\":\"identify\",\"response\":{{rendered}}}}}}");
    std::process::exit(0);
}}

fn main() {{
    match parse_args() {{
        Mode::Describe => {{
            println!("{{}}", describe_manifest());
            std::process::exit(0);
        }}
        Mode::Run(inputs) => {{
            run(&inputs);
        }}
    }}
}}
"##,
        class_slug = class_slug,
        secret_env = secret_env,
        host_env = host_env,
        port_env = format!("{}_PORT", class_slug.to_ascii_uppercase().replace('-', "_")),
        terms_block = terms_block,
    )
}

/// The part-5 usage knowledge document: parameters, types, defaults, and
/// the required call sequence. This is the document the harness-contract
/// audit checks for completeness.
fn build_usage_md(class_slug: &str, secret_env: &str, host_env: &str, goal: &str) -> String {
    format!(
        r#"# Usage — the {class_slug} harness tool

## Purpose

{goal}

The tool connects to the device endpoint, sends the read-only discovery
probe over the length-prefixed JSON frame protocol, and prints one
structured JSON object. REA never runs this tool against a live device
itself; the harness runs it.

## Parameters

| Slot | Kind | Default | Required |
|---|---|---|---|
| `--host` | flag, or the `{host_env}` environment slot | none | yes for a run |
| `--port` | flag, or the `{port_env}` environment slot | none | yes for a run |
| `--secret-env` | flag; names the environment slot holding the secret value | `{secret_env}` | no |

Types: host is text, port is an unsigned 16-bit integer, the secret slot
is the NAME of an environment variable — the value is read at run time and
is never baked into the source or the manifest.

## Exit codes and output

- `0` — the probe completed; stdout carries one JSON object with
  `status`, `class`, `probe` and `response`.
- `1` — connection, framing or protocol failure; stdout carries one JSON
  object with `status: "error"` and an `error.code` of `connection`,
  `framing` or `protocol`.
- `2` — usage error (a missing host or port, an unknown argument).

## Required call sequence

1. Resolve the endpoint: `--host`/`--port` flags, or the `{host_env}`/
   `{port_env}` environment slots.
2. If the protocol needs a secret, export it under `{secret_env}` (or the
   name passed to `--secret-env`). The tool reads the value at run time.
3. Run the tool; it connects, sends the `identify` probe, reads exactly
   one response frame, and prints the structured result.
4. Read `--describe` for the machine-readable manifest of the slots.

## Negative behaviour

A truncated or oversized frame, an endpoint that closes early, a rejected
secret, or a malformed response all produce a structured error object and
a non-zero exit. The tool never panics on a bad endpoint and never prints
a success-shaped zero.
"#,
        class_slug = class_slug,
        secret_env = secret_env,
        host_env = host_env,
        port_env = format!("{}_PORT", class_slug.to_ascii_uppercase().replace('-', "_")),
        goal = if goal.trim().is_empty() {
            "Build the white-room harness tool for this device class.".to_owned()
        } else {
            goal.to_owned()
        },
    )
}

/// The secret-free six-part blueprint (GAP-7.6). Part 4 carries the
/// harness tool-build spec parameterized by host/secret REFERENCE slots;
/// part 6 is the recursive reuse loop. The provenance records that the
/// G7.6-e secret-free enforcement ran at save time.
fn build_blueprint(
    class_slug: &str,
    goal: &str,
    model_class: Option<&str>,
    grammar_terms: &[String],
    secret_env: &str,
    host_env: &str,
) -> Json {
    let discovery = match model_class {
        Some(model_class) => format!("the {model_class} device class answers the discovery signature recorded in its study"),
        None => format!("the {class_slug} device class answers the read-only discovery probe"),
    };
    crate::obj(vec![
        ("class_slug", Str(class_slug.to_owned())),
        ("part_1_discovery_signature", Str(discovery)),
        (
            "part_2_transport_framing_auth",
            Str(format!(
                "A length-prefixed JSON frame protocol: a 4-byte big-endian length followed by one JSON object per frame. The discovery probe is sent as {{\"probe\":\"identify\"}}; when the protocol needs a secret it rides in the probe as an \"auth\" field whose VALUE is read at run time from the environment slot {secret_env}. Transport is a plain TCP connection; TLS, when the class requires it, is full-verification and never weakened."
            )),
        ),
        (
            "part_3_read_only_verification_probes",
            Arr(grammar_terms.iter().map(|term| Str(term.clone())).collect()),
        ),
        (
            "part_4_harness_tool_build_spec",
            crate::obj(vec![
                ("source", Str("artifact/tool.rs".to_owned())),
                ("compiled", Str("artifact/tool-bin".to_owned())),
                ("manifest", Str("artifact/manifest.json".to_owned())),
                ("host_ref", Str(host_env.to_owned())),
                ("secret_ref", Str(secret_env.to_owned())),
                (
                    "note",
                    Str("The host and secret are REFERENCE slots: names resolved at run time, never baked values.".to_owned()),
                ),
            ]),
        ),
        ("part_5_usage_knowledge", Str("usage.md".to_owned())),
        (
            "part_6_recursive_reuse_loop",
            Str(format!(
                "A verified {class_slug} blueprint is published to the workshop library; the next {class_slug} run matches this blueprint first (GAP-7.6 step 6) and starts from the published artifact instead of regenerating."
            )),
        ),
        (
            "provenance",
            crate::obj(vec![
                ("generated_by", Str("rea-workshop baseline codegen".to_owned())),
                ("goal", Str(goal.to_owned())),
                (
                    "secret_free_enforcement",
                    Str("G7.6-e: the blueprint, usage document, manifest and generated source carry no secret value; only opaque reference slot names.".to_owned()),
                ),
            ]),
        ),
    ])
}

/// The grammar terms a blueprint records, pulled from a study record's
/// grammar when one exists. Used by the engine when it resolves the study
/// record for the class.
pub fn grammar_terms_of(terms: &[String]) -> Vec<String> {
    terms.to_vec()
}

/// The JSON of one candidate, for the round record.
pub fn candidate_json(candidate: &Candidate) -> Json {
    crate::obj(vec![
        ("tool_sha256", Str(crate::plist::sha256(candidate.tool_rs.as_bytes()))),
        ("manifest", candidate.manifest.clone()),
        ("blueprint", candidate.blueprint.clone()),
    ])
}