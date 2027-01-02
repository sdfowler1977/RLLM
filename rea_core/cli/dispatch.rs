use super::{invoke, output, Command, Kind, Opt};
use crate::{parse, Json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, IsTerminal, Read, Write};
use std::time::Instant;

#[derive(Clone, Debug)]
struct Controls {
    format: String,
    full: bool,
    filter: Option<String>,
    columns: Option<Vec<String>>,
    token_count: bool,
    token_limit: Option<usize>,
    token_offset: usize,
    timings: bool,
}

impl Default for Controls {
    fn default() -> Self {
        Self {
            format: "toon".into(),
            full: false,
            filter: None,
            columns: None,
            token_count: false,
            token_limit: None,
            token_offset: 0,
            timings: false,
        }
    }
}

struct Parsed {
    values: BTreeMap<String, Json>,
    options: BTreeMap<String, Json>,
    controls: Controls,
}

pub fn run(argv: Vec<String>) -> i32 {
    let Some(name) = argv.first() else {
        return report_error("A command name is required.");
    };
    let Some(command) = super::commands().into_iter().find(|item| item.name == name) else {
        return report_error(&format!("Unknown command: {name}"));
    };

    if argv.iter().skip(1).any(|arg| arg == "--help" || arg == "-h") {
        return write_stdout(command.help);
    }
    if argv.iter().skip(1).any(|arg| arg == "--schema") {
        return write_stdout(command.schema);
    }
    if argv.iter().skip(1).any(|arg| arg == "--version") {
        return write_stdout(crate::mcp_server::PACKAGE_VERSION);
    }
    if argv.iter().skip(1).any(|arg| arg == "--llms-full" || arg == "--llms") {
        return write_stdout(&output::manifest(command, argv.iter().any(|arg| arg == "--llms-full")));
    }

    let parsed = match parse_arguments(command, &argv[1..]) {
        Ok(parsed) => parsed,
        Err(message) => return report_error(&message),
    };
    let started = Instant::now();
    let result = invoke::command(command, &parsed.values, &parsed.options);
    let duration = started.elapsed();
    if parsed.controls.timings {
        let millis = duration.as_millis();
        let _ = writeln!(io::stderr(), "{{\"rea_timings\":{{\"version\":1,\"command_ms\":{millis}}}}}");
    }
    match result {
        Ok(value) => {
            let document = if parsed.controls.full {
                output::envelope(command.name, value, duration)
            } else {
                value
            };
            let filtered = match parsed.controls.filter.as_deref() {
                Some(spec) => match output::filter(&document, spec) {
                    Ok(value) => value,
                    Err(error) => return report_error(&error),
                },
                None => document.clone(),
            };
            let (rendered, format_failed) = match parsed.controls.format.as_str() {
                "jsonl" => match output::render_jsonl(&filtered, command.name, parsed.controls.filter.as_deref()) {
                    Ok(rendered) => (rendered, false),
                    Err(error) => (output::render(&error, "json", None, false), true),
                },
                "csv" | "tsv" => match output::render_delimited(
                    &document,
                    &parsed.controls.format,
                    parsed.controls.filter.as_deref(),
                    parsed.controls.columns.as_deref(),
                    command.name,
                    duration,
                ) {
                    Ok(rendered) => (rendered, false),
                    Err(error) => (output::render(&error, "json", None, false), true),
                },
                _ => (output::render(
                    &filtered,
                    &parsed.controls.format,
                    parsed.controls.columns.as_deref(),
                    io::stdout().is_terminal(),
                ), false),
            };
            let rendered = if parsed.controls.token_count {
                output::count_text(&rendered).to_string()
            } else if parsed.controls.token_limit.is_some() || parsed.controls.token_offset > 0 {
                output::window_text(
                    &rendered,
                    parsed.controls.token_offset,
                    parsed.controls.token_limit,
                )
            } else {
                rendered
            };
            let status = write_stdout(&rendered);
            if status != 0 {
                status
            } else if format_failed || output::failed(command.name, &filtered) {
                1
            } else {
                0
            }
        }
        Err(message) => report_error(&message),
    }
}

fn parse_arguments(command: &Command, args: &[String]) -> Result<Parsed, String> {
    let mut controls = Controls::default();
    let mut command_args = Vec::new();
    let mut options = BTreeMap::<String, Json>::new();
    for option in command.options {
        if let Some(default) = option.default_json {
            options.insert(option.key.to_owned(), parse(default)?);
        }
    }

    let mut index = 0usize;
    while index < args.len() {
        let token = &args[index];
        if token == "--json" {
            controls.format = "json".into();
            index += 1;
            continue;
        }
        if token == "--full-output" {
            controls.full = true;
            index += 1;
            continue;
        }
        if token == "--token-count" {
            controls.token_count = true;
            index += 1;
            continue;
        }
        if token == "--timings" {
            controls.timings = true;
            index += 1;
            continue;
        }
        if token == "--format" || token.starts_with("--format=") {
            let (value, consumed) = valued_global(token, "--format", args, index)?;
            if !["toon", "json", "yaml", "md", "jsonl", "csv", "tsv"].contains(&value.as_str()) {
                return Err(format!("Invalid format: \"{value}\". Expected one of: toon, json, yaml, md, jsonl, csv, tsv"));
            }
            controls.format = value;
            index += consumed;
            continue;
        }
        if token == "--filter-output" || token.starts_with("--filter-output=") {
            let (value, consumed) = valued_global(token, "--filter-output", args, index)?;
            controls.filter = Some(value);
            index += consumed;
            continue;
        }
        if token == "--columns" || token.starts_with("--columns=") {
            let (value, consumed) = valued_global(token, "--columns", args, index)?;
            let columns = value.split(',').map(str::trim).map(str::to_owned).collect::<Vec<_>>();
            if columns.iter().any(String::is_empty) || columns.iter().collect::<BTreeSet<_>>().len() != columns.len() {
                return Err(format!("Invalid value for --columns: \"{value}\". Expected unique, nonempty comma-separated column names."));
            }
            controls.columns = Some(columns);
            index += consumed;
            continue;
        }
        if token == "--token-limit" || token.starts_with("--token-limit=") {
            let (value, consumed) = valued_global(token, "--token-limit", args, index)?;
            controls.token_limit = Some(parse_nonnegative(&value, "--token-limit")?);
            index += consumed;
            continue;
        }
        if token == "--token-offset" || token.starts_with("--token-offset=") {
            let (value, consumed) = valued_global(token, "--token-offset", args, index)?;
            controls.token_offset = parse_nonnegative(&value, "--token-offset")?;
            index += consumed;
            continue;
        }

        if let Some((name, raw)) = token.strip_prefix("--").and_then(|part| part.split_once('=')) {
            let option = option_by_flag(command, name).ok_or_else(|| format!("Unknown flag: --{name}"))?;
            set_option(&mut options, option, Some(raw))?;
            index += 1;
            continue;
        }
        if let Some(name) = token.strip_prefix("--no-") {
            let option = option_by_flag(command, name).ok_or_else(|| format!("Unknown flag: {token}"))?;
            if option.kind != Kind::Boolean {
                return Err(format!("Unknown flag: {token}"));
            }
            options.insert(option.key.to_owned(), Json::Bool(false));
            index += 1;
            continue;
        }
        if let Some(name) = token.strip_prefix("--") {
            let option = option_by_flag(command, name).ok_or_else(|| format!("Unknown flag: {token}"))?;
            if option.kind == Kind::Boolean {
                options.insert(option.key.to_owned(), Json::Bool(true));
                index += 1;
            } else {
                let value = args.get(index + 1).ok_or_else(|| format!("Missing value for flag: {token}"))?;
                set_option(&mut options, option, Some(value))?;
                index += 2;
            }
            continue;
        }
        if let Some(shorts) = token.strip_prefix('-').filter(|part| !part.is_empty()) {
            let chars: Vec<char> = shorts.chars().collect();
            for (position, short) in chars.iter().enumerate() {
                let option = command.options.iter().find(|opt| opt.alias == Some(short.to_string().as_str()))
                    .ok_or_else(|| format!("Unknown flag: -{short}"))?;
                if option.kind == Kind::Boolean {
                    options.insert(option.key.to_owned(), Json::Bool(true));
                } else {
                    if position + 1 != chars.len() {
                        return Err(format!("Non-boolean flag -{short} must be last in a stacked alias"));
                    }
                    let value = args.get(index + 1).ok_or_else(|| format!("Missing value for flag: -{short}"))?;
                    set_option(&mut options, option, Some(value))?;
                    index += 1;
                }
            }
            index += 1;
            continue;
        }
        command_args.push(token.clone());
        index += 1;
    }

    let mut values = BTreeMap::new();
    let mut position = 0usize;
    for arg in command.args {
        if matches!(arg.kind, Kind::StringArray | Kind::NumberArray) {
            if position < command_args.len() {
                let parsed = command_args[position..].iter().map(|value| parse_value(arg.kind, value, arg.values)).collect::<Result<Vec<_>, _>>()?;
                values.insert(arg.key.to_owned(), Json::Arr(parsed));
            } else if arg.required {
                return Err(format!("Missing required argument: {}", arg.key));
            }
            position = command_args.len();
            continue;
        }
        if let Some(raw) = command_args.get(position) {
            values.insert(arg.key.to_owned(), parse_value(arg.kind, raw, arg.values)?);
            position += 1;
        } else if arg.required {
            return Err(format!("Missing required argument: {}", arg.key));
        }
    }
    if position < command_args.len() {
        let extra = command_args[position..].iter().map(|value| format!("\"{value}\"")).collect::<Vec<_>>().join(" ");
        return Err(format!("Unexpected positional arguments: {extra}."));
    }

    for name in schema_required_options(command)? {
        if !options.contains_key(&name) {
            return Err(format!("Missing required option: --{}", kebab(&name)));
        }
    }
    Ok(Parsed { values, options, controls })
}

fn option_by_flag<'a>(command: &'a Command, name: &str) -> Option<&'a Opt> {
    command.options.iter().find(|option| option.flag == name || option.key == name)
}

fn set_option(options: &mut BTreeMap<String, Json>, option: &Opt, raw: Option<&str>) -> Result<(), String> {
    if matches!(option.kind, Kind::StringArray | Kind::NumberArray) {
        let raw = raw.ok_or_else(|| format!("Missing value for flag: --{}", option.flag))?;
        let value = parse_value(option.kind, raw, option.values)?;
        match options.entry(option.key.to_owned()) {
            std::collections::btree_map::Entry::Vacant(entry) => { entry.insert(Json::Arr(vec![value])); }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                if let Json::Arr(items) = entry.get_mut() { items.push(value); }
            }
        }
        return Ok(());
    }
    let raw = raw.ok_or_else(|| format!("Missing value for flag: --{}", option.flag))?;
    options.insert(option.key.to_owned(), parse_value(option.kind, raw, option.values)?);
    Ok(())
}

fn parse_value(kind: Kind, raw: &str, values: &[&str]) -> Result<Json, String> {
    match kind {
        Kind::Boolean => match raw {
            "true" => Ok(Json::Bool(true)),
            "false" => Ok(Json::Bool(false)),
            _ => Err(format!("Invalid boolean value: \"{raw}\". Expected true or false.")),
        },
        Kind::Number | Kind::NumberArray => {
            let parsed = raw.parse::<f64>().map_err(|_| format!("Invalid number: \"{raw}\""))?;
            if !parsed.is_finite() {
                return Err(format!("Invalid number: \"{raw}\""));
            }
            Ok(Json::Num(parsed.to_string()))
        }
        Kind::Enum => {
            if !values.is_empty() && !values.contains(&raw) {
                return Err(format!("Invalid value: \"{raw}\". Expected one of: {}", values.join(", ")));
            }
            Ok(Json::Str(raw.to_owned()))
        }
        Kind::Json => parse_json_input(raw),
        Kind::String | Kind::StringArray => Ok(Json::Str(raw.to_owned())),
    }
}

fn parse_json_input(raw: &str) -> Result<Json, String> {
    if let Ok(value) = parse(raw) {
        return Ok(value);
    }
    if raw == "-" {
        let mut input = String::new();
        io::stdin().read_to_string(&mut input).map_err(|error| error.to_string())?;
        return parse(&input);
    }
    let path = std::path::Path::new(raw);
    if path.is_file() {
        let input = std::fs::read_to_string(path).map_err(|error| error.to_string())?;
        return parse(&input);
    }
    parse(raw)
}

fn schema_required_options(command: &Command) -> Result<Vec<String>, String> {
    let schema = parse(command.schema)?;
    let Some(options) = schema.get("options").ok() else { return Ok(Vec::new()); };
    let Some(required) = options.get("required").ok().and_then(|value| value.array().ok()) else { return Ok(Vec::new()); };
    Ok(required.iter().filter_map(|value| value.text().ok().map(str::to_owned)).collect())
}

fn valued_global(token: &str, flag: &str, args: &[String], index: usize) -> Result<(String, usize), String> {
    if let Some((_, value)) = token.split_once('=') {
        return Ok((value.to_owned(), 1));
    }
    let value = args.get(index + 1).ok_or_else(|| format!("{flag} requires a value, as in {flag} <value> or {flag}=<value>."))?;
    Ok((value.clone(), 2))
}

fn parse_nonnegative(value: &str, flag: &str) -> Result<usize, String> {
    let parsed = value.parse::<u64>().map_err(|_| format!("Invalid value for {flag}: \"{value}\". Expected a nonnegative safe integer."))?;
    if parsed > 9_007_199_254_740_991 {
        return Err(format!("Invalid value for {flag}: \"{value}\". Expected a nonnegative safe integer."));
    }
    usize::try_from(parsed).map_err(|_| format!("Invalid value for {flag}: \"{value}\". Expected a nonnegative safe integer."))
}

fn kebab(value: &str) -> String {
    let mut out = String::new();
    for character in value.chars() {
        if character.is_ascii_uppercase() {
            out.push('-');
            out.push(character.to_ascii_lowercase());
        } else {
            out.push(character);
        }
    }
    out
}

fn report_error(message: &str) -> i32 {
    let _ = writeln!(io::stdout(), "{message}");
    1
}

fn write_stdout(message: &str) -> i32 {
    let mut stdout = io::stdout().lock();
    if stdout.write_all(message.as_bytes()).is_err() || stdout.write_all(b"\n").is_err() || stdout.flush().is_err() {
        return 1;
    }
    0
}
