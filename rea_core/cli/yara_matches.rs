#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "inspect-yara-matches",
        description: "Match caller-supplied YARA rules against one local file",
        help: "rea inspect-yara-matches \u{2014} Match caller-supplied YARA rules against one local file\n\nUsage: rea inspect-yara-matches <path> [options]\n\nArguments:\n  path  File to scan. A relative path is resolved from the working directory. The file is read and is not executed.\n\nOptions:\n  --rule_paths <path>          Rule file. Repeat for each file, at most 64. Order is preserved.\n  --rules <text>               Inline rule text. Repeatable. Used with or instead of --rule_paths.\n  --bytes <base64>             Scan these bytes instead of the file.\n  --document <path>            Already-open document path, used when path is not scanned.\n  --fast_scan                  Keep the first match of each string. Counts are lower bounds.\n  --max_matches <value>        Listed string matches across the result.\n  --max_output_bytes <value>   Result size budget.\n  --command_timeout_ms <value> Scan budget in milliseconds.\n  --max_file_bytes <value>     Largest file that will be read.\n\nThe scanner runs in this process. It does not start an external yara program and it does not download rules.\n\nGlobal Options:\n  --json  Shorthand for --format json\n  --help  Show help",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"File to scan\"}},\"required\":[\"path\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"rule_paths\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}},\"rules\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}},\"bytes\":{\"type\":\"string\"},\"document\":{\"type\":\"string\"},\"fast_scan\":{\"type\":\"boolean\"},\"max_matches\":{\"type\":\"integer\"},\"max_output_bytes\":{\"type\":\"integer\"},\"command_timeout_ms\":{\"type\":\"integer\"},\"max_file_bytes\":{\"type\":\"integer\"}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"type\":\"boolean\"}},\"additionalProperties\":false}}",
        operation: "inspect_yara_matches",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "rule_paths", flag: "rule_paths", kind: Kind::StringArray, default_json: None, alias: None, values: &[] },
            Opt { key: "rules", flag: "rules", kind: Kind::StringArray, default_json: None, alias: None, values: &[] },
            Opt { key: "bytes", flag: "bytes", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "document", flag: "document", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "fast_scan", flag: "fast_scan", kind: Kind::Boolean, default_json: None, alias: None, values: &[] },
            Opt { key: "max_matches", flag: "max_matches", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "max_output_bytes", flag: "max_output_bytes", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "command_timeout_ms", flag: "command_timeout_ms", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "max_file_bytes", flag: "max_file_bytes", kind: Kind::Number, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: true },
            Bind { cli: "rule_paths", field: "rule_paths", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "rules", field: "rules", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "bytes", field: "bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "document", field: "document", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "fast_scan", field: "fast_scan", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "max_matches", field: "max_matches", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "max_output_bytes", field: "max_output_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "command_timeout_ms", field: "command_timeout_ms", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "max_file_bytes", field: "max_file_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
