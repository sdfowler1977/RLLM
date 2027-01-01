#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "inspect-v8-code-cache",
        description: "Inspect a V8 code cache header and its embedded printable byte patterns without executing it",
        help: "rea inspect-v8-code-cache \u{2014} Inspect a V8 code cache header and its embedded printable byte patterns without executing it\n\nUsage: rea inspect-v8-code-cache <path> [options]\n\nArguments:\n  path  Local V8 code cache (.jsc) file\n\nOptions:\n  --max-file-bytes <value>    Maximum stable artifact bytes to read; exceeding the budget fails without partial success (default: 33554432)\n  --max-strings <value>       Maximum embedded byte-pattern observations to report; exceeding the budget fails without partial success (default: 4096)\n  --min-string-bytes <value>  Shortest printable run reported as one observation (default: 4)\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Local V8 code cache (.jsc) file\"}},\"required\":[\"path\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"maxFileBytes\":{\"description\":\"Maximum stable artifact bytes to read; exceeding the budget fails without partial success\",\"default\":33554432,\"anyOf\":[{\"type\":\"integer\",\"minimum\":36,\"maximum\":67108864},{\"type\":\"string\",\"pattern\":\"^0*(?:(?:3[6-9]|[4-8][0-9]|9[0-9])|[1-9][0-9]{2}|[1-9][0-9]{3}|[1-9][0-9]{4}|[1-9][0-9]{5}|[1-9][0-9]{6}|(?:1[0-9]{7}|[2-5][0-9]{7}|6(?:0[0-9]{6}|[1-6][0-9]{6}|7(?:0[0-9]{5}|10(?:0[0-9]{3}|[1-7][0-9]{3}|8(?:0[0-9]{2}|[1-7][0-9]{2}|8(?:0[0-9]|[1-5][0-9]|6[0-4])))))))$\"}]},\"maxStrings\":{\"description\":\"Maximum embedded byte-pattern observations to report; exceeding the budget fails without partial success\",\"default\":4096,\"anyOf\":[{\"type\":\"integer\",\"minimum\":1,\"maximum\":65536},{\"type\":\"string\",\"pattern\":\"^0*(?:[1-9]|[1-9][0-9]|[1-9][0-9]{2}|[1-9][0-9]{3}|(?:1[0-9]{4}|[2-5][0-9]{4}|6(?:0[0-9]{3}|[1-4][0-9]{3}|5(?:0[0-9]{2}|[1-4][0-9]{2}|5(?:0[0-9]|[1-2][0-9]|3[0-6])))))$\"}]},\"minStringBytes\":{\"description\":\"Shortest printable run reported as one observation\",\"default\":4,\"anyOf\":[{\"type\":\"integer\",\"minimum\":4,\"maximum\":256},{\"type\":\"string\",\"pattern\":\"^0*(?:[4-9]|[1-9][0-9]|(?:1[0-9]{2}|2(?:0[0-9]|[1-4][0-9]|5[0-6])))$\"}]}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "inspect_v8_code_cache",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "maxFileBytes", flag: "max-file-bytes", kind: Kind::Number, default_json: Some("33554432"), alias: None, values: &[] },
            Opt { key: "maxStrings", flag: "max-strings", kind: Kind::Number, default_json: Some("4096"), alias: None, values: &[] },
            Opt { key: "minStringBytes", flag: "min-string-bytes", kind: Kind::Number, default_json: Some("4"), alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxFileBytes", field: "max_file_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxStrings", field: "max_strings", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "minStringBytes", field: "min_string_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
