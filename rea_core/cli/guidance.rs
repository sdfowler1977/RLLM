#![allow(dead_code)]
use super::{Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "guidance",
        description: "Search or read the installed REA workflow guidance",
        help: "rea guidance \u{2014} Search or read the installed REA workflow guidance\n\nUsage: rea guidance [options]\n\nOptions:\n  --action <search|read>  Guidance action to perform: search or read (default: search)\n  --query <string>        Required with search; all non-generic query words must match\n  --locator <string>      Required with --action read; locator returned by search\n  --limit <value>         Maximum search matches; search only, defaults to 8\n  --cursor <string>       Continue a search page; search only\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{},\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"action\":{\"description\":\"Guidance action to perform: search or read\",\"default\":\"search\",\"type\":\"string\",\"enum\":[\"search\",\"read\"]},\"query\":{\"description\":\"Required with search; all non-generic query words must match\",\"type\":\"string\",\"minLength\":1,\"maxLength\":2048},\"locator\":{\"description\":\"Required with --action read; locator returned by search\",\"type\":\"string\",\"minLength\":1,\"maxLength\":4096},\"limit\":{\"anyOf\":[{\"type\":\"integer\",\"minimum\":1,\"maximum\":20},{\"type\":\"string\",\"pattern\":\"^0*(?:[1-9]|(?:1[0-9]|20))$\"}],\"description\":\"Maximum search matches; search only, defaults to 8\"},\"cursor\":{\"description\":\"Continue a search page; search only\",\"type\":\"string\",\"minLength\":1,\"maxLength\":4096}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "search_guidance",
        session: None,
        args: &[],
        options: &[
            Opt { key: "action", flag: "action", kind: Kind::Enum, default_json: Some("\"search\""), alias: None, values: &["search", "read"] },
            Opt { key: "query", flag: "query", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "locator", flag: "locator", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "limit", flag: "limit", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "cursor", flag: "cursor", kind: Kind::String, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "action", field: "action", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "query", field: "query", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "locator", field: "locator", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "limit", field: "limit", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "cursor", field: "cursor", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
