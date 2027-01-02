#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "inspect-desktop-application",
        description: "Identify desktop runtime candidates from bounded directory and header observations",
        help: "rea inspect-desktop-application \u{2014} Identify desktop runtime candidates from bounded directory and header observations\n\nUsage: rea inspect-desktop-application <path> [options]\n\nArguments:\n  path  Local installation directory\n\nOptions:\n  --max_entries <value>        Maximum directory entries to examine; exhaustion leaves partial coverage (default: 20000)\n  --max_probe_bytes <value>    Maximum total bytes read from selected file ranges (default: 8388608)\n  --detail <complete|summary>  Deliver complete Evidence, or a summary with --evidence_output (default: complete)\n  --evidence_output <string>   Save complete Evidence as a bundle; required for summary delivery. Never overwrites.\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Local installation directory\"}},\"required\":[\"path\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"max_entries\":{\"default\":20000,\"anyOf\":[{\"type\":\"integer\",\"exclusiveMinimum\":0,\"maximum\":100000},{\"type\":\"string\",\"pattern\":\"^0*(?:[1-9]|[1-9][0-9]|[1-9][0-9]{2}|[1-9][0-9]{3}|[1-9][0-9]{4}|100000)$\"}],\"description\":\"Maximum directory entries to examine; exhaustion leaves partial coverage\"},\"max_probe_bytes\":{\"default\":8388608,\"anyOf\":[{\"type\":\"integer\",\"minimum\":4096,\"maximum\":67108864},{\"type\":\"string\",\"pattern\":\"^0*(?:(?:4(?:09[6-9]|[1-8][0-9]{2}|9[0-9]{2})|[5-8][0-9]{3}|9[0-9]{3})|[1-9][0-9]{4}|[1-9][0-9]{5}|[1-9][0-9]{6}|(?:1[0-9]{7}|[2-5][0-9]{7}|6(?:0[0-9]{6}|[1-6][0-9]{6}|7(?:0[0-9]{5}|10(?:0[0-9]{3}|[1-7][0-9]{3}|8(?:0[0-9]{2}|[1-7][0-9]{2}|8(?:0[0-9]|[1-5][0-9]|6[0-4])))))))$\"}],\"description\":\"Maximum total bytes read from selected file ranges\"},\"detail\":{\"description\":\"Deliver complete Evidence, or a summary with --evidence_output\",\"default\":\"complete\",\"type\":\"string\",\"enum\":[\"complete\",\"summary\"]},\"evidence_output\":{\"description\":\"Save complete Evidence as a bundle; required for summary delivery. Never overwrites.\",\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\"}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "inspect_desktop_application",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "max_entries", flag: "max_entries", kind: Kind::Number, default_json: Some("20000"), alias: None, values: &[] },
            Opt { key: "max_probe_bytes", flag: "max_probe_bytes", kind: Kind::Number, default_json: Some("8388608"), alias: None, values: &[] },
            Opt { key: "detail", flag: "detail", kind: Kind::Enum, default_json: Some("\"complete\""), alias: None, values: &["complete", "summary"] },
            Opt { key: "evidence_output", flag: "evidence_output", kind: Kind::String, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "max_entries", field: "max_entries", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "max_probe_bytes", field: "max_probe_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "detail", field: "detail", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
