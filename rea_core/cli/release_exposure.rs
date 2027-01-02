#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "audit-release-exposure",
        description: "Report what static analysis of a shipped artifact recovers. Reads the selected path. When the selection is a file, the parent directory is listed for sibling .pdb, .dSYM, .debug, and .map debug companions.",
        help: "rea audit-release-exposure \u{2014} Report what static analysis of a shipped artifact recovers. Reads the selected path. When the selection is a file, the parent directory is listed for sibling .pdb, .dSYM, .debug, and .map debug companions.\n\nUsage: rea audit-release-exposure <path> [options]\n\nArguments:\n  path  Shipped .app bundle, install directory, ASAR, or executable\n\nOptions:\n  --max-file-bytes <value>     Selected-file, on-disk PE, and shared packaged-image read ceiling. Text, source-map, and other package members use the smaller allowances in coverage.allowances. (default: 268435456)\n  --fail_on <high|medium|low>  Completed audit exits 3 when an exposed check meets this severity. Unknown and unassessed checks do not.\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Shipped .app bundle, install directory, ASAR, or executable\"}},\"required\":[\"path\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"maxFileBytes\":{\"description\":\"Selected-file, on-disk PE, and shared packaged-image read ceiling. Text, source-map, and other package members use the smaller allowances in coverage.allowances.\",\"default\":268435456,\"anyOf\":[{\"type\":\"integer\",\"exclusiveMinimum\":0,\"maximum\":268435456},{\"type\":\"string\",\"pattern\":\"^0*(?:[1-9]|[1-9][0-9]|[1-9][0-9]{2}|[1-9][0-9]{3}|[1-9][0-9]{4}|[1-9][0-9]{5}|[1-9][0-9]{6}|[1-9][0-9]{7}|(?:1[0-9]{8}|2(?:0[0-9]{7}|[1-5][0-9]{7}|6(?:0[0-9]{6}|[1-7][0-9]{6}|8(?:0[0-9]{5}|[1-3][0-9]{5}|4(?:0[0-9]{4}|[1-2][0-9]{4}|3(?:0[0-9]{3}|[1-4][0-9]{3}|5(?:0[0-9]{2}|[1-3][0-9]{2}|4(?:0[0-9]|[1-4][0-9]|5[0-6])))))))))$\"}]},\"fail_on\":{\"description\":\"Completed audit exits 3 when an exposed check meets this severity. Unknown and unassessed checks do not.\",\"type\":\"string\",\"enum\":[\"high\",\"medium\",\"low\"]}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "audit_release_exposure",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "maxFileBytes", flag: "max-file-bytes", kind: Kind::Number, default_json: Some("268435456"), alias: None, values: &[] },
            Opt { key: "fail_on", flag: "fail_on", kind: Kind::Enum, default_json: None, alias: None, values: &["high", "medium", "low"] },
        ],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxFileBytes", field: "max_file_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
