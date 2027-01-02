#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "evidence-import",
        description: "Validate a standalone Evidence bundle and count records and Unknown revisions; does not retain them in an MCP session",
        help: "rea evidence-import \u{2014} Validate a standalone Evidence bundle and count records and Unknown revisions; does not retain them in an MCP session\n\nUsage: rea evidence-import <path>\n\nArguments:\n  path  Evidence bundle JSON path\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Evidence bundle JSON path\"}},\"required\":[\"path\"],\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "import_evidence_bundle",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
    Command {
        name: "evidence-export",
        description: "Validate and atomically export canonical Evidence JSON",
        help: "rea evidence-export \u{2014} Validate and atomically export canonical Evidence JSON\n\nUsage: rea evidence-export <source> <output> [options]\n\nArguments:\n  source  Existing evidence bundle JSON path\n  output  Canonical output JSON path\n\nOptions:\n  --overwrite  Replace output file\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"source\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Existing evidence bundle JSON path\"},\"output\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Canonical output JSON path\"}},\"required\":[\"source\",\"output\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"overwrite\":{\"description\":\"Replace output file\",\"default\":false,\"type\":\"boolean\"}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "export_evidence_bundle",
        session: None,
        args: &[
            Arg { key: "source", kind: Kind::String, required: true, values: &[] },
            Arg { key: "output", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "overwrite", flag: "overwrite", kind: Kind::Boolean, default_json: Some("false"), alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "source", field: "source", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "output", field: "output", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "overwrite", field: "overwrite", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
    Command {
        name: "compare",
        description: "Compare two canonical Evidence bundles by record identity; use compare-artifacts for artifact inventory contents",
        help: "rea compare \u{2014} Compare two canonical Evidence bundles by record identity; use compare-artifacts for artifact inventory contents\n\nUsage: rea compare <left> <right> [options]\n\nArguments:\n  left   Left Evidence bundle JSON path\n  right  Right Evidence bundle JSON path\n\nOptions:\n  --record_pairs <string>  Inline JSON array or local JSON file of left_evidence_id/right_evidence_id pairs\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"left\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Left Evidence bundle JSON path\"},\"right\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Right Evidence bundle JSON path\"}},\"required\":[\"left\",\"right\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"record_pairs\":{\"description\":\"Inline JSON array or local JSON file of left_evidence_id/right_evidence_id pairs\",\"type\":\"string\"}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "compare_bundles",
        session: None,
        args: &[
            Arg { key: "left", kind: Kind::String, required: true, values: &[] },
            Arg { key: "right", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "record_pairs", flag: "record_pairs", kind: Kind::Json, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "left", field: "left_bundle_path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "right", field: "right_bundle_path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "record_pairs", field: "record_pairs", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
