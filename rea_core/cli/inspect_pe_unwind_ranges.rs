#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "inspect-pe-unwind-ranges",
        description: "Inspect the x64 PE exception directory (.pdata RUNTIME_FUNCTION entries): paged function begin/end/unwind RVAs, whether each entry starts a function or is a chained fragment of another, and each chain parent. Counts cover every entry; malformed, unsorted, overlapping or unreadable entries are flagged. Leaf functions have no entry, so a missing entry does not prove no function starts there. No execution or disassembler; other machines report unsupported_machine.",
        help: "rea inspect-pe-unwind-ranges — Inspect the x64 PE exception directory (.pdata RUNTIME_FUNCTION entries): paged function begin/end/unwind RVAs, whether each entry starts a function or is a chained fragment of another, and each chain parent. Counts cover every entry; malformed, unsorted, overlapping or unreadable entries are flagged. Leaf functions have no entry, so a missing entry does not prove no function starts there. No execution or disassembler; other machines report unsupported_machine.

Usage: rea inspect-pe-unwind-ranges <path> [options]

Arguments:
  path  Local PE image

Options:
  --max-file-bytes <value>             Maximum artifact bytes to read (default: 67108864)
  --max-entries <value>                Maximum RUNTIME_FUNCTION entries; a larger table fails without a partial report (default: 2097152)
  --kind <all|primary|chained|issues>  Record set to return (default: all)
  --offset <value>                     Zero-based index of the first returned record (default: 0)
  --limit <value>                      Maximum records returned on this page (default: 64)

Custom Global Options:
  --timings  Write measured command timing to stderr.

Global Options:
  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])
  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format
  --full-output                               Show full output envelope
  --help                                      Show help
  --json                                      Shorthand for --format json
  --llms, --llms-full                         Print LLM-readable manifest
  --schema                                    Show JSON Schema for command
  --token-count                               Print token count of output (instead of output)
  --token-limit <n>                           Limit output to n tokens
  --token-offset <n>                          Skip first n tokens of output
",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"description\":\"Local PE image\",\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\"}},\"required\":[\"path\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"maxFileBytes\":{\"description\":\"Maximum artifact bytes to read\",\"type\":\"integer\",\"minimum\":64,\"maximum\":536870912},\"maxEntries\":{\"description\":\"Maximum RUNTIME_FUNCTION entries; a larger table fails without a partial report\",\"type\":\"integer\",\"minimum\":1,\"maximum\":16777216},\"kind\":{\"description\":\"Record set to return\",\"type\":\"string\",\"enum\":[\"all\",\"primary\",\"chained\",\"issues\"]},\"offset\":{\"description\":\"Zero-based index of the first returned record\",\"type\":\"integer\",\"minimum\":0,\"maximum\":4294967295},\"limit\":{\"description\":\"Maximum records returned on this page\",\"type\":\"integer\",\"minimum\":0,\"maximum\":4096}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "inspect_pe_unwind_ranges",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "maxFileBytes", flag: "max-file-bytes", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "maxEntries", flag: "max-entries", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "kind", flag: "kind", kind: Kind::Enum, default_json: None, alias: None, values: &["all", "primary", "chained", "issues"] },
            Opt { key: "offset", flag: "offset", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "limit", flag: "limit", kind: Kind::Number, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxFileBytes", field: "max_file_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxEntries", field: "max_entries", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "kind", field: "kind", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "offset", field: "offset", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "limit", field: "limit", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
