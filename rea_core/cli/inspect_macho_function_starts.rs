#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "inspect-macho-function-starts",
        description: "Decode LC_FUNCTION_STARTS and LC_DATA_IN_CODE for one thin Mach-O or one selected universal slice: paged function-start VM addresses and data-in-code entries (offset, length, kind, owning start). Counts cover every entry. Duplicate commands, tables outside __LINKEDIT, truncated ULEB128, non-monotonic or out-of-text addresses, and data-in-code entries that leave their section are limitations. A missing command is observed absence. No execution or disassembler. A universal file requires architecture. A table larger than max_entries fails without partial success.",
        help: "rea inspect-macho-function-starts — Decode LC_FUNCTION_STARTS and LC_DATA_IN_CODE for one thin Mach-O or one selected universal slice: paged function-start VM addresses and data-in-code entries (offset, length, kind, owning start). Counts cover every entry. Duplicate commands, tables outside __LINKEDIT, truncated ULEB128, non-monotonic or out-of-text addresses, and data-in-code entries that leave their section are limitations. A missing command is observed absence. No execution or disassembler. A universal file requires architecture. A table larger than max_entries fails without partial success.

Usage: rea inspect-macho-function-starts <path> [options]

Arguments:
  path  Local thin Mach-O or universal image

Options:
  --architecture <x86|x86_64|arm|arm64|arm64e|arm64e.x1>  Universal-slice CPU family; required for a universal file and omitted for a thin image
  --max-file-bytes <value>                                Maximum artifact bytes to read (default: 536870912)
  --max-structure-bytes <value>                           Maximum Mach-O load-command bytes read (default: 16777216)
  --max-entries <value>                                   Maximum function-start and data-in-code entries; a larger table fails without a partial report (default: 2097152)
  --kind <all|starts|data>                                Record set to return (default: all)
  --offset <value>                                        Zero-based index of the first returned record (default: 0)
  --limit <value>                                         Maximum records returned on this page (default: 64)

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
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"description\":\"Local thin Mach-O or universal image\",\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\"}},\"required\":[\"path\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"architecture\":{\"description\":\"Universal-slice CPU family; required for a universal file and omitted for a thin image\",\"type\":\"string\",\"enum\":[\"x86\",\"x86_64\",\"arm\",\"arm64\",\"arm64e\",\"arm64e.x1\"]},\"maxFileBytes\":{\"description\":\"Maximum artifact bytes to read\",\"type\":\"integer\",\"minimum\":64,\"maximum\":536870912},\"maxStructureBytes\":{\"description\":\"Maximum Mach-O load-command bytes read\",\"type\":\"integer\",\"minimum\":64,\"maximum\":536870912},\"maxEntries\":{\"description\":\"Maximum function-start and data-in-code entries; a larger table fails without a partial report\",\"type\":\"integer\",\"minimum\":1,\"maximum\":16777216},\"kind\":{\"description\":\"Record set to return\",\"type\":\"string\",\"enum\":[\"all\",\"starts\",\"data\"]},\"offset\":{\"description\":\"Zero-based index of the first returned record\",\"type\":\"integer\",\"minimum\":0,\"maximum\":4294967295},\"limit\":{\"description\":\"Maximum records returned on this page\",\"type\":\"integer\",\"minimum\":0,\"maximum\":4096}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "inspect_macho_function_starts",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "architecture", flag: "architecture", kind: Kind::Enum, default_json: None, alias: None, values: &["x86", "x86_64", "arm", "arm64", "arm64e", "arm64e.x1"] },
            Opt { key: "maxFileBytes", flag: "max-file-bytes", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "maxStructureBytes", flag: "max-structure-bytes", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "maxEntries", flag: "max-entries", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "kind", flag: "kind", kind: Kind::Enum, default_json: None, alias: None, values: &["all", "starts", "data"] },
            Opt { key: "offset", flag: "offset", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "limit", flag: "limit", kind: Kind::Number, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "architecture", field: "architecture", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxFileBytes", field: "max_file_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxStructureBytes", field: "max_structure_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxEntries", field: "max_entries", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "kind", field: "kind", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "offset", field: "offset", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "limit", field: "limit", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
