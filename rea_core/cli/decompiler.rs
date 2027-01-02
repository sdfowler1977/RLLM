#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "inspect-jeb-client",
        description: "Inspect REA's in-process analysis provider: name, version, endpoint, GUI or headless mode, and startup time, without opening a target",
        help: "rea inspect-jeb-client \u{2014} Inspect REA's in-process analysis provider: name, version, endpoint, GUI or headless mode, and startup time, without opening a target\n\nThe command reports REA's own in-process analysis provider and contacts no JEB client. A caller-started JEB client serving MCP is only the fallback route; REA_JEB_MCP_URL selects its endpoint.\n\nUsage: rea inspect-jeb-client [options]\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"options\":{\"type\":\"object\",\"properties\":{},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "inspect_jeb_client",
        session: None,
        args: &[],
        options: &[],
        bindings: &[],
    },
    Command {
        name: "open-jeb-project",
        description: "Open or create a JEB project from an artifact file or an existing .jdb2 database; REA's own in-process reader reads a local file without executing it",
        help: "rea open-jeb-project \u{2014} Open or create a JEB project from an artifact file or an existing .jdb2 database; REA's own in-process reader reads a local file without executing it\n\nThe command reads a local file with REA's own in-process reader and returns the project's input-file digests and top-level units; REA reads the file but does not execute it. A path that is not a local file falls back to a caller-started JEB client serving MCP. A local .jdb2 file is refused by name.\n\nUsage: rea open-jeb-project <path> [options]\n\nArguments:\n  path  Artifact file or existing .jdb2 project database; a local file is read by REA's own in-process reader, a non-local path falls back to a JEB client\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Artifact file or existing .jdb2 project database; a local file is read by REA's own in-process reader, a non-local path falls back to a JEB client\"}},\"required\":[\"path\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "open_jeb_project",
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
        name: "list-jeb-units",
        description: "List JEB project units by path and type with optional filter",
        help: "rea list-jeb-units \u{2014} List JEB project units by path and type with optional filter\n\nUsage: rea list-jeb-units [options]\n\nOptions:\n  --filter <string>            Wildcard filter matched against unit paths; '*' allowed\n  --parent-unit-path <string>  Restrict results to descendants of this unit path\n  --index <value>              Zero-based index of the first result to return (default: 0)\n  --count <value>              Maximum results to return; the engine protocol caps pages at 100 (default: 100)\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"options\":{\"type\":\"object\",\"properties\":{\"filter\":{\"description\":\"Wildcard filter matched against unit paths; '*' allowed\",\"type\":\"string\"},\"parentUnitPath\":{\"description\":\"Restrict results to descendants of this unit path\",\"type\":\"string\",\"minLength\":1},\"index\":{\"description\":\"Zero-based index of the first result to return\",\"default\":0,\"anyOf\":[{\"type\":\"integer\",\"minimum\":0,\"maximum\":9007199254740991},{\"type\":\"string\",\"pattern\":\"^0*(?:[0-9]|[1-9][0-9]|[1-9][0-9]{2}|[1-9][0-9]{3}|[1-9][0-9]{4}|[1-9][0-9]{5}|[1-9][0-9]{6}|[1-9][0-9]{7}|[1-9][0-9]{8}|[1-9][0-9]{9}|[1-9][0-9]{10}|[1-9][0-9]{11}|[1-9][0-9]{12}|[1-9][0-9]{13}|[1-9][0-9]{14}|(?:1[0-9]{15}|[2-8][0-9]{15}|900(?:0[0-9]{12}|[1-6][0-9]{12}|7(?:0[0-9]{11}|1(?:0[0-9]{10}|[1-8][0-9]{10}|9(?:0[0-9]{9}|[1-8][0-9]{9}|9(?:0[0-9]{8}|1[0-9]{8}|2(?:0[0-9]{7}|[1-4][0-9]{7}|5(?:0[0-9]{6}|[1-3][0-9]{6}|4(?:0[0-9]{5}|[1-6][0-9]{5}|7(?:0[0-9]{4}|[1-3][0-9]{4}|40(?:0[0-9]{2}|[1-8][0-9]{2}|9(?:0[0-9]|[1-8][0-9]|9[0-1])))))))))))))$\"}]},\"count\":{\"description\":\"Maximum results to return; the engine protocol caps pages at 100\",\"default\":100,\"anyOf\":[{\"type\":\"integer\",\"minimum\":1,\"maximum\":100},{\"type\":\"string\",\"pattern\":\"^0*(?:[1-9]|[1-9][0-9]|100)$\"}]}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "list_jeb_units",
        session: None,
        args: &[],
        options: &[
            Opt { key: "filter", flag: "filter", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "parentUnitPath", flag: "parent-unit-path", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "index", flag: "index", kind: Kind::Number, default_json: Some("0"), alias: None, values: &[] },
            Opt { key: "count", flag: "count", kind: Kind::Number, default_json: Some("100"), alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "filter", field: "filter", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "parentUnitPath", field: "parent_unit_path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "index", field: "index", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "count", field: "count", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
    Command {
        name: "decompile-jeb-item",
        description: "Decompile one JEB type or method to engine pseudo-code",
        help: "rea decompile-jeb-item \u{2014} Decompile one JEB type or method to engine pseudo-code\n\nUsage: rea decompile-jeb-item <itemAddress> <type|method> [options]\n\nArguments:\n  itemAddress  Type or method address within the unit, as listed by the engine\n  itemKind     Kind of item to decompile\n\nOptions:\n  --unit-path <string>  Target code unit; the engine's first code unit in the project when omitted\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"itemAddress\":{\"type\":\"string\",\"minLength\":1,\"description\":\"Type or method address within the unit, as listed by the engine\"},\"itemKind\":{\"type\":\"string\",\"enum\":[\"type\",\"method\"],\"description\":\"Kind of item to decompile\"}},\"required\":[\"itemAddress\",\"itemKind\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"unitPath\":{\"description\":\"Target code unit; the engine's first code unit in the project when omitted\",\"type\":\"string\",\"minLength\":1}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "decompile_jeb_item",
        session: None,
        args: &[
            Arg { key: "itemAddress", kind: Kind::String, required: true, values: &[] },
            Arg { key: "itemKind", kind: Kind::Enum, required: true, values: &["type", "method"] },
        ],
        options: &[
            Opt { key: "unitPath", flag: "unit-path", kind: Kind::String, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "itemAddress", field: "item_address", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "itemKind", field: "item_kind", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "unitPath", field: "unit_path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
