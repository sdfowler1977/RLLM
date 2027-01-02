#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "inspect-erlang-beam",
        description: "Inspect Erlang BEAM atoms, exports, imports and Code header without executing bytecode",
        help: "rea inspect-erlang-beam \u{2014} Inspect Erlang BEAM atoms, exports, imports and Code header without executing bytecode\n\nUsage: rea inspect-erlang-beam <path> [options]\n\nArguments:\n  path  Local BEAM file\n\nOptions:\n  --max-file-bytes <value>     Maximum stable artifact bytes to read (default 64 MiB) (default: 67108864)\n  --max-chunks <value>         Maximum IFF chunks to examine; exceeding the budget fails without partial success (default: 64)\n  --max-atoms <value>          Maximum atom-table entries to decode; exceeding the budget fails without partial success (default: 4096)\n  --detail <complete|summary>  Deliver complete Evidence, or a summary with --evidence_output (default: complete)\n  --view <string>              JSON beam view; requires --detail summary and --evidence_output\n  --evidence_output <string>   Save complete Evidence as a bundle; required for summary delivery. Never overwrites.\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Local BEAM file\"}},\"required\":[\"path\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"maxFileBytes\":{\"description\":\"Maximum stable artifact bytes to read (default 64 MiB)\",\"default\":67108864,\"anyOf\":[{\"type\":\"integer\",\"minimum\":16,\"maximum\":536870912},{\"type\":\"string\",\"pattern\":\"^0*(?:(?:1[6-9]|[2-8][0-9]|9[0-9])|[1-9][0-9]{2}|[1-9][0-9]{3}|[1-9][0-9]{4}|[1-9][0-9]{5}|[1-9][0-9]{6}|[1-9][0-9]{7}|(?:1[0-9]{8}|[2-4][0-9]{8}|5(?:0[0-9]{7}|[1-2][0-9]{7}|3(?:0[0-9]{6}|[1-5][0-9]{6}|6(?:0[0-9]{5}|[1-7][0-9]{5}|8(?:0[0-9]{4}|[1-6][0-9]{4}|70(?:0[0-9]{2}|[1-8][0-9]{2}|9(?:0[0-9]|1[0-2]))))))))$\"}]},\"maxChunks\":{\"description\":\"Maximum IFF chunks to examine; exceeding the budget fails without partial success\",\"default\":64,\"anyOf\":[{\"type\":\"integer\",\"minimum\":1,\"maximum\":256},{\"type\":\"string\",\"pattern\":\"^0*(?:[1-9]|[1-9][0-9]|(?:1[0-9]{2}|2(?:0[0-9]|[1-4][0-9]|5[0-6])))$\"}]},\"maxAtoms\":{\"description\":\"Maximum atom-table entries to decode; exceeding the budget fails without partial success\",\"default\":4096,\"anyOf\":[{\"type\":\"integer\",\"minimum\":1,\"maximum\":65536},{\"type\":\"string\",\"pattern\":\"^0*(?:[1-9]|[1-9][0-9]|[1-9][0-9]{2}|[1-9][0-9]{3}|(?:1[0-9]{4}|[2-5][0-9]{4}|6(?:0[0-9]{3}|[1-4][0-9]{3}|5(?:0[0-9]{2}|[1-4][0-9]{2}|5(?:0[0-9]|[1-2][0-9]|3[0-6])))))$\"}]},\"detail\":{\"description\":\"Deliver complete Evidence, or a summary with --evidence_output\",\"default\":\"complete\",\"type\":\"string\",\"enum\":[\"complete\",\"summary\"]},\"view\":{\"description\":\"JSON beam view; requires --detail summary and --evidence_output\",\"type\":\"string\"},\"evidence_output\":{\"description\":\"Save complete Evidence as a bundle; required for summary delivery. Never overwrites.\",\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\"}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "inspect_erlang_beam",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "maxFileBytes", flag: "max-file-bytes", kind: Kind::Number, default_json: Some("67108864"), alias: None, values: &[] },
            Opt { key: "maxChunks", flag: "max-chunks", kind: Kind::Number, default_json: Some("64"), alias: None, values: &[] },
            Opt { key: "maxAtoms", flag: "max-atoms", kind: Kind::Number, default_json: Some("4096"), alias: None, values: &[] },
            Opt { key: "detail", flag: "detail", kind: Kind::Enum, default_json: Some("\"complete\""), alias: None, values: &["complete", "summary"] },
            Opt { key: "view", flag: "view", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "evidence_output", flag: "evidence_output", kind: Kind::String, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxFileBytes", field: "max_file_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxChunks", field: "max_chunks", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxAtoms", field: "max_atoms", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "detail", field: "detail", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "view", field: "view", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
