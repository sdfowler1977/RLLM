#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "inspect-vsix-package",
        description: "Inspect VS Code .vsix identity, activation, contributes and ZIP contents without install or network",
        help: "rea inspect-vsix-package \u{2014} Inspect VS Code .vsix identity, activation, contributes and ZIP contents without install or network\n\nUsage: rea inspect-vsix-package <path> [options]\n\nArguments:\n  path  Local VS Code .vsix package\n\nOptions:\n  --max-file-bytes <value>       Maximum stable artifact bytes to read (default 64 MiB) (default: 67108864)\n  --max-entries <value>          Maximum ZIP entries to inventory; exceeding the budget fails without partial success (default: 4096)\n  --max-manifest-bytes <value>   Maximum expanded bytes to decode for extension.vsixmanifest and extension/package.json (default: 1048576)\n  --max-member-bytes <value>     Maximum expanded bytes hashed for one native addon, wasm, executable, shell script, or nested archive (default: 1048576)\n  --detail <complete|summary>    Deliver complete Evidence, or the summary view (default: complete)\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Local VS Code .vsix package\"}},\"required\":[\"path\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"maxFileBytes\":{\"description\":\"Maximum stable artifact bytes to read (default 64 MiB)\",\"default\":67108864,\"type\":\"integer\",\"minimum\":16,\"maximum\":536870912},\"maxEntries\":{\"description\":\"Maximum ZIP entries to inventory; exceeding the budget fails without partial success\",\"default\":4096,\"type\":\"integer\",\"minimum\":1,\"maximum\":65536},\"maxManifestBytes\":{\"description\":\"Maximum expanded bytes to decode for extension.vsixmanifest and extension/package.json; exceeding the budget fails without partial success\",\"default\":1048576,\"type\":\"integer\",\"minimum\":1,\"maximum\":16777216},\"maxMemberBytes\":{\"description\":\"Maximum expanded bytes hashed for one native addon, wasm, executable, shell script, or nested archive; exceeding the budget lists the member without a digest\",\"default\":1048576,\"type\":\"integer\",\"minimum\":1,\"maximum\":16777216},\"detail\":{\"description\":\"Deliver complete Evidence, or the summary view\",\"default\":\"complete\",\"type\":\"string\",\"enum\":[\"complete\",\"summary\"]}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "inspect_vsix_package",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "maxFileBytes", flag: "max-file-bytes", kind: Kind::Number, default_json: Some("67108864"), alias: None, values: &[] },
            Opt { key: "maxEntries", flag: "max-entries", kind: Kind::Number, default_json: Some("4096"), alias: None, values: &[] },
            Opt { key: "maxManifestBytes", flag: "max-manifest-bytes", kind: Kind::Number, default_json: Some("1048576"), alias: None, values: &[] },
            Opt { key: "maxMemberBytes", flag: "max-member-bytes", kind: Kind::Number, default_json: Some("1048576"), alias: None, values: &[] },
            Opt { key: "detail", flag: "detail", kind: Kind::Enum, default_json: Some("\"complete\""), alias: None, values: &["complete", "summary"] },
        ],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxFileBytes", field: "max_file_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxEntries", field: "max_entries", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxManifestBytes", field: "max_manifest_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxMemberBytes", field: "max_member_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "detail", field: "detail", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
