#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "inspect-model-artifact",
        description: "Inspect GGUF or safetensors headers without loading model weights",
        help: "rea inspect-model-artifact \u{2014} Inspect GGUF or safetensors headers without loading model weights\n\nUsage: rea inspect-model-artifact <path> [options]\n\nArguments:\n  path  Local model file, detected by content\n\nOptions:\n  --hash <header|full>         header reads declarations only; full additionally streams all bytes for SHA-256 (default: header)\n  --detail <complete|summary>  Deliver complete Evidence, or a summary with --evidence_output (default: complete)\n  --view <string>              JSON model page selection; requires --detail summary and --evidence_output\n  --evidence_output <string>   Save complete Evidence as a bundle; required for summary delivery. Never overwrites.\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Local model file, detected by content\"}},\"required\":[\"path\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"hash\":{\"description\":\"header reads declarations only; full additionally streams all bytes for SHA-256\",\"default\":\"header\",\"type\":\"string\",\"enum\":[\"header\",\"full\"]},\"detail\":{\"description\":\"Deliver complete Evidence, or a summary with --evidence_output\",\"default\":\"complete\",\"type\":\"string\",\"enum\":[\"complete\",\"summary\"]},\"view\":{\"description\":\"JSON model page selection; requires --detail summary and --evidence_output\",\"type\":\"string\"},\"evidence_output\":{\"description\":\"Save complete Evidence as a bundle; required for summary delivery. Never overwrites.\",\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\"}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "inspect_model_artifact",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "hash", flag: "hash", kind: Kind::Enum, default_json: Some("\"header\""), alias: None, values: &["header", "full"] },
            Opt { key: "detail", flag: "detail", kind: Kind::Enum, default_json: Some("\"complete\""), alias: None, values: &["complete", "summary"] },
            Opt { key: "view", flag: "view", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "evidence_output", flag: "evidence_output", kind: Kind::String, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "hash", field: "hash", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "detail", field: "detail", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "view", field: "view", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
