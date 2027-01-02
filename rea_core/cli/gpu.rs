#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "inspect-gpu-code-objects",
        description: "Inspect embedded CUDA/HIP targets and selected static kernel metadata",
        help: "rea inspect-gpu-code-objects \u{2014} Inspect embedded CUDA/HIP targets and selected static kernel metadata\n\nUsage: rea inspect-gpu-code-objects <path> [options]\n\nArguments:\n  path  Local ELF/PE, CUDA fatbin, CUBIN, PTX or HIP bundle\n\nOptions:\n  --analysis <inventory|kernels>  Inventory GPU targets or decode selected kernel metadata (default: inventory)\n  --expected_sha256 <string>      Inventory SHA-256 as 64 lowercase hex digits; required with --object_ids\n  --object_ids <string>           JSON array of exact object IDs to decode\n  --targets <string>              JSON array of exact target declarations to decode\n  --detail <complete|summary>     Deliver complete Evidence, or a summary with --evidence_output (default: complete)\n  --view <string>                 JSON GPU object/kernel/PTX page selection; requires --detail summary and --evidence_output\n  --evidence_output <string>      Save complete Evidence as a bundle; required for summary delivery. Never overwrites.\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Local ELF/PE, CUDA fatbin, CUBIN, PTX or HIP bundle\"}},\"required\":[\"path\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"analysis\":{\"description\":\"Inventory GPU targets or decode selected kernel metadata\",\"default\":\"inventory\",\"type\":\"string\",\"enum\":[\"inventory\",\"kernels\"]},\"expected_sha256\":{\"description\":\"Inventory SHA-256 as 64 lowercase hex digits; required with --object_ids\",\"type\":\"string\",\"pattern\":\"^[a-f0-9]{64}$\"},\"object_ids\":{\"description\":\"JSON array of exact object IDs to decode\",\"type\":\"string\"},\"targets\":{\"description\":\"JSON array of exact target declarations to decode\",\"type\":\"string\"},\"detail\":{\"description\":\"Deliver complete Evidence, or a summary with --evidence_output\",\"default\":\"complete\",\"type\":\"string\",\"enum\":[\"complete\",\"summary\"]},\"view\":{\"description\":\"JSON GPU object/kernel/PTX page selection; requires --detail summary and --evidence_output\",\"type\":\"string\"},\"evidence_output\":{\"description\":\"Save complete Evidence as a bundle; required for summary delivery. Never overwrites.\",\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\"}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "inspect_gpu_code_objects",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "analysis", flag: "analysis", kind: Kind::Enum, default_json: Some("\"inventory\""), alias: None, values: &["inventory", "kernels"] },
            Opt { key: "expected_sha256", flag: "expected_sha256", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "object_ids", flag: "object_ids", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "targets", flag: "targets", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "detail", flag: "detail", kind: Kind::Enum, default_json: Some("\"complete\""), alias: None, values: &["complete", "summary"] },
            Opt { key: "view", flag: "view", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "evidence_output", flag: "evidence_output", kind: Kind::String, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "analysis", field: "analysis", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "expected_sha256", field: "expected_sha256", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "object_ids", field: "object_ids", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "targets", field: "targets", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "detail", field: "detail", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "view", field: "view", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
