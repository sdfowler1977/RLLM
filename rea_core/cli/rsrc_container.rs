#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "inspect-labview-artifact",
        description: "Inspect a LabVIEW RSRC container (VI/CTL/LLB or LabVIEW-built PE) without executing it",
        help: "rea inspect-labview-artifact \u{2014} Inspect a LabVIEW RSRC container (VI/CTL/LLB or LabVIEW-built PE) without executing it\n\nUsage: rea inspect-labview-artifact <path> [options]\n\nArguments:\n  path  Local LabVIEW .vi/.ctl/.llb file or LabVIEW-built PE\n\nOptions:\n  --detail <complete|summary>  Deliver complete Evidence, or a summary that retains the complete record (default: complete)\n  --evidence_output <string>   Accepted for callers that name an evidence bundle path. Inspection does not write one.\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Local LabVIEW .vi/.ctl/.llb file or LabVIEW-built PE\"}},\"required\":[\"path\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"detail\":{\"description\":\"Deliver complete Evidence, or a summary that retains the complete record\",\"default\":\"complete\",\"type\":\"string\",\"enum\":[\"complete\",\"summary\"]},\"evidence_output\":{\"description\":\"Accepted for callers that name an evidence bundle path. Inspection does not write one.\",\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\"}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "inspect_labview_artifact",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "detail", flag: "detail", kind: Kind::Enum, default_json: Some("\"complete\""), alias: None, values: &["complete", "summary"] },
            Opt { key: "evidence_output", flag: "evidence_output", kind: Kind::String, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "detail", field: "detail", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
