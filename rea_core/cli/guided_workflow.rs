#![allow(dead_code)]
use super::{Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "guided-workflows",
        description: "List or render REA's existing guided workflows",
        help: "rea guided-workflows \u{2014} List or render REA's existing guided workflows\n\nUsage: rea guided-workflows [options]\n\nOptions:\n  --action <list|render>     List available workflows or render one (default: list)\n  --workflow-id <string>     Guided workflow identifier for --action render\n  --arguments-json <string>  JSON object containing caller-supplied string arguments\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"options\":{\"type\":\"object\",\"properties\":{\"action\":{\"description\":\"List available workflows or render one\",\"default\":\"list\",\"type\":\"string\",\"enum\":[\"list\",\"render\"]},\"workflowId\":{\"description\":\"Guided workflow identifier for --action render\",\"type\":\"string\",\"minLength\":1},\"argumentsJson\":{\"description\":\"JSON object containing caller-supplied string arguments\",\"type\":\"string\"}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "guided_workflows",
        session: None,
        args: &[],
        options: &[
            Opt { key: "action", flag: "action", kind: Kind::Enum, default_json: Some("\"list\""), alias: None, values: &["list", "render"] },
            Opt { key: "workflowId", flag: "workflow-id", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "argumentsJson", flag: "arguments-json", kind: Kind::String, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "action", field: "action", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "workflowId", field: "workflow_id", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "argumentsJson", field: "arguments", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
