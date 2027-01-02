#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "list-javascript-runtime-targets",
        description: "List Node/Electron V8 Inspector targets",
        help: "rea list-javascript-runtime-targets \u{2014} List Node/Electron V8 Inspector targets\n\nUsage: rea list-javascript-runtime-targets <endpoint> [options]\n\nArguments:\n  endpoint  Literal-loopback Inspector endpoint\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"endpoint\":{\"type\":\"string\",\"minLength\":1,\"description\":\"Literal-loopback Inspector endpoint\"}},\"required\":[\"endpoint\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "list_javascript_runtime_targets",
        session: None,
        args: &[
            Arg { key: "endpoint", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[],
        bindings: &[
            Bind { cli: "endpoint", field: "inspector_endpoint", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
    Command {
        name: "observe-javascript-runtime",
        description: "Passively observe one exact Node/Electron Inspector target",
        help: "rea observe-javascript-runtime \u{2014} Passively observe one exact Node/Electron Inspector target\n\nUsage: rea observe-javascript-runtime <endpoint> <targetId> [options]\n\nArguments:\n  endpoint  Literal-loopback Inspector endpoint\n  targetId  Target from list-javascript-runtime-targets\n\nOptions:\n  --runtime-kind <node|electron-main|electron-preload|electron-renderer>  Declared target role; Inspector cannot authenticate the Electron role\n  --observation-ms <value>                                                Observation window in milliseconds (default: 100)\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"endpoint\":{\"type\":\"string\",\"minLength\":1,\"description\":\"Literal-loopback Inspector endpoint\"},\"targetId\":{\"type\":\"string\",\"minLength\":1,\"description\":\"Target from list-javascript-runtime-targets\"}},\"required\":[\"endpoint\",\"targetId\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"runtimeKind\":{\"description\":\"Declared target role; Inspector cannot authenticate the Electron role\",\"type\":\"string\",\"enum\":[\"node\",\"electron-main\",\"electron-preload\",\"electron-renderer\"]},\"observationMs\":{\"default\":100,\"anyOf\":[{\"type\":\"integer\",\"minimum\":0,\"maximum\":9007199254740991},{\"type\":\"string\",\"pattern\":\"^0*(?:[0-9]|[1-9][0-9]|[1-9][0-9]{2}|[1-9][0-9]{3}|[1-9][0-9]{4}|[1-9][0-9]{5}|[1-9][0-9]{6}|[1-9][0-9]{7}|[1-9][0-9]{8}|[1-9][0-9]{9}|[1-9][0-9]{10}|[1-9][0-9]{11}|[1-9][0-9]{12}|[1-9][0-9]{13}|[1-9][0-9]{14}|(?:1[0-9]{15}|[2-8][0-9]{15}|900(?:0[0-9]{12}|[1-6][0-9]{12}|7(?:0[0-9]{11}|1(?:0[0-9]{10}|[1-8][0-9]{10}|9(?:0[0-9]{9}|[1-8][0-9]{9}|9(?:0[0-9]{8}|1[0-9]{8}|2(?:0[0-9]{7}|[1-4][0-9]{7}|5(?:0[0-9]{6}|[1-3][0-9]{6}|4(?:0[0-9]{5}|[1-6][0-9]{5}|7(?:0[0-9]{4}|[1-3][0-9]{4}|40(?:0[0-9]{2}|[1-8][0-9]{2}|9(?:0[0-9]|[1-8][0-9]|9[0-1])))))))))))))$\"}],\"description\":\"Observation window in milliseconds\"}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "observe_javascript_runtime",
        session: None,
        args: &[
            Arg { key: "endpoint", kind: Kind::String, required: true, values: &[] },
            Arg { key: "targetId", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "runtimeKind", flag: "runtime-kind", kind: Kind::Enum, default_json: None, alias: None, values: &["node", "electron-main", "electron-preload", "electron-renderer"] },
            Opt { key: "observationMs", flag: "observation-ms", kind: Kind::Number, default_json: Some("100"), alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "endpoint", field: "inspector_endpoint", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "targetId", field: "target_id", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "runtimeKind", field: "runtime_kind", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "observationMs", field: "observation_ms", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
