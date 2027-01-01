#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "capture-process",
        description: "Capture one caller-selected process scenario",
        help: "rea capture-process \u{2014} Capture one caller-selected process scenario\n\nUsage: rea capture-process <scenario>\n\nArguments:\n  scenario  Scenario JSON path\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"scenario\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Scenario JSON path\"}},\"required\":[\"scenario\"],\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "capture_process_scenario",
        session: None,
        args: &[
            Arg { key: "scenario", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[],
        bindings: &[
            Bind { cli: "scenario", field: "scenario", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
    Command {
        name: "compare-process-captures",
        description: "Compare two process capture Evidence JSON files",
        help: "rea compare-process-captures \u{2014} Compare two process capture Evidence JSON files\n\nUsage: rea compare-process-captures <left> <right> [traceSpec] [options]\n\nArguments:\n  left       Left capture Evidence JSON path\n  right      Right capture Evidence JSON path\n  traceSpec  Optional partial-order or finite-trace specification path\n\nOptions:\n  --max-capture-age-ms <value>  Refuse a capture completed more than this many milliseconds ago; omitted applies no age limit\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"left\":{\"type\":\"string\",\"minLength\":1,\"description\":\"Left capture Evidence JSON path\"},\"right\":{\"type\":\"string\",\"minLength\":1,\"description\":\"Right capture Evidence JSON path\"},\"traceSpec\":{\"description\":\"Optional partial-order or finite-trace specification path\",\"type\":\"string\",\"minLength\":1}},\"required\":[\"left\",\"right\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"maxCaptureAgeMs\":{\"anyOf\":[{\"type\":\"integer\",\"minimum\":0,\"maximum\":9007199254740991},{\"type\":\"string\",\"pattern\":\"^0*(?:[0-9]|[1-9][0-9]|[1-9][0-9]{2}|[1-9][0-9]{3}|[1-9][0-9]{4}|[1-9][0-9]{5}|[1-9][0-9]{6}|[1-9][0-9]{7}|[1-9][0-9]{8}|[1-9][0-9]{9}|[1-9][0-9]{10}|[1-9][0-9]{11}|[1-9][0-9]{12}|[1-9][0-9]{13}|[1-9][0-9]{14}|(?:1[0-9]{15}|[2-8][0-9]{15}|900(?:0[0-9]{12}|[1-6][0-9]{12}|7(?:0[0-9]{11}|1(?:0[0-9]{10}|[1-8][0-9]{10}|9(?:0[0-9]{9}|[1-8][0-9]{9}|9(?:0[0-9]{8}|1[0-9]{8}|2(?:0[0-9]{7}|[1-4][0-9]{7}|5(?:0[0-9]{6}|[1-3][0-9]{6}|4(?:0[0-9]{5}|[1-6][0-9]{5}|7(?:0[0-9]{4}|[1-3][0-9]{4}|40(?:0[0-9]{2}|[1-8][0-9]{2}|9(?:0[0-9]|[1-8][0-9]|9[0-1])))))))))))))$\"}],\"description\":\"Refuse a capture completed more than this many milliseconds ago; omitted applies no age limit\"}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "compare_process_captures",
        session: None,
        args: &[
            Arg { key: "left", kind: Kind::String, required: true, values: &[] },
            Arg { key: "right", kind: Kind::String, required: true, values: &[] },
            Arg { key: "traceSpec", kind: Kind::String, required: false, values: &[] },
        ],
        options: &[
            Opt { key: "maxCaptureAgeMs", flag: "max-capture-age-ms", kind: Kind::Number, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "left", field: "left", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "right", field: "right", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "traceSpec", field: "trace_spec", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxCaptureAgeMs", field: "max_capture_age_ms", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
