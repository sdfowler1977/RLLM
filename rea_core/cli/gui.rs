#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "list-cutter-sessions",
        description: "List live Cutter instances connected through the REA Python plugin bridge",
        help: "rea list-cutter-sessions \u{2014} List live Cutter instances connected through the REA Python plugin bridge\n\nUsage: rea list-cutter-sessions [options]\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"options\":{\"type\":\"object\",\"properties\":{},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "list_cutter_sessions",
        session: None,
        args: &[],
        options: &[],
        bindings: &[],
    },
    Command {
        name: "cutter-command",
        description: "Execute one Rizin command in a selected live Cutter instance",
        help: "rea cutter-command \u{2014} Execute one Rizin command in a selected live Cutter instance\n\nUsage: rea cutter-command <sessionId> <expectedGeneration> <command> [options]\n\nArguments:\n  sessionId           Session ID copied from list-cutter-sessions.\n  expectedGeneration  Session generation returned by list-cutter-sessions.\n  command             One unrestricted Rizin command to run in Cutter.\n\nOptions:\n  --json-output  Return command-specific JSON output when available (independent of CLI output formatting).\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"sessionId\":{\"type\":\"string\",\"format\":\"uuid\",\"pattern\":\"^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$\",\"description\":\"Session ID copied from list-cutter-sessions.\"},\"expectedGeneration\":{\"anyOf\":[{\"type\":\"integer\",\"minimum\":0,\"maximum\":9007199254740991},{\"type\":\"string\",\"pattern\":\"^0*(?:[0-9]|[1-9][0-9]|[1-9][0-9]{2}|[1-9][0-9]{3}|[1-9][0-9]{4}|[1-9][0-9]{5}|[1-9][0-9]{6}|[1-9][0-9]{7}|[1-9][0-9]{8}|[1-9][0-9]{9}|[1-9][0-9]{10}|[1-9][0-9]{11}|[1-9][0-9]{12}|[1-9][0-9]{13}|[1-9][0-9]{14}|(?:1[0-9]{15}|[2-8][0-9]{15}|900(?:0[0-9]{12}|[1-6][0-9]{12}|7(?:0[0-9]{11}|1(?:0[0-9]{10}|[1-8][0-9]{10}|9(?:0[0-9]{9}|[1-8][0-9]{9}|9(?:0[0-9]{8}|1[0-9]{8}|2(?:0[0-9]{7}|[1-4][0-9]{7}|5(?:0[0-9]{6}|[1-3][0-9]{6}|4(?:0[0-9]{5}|[1-6][0-9]{5}|7(?:0[0-9]{4}|[1-3][0-9]{4}|40(?:0[0-9]{2}|[1-8][0-9]{2}|9(?:0[0-9]|[1-8][0-9]|9[0-1])))))))))))))$\"}],\"description\":\"Session generation returned by list-cutter-sessions.\"},\"command\":{\"type\":\"string\",\"minLength\":1,\"description\":\"One unrestricted Rizin command to run in Cutter.\"}},\"required\":[\"sessionId\",\"expectedGeneration\",\"command\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"jsonOutput\":{\"description\":\"Return command-specific JSON output when available (independent of CLI output formatting).\",\"default\":false,\"type\":\"boolean\"}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "cutter_command",
        session: None,
        args: &[
            Arg { key: "sessionId", kind: Kind::String, required: true, values: &[] },
            Arg { key: "expectedGeneration", kind: Kind::Number, required: true, values: &[] },
            Arg { key: "command", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "jsonOutput", flag: "json-output", kind: Kind::Boolean, default_json: Some("false"), alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "sessionId", field: "session_id", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "expectedGeneration", field: "expected_generation", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "command", field: "command", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "jsonOutput", field: "json", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
