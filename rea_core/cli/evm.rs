#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "inspect-evm-interface",
        description: "Infer interface candidates from explicit local EVM bytecode",
        help: "rea inspect-evm-interface \u{2014} Infer interface candidates from explicit local EVM bytecode\n\nUsage: rea inspect-evm-interface <path> <raw|hex> [options]\n\nArguments:\n  path      Local bytecode carrier\n  encoding  Selected carrier representation\n\nOptions:\n  --producer-limits <value>  JSON producer budget overrides. Keys and units follow this operation's producer_limits contract; changes apply on this call without restart and preserve tighter inherited OS limits.\n  --timeout-ms <value>       Deadline in milliseconds for the owned EVMole worker command (default 30000), not carrier acquisition or final reply reads. An integer from 1 to 2147483647 applies on the next call. Does not raise the separately selected producer_limits or the 256 MiB worker heap.\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Local bytecode carrier\"},\"encoding\":{\"type\":\"string\",\"enum\":[\"raw\",\"hex\"],\"description\":\"Selected carrier representation\"}},\"required\":[\"path\",\"encoding\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"producerLimits\":{\"description\":\"JSON producer budget overrides. Keys and units follow this operation's producer_limits contract; changes apply on this call without restart and preserve tighter inherited OS limits.\",\"type\":\"object\",\"properties\":{\"input_bytes\":{\"type\":\"integer\",\"exclusiveMinimum\":0,\"maximum\":9007199254740991},\"output_bytes\":{\"type\":\"integer\",\"exclusiveMinimum\":0,\"maximum\":9007199254740991},\"diagnostic_bytes\":{\"type\":\"integer\",\"exclusiveMinimum\":0,\"maximum\":9007199254740991},\"address_space_bytes\":{\"type\":\"integer\",\"exclusiveMinimum\":0,\"maximum\":9007199254740991},\"file_bytes\":{\"type\":\"integer\",\"exclusiveMinimum\":0,\"maximum\":9007199254740991},\"cpu_seconds\":{\"type\":\"integer\",\"exclusiveMinimum\":0,\"maximum\":9007199254740991}},\"additionalProperties\":false},\"timeoutMs\":{\"description\":\"Deadline in milliseconds for the owned EVMole worker command (default 30000), not carrier acquisition or final reply reads. An integer from 1 to 2147483647 applies on the next call. Does not raise the separately selected producer_limits or the 256 MiB worker heap.\",\"anyOf\":[{\"type\":\"integer\",\"minimum\":1,\"maximum\":2147483647},{\"type\":\"string\",\"pattern\":\"^0*(?:[1-9]|[1-9][0-9]|[1-9][0-9]{2}|[1-9][0-9]{3}|[1-9][0-9]{4}|[1-9][0-9]{5}|[1-9][0-9]{6}|[1-9][0-9]{7}|[1-9][0-9]{8}|(?:1[0-9]{9}|2(?:0[0-9]{8}|1(?:0[0-9]{7}|[1-3][0-9]{7}|4(?:0[0-9]{6}|[1-6][0-9]{6}|7(?:0[0-9]{5}|[1-3][0-9]{5}|4(?:0[0-9]{4}|[1-7][0-9]{4}|8(?:0[0-9]{3}|[1-2][0-9]{3}|3(?:0[0-9]{2}|[1-5][0-9]{2}|6(?:0[0-9]|[1-3][0-9]|4[0-7]))))))))))$\"}]}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "inspect_evm_interface",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
            Arg { key: "encoding", kind: Kind::Enum, required: true, values: &["raw", "hex"] },
        ],
        options: &[
            Opt { key: "producerLimits", flag: "producer-limits", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "timeoutMs", flag: "timeout-ms", kind: Kind::Number, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "encoding", field: "encoding", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "producerLimits", field: "producer_limits", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "timeoutMs", field: "timeout_ms", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
