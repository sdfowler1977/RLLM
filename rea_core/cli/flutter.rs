#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "identify-flutter-build",
        description: "Identify a Flutter build's Dart snapshot hash and engine facts by pure APK parsing",
        help: "rea identify-flutter-build \u{2014} Identify a Flutter build's Dart snapshot hash and engine facts by pure APK parsing\n\nUsage: rea identify-flutter-build <path> [options]\n\nArguments:\n  path  Local APK file to inspect\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Local APK file to inspect\"}},\"required\":[\"path\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "identify_flutter_build",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
    Command {
        name: "inspect-dart-aot",
        description: "Inspect one ABI's Dart AOT snapshot: sections, headers, and the string pool",
        help: "rea inspect-dart-aot \u{2014} Inspect one ABI's Dart AOT snapshot: sections, headers, and the string pool\n\nUsage: rea inspect-dart-aot <path> [options]\n\nArguments:\n  path  Local APK file carrying a Flutter AOT payload\n\nOptions:\n  --pool-policy <value>  Printable-run selection and budgets for this call: uri_limit=500 per URI category, token_limit=2000, run_bytes=1024, token_bytes=128; optional contains filters before bounded collection. Positive safe integers. Applies on the next call without restart. Does not raise APK, library, ELF or response limits. Omitted facts can be recovered with a narrower contains or larger relevant budget.\n  --abi <string>         Exact lib/ directory label reported by identify_flutter_build; defaults to arm64-v8a, x86_64, x86, armeabi-v7a, then remaining ABIs alphabetically\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Local APK file carrying a Flutter AOT payload\"}},\"required\":[\"path\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"poolPolicy\":{\"description\":\"Printable-run selection and budgets for this call: uri_limit=500 per URI category, token_limit=2000, run_bytes=1024, token_bytes=128; optional contains filters before bounded collection. Positive safe integers. Applies on the next call without restart. Does not raise APK, library, ELF or response limits. Omitted facts can be recovered with a narrower contains or larger relevant budget.\",\"type\":\"object\",\"properties\":{\"uri_limit\":{\"type\":\"integer\",\"exclusiveMinimum\":0,\"maximum\":9007199254740991},\"token_limit\":{\"type\":\"integer\",\"exclusiveMinimum\":0,\"maximum\":9007199254740991},\"run_bytes\":{\"type\":\"integer\",\"exclusiveMinimum\":0,\"maximum\":9007199254740991},\"token_bytes\":{\"type\":\"integer\",\"exclusiveMinimum\":0,\"maximum\":9007199254740991},\"contains\":{\"description\":\"Literal case-sensitive substring applied before collection; URI/token counts describe matches, printable_run_count is unfiltered\",\"type\":\"string\"}},\"additionalProperties\":false},\"abi\":{\"description\":\"Exact lib/ directory label reported by identify_flutter_build; defaults to arm64-v8a, x86_64, x86, armeabi-v7a, then remaining ABIs alphabetically\",\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x2f]*$\",\"maxLength\":1010}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "inspect_dart_aot",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "poolPolicy", flag: "pool-policy", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "abi", flag: "abi", kind: Kind::String, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "poolPolicy", field: "pool_policy", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "abi", field: "abi", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
