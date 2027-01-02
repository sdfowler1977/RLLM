#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "trace-web-module-imports",
        description: "Trace one captured script's native imports to URLs and captured source candidates",
        help: "rea trace-web-module-imports \u{2014} Trace one captured script's native imports to URLs and captured source candidates\n\nUsage: rea trace-web-module-imports <manifestPath> <scriptIndex> [options]\n\nArguments:\n  manifestPath  export_web_scripts manifest path; a relative path resolves against the current directory\n  scriptIndex   Zero-based manifest script index\n\nOptions:\n  --importer-url <string>         Explicit HTTP(S) module URL; useful when captured inline/base context is unknown\n  --import-map-path <string>      Absolute local import-map JSON path; requires --import-map-base-url\n  --import-map-base-url <string>  HTTP(S) import-map base URL; requires --import-map-path\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"manifestPath\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"export_web_scripts manifest path; a relative path resolves against the current directory\"},\"scriptIndex\":{\"anyOf\":[{\"type\":\"integer\",\"minimum\":0,\"maximum\":9007199254740991,\"description\":\"Zero-based index in manifest.scripts\"},{\"type\":\"string\",\"pattern\":\"^0*(?:[0-9]|[1-9][0-9]|[1-9][0-9]{2}|[1-9][0-9]{3}|[1-9][0-9]{4}|[1-9][0-9]{5}|[1-9][0-9]{6}|[1-9][0-9]{7}|[1-9][0-9]{8}|[1-9][0-9]{9}|[1-9][0-9]{10}|[1-9][0-9]{11}|[1-9][0-9]{12}|[1-9][0-9]{13}|[1-9][0-9]{14}|(?:1[0-9]{15}|[2-8][0-9]{15}|900(?:0[0-9]{12}|[1-6][0-9]{12}|7(?:0[0-9]{11}|1(?:0[0-9]{10}|[1-8][0-9]{10}|9(?:0[0-9]{9}|[1-8][0-9]{9}|9(?:0[0-9]{8}|1[0-9]{8}|2(?:0[0-9]{7}|[1-4][0-9]{7}|5(?:0[0-9]{6}|[1-3][0-9]{6}|4(?:0[0-9]{5}|[1-6][0-9]{5}|7(?:0[0-9]{4}|[1-3][0-9]{4}|40(?:0[0-9]{2}|[1-8][0-9]{2}|9(?:0[0-9]|[1-8][0-9]|9[0-1])))))))))))))$\"}],\"description\":\"Zero-based manifest script index\"}},\"required\":[\"manifestPath\",\"scriptIndex\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"importerUrl\":{\"description\":\"Explicit HTTP(S) module URL; useful when captured inline/base context is unknown\",\"type\":\"string\",\"minLength\":1},\"importMapPath\":{\"description\":\"Absolute local import-map JSON path; requires --import-map-base-url\",\"type\":\"string\",\"minLength\":1,\"allOf\":[{\"pattern\":\"^[^\\\\x00]*$\"},{\"pattern\":\"^(?:[\\\\x5C\\\\x2F]|[A-Za-z]:[\\\\x5C\\\\x2F])\"}]},\"importMapBaseUrl\":{\"description\":\"HTTP(S) import-map base URL; requires --import-map-path\",\"type\":\"string\",\"minLength\":1}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "trace_web_module_imports",
        session: None,
        args: &[
            Arg { key: "manifestPath", kind: Kind::String, required: true, values: &[] },
            Arg { key: "scriptIndex", kind: Kind::Number, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "importerUrl", flag: "importer-url", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "importMapPath", flag: "import-map-path", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "importMapBaseUrl", flag: "import-map-base-url", kind: Kind::String, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "manifestPath", field: "manifest_path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "scriptIndex", field: "script_index", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "importerUrl", field: "importer_url", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "importMapPath", field: "import_map", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "importMapBaseUrl", field: "import_map", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
