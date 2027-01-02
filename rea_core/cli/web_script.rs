#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "export-web-scripts",
        description: "Export retained website scripts into an absent directory for static JavaScript analysis",
        help: "rea export-web-scripts \u{2014} Export retained website scripts into an absent directory for static JavaScript analysis\n\nUsage: rea export-web-scripts <capturePath> <outputDirectory> [options]\n\nArguments:\n  capturePath      Saved inspect_web_page or capture_browser_scenario JSON, normalized result or complete Evidence; a relative path resolves against the current directory\n  outputDirectory  Absent directory for verified scripts and manifest; its parent must exist. A relative path resolves against the current directory\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"capturePath\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Saved inspect_web_page or capture_browser_scenario JSON, normalized result or complete Evidence; a relative path resolves against the current directory\"},\"outputDirectory\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Absent directory for verified scripts and manifest; its parent must exist. A relative path resolves against the current directory\"}},\"required\":[\"capturePath\",\"outputDirectory\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "export_web_scripts",
        session: None,
        args: &[
            Arg { key: "capturePath", kind: Kind::String, required: true, values: &[] },
            Arg { key: "outputDirectory", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[],
        bindings: &[
            Bind { cli: "capturePath", field: "capture_path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "outputDirectory", field: "output_directory", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
