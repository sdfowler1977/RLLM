#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "recover-javascript-sources",
        description: "Recover readable JavaScript modules with source provenance and verified files",
        help: "rea recover-javascript-sources \u{2014} Recover readable JavaScript modules with source provenance and verified files\n\nUsage: rea recover-javascript-sources <path> <outputDirectory> [options]\n\nArguments:\n  path             Absolute path to a UTF-8 JavaScript file; never executed\n  outputDirectory  Absolute absent output directory; parent must exist\n\nOptions:\n  --additional-path <array>                            Additional absolute UTF-8 JavaScript files recovered together with path; each is snapshotted separately so imports can resolve across related chunks. All inputs share a 64 MiB total budget\n  --extraction-mode <structural|heuristic|inspection>  Structural module boundaries, heuristic fallback, or finer inspection-only regions (default: structural)\n  --rewrite-level <minimal|standard|aggressive>        Upstream syntax recovery level; runtime equivalence remains unverified (default: standard)\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\",\"minLength\":1,\"allOf\":[{\"pattern\":\"^[^\\\\x00]*$\"},{\"pattern\":\"^(?:[\\\\x5C\\\\x2F]|[A-Za-z]:[\\\\x5C\\\\x2F])\"}],\"description\":\"Absolute path to a UTF-8 JavaScript file; never executed\"},\"outputDirectory\":{\"type\":\"string\",\"minLength\":1,\"allOf\":[{\"pattern\":\"^[^\\\\x00]*$\"},{\"pattern\":\"^(?:[\\\\x5C\\\\x2F]|[A-Za-z]:[\\\\x5C\\\\x2F])\"}],\"description\":\"Absolute absent output directory; parent must exist\"}},\"required\":[\"path\",\"outputDirectory\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"additionalPath\":{\"description\":\"Additional absolute UTF-8 JavaScript files recovered together with path; each is snapshotted separately so imports can resolve across related chunks. All inputs share a 64 MiB total budget\",\"maxItems\":16,\"type\":\"array\",\"items\":{\"type\":\"string\",\"minLength\":1,\"allOf\":[{\"pattern\":\"^[^\\\\x00]*$\"},{\"pattern\":\"^(?:[\\\\x5C\\\\x2F]|[A-Za-z]:[\\\\x5C\\\\x2F])\"}]}},\"extractionMode\":{\"description\":\"Structural module boundaries, heuristic fallback, or finer inspection-only regions\",\"default\":\"structural\",\"type\":\"string\",\"enum\":[\"structural\",\"heuristic\",\"inspection\"]},\"rewriteLevel\":{\"description\":\"Upstream syntax recovery level; runtime equivalence remains unverified\",\"default\":\"standard\",\"type\":\"string\",\"enum\":[\"minimal\",\"standard\",\"aggressive\"]}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "recover_javascript_sources",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
            Arg { key: "outputDirectory", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "additionalPath", flag: "additional-path", kind: Kind::StringArray, default_json: None, alias: None, values: &[] },
            Opt { key: "extractionMode", flag: "extraction-mode", kind: Kind::Enum, default_json: Some("\"structural\""), alias: None, values: &["structural", "heuristic", "inspection"] },
            Opt { key: "rewriteLevel", flag: "rewrite-level", kind: Kind::Enum, default_json: Some("\"standard\""), alias: None, values: &["minimal", "standard", "aggressive"] },
        ],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "outputDirectory", field: "output_directory", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "additionalPath", field: "additional_paths", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "extractionMode", field: "extraction_mode", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "rewriteLevel", field: "rewrite_level", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
