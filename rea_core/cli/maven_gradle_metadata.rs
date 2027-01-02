#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "inspect-maven-gradle-metadata",
        description: "Inspect a Maven POM or Gradle module-metadata document without running Maven or Gradle",
        help: "rea inspect-maven-gradle-metadata \u{2014} Inspect a Maven POM or Gradle module-metadata document without running Maven or Gradle\n\nUsage: rea inspect-maven-gradle-metadata <path> [options]\n\nArguments:\n  path  Local Maven pom.xml or Gradle .module metadata file\n\nOptions:\n  --max-file-bytes <value>  Maximum stable artifact bytes to read; exceeding the budget fails without partial success (default: 1048576)\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Local Maven pom.xml or Gradle .module metadata file\"}},\"required\":[\"path\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"maxFileBytes\":{\"description\":\"Maximum stable artifact bytes to read; exceeding the budget fails without partial success\",\"default\":1048576,\"anyOf\":[{\"type\":\"integer\",\"minimum\":1,\"maximum\":16777216},{\"type\":\"string\",\"pattern\":\"^0*(?:[1-9]|[1-9][0-9]|[1-9][0-9]{2}|[1-9][0-9]{3}|[1-9][0-9]{4}|[1-9][0-9]{5}|[1-9][0-9]{6}|1(?:0[0-9]{6}|[1-5][0-9]{6}|6(?:0[0-9]{5}|[1-6][0-9]{5}|7(?:0[0-9]{4}|[1-6][0-9]{4}|7(?:0[0-9]{3}|[1-6][0-9]{3}|7(?:0[0-9]{2}|1[0-9]{2}|2(?:0[0-9]|1[0-6])))))))$\"}]}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "inspect_maven_gradle_metadata",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "maxFileBytes", flag: "max-file-bytes", kind: Kind::Number, default_json: Some("1048576"), alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxFileBytes", field: "max_file_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
