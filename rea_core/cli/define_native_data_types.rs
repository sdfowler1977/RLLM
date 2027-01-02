#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "define-native-data-types",
        description: "Add caller-authored C struct, union, enum and typedef definitions to the analysis database, e.g. declarations `struct session { int id; struct session *next; };`. All are stored or none; a name the database already holds is refused, never replaced, and a name may not be defined twice in one call. Returns each type's id for inspect_native_data_type, which reports source caller-defined. Changes analysis metadata, never executable bytes; persistence follows annotate_native_function. Declarations are parsed up to declarations_max_utf16 UTF-16 code units (default 4096); nesting depth, array sizes and bit-field widths are bounded. Windows P0 and providers without this capability are unsupported.",
        help: "rea define-native-data-types — Add caller-authored C struct, union, enum and typedef definitions to the analysis database, e.g. declarations `struct session { int id; struct session *next; };`. All are stored or none; a name the database already holds is refused, never replaced, and a name may not be defined twice in one call. Returns each type's id for inspect_native_data_type, which reports source caller-defined. Changes analysis metadata, never executable bytes; persistence follows annotate_native_function. Declarations are parsed up to declarations_max_utf16 UTF-16 code units (default 4096); nesting depth, array sizes and bit-field widths are bounded. Windows P0 and providers without this capability are unsupported.

Usage: rea define-native-data-types <path> <declarations> [options]

Arguments:
  path          Local executable path. Opens the analysis session; it is not a parameter of the type declaration
  declarations  Caller-authored C struct, union, enum, and typedef declarations

Options:
  --declarations-max-utf16 <value>  Maximum UTF-16 code units parsed from declarations (default: 4096)

Custom Global Options:
  --timings  Write measured command timing to stderr.

Global Options:
  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])
  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format
  --full-output                               Show full output envelope
  --help                                      Show help
  --json                                      Shorthand for --format json
  --llms, --llms-full                         Print LLM-readable manifest
  --schema                                    Show JSON Schema for command
  --token-count                               Print token count of output (instead of output)
  --token-limit <n>                           Limit output to n tokens
  --token-offset <n>                          Skip first n tokens of output
",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"description\":\"Local executable path. Opens the analysis session; it is not a parameter of the type declaration\",\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\"},\"declarations\":{\"description\":\"Caller-authored C struct, union, enum, and typedef declarations\",\"type\":\"string\",\"minLength\":1}},\"required\":[\"path\",\"declarations\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"declarationsMaxUtf16\":{\"description\":\"Maximum UTF-16 code units parsed from declarations\",\"type\":\"integer\",\"minimum\":16,\"maximum\":8192}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "define_native_data_types",
        session: Some("path"),
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
            Arg { key: "declarations", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "declarationsMaxUtf16", flag: "declarations-max-utf16", kind: Kind::Number, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Session, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "declarations", field: "declarations", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "declarationsMaxUtf16", field: "declarations_max_utf16", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
