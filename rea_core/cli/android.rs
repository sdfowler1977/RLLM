#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "inspect-android-jni-bindings",
        description: "Link raw DEX native declarations to static JNI export/table candidates without executing the APK",
        help: "rea inspect-android-jni-bindings \u{2014} Link raw DEX native declarations to static JNI export/table candidates without executing the APK\n\nUsage: rea inspect-android-jni-bindings <path> [options]\n\nArguments:\n  path  Local APK path; the target is never executed\n\nOptions:\n  --detail <complete|summary>  Deliver complete Evidence, or a summary with --evidence_output (default: complete)\n  --view <string>              JSON android-jni collection page; requires --detail summary and --evidence_output\n  --query <string>             JSON selection: class_name, method_names, descriptors, abis, library_paths; arrays preserve exact names\n  --evidence_output <string>   Save complete Evidence as a bundle; required for summary delivery. Never overwrites.\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Local APK path; the target is never executed\"}},\"required\":[\"path\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"detail\":{\"description\":\"Deliver complete Evidence, or a summary with --evidence_output\",\"default\":\"complete\",\"type\":\"string\",\"enum\":[\"complete\",\"summary\"]},\"view\":{\"description\":\"JSON android-jni collection page; requires --detail summary and --evidence_output\",\"type\":\"string\"},\"query\":{\"description\":\"JSON selection: class_name, method_names, descriptors, abis, library_paths; arrays preserve exact names\",\"type\":\"string\"},\"evidence_output\":{\"description\":\"Save complete Evidence as a bundle; required for summary delivery. Never overwrites.\",\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\"}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "inspect_android_jni_bindings",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "detail", flag: "detail", kind: Kind::Enum, default_json: Some("\"complete\""), alias: None, values: &["complete", "summary"] },
            Opt { key: "view", flag: "view", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "query", flag: "query", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "evidence_output", flag: "evidence_output", kind: Kind::String, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "detail", field: "detail", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "view", field: "view", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "query", field: "query", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
    Command {
        name: "inspect-android-package",
        description: "Inspect APK declarations and decoded manifest without executing it",
        help: "rea inspect-android-package \u{2014} Inspect APK declarations and decoded manifest without executing it\n\nUsage: rea inspect-android-package <path> [options]\n\nArguments:\n  path  Local APK path; the target is never executed\n\nOptions:\n  --detail <complete|summary>  Deliver complete Evidence, or a summary with --evidence_output (default: complete)\n  --view <string>              JSON android manifest/components/component-summary view; requires --detail summary and --evidence_output\n  --evidence_output <string>   Save complete Evidence as a bundle; required for summary delivery. Never overwrites.\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Local APK path; the target is never executed\"}},\"required\":[\"path\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"detail\":{\"description\":\"Deliver complete Evidence, or a summary with --evidence_output\",\"default\":\"complete\",\"type\":\"string\",\"enum\":[\"complete\",\"summary\"]},\"view\":{\"description\":\"JSON android manifest/components/component-summary view; requires --detail summary and --evidence_output\",\"type\":\"string\"},\"evidence_output\":{\"description\":\"Save complete Evidence as a bundle; required for summary delivery. Never overwrites.\",\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\"}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "inspect_android_package",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "detail", flag: "detail", kind: Kind::Enum, default_json: Some("\"complete\""), alias: None, values: &["complete", "summary"] },
            Opt { key: "view", flag: "view", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "evidence_output", flag: "evidence_output", kind: Kind::String, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "detail", field: "detail", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "view", field: "view", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
    Command {
        name: "search-android-classes",
        description: "Search APK class names; empty query inventories all classes",
        help: "rea search-android-classes \u{2014} Search APK class names; empty query inventories all classes\n\nUsage: rea search-android-classes <path> <query> [options]\n\nArguments:\n  path   Local APK path; the target is never executed\n  query  Case-sensitive class-name substring; empty lists all classes\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Local APK path; the target is never executed\"},\"query\":{\"type\":\"string\",\"description\":\"Case-sensitive class-name substring; empty lists all classes\"}},\"required\":[\"path\",\"query\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "search_android_classes",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
            Arg { key: "query", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "query", field: "query", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
    Command {
        name: "inspect-android-class",
        description: "Inspect one exact APK class's member inventory",
        help: "rea inspect-android-class \u{2014} Inspect one exact APK class's member inventory\n\nUsage: rea inspect-android-class <path> <className> [options]\n\nArguments:\n  path       Local APK path; the target is never executed\n  className  Exact fully qualified class name\n\nOptions:\n  --mapping-path <string>      Absolute local R8/ProGuard mapping.txt; names are annotated, never replaced\n  --detail <complete|summary>  Deliver complete Evidence, or a summary with --evidence_output (default: complete)\n  --evidence_output <string>   Save complete Evidence as a bundle; required for summary delivery. Never overwrites.\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Local APK path; the target is never executed\"},\"className\":{\"type\":\"string\",\"minLength\":1,\"description\":\"Exact fully qualified class name\"}},\"required\":[\"path\",\"className\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"mappingPath\":{\"description\":\"Absolute local R8/ProGuard mapping.txt; names are annotated, never replaced\",\"type\":\"string\",\"minLength\":1,\"allOf\":[{\"pattern\":\"^[^\\\\x00]*$\"},{\"pattern\":\"^(?:[\\\\x5C\\\\x2F]|[A-Za-z]:[\\\\x5C\\\\x2F])\"}]},\"detail\":{\"description\":\"Deliver complete Evidence, or a summary with --evidence_output\",\"default\":\"complete\",\"type\":\"string\",\"enum\":[\"complete\",\"summary\"]},\"evidence_output\":{\"description\":\"Save complete Evidence as a bundle; required for summary delivery. Never overwrites.\",\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\"}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "inspect_android_class",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
            Arg { key: "className", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "mappingPath", flag: "mapping-path", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "detail", flag: "detail", kind: Kind::Enum, default_json: Some("\"complete\""), alias: None, values: &["complete", "summary"] },
            Opt { key: "evidence_output", flag: "evidence_output", kind: Kind::String, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "className", field: "class_name", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "mappingPath", field: "mapping_path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "detail", field: "detail", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
    Command {
        name: "inspect-android-method",
        description: "Decompile one APK method with explicit overload selection",
        help: "rea inspect-android-method \u{2014} Decompile one APK method with explicit overload selection\n\nUsage: rea inspect-android-method <path> <className> <methodName> [options]\n\nArguments:\n  path        Local APK path; the target is never executed\n  className   Exact fully qualified class name\n  methodName  Exact declared method name\n\nOptions:\n  --mapping-path <string>      Absolute local R8/ProGuard mapping.txt; names are annotated, never replaced\n  --overload-index <value>     Explicit zero-based index among same-name methods; required when ambiguous\n  --detail <complete|summary>  Deliver complete Evidence, or a summary with --evidence_output (default: complete)\n  --evidence_output <string>   Save complete Evidence as a bundle; required for summary delivery. Never overwrites.\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Local APK path; the target is never executed\"},\"className\":{\"type\":\"string\",\"minLength\":1,\"description\":\"Exact fully qualified class name\"},\"methodName\":{\"type\":\"string\",\"minLength\":1,\"description\":\"Exact declared method name\"}},\"required\":[\"path\",\"className\",\"methodName\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"mappingPath\":{\"description\":\"Absolute local R8/ProGuard mapping.txt; names are annotated, never replaced\",\"type\":\"string\",\"minLength\":1,\"allOf\":[{\"pattern\":\"^[^\\\\x00]*$\"},{\"pattern\":\"^(?:[\\\\x5C\\\\x2F]|[A-Za-z]:[\\\\x5C\\\\x2F])\"}]},\"overloadIndex\":{\"description\":\"Explicit zero-based index among same-name methods; required when ambiguous\",\"anyOf\":[{\"type\":\"integer\",\"minimum\":0,\"maximum\":9007199254740991},{\"type\":\"string\",\"pattern\":\"^0*(?:[0-9]|[1-9][0-9]|[1-9][0-9]{2}|[1-9][0-9]{3}|[1-9][0-9]{4}|[1-9][0-9]{5}|[1-9][0-9]{6}|[1-9][0-9]{7}|[1-9][0-9]{8}|[1-9][0-9]{9}|[1-9][0-9]{10}|[1-9][0-9]{11}|[1-9][0-9]{12}|[1-9][0-9]{13}|[1-9][0-9]{14}|(?:1[0-9]{15}|[2-8][0-9]{15}|900(?:0[0-9]{12}|[1-6][0-9]{12}|7(?:0[0-9]{11}|1(?:0[0-9]{10}|[1-8][0-9]{10}|9(?:0[0-9]{9}|[1-8][0-9]{9}|9(?:0[0-9]{8}|1[0-9]{8}|2(?:0[0-9]{7}|[1-4][0-9]{7}|5(?:0[0-9]{6}|[1-3][0-9]{6}|4(?:0[0-9]{5}|[1-6][0-9]{5}|7(?:0[0-9]{4}|[1-3][0-9]{4}|40(?:0[0-9]{2}|[1-8][0-9]{2}|9(?:0[0-9]|[1-8][0-9]|9[0-1])))))))))))))$\"}]},\"detail\":{\"description\":\"Deliver complete Evidence, or a summary with --evidence_output\",\"default\":\"complete\",\"type\":\"string\",\"enum\":[\"complete\",\"summary\"]},\"evidence_output\":{\"description\":\"Save complete Evidence as a bundle; required for summary delivery. Never overwrites.\",\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\"}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "inspect_android_method",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
            Arg { key: "className", kind: Kind::String, required: true, values: &[] },
            Arg { key: "methodName", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "mappingPath", flag: "mapping-path", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "overloadIndex", flag: "overload-index", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "detail", flag: "detail", kind: Kind::Enum, default_json: Some("\"complete\""), alias: None, values: &["complete", "summary"] },
            Opt { key: "evidence_output", flag: "evidence_output", kind: Kind::String, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "className", field: "class_name", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "methodName", field: "method_name", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "mappingPath", field: "mapping_path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "overloadIndex", field: "overload_index", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "detail", field: "detail", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
    Command {
        name: "trace-android-references",
        description: "Trace APK using nodes for a defined class/method or an externally invoked DEX method",
        help: "rea trace-android-references \u{2014} Trace APK using nodes for a defined class/method or an externally invoked DEX method\n\nUsage: rea trace-android-references <path> <className> [options]\n\nArguments:\n  path       Local APK path; the target is never executed\n  className  Exact APK-defined class, or an externally referenced DEX class when method_name is selected\n\nOptions:\n  --method-name <string>    Omit for class references; select ambiguous methods with overload_index\n  --overload-index <value>  Index among defined methods or observed external prototypes listed by an ambiguous query\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>                           Limit output to n tokens\n  --token-offset <n>                          Skip first n tokens of output",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Local APK path; the target is never executed\"},\"className\":{\"type\":\"string\",\"minLength\":1,\"description\":\"Exact APK-defined class, or an externally referenced DEX class when method_name is selected\"}},\"required\":[\"path\",\"className\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"methodName\":{\"description\":\"Omit for class references; select ambiguous methods with overload_index\",\"type\":\"string\",\"minLength\":1},\"overloadIndex\":{\"description\":\"Index among defined methods or observed external prototypes listed by an ambiguous query\",\"anyOf\":[{\"type\":\"integer\",\"minimum\":0,\"maximum\":9007199254740991},{\"type\":\"string\",\"pattern\":\"^0*(?:[0-9]|[1-9][0-9]|[1-9][0-9]{2}|[1-9][0-9]{3}|[1-9][0-9]{4}|[1-9][0-9]{5}|[1-9][0-9]{6}|[1-9][0-9]{7}|[1-9][0-9]{8}|[1-9][0-9]{9}|[1-9][0-9]{10}|[1-9][0-9]{11}|[1-9][0-9]{12}|[1-9][0-9]{13}|[1-9][0-9]{14}|(?:1[0-9]{15}|[2-8][0-9]{15}|900(?:0[0-9]{12}|[1-6][0-9]{12}|7(?:0[0-9]{11}|1(?:0[0-9]{10}|[1-8][0-9]{10}|9(?:0[0-9]{9}|[1-8][0-9]{9}|9(?:0[0-9]{8}|1[0-9]{8}|2(?:0[0-9]{7}|[1-4][0-9]{7}|5(?:0[0-9]{6}|[1-3][0-9]{6}|4(?:0[0-9]{5}|[1-6][0-9]{5}|7(?:0[0-9]{4}|[1-3][0-9]{4}|40(?:0[0-9]{2}|[1-8][0-9]{2}|9(?:0[0-9]|[1-8][0-9]|9[0-1])))))))))))))$\"}]}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "trace_android_references",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
            Arg { key: "className", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "methodName", flag: "method-name", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "overloadIndex", flag: "overload-index", kind: Kind::Number, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "className", field: "class_name", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "methodName", field: "method_name", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "overloadIndex", field: "overload_index", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
