#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "inspect-deb-package",
        description: "Inspect a local Debian .deb without installing it or running maintainer scripts",
        help: "rea inspect-deb-package \u{2014} Inspect a local Debian .deb without installing it or running maintainer scripts\n\nUsage: rea inspect-deb-package <path> [options]\n\nArguments:\n  path  Absolute filesystem path to a Debian .deb package\n\nOptions:\n  --max-file-bytes <value>       Maximum stable artifact bytes to read (default 64 MiB) (default: 67108864)\n  --max-ar-members <value>       Maximum ar members to inventory (default: 32)\n  --max-control-entries <value>  Maximum control.tar entries to inventory (default: 4096)\n  --max-data-entries <value>     Maximum data.tar entries to inventory (default: 4096)\n  --max-control-bytes <value>    Maximum decompressed control.tar bytes (default: 1048576)\n  --max-data-bytes <value>       Maximum decompressed data.tar bytes (default: 33554432)\n",
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\",\"description\":\"Absolute filesystem path to a Debian .deb package\"}},\"required\":[\"path\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"maxFileBytes\":{\"description\":\"Maximum stable artifact bytes to read (default 64 MiB)\",\"default\":67108864,\"type\":\"integer\",\"minimum\":16,\"maximum\":536870912},\"maxArMembers\":{\"description\":\"Maximum ar members to inventory (default 32)\",\"default\":32,\"type\":\"integer\",\"minimum\":1,\"maximum\":256},\"maxControlEntries\":{\"description\":\"Maximum control.tar entries to inventory (default 4096)\",\"default\":4096,\"type\":\"integer\",\"minimum\":1,\"maximum\":65536},\"maxDataEntries\":{\"description\":\"Maximum data.tar entries to inventory (default 4096)\",\"default\":4096,\"type\":\"integer\",\"minimum\":1,\"maximum\":65536},\"maxControlBytes\":{\"description\":\"Maximum decompressed control.tar bytes (default 1 MiB)\",\"default\":1048576,\"type\":\"integer\",\"minimum\":1,\"maximum\":16777216},\"maxDataBytes\":{\"description\":\"Maximum decompressed data.tar bytes (default 32 MiB)\",\"default\":33554432,\"type\":\"integer\",\"minimum\":1,\"maximum\":268435456}},\"additionalProperties\":false}}",
        operation: "inspect_deb_package",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "maxFileBytes", flag: "max-file-bytes", kind: Kind::Number, default_json: Some("67108864"), alias: None, values: &[] },
            Opt { key: "maxArMembers", flag: "max-ar-members", kind: Kind::Number, default_json: Some("32"), alias: None, values: &[] },
            Opt { key: "maxControlEntries", flag: "max-control-entries", kind: Kind::Number, default_json: Some("4096"), alias: None, values: &[] },
            Opt { key: "maxDataEntries", flag: "max-data-entries", kind: Kind::Number, default_json: Some("4096"), alias: None, values: &[] },
            Opt { key: "maxControlBytes", flag: "max-control-bytes", kind: Kind::Number, default_json: Some("1048576"), alias: None, values: &[] },
            Opt { key: "maxDataBytes", flag: "max-data-bytes", kind: Kind::Number, default_json: Some("33554432"), alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxFileBytes", field: "max_file_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxArMembers", field: "max_ar_members", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxControlEntries", field: "max_control_entries", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxDataEntries", field: "max_data_entries", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxControlBytes", field: "max_control_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxDataBytes", field: "max_data_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
