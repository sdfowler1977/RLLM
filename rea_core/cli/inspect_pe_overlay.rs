#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "inspect-pe-overlay",
        description: "Report the overlay appended after a PE32/PE32+ image without executing it. Image end is the maximum of SizeOfHeaders and every contributing section's declared PointerToRawData plus SizeOfRawData; each section also records its loader-rounded pointer, which does not shorten that end. Zero-size and uninitialized-only sections are listed and do not extend the image end. present is false when no bytes follow the image. A security directory that passes extent checks and lies inside the overlay is split into a certificate_table range and the surrounding other ranges. Each other range reports its offset, size, SHA-256, a bounded Shannon entropy sample over the first 4096 bytes, the first 16 bytes, and a leading format when a bounded probe identifies one. Packers are not identified, signatures are not verified, and section slack is not treated as overlay. Reads one stable local regular file.",
        help: "rea inspect-pe-overlay — Report the overlay appended after a PE32/PE32+ image without executing it. Image end is the maximum of SizeOfHeaders and every contributing section's declared PointerToRawData plus SizeOfRawData; each section also records its loader-rounded pointer, which does not shorten that end. Zero-size and uninitialized-only sections are listed and do not extend the image end. present is false when no bytes follow the image. A security directory that passes extent checks and lies inside the overlay is split into a certificate_table range and the surrounding other ranges. Each other range reports its offset, size, SHA-256, a bounded Shannon entropy sample over the first 4096 bytes, the first 16 bytes, and a leading format when a bounded probe identifies one. Packers are not identified, signatures are not verified, and section slack is not treated as overlay. Reads one stable local regular file.

Usage: rea inspect-pe-overlay <path> [options]

Arguments:
  path  Local PE32 or PE32+ image

Options:
  --max-file-bytes <value>  Maximum artifact bytes to read (default: 67108864)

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
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"description\":\"Local PE32 or PE32+ image\",\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\"}},\"required\":[\"path\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"maxFileBytes\":{\"description\":\"Maximum artifact bytes to read\",\"type\":\"integer\",\"minimum\":64,\"maximum\":536870912}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "inspect_pe_overlay",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "maxFileBytes", flag: "max-file-bytes", kind: Kind::Number, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxFileBytes", field: "max_file_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
