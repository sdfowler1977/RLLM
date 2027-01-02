#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "inspect-oci-image-layout",
        description: "Inspect a local OCI image-layout directory (oci-layout, index.json, blobs/) without unpacking a tar, decompressing layers, executing the image, or contacting a registry. Returns layout version, index entries (media type, digest, size, platform, annotations), nested indexes within a depth bound, image config facts (architecture/os/variant, created, author, User, Env names and values (null when include_env_values is false), Entrypoint, Cmd, WorkingDir, ExposedPorts, Volumes, Labels, StopSignal, rootfs.diff_ids, history), layers, and streamed SHA-256 (and SHA-512 when declared) verification of present referenced blobs. Missing blobs, digest/size mismatches, unreferenced blobs, unknown media types, unsupported digest algorithms, and symlink blobs are findings. Directory form only. Omitted detail returns complete Evidence within the agent result budget and otherwise the retained summary of layout identity, coverage, and index/image/blob/finding counts; inspect_analysis_view kind evidence-json pages the complete record.",
        help: "rea inspect-oci-image-layout — Inspect a local OCI image-layout directory (oci-layout, index.json, blobs/) without unpacking a tar, decompressing layers, executing the image, or contacting a registry. Returns layout version, index entries (media type, digest, size, platform, annotations), nested indexes within a depth bound, image config facts (architecture/os/variant, created, author, User, Env names and values (null when include_env_values is false), Entrypoint, Cmd, WorkingDir, ExposedPorts, Volumes, Labels, StopSignal, rootfs.diff_ids, history), layers, and streamed SHA-256 (and SHA-512 when declared) verification of present referenced blobs. Missing blobs, digest/size mismatches, unreferenced blobs, unknown media types, unsupported digest algorithms, and symlink blobs are findings. Directory form only. Omitted detail returns complete Evidence within the agent result budget and otherwise the retained summary of layout identity, coverage, and index/image/blob/finding counts; inspect_analysis_view kind evidence-json pages the complete record.

Usage: rea inspect-oci-image-layout <path> [options]

Arguments:
  path  Local OCI image-layout directory (oci-layout, index.json, blobs/)

Options:
  --include-env-values            Include image config Env values. Pass --no-include-env-values to leave them null (default: true)
  --max-json-bytes <value>        Maximum bytes read from oci-layout, index.json, and nested JSON (default: 1048576)
  --max-blob-bytes <value>        Maximum bytes hashed from one blob (default: 67108864)
  --max-entries <value>           Maximum directory entries to inventory (default: 4096)
  --max-descriptors <value>       Maximum image descriptors walked (default: 65536)
  --max-config-bytes <value>      Maximum image config bytes read (default: 67108864)
  --max-descriptor-bytes <value>  Maximum descriptor annotation and text bytes retained (default: 67108864)
  --max-index-depth <value>       Maximum nested index depth (default: 4)
  --detail <complete|summary>     complete returns the inspected record inline; summary selects summary delivery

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
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"description\":\"Local OCI image-layout directory (oci-layout, index.json, blobs/)\",\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\"}},\"required\":[\"path\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"includeEnvValues\":{\"description\":\"Include image config Env values. Pass --no-include-env-values to leave them null\",\"type\":\"boolean\"},\"maxJsonBytes\":{\"description\":\"Maximum bytes read from oci-layout, index.json, and nested JSON\",\"type\":\"integer\",\"minimum\":16,\"maximum\":16777216},\"maxBlobBytes\":{\"description\":\"Maximum bytes hashed from one blob\",\"type\":\"integer\",\"minimum\":16,\"maximum\":536870912},\"maxEntries\":{\"description\":\"Maximum directory entries to inventory\",\"type\":\"integer\",\"minimum\":1,\"maximum\":65536},\"maxDescriptors\":{\"description\":\"Maximum image descriptors walked\",\"type\":\"integer\",\"minimum\":1,\"maximum\":1048576},\"maxConfigBytes\":{\"description\":\"Maximum image config bytes read\",\"type\":\"integer\",\"minimum\":16,\"maximum\":536870912},\"maxDescriptorBytes\":{\"description\":\"Maximum descriptor annotation and text bytes retained\",\"type\":\"integer\",\"minimum\":16,\"maximum\":536870912},\"maxIndexDepth\":{\"description\":\"Maximum nested index depth\",\"type\":\"integer\",\"minimum\":1,\"maximum\":8},\"detail\":{\"description\":\"complete returns the inspected record inline; summary selects summary delivery\",\"type\":\"string\",\"enum\":[\"complete\",\"summary\"]}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "inspect_oci_image_layout",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "includeEnvValues", flag: "include-env-values", kind: Kind::Boolean, default_json: None, alias: None, values: &[] },
            Opt { key: "maxJsonBytes", flag: "max-json-bytes", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "maxBlobBytes", flag: "max-blob-bytes", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "maxEntries", flag: "max-entries", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "maxDescriptors", flag: "max-descriptors", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "maxConfigBytes", flag: "max-config-bytes", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "maxDescriptorBytes", flag: "max-descriptor-bytes", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "maxIndexDepth", flag: "max-index-depth", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "detail", flag: "detail", kind: Kind::Enum, default_json: None, alias: None, values: &["complete", "summary"] },
        ],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "includeEnvValues", field: "include_env_values", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxJsonBytes", field: "max_json_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxBlobBytes", field: "max_blob_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxEntries", field: "max_entries", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxDescriptors", field: "max_descriptors", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxConfigBytes", field: "max_config_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxDescriptorBytes", field: "max_descriptor_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxIndexDepth", field: "max_index_depth", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "detail", field: "detail", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
