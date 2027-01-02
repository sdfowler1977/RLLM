#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "inspect-esp-nvs",
        description: "Decode an ESP-IDF v1/v2 Non-Volatile Storage (NVS) flash partition or a 4096-byte aligned slice of a raw ESP flash dump without executing code or decrypting keys. Verifies page-header, item-header, and variable-payload IEEE CRC32 checksums (seeded with 0xFFFFFFFF), reconstructs namespace tables, primitive integers (u8..u64, i8..i64), UTF-8 strings (sz), v1 single-page blobs, and v2 multi-chunk BLOB_IDX/BLOB_DATA records, recovers slot-by-slot past damaged item headers, and flags corrupt or XTS-AES encrypted pages explicitly. Complete detail returns all decoded entries inline; summary (or omitted detail over the agent result budget) retains complete Evidence for inspect_analysis_view kind esp-nvs (collections entries, pages, namespaces, anomalies) or evidence-json.",
        help: "rea inspect-esp-nvs — Decode an ESP-IDF v1/v2 Non-Volatile Storage (NVS) flash partition or a 4096-byte aligned slice of a raw ESP flash dump without executing code or decrypting keys. Verifies page-header, item-header, and variable-payload IEEE CRC32 checksums (seeded with 0xFFFFFFFF), reconstructs namespace tables, primitive integers (u8..u64, i8..i64), UTF-8 strings (sz), v1 single-page blobs, and v2 multi-chunk BLOB_IDX/BLOB_DATA records, recovers slot-by-slot past damaged item headers, and flags corrupt or XTS-AES encrypted pages explicitly. Complete detail returns all decoded entries inline; summary (or omitted detail over the agent result budget) retains complete Evidence for inspect_analysis_view kind esp-nvs (collections entries, pages, namespaces, anomalies) or evidence-json.

Usage: rea inspect-esp-nvs <path> [options]

Arguments:
  path  Local ESP-IDF NVS partition or 4096-byte aligned raw flash slice

Options:
  --partition-offset <value>   Byte offset of the NVS partition; a multiple of 4096 (default: 0)
  --partition-bytes <value>    NVS partition length in bytes; a multiple of 4096. Omitted: the bytes from partition-offset through the end of the file
  --max-file-bytes <value>     Maximum artifact bytes to read (default: 67108864)
  --max-decoded-bytes <value>  Maximum decoded NVS payload bytes (default: 4194304)
  --max-entries <value>        Maximum decoded NVS entries (default: 2147483647)
  --detail <complete|summary>  Omitted: complete Evidence inline when its JSON fits the agent result budget (delivery.agent_result_budget_bytes, default 32768 bytes) and this session can page a summary; otherwise the retained summary, with delivery facts naming the budget and the inspect_analysis_view recovery. complete always returns the complete analysis Evidence inline. summary retains that complete Evidence in this session and returns its inspect_analysis_view summary; inspect pages, items or facets through normalized_result.parent_evidence_id.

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
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"description\":\"Local ESP-IDF NVS partition or 4096-byte aligned raw flash slice\",\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\"}},\"required\":[\"path\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"partitionOffset\":{\"description\":\"Byte offset of the NVS partition; a multiple of 4096\",\"type\":\"integer\",\"minimum\":0,\"maximum\":67108864,\"multipleOf\":4096},\"partitionBytes\":{\"description\":\"NVS partition length in bytes; a multiple of 4096. Omitted: the bytes from partition-offset through the end of the file\",\"type\":\"integer\",\"minimum\":4096,\"maximum\":67108864,\"multipleOf\":4096},\"maxFileBytes\":{\"description\":\"Maximum artifact bytes to read\",\"type\":\"integer\",\"minimum\":4096,\"maximum\":67108864},\"maxDecodedBytes\":{\"description\":\"Maximum decoded NVS payload bytes\",\"type\":\"integer\",\"minimum\":1024,\"maximum\":134217728},\"maxEntries\":{\"description\":\"Maximum decoded NVS entries\",\"type\":\"integer\",\"minimum\":1,\"maximum\":2147483647},\"detail\":{\"description\":\"Omitted: complete Evidence inline when its JSON fits the agent result budget (delivery.agent_result_budget_bytes, default 32768 bytes) and this session can page a summary; otherwise the retained summary, with delivery facts naming the budget and the inspect_analysis_view recovery. complete always returns the complete analysis Evidence inline. summary retains that complete Evidence in this session and returns its inspect_analysis_view summary; inspect pages, items or facets through normalized_result.parent_evidence_id.\",\"type\":\"string\",\"enum\":[\"complete\",\"summary\"]}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "inspect_esp_nvs",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "partitionOffset", flag: "partition-offset", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "partitionBytes", flag: "partition-bytes", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "maxFileBytes", flag: "max-file-bytes", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "maxDecodedBytes", flag: "max-decoded-bytes", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "maxEntries", flag: "max-entries", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "detail", flag: "detail", kind: Kind::Enum, default_json: None, alias: None, values: &["complete", "summary"] },
        ],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "partitionOffset", field: "partition_offset", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "partitionBytes", field: "partition_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxFileBytes", field: "max_file_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxDecodedBytes", field: "max_decoded_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxEntries", field: "max_entries", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "detail", field: "detail", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
