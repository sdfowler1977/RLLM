#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[
    Command {
        name: "inspect-firmware-vector-table",
        description: "Decode an ARM M-profile (armv6-m, armv7-m, armv7e-m, armv8-m.base, armv8-m.main, armv8.1-m.main) interrupt vector table or RISC-V mtvec trap table from a local firmware binary at an explicit base_address and optional vector_table_offset without opening a session or executing code. The classic ARM A/R (arm-a-r) profile decodes the 8 architectural exception slots (LDR pc literal loads, B branches, MOV pc immediates and exception returns, with VBAR 32-byte alignment checks); Atmel AVR (avr) decodes the RESET and interrupt slots as JMP/RJMP/RETI with 2- or 4-byte slot-width detection (overridable via avr_slot_bytes) and 8 MiB program-space bounds; and Motorola 68000 (m68k) decodes the 256-entry big-endian exception vector table (InitialSSP, fixed system exceptions, TRAP0-15 vectors, reserved slots and SVD-bindable user-device interrupt vectors). SVD external-IRQ binding applies to ARM M-profile, AVR interrupt slots and M68000 user-device vectors. Reports InitialSP, profile-specific architectural system exceptions (Reset, NMI, HardFault, SVCall, PendSV, SysTick; MemManage/BusFault/UsageFault/DebugMonitor on ARMv7-M and ARMv8-M Mainline; SecureFault on ARMv8-M Mainline), external IRQ handler addresses, Thumb bit-0 violations, shared default-handler stubs, and RISC-V JAL/C.J/AUIPC+JALR jump slots with trap_entry_address (keeping reset_code_address null on RISC-V). Optional svd_xml binds external IRQ numbers to CMSIS-SVD peripheral interrupt names within max_svd_xml_nodes and max_svd_expanded_chars; unmapped IRQs keep name: null, and ambiguous IRQs record ambiguous_profile_names. Optional avr_slot_bytes (2 or 4) applies only when architecture is avr. Complete detail returns all decoded slots inline; summary (or omitted detail over the agent result budget) retains complete Evidence for inspect_analysis_view kind firmware-vector-table (collections arm_entries, arm_ar_slots, riscv_slots, avr_slots, m68k_entries, shared_handler_groups, anomalies) or evidence-json.",
        help: "rea inspect-firmware-vector-table — Decode an ARM M-profile (armv6-m, armv7-m, armv7e-m, armv8-m.base, armv8-m.main, armv8.1-m.main) interrupt vector table or RISC-V mtvec trap table from a local firmware binary at an explicit base_address and optional vector_table_offset without opening a session or executing code. The classic ARM A/R (arm-a-r) profile decodes the 8 architectural exception slots (LDR pc literal loads, B branches, MOV pc immediates and exception returns, with VBAR 32-byte alignment checks); Atmel AVR (avr) decodes the RESET and interrupt slots as JMP/RJMP/RETI with 2- or 4-byte slot-width detection (overridable via avr_slot_bytes) and 8 MiB program-space bounds; and Motorola 68000 (m68k) decodes the 256-entry big-endian exception vector table (InitialSSP, fixed system exceptions, TRAP0-15 vectors, reserved slots and SVD-bindable user-device interrupt vectors). SVD external-IRQ binding applies to ARM M-profile, AVR interrupt slots and M68000 user-device vectors. Reports InitialSP, profile-specific architectural system exceptions (Reset, NMI, HardFault, SVCall, PendSV, SysTick; MemManage/BusFault/UsageFault/DebugMonitor on ARMv7-M and ARMv8-M Mainline; SecureFault on ARMv8-M Mainline), external IRQ handler addresses, Thumb bit-0 violations, shared default-handler stubs, and RISC-V JAL/C.J/AUIPC+JALR jump slots with trap_entry_address (keeping reset_code_address null on RISC-V). Optional svd_xml binds external IRQ numbers to CMSIS-SVD peripheral interrupt names within max_svd_xml_nodes and max_svd_expanded_chars; unmapped IRQs keep name: null, and ambiguous IRQs record ambiguous_profile_names. Optional avr_slot_bytes (2 or 4) applies only when architecture is avr. Complete detail returns all decoded slots inline; summary (or omitted detail over the agent result budget) retains complete Evidence for inspect_analysis_view kind firmware-vector-table (collections arm_entries, arm_ar_slots, riscv_slots, avr_slots, m68k_entries, shared_handler_groups, anomalies) or evidence-json.

Usage: rea inspect-firmware-vector-table <path> <architecture> <baseAddress> [options]

Arguments:
  path          Absolute local firmware path; the image is not executed
  architecture  Vector-table profile
  baseAddress   Load address of the image, as 0x followed by 1 to 8 hex digits

Options:
  --vector-table-offset <value>     Byte offset of the vector table; a multiple of 2 (default: 0)
  --max-entries <value>             Maximum vector slots decoded (default: 256)
  --avr-slot-bytes <value>          AVR vector slot width, 2 or 4; applies only when architecture is avr
  --svd-xml <string>                Takes SVD XML text for a CMSIS-SVD document, not a file path.
  --max-svd-xml-nodes <value>       Maximum CMSIS-SVD XML nodes read from svd-xml (default: 200000)
  --max-svd-expanded-chars <value>  Maximum expanded CMSIS-SVD characters read from svd-xml (default: 1048576)
  --max-file-bytes <value>          Maximum artifact bytes to read (default: 33554432)
  --detail <complete|summary>       Omitted: complete Evidence inline when its JSON fits the agent result budget (delivery.agent_result_budget_bytes, default 32768 bytes) and this session can page a summary; otherwise the retained summary, with delivery facts naming the budget and the inspect_analysis_view recovery. complete always returns the complete analysis Evidence inline. summary retains that complete Evidence in this session and returns its inspect_analysis_view summary; inspect pages, items or facets through normalized_result.parent_evidence_id.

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
        schema: "{\"args\":{\"type\":\"object\",\"properties\":{\"path\":{\"description\":\"Absolute local firmware path; the image is not executed\",\"type\":\"string\",\"minLength\":1,\"pattern\":\"^[^\\\\x00]*$\"},\"architecture\":{\"description\":\"Vector-table profile\",\"type\":\"string\",\"enum\":[\"armv6-m\",\"armv7-m\",\"armv7e-m\",\"armv8-m.base\",\"armv8-m.main\",\"armv8.1-m.main\",\"arm-a-r\",\"riscv\",\"avr\",\"m68k\"]},\"baseAddress\":{\"description\":\"Load address of the image, as 0x followed by 1 to 8 hex digits\",\"type\":\"string\",\"pattern\":\"^0x[0-9A-Fa-f]{1,8}$\"}},\"required\":[\"path\",\"architecture\",\"baseAddress\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"vectorTableOffset\":{\"description\":\"Byte offset of the vector table; a multiple of 2\",\"type\":\"integer\",\"minimum\":0,\"maximum\":67108864,\"multipleOf\":2},\"maxEntries\":{\"description\":\"Maximum vector slots decoded\",\"type\":\"integer\",\"minimum\":1,\"maximum\":1024},\"avrSlotBytes\":{\"description\":\"AVR vector slot width, 2 or 4; applies only when architecture is avr\",\"type\":\"integer\",\"minimum\":2,\"maximum\":4,\"multipleOf\":2},\"svdXml\":{\"description\":\"Takes SVD XML text for a CMSIS-SVD document, not a file path.\",\"type\":\"string\",\"minLength\":1},\"maxSvdXmlNodes\":{\"description\":\"Maximum CMSIS-SVD XML nodes read from svd-xml\",\"type\":\"integer\",\"minimum\":1,\"maximum\":1000000},\"maxSvdExpandedChars\":{\"description\":\"Maximum expanded CMSIS-SVD characters read from svd-xml\",\"type\":\"integer\",\"minimum\":64,\"maximum\":8388608},\"maxFileBytes\":{\"description\":\"Maximum artifact bytes to read\",\"type\":\"integer\",\"minimum\":2,\"maximum\":67108864},\"detail\":{\"description\":\"Omitted: complete Evidence inline when its JSON fits the agent result budget (delivery.agent_result_budget_bytes, default 32768 bytes) and this session can page a summary; otherwise the retained summary, with delivery facts naming the budget and the inspect_analysis_view recovery. complete always returns the complete analysis Evidence inline. summary retains that complete Evidence in this session and returns its inspect_analysis_view summary; inspect pages, items or facets through normalized_result.parent_evidence_id.\",\"type\":\"string\",\"enum\":[\"complete\",\"summary\"]}},\"additionalProperties\":false},\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
        operation: "inspect_firmware_vector_table",
        session: None,
        args: &[
            Arg { key: "path", kind: Kind::String, required: true, values: &[] },
            Arg { key: "architecture", kind: Kind::Enum, required: true, values: &["armv6-m", "armv7-m", "armv7e-m", "armv8-m.base", "armv8-m.main", "armv8.1-m.main", "arm-a-r", "riscv", "avr", "m68k"] },
            Arg { key: "baseAddress", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "vectorTableOffset", flag: "vector-table-offset", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "maxEntries", flag: "max-entries", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "avrSlotBytes", flag: "avr-slot-bytes", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "svdXml", flag: "svd-xml", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "maxSvdXmlNodes", flag: "max-svd-xml-nodes", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "maxSvdExpandedChars", flag: "max-svd-expanded-chars", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "maxFileBytes", flag: "max-file-bytes", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "detail", flag: "detail", kind: Kind::Enum, default_json: None, alias: None, values: &["complete", "summary"] },
        ],
        bindings: &[
            Bind { cli: "path", field: "path", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "architecture", field: "architecture", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "baseAddress", field: "base_address", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "vectorTableOffset", field: "vector_table_offset", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxEntries", field: "max_entries", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "avrSlotBytes", field: "avr_slot_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "svdXml", field: "svd_xml", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxSvdXmlNodes", field: "max_svd_xml_nodes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxSvdExpandedChars", field: "max_svd_expanded_chars", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxFileBytes", field: "max_file_bytes", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "detail", field: "detail", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];
