//! BUILD.md Phase 9: Adversarial input generation and differential emulation
//! verification harness (`generate_adversarial_inputs`).
//!
//! Combines REA's existing symbolic path constraint solver
//! (`core/solve/path.rs`) with REA's own concrete multi-architecture emulator
//! (`core/emulation.rs::report_until`):
//!   1. For each requested branch target address in a function (ELF32/64,
//!      PE32+, Mach-O 64 across x86-64, AArch64, RISC-V 32/64, MIPS 32/64),
//!      symbolically walks the branch tree and solves for concrete input bytes
//!      reaching that target.
//!   2. Immediately feeds the solved input bytes into `emulate_until` with
//!      `until = target` to independently verify that concrete execution
//!      reaches the exact target address.
//!   3. When two or more distinct target addresses are supplied, compares each
//!      pair of solved inputs and execution traces to prove differential
//!      capability: distinct generated inputs drive distinct paths to distinct
//!      target addresses.
//!
//! Pure-std white-room Rust, zero third-party dependencies, zero host execution
//! of target bytes.

use std::path::PathBuf;

use crate::application::solve::exec::{Explorer, MAX_INPUT_BYTES};
use crate::application::solve::path::{self, Budget, Outcome};
use crate::application::solve::sat::Solver;
use crate::application::stdio_service::emulation::{
    self, entry_state, parse_emu_elf, read_image_for, Endian, MAX_INPUT_BYTES as IMAGE_LIMIT,
};
use crate::Json::*;
use crate::{obj, s, Json, Result};

/// Tool names served by this lane.
pub const TOOLS: &[&str] = &["generate_adversarial_inputs"];

const DEFAULT_INPUT_LEN: u64 = 16;
const MAX_TARGETS: usize = 16;
const MAX_CONCRETE_ARGS: usize = 8;

/// Dispatch entry for the adversarial input-generation lane.
pub fn call(tool: &str, args: &Json) -> Result<Json> {
    match tool {
        "generate_adversarial_inputs" => generate(args),
        other => Err(format!("Unknown adversarial emulation tool: {other}")),
    }
}

struct TargetOutcome {
    target: u64,
    status: String,
    reason: Option<String>,
    input_bytes: Option<Vec<u8>>,
    constrained_offsets: Vec<u16>,
    free_offsets: Vec<u16>,
    constraints: Vec<Json>,
    trace: Vec<u64>,
    emulation_verified: bool,
    emulation_stop: String,
    emulation_report_excerpt: String,
}

fn generate(args: &Json) -> Result<Json> {
    let path_text = req_text(args, "path")?;
    let function = req_text(args, "function")?;
    let targets = parse_targets(args)?;
    let input_length = bounded_u64(args, "input_length", DEFAULT_INPUT_LEN, 1, MAX_INPUT_BYTES)?;
    let concrete_args = parse_concrete_args(args)?;
    let defaults = Budget::defaults();
    let budget = Budget {
        steps: bounded_u64(args, "max_steps", defaults.steps, 1, 1_000_000)?,
        work: bounded_u64(args, "max_work", defaults.work, 1, 16_777_216)?,
        depth: bounded_u64(args, "max_depth", defaults.depth as u64, 0, 4096)? as u32,
    };
    let conflicts = bounded_u64(args, "max_conflicts", Solver::DEFAULT_BUDGET, 1, 268_435_456)?;

    let path = PathBuf::from(&path_text);
    let (bytes, length, digest) = read_image_for(&path, IMAGE_LIMIT)?;
    let elf = parse_emu_elf(&bytes)?;
    let entry = entry_state(&elf, &function, input_length, &concrete_args)?;
    let function_name = elf
        .addr_names
        .get(&entry.entry)
        .cloned()
        .unwrap_or_else(|| format!("{:#x}", entry.entry));

    let mut per_target: Vec<TargetOutcome> = Vec::with_capacity(targets.len());

    for &target in &targets {
        let mut explorer = Explorer::new(&elf, input_length as u16)?;
        let outcome = path::walk(
            &mut explorer,
            &entry,
            target,
            &budget,
            input_length as u16,
            conflicts,
        );
        match outcome {
            Outcome::Reached(walk, solution) => {
                let constraints: Vec<Json> = walk
                    .constraints
                    .iter()
                    .enumerate()
                    .map(|(idx, c)| {
                        obj(vec![
                            ("index", Num(idx.to_string())),
                            ("address", s(&format!("{:#x}", c.address))),
                            ("sense", s(c.sense.name())),
                            ("expression", s(&explorer.terms.render(c.term))),
                        ])
                    })
                    .collect();

                let emu_args = build_emulate_until_args(
                    &path_text,
                    &function,
                    target,
                    &solution.bytes,
                    &concrete_args,
                );
                let (verified, stop_line, excerpt) = match emulation::report_until(&emu_args) {
                    Ok(report) => {
                        let expected_prefix = format!("stopped at {target:#x} after ");
                        let expected_suffix = "hit(s) of the until address.";
                        let stop = report
                            .lines()
                            .find(|line| line.starts_with("Stop: ") || line.contains("stopped at "))
                            .unwrap_or("")
                            .trim()
                            .to_string();
                        let reached = report.contains(&expected_prefix) && report.contains(expected_suffix);
                        let trimmed: String = report.lines().take(12).collect::<Vec<_>>().join("\n");
                        (reached, stop, trimmed)
                    }
                    Err(err) => (false, format!("emulation error: {err}"), err),
                };

                per_target.push(TargetOutcome {
                    target,
                    status: if verified {
                        "verified".to_owned()
                    } else {
                        "solved_unverified".to_owned()
                    },
                    reason: if verified {
                        None
                    } else {
                        Some("solver produced an input but concrete emulate_until did not report reaching the until address".to_owned())
                    },
                    input_bytes: Some(solution.bytes),
                    constrained_offsets: solution.constrained,
                    free_offsets: solution.free,
                    constraints,
                    trace: walk.trace,
                    emulation_verified: verified,
                    emulation_stop: stop_line,
                    emulation_report_excerpt: excerpt,
                });
            }
            Outcome::Unreachable { paths, constraints } => {
                per_target.push(TargetOutcome {
                    target,
                    status: "unreachable".to_owned(),
                    reason: Some(format!(
                        "{paths} path(s) reached {target:#x} with {constraints} unsatisfiable constraint(s)"
                    )),
                    input_bytes: None,
                    constrained_offsets: Vec::new(),
                    free_offsets: Vec::new(),
                    constraints: Vec::new(),
                    trace: Vec::new(),
                    emulation_verified: false,
                    emulation_stop: String::new(),
                    emulation_report_excerpt: String::new(),
                });
            }
            Outcome::Refused(why) => {
                per_target.push(TargetOutcome {
                    target,
                    status: format!("refused:{}", why.name()),
                    reason: Some(why.reason()),
                    input_bytes: None,
                    constrained_offsets: Vec::new(),
                    free_offsets: Vec::new(),
                    constraints: Vec::new(),
                    trace: Vec::new(),
                    emulation_verified: false,
                    emulation_stop: String::new(),
                    emulation_report_excerpt: String::new(),
                });
            }
        }
    }

    // Differential analysis across every pair of verified distinct targets.
    let mut diff_pairs = Vec::new();
    let mut differential_verified = false;
    for i in 0..per_target.len() {
        for j in (i + 1)..per_target.len() {
            let a = &per_target[i];
            let b = &per_target[j];
            if a.target == b.target {
                continue;
            }
            let (Some(bytes_a), Some(bytes_b)) = (&a.input_bytes, &b.input_bytes) else {
                continue;
            };
            let differing_offsets: Vec<Json> = bytes_a
                .iter()
                .zip(bytes_b.iter())
                .enumerate()
                .filter_map(|(idx, (ba, bb))| {
                    if ba != bb {
                        Some(obj(vec![
                            ("offset", Num(idx.to_string())),
                            ("left", s(&format!("{ba:#04x}"))),
                            ("right", s(&format!("{bb:#04x}"))),
                        ]))
                    } else {
                        None
                    }
                })
                .collect();
            let inputs_differ = bytes_a != bytes_b;
            let paths_differ = a.trace != b.trace;
            let both_verified = a.emulation_verified && b.emulation_verified;
            if both_verified && inputs_differ && paths_differ {
                differential_verified = true;
            }
            diff_pairs.push(obj(vec![
                ("target_a", s(&format!("{:#x}", a.target))),
                ("target_b", s(&format!("{:#x}", b.target))),
                ("both_emulation_verified", Bool(both_verified)),
                ("inputs_differ", Bool(inputs_differ)),
                ("paths_differ", Bool(paths_differ)),
                ("differing_bytes", Arr(differing_offsets)),
            ]));
        }
    }

    let verified_count = per_target.iter().filter(|r| r.emulation_verified).count();
    let result_rows: Vec<Json> = per_target
        .iter()
        .map(|row| {
            let mut fields = vec![
                ("target", s(&format!("{:#x}", row.target))),
                ("status", s(&row.status)),
                ("emulation_verified", Bool(row.emulation_verified)),
                ("emulation_stop", s(&row.emulation_stop)),
                ("trace_len", Num(row.trace.len().to_string())),
                ("constraints", Arr(row.constraints.clone())),
            ];
            if let Some(reason) = &row.reason {
                fields.push(("reason", s(reason)));
            }
            if let Some(bytes) = &row.input_bytes {
                fields.push(("input_hex", s(&hex_encode(bytes))));
                fields.push((
                    "constrained_offsets",
                    Arr(row.constrained_offsets.iter().map(|o| Num(o.to_string())).collect()),
                ));
                fields.push((
                    "free_offsets",
                    Arr(row.free_offsets.iter().map(|o| Num(o.to_string())).collect()),
                ));
            }
            if !row.emulation_report_excerpt.is_empty() {
                fields.push(("emulation_report_excerpt", s(&row.emulation_report_excerpt)));
            }
            obj(fields)
        })
        .collect();

    Ok(obj(vec![
        ("tool", s("generate_adversarial_inputs")),
        (
            "image",
            obj(vec![
                ("path", s(&path.to_string_lossy())),
                ("bytes", Num(length.to_string())),
                ("sha256", s(&digest)),
                ("format", s(elf.format.name())),
                ("arch", s(elf.arch.name())),
                ("abi", s(elf.abi.name())),
                ("word_bits", Num(elf.word_bits.to_string())),
                (
                    "endian",
                    s(match elf.endian {
                        Endian::Little => "little",
                        Endian::Big => "big",
                    }),
                ),
            ]),
        ),
        (
            "function",
            obj(vec![
                ("name", s(&function_name)),
                ("entry", s(&format!("{:#x}", entry.entry))),
                ("input_buffer_base", s(&format!("{:#x}", entry.buffer_base))),
                ("input_length", Num(input_length.to_string())),
            ]),
        ),
        ("targets_requested", Num(targets.len().to_string())),
        ("targets_verified", Num(verified_count.to_string())),
        ("differential_verified", Bool(differential_verified)),
        ("results", Arr(result_rows)),
        ("differential_pairs", Arr(diff_pairs)),
        ("execution_scope", s("in-process-emulation-only-no-host-execution")),
    ]))
}

fn build_emulate_until_args(
    path: &str,
    function: &str,
    target: u64,
    input_bytes: &[u8],
    concrete_args: &[u64],
) -> Json {
    let mut call_args = Vec::with_capacity(1 + concrete_args.len());
    call_args.push(s(&format!("hex:{}", hex_encode(input_bytes))));
    for &val in concrete_args {
        call_args.push(s(&format!("{val:#x}")));
    }
    obj(vec![
        ("path", s(path)),
        ("function", s(function)),
        ("until", s(&format!("{target:#x}"))),
        ("args", Arr(call_args)),
    ])
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn req_text(args: &Json, key: &str) -> Result<String> {
    match args.get(key) {
        Ok(Str(v)) if !v.trim().is_empty() => Ok(v.trim().to_owned()),
        Ok(Null) | Err(_) => Err(format!("{key} is required")),
        Ok(_) => Err(format!("{key} must be a non-empty string")),
    }
}

fn parse_addr_str(text: &str, key: &str) -> Result<u64> {
    let trimmed = text.trim();
    let digits = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if digits.is_empty() || digits.len() > 16 {
        return Err(format!("{key} must be a hexadecimal address, got '{text}'"));
    }
    u64::from_str_radix(digits, 16)
        .map_err(|_| format!("{key} must be a hexadecimal address, got '{text}'"))
}

fn parse_targets(args: &Json) -> Result<Vec<u64>> {
    let mut out = Vec::new();
    if let Ok(Arr(items)) = args.get("targets") {
        for item in items.iter().take(MAX_TARGETS) {
            match item {
                Str(text) => out.push(parse_addr_str(text, "targets")?),
                Num(text) => {
                    let v = text
                        .parse::<u64>()
                        .map_err(|_| format!("targets entry '{text}' is not a valid address"))?;
                    out.push(v);
                }
                _ => return Err("targets entries must be hex address strings or integers".into()),
            }
        }
    }
    if out.is_empty() {
        if let Ok(Str(single)) = args.get("target") {
            out.push(parse_addr_str(single, "target")?);
        }
    }
    if out.is_empty() {
        return Err("Provide 'targets' (array of target branch addresses) or 'target' (hex address)".into());
    }
    Ok(out)
}

fn bounded_u64(args: &Json, key: &str, default: u64, min: u64, max: u64) -> Result<u64> {
    match args.get(key) {
        Err(_) | Ok(Null) => Ok(default),
        Ok(Num(text)) => {
            let v = text
                .parse::<u64>()
                .map_err(|_| format!("{key} must be an integer"))?;
            if v < min || v > max {
                return Err(format!("{key} {v} is outside {min}..={max}"));
            }
            Ok(v)
        }
        Ok(_) => Err(format!("{key} must be an integer")),
    }
}

fn parse_concrete_args(args: &Json) -> Result<Vec<u64>> {
    let mut out = Vec::new();
    if let Ok(Arr(items)) = args.get("args") {
        for item in items.iter().take(MAX_CONCRETE_ARGS) {
            match item {
                Num(text) => {
                    let v = text
                        .parse::<u64>()
                        .map_err(|_| format!("args entry '{text}' must be an unsigned integer"))?;
                    out.push(v);
                }
                Str(text) => out.push(parse_addr_str(text, "args")?),
                _ => return Err("args entries must be integers or hex strings".into()),
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn elf64_le(machine: u16, entry: u64, code: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0u8; 64];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2; // ELF64
        bytes[5] = 1; // LE
        bytes[6] = 1;
        bytes[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        bytes[18..20].copy_from_slice(&machine.to_le_bytes());
        bytes[24..32].copy_from_slice(&entry.to_le_bytes());
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&1u16.to_le_bytes()); // phnum
        let mut ph = vec![0u8; 56];
        ph[0..4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        ph[4..8].copy_from_slice(&5u32.to_le_bytes()); // RX
        let fileoff = (64 + 56) as u64;
        ph[8..16].copy_from_slice(&fileoff.to_le_bytes());
        ph[16..24].copy_from_slice(&entry.to_le_bytes());
        let filesz = code.len() as u64;
        ph[32..40].copy_from_slice(&filesz.to_le_bytes());
        ph[40..48].copy_from_slice(&filesz.to_le_bytes());
        bytes.extend_from_slice(&ph);
        bytes.extend_from_slice(code);
        bytes
    }

    /// Multi-branch x86-64 ELF:
    ///   0x400000: 0f b6 07       movzx eax, byte ptr [rdi]
    ///   0x400003: 3c 42          cmp al, 0x42
    ///   0x400005: 74 0a          je  branch_a (0x400011)
    ///   0x400007: 3c 77          cmp al, 0x77
    ///   0x400009: 74 0c          je  branch_b (0x400017)
    ///   0x40000b: 31 c0          xor eax, eax
    ///   0x40000d: c3             ret
    ///   0x40000e: 90 90 90       nop; nop; nop
    ///   branch_a (0x400011):
    ///   0x400011: b8 01 00 00 00 mov eax, 1
    ///   0x400016: c3             ret
    ///   branch_b (0x400017):
    ///   0x400017: b8 02 00 00 00 mov eax, 2
    ///   0x40001c: c3             ret
    #[test]
    fn phase9_differential_x86_64_solves_and_emulates_two_distinct_branches() {
        let entry = 0x40_0000u64;
        let code: &[u8] = &[
            0x0f, 0xb6, 0x07, // movzx eax, byte ptr [rdi]
            0x3c, 0x42, // cmp al, 0x42
            0x74, 0x0a, // je +10 -> 0x400011
            0x3c, 0x77, // cmp al, 0x77
            0x74, 0x0c, // je +12 -> 0x400017
            0x31, 0xc0, // xor eax, eax
            0xc3, // ret
            0x90, 0x90, 0x90, // padding
            0xb8, 0x01, 0x00, 0x00, 0x00, // branch_a @ 0x400011: mov eax, 1
            0xc3, // ret
            0xb8, 0x02, 0x00, 0x00, 0x00, // branch_b @ 0x400017: mov eax, 2
            0xc3, // ret
        ];
        let elf_bytes = elf64_le(0x3e, entry, code);
        let dir = crate::root_hygiene::test_fixture_root("phase9-adv-x64");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create fixture dir");
        let bin_path = dir.join("multi_branch_x64.elf");
        std::fs::write(&bin_path, &elf_bytes).expect("write elf");

        let res = call(
            "generate_adversarial_inputs",
            &obj(vec![
                ("path", s(&bin_path.to_string_lossy())),
                ("function", s("0x400000")),
                ("targets", Arr(vec![s("0x400011"), s("0x400017")])),
                ("input_length", Num("8".into())),
            ]),
        )
        .expect("generate_adversarial_inputs succeeds");

        assert_eq!(res.get("targets_verified").ok(), Some(&Num("2".into())));
        assert_eq!(res.get("differential_verified").ok(), Some(&Bool(true)));
        let results = res.get("results").and_then(Json::array).expect("results array");
        assert_eq!(results.len(), 2);
        let hex_a = results[0].get("input_hex").and_then(Json::text).expect("input_a");
        let hex_b = results[1].get("input_hex").and_then(Json::text).expect("input_b");
        assert!(hex_a.starts_with("42"), "branch_a requires byte0=0x42, got {hex_a}");
        assert!(hex_b.starts_with("77"), "branch_b requires byte0=0x77, got {hex_b}");
        assert_ne!(hex_a, hex_b, "adjacent branches must yield distinct generated inputs");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// AArch64 multi-branch differential proof:
    ///   0x400000: ldrb w1, [x0]
    ///   0x400004: cmp  w1, #0x41
    ///   0x400008: b.eq branch_a (0x40001c)
    ///   0x40000c: cmp  w1, #0x5a
    ///   0x400010: b.eq branch_b (0x400024)
    ///   0x400014: mov  w0, #0
    ///   0x400018: ret
    ///   branch_a (0x40001c): mov w0, #1; ret
    ///   branch_b (0x400024): mov w0, #2; ret
    #[test]
    fn phase9_differential_aarch64_solves_and_emulates_two_distinct_branches() {
        let entry = 0x40_0000u64;
        let words: [u32; 11] = [
            0x3940_0001, // 0x00: ldrb w1, [x0]
            0x7101_043f, // 0x04: cmp w1, #0x41
            0x5400_00a0, // 0x08: b.eq +20 (5 insns -> 0x1c)
            0x7101_683f, // 0x0c: cmp w1, #0x5a
            0x5400_00a0, // 0x10: b.eq +20 (5 insns -> 0x24)
            0x5280_0000, // 0x14: mov w0, #0
            0xd65f_03c0, // 0x18: ret
            0x5280_0020, // 0x1c: mov w0, #1 (branch_a)
            0xd65f_03c0, // 0x20: ret
            0x5280_0040, // 0x24: mov w0, #2 (branch_b)
            0xd65f_03c0, // 0x28: ret
        ];
        let mut code = Vec::with_capacity(words.len() * 4);
        for w in words {
            code.extend_from_slice(&w.to_le_bytes());
        }
        let elf_bytes = elf64_le(0xb7, entry, &code);
        let dir = crate::root_hygiene::test_fixture_root("phase9-adv-a64");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create fixture dir");
        let bin_path = dir.join("multi_branch_a64.elf");
        std::fs::write(&bin_path, &elf_bytes).expect("write a64 elf");

        let res = call(
            "generate_adversarial_inputs",
            &obj(vec![
                ("path", s(&bin_path.to_string_lossy())),
                ("function", s("0x400000")),
                ("targets", Arr(vec![s("0x40001c"), s("0x400024")])),
                ("input_length", Num("8".into())),
            ]),
        )
        .expect("generate_adversarial_inputs succeeds on AArch64");

        assert_eq!(res.get("targets_verified").ok(), Some(&Num("2".into())));
        assert_eq!(res.get("differential_verified").ok(), Some(&Bool(true)));
        let results = res.get("results").and_then(Json::array).expect("results array");
        let hex_a = results[0].get("input_hex").and_then(Json::text).expect("input_a");
        let hex_b = results[1].get("input_hex").and_then(Json::text).expect("input_b");
        assert!(hex_a.starts_with("41"), "branch_a requires byte0=0x41, got {hex_a}");
        assert!(hex_b.starts_with("5a"), "branch_b requires byte0=0x5a, got {hex_b}");
        assert_ne!(hex_a, hex_b);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase9_adversarial_dispatches_through_production_mcp_exchange() {
        let _guard = crate::mcp_server::EXCHANGE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let entry = 0x40_0000u64;
        let code: &[u8] = &[
            0x0f, 0xb6, 0x07, 0x3c, 0x42, 0x74, 0x03, 0x31, 0xc0, 0xc3,
            0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3,
        ];
        let elf_bytes = elf64_le(0x3e, entry, code);
        let dir = crate::root_hygiene::test_fixture_root("phase9-adv-mcp");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create dir");
        let bin_path = dir.join("gate.elf");
        std::fs::write(&bin_path, &elf_bytes).expect("write elf");

        let req = obj(vec![
            ("jsonrpc", s("2.0")),
            ("id", Num("9".into())),
            ("method", s("tools/call")),
            (
                "params",
                obj(vec![
                    ("name", s("generate_adversarial_inputs")),
                    (
                        "arguments",
                        obj(vec![
                            ("path", s(&bin_path.to_string_lossy())),
                            ("function", s("0x400000")),
                            ("targets", Arr(vec![s("0x40000a")])),
                            ("input_length", Num("4".into())),
                        ]),
                    ),
                ]),
            ),
        ]);
        let reply = crate::mcp_server::exchange(&dir, &req.string());
        let parsed = crate::parse(&reply).expect("parse MCP reply");
        let result = parsed.get("result").expect("result object");
        assert_ne!(result.get("isError").ok(), Some(&Bool(true)), "unexpected error: {reply}");
        let sc = result.get("structuredContent").expect("structuredContent");
        assert_eq!(sc.get("targets_verified").ok(), Some(&Num("1".into())));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
