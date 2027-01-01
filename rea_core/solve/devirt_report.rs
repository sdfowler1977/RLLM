//! The `devirtualize_indirect_target` tool: the feasible target set,
//! rendered.
//!
//! The tool answers one question: where can this indirect control
//! transfer go, over every input? It reports the image's identity, the
//! function, the transfer site and its class, the symbolic input's
//! placement and the budgets, and — per resolved target — the witness
//! input (the constrained and free bytes named apart), the witness
//! path's constraint chain and the exact `emulate_until` call that
//! makes the concrete emulator transfer control there. An open path is
//! named open with its dependency bytes, and a refusal carries no
//! target: the report never dresses a partial set up as complete.
//!
//! The report is deterministic: no clock, no timing, no hash-order
//! output.

use std::path::PathBuf;

use crate::application::stdio_service::emulation::{
    entry_state, parse_emu_elf, read_image_for, Endian, MAX_INPUT_BYTES as IMAGE_LIMIT,
};
use crate::{Json, Result};
use crate::Json::*;

use super::devirt::{self, DevirtOutcome, OpenPath, ResolvedTarget};
use super::exec::{Explorer, MAX_INPUT_BYTES};
use super::path::Budget;
use super::sat::Solver;

/// The default symbolic input's length, in bytes.
const DEFAULT_INPUT: u64 = 16;

/// The most bytes the tool takes for the symbolic input.
const MAX_INPUT: u64 = MAX_INPUT_BYTES;

/// The most concrete arguments the tool takes after the buffer.
const MAX_ARGUMENTS: usize = 8;

/// devirtualize_indirect_target: every feasible target of one
/// indirect control transfer.
pub(crate) fn report(args: &Json) -> Result<String> {
    let path_text = text_arg(args, "path")?;
    let function = text_arg(args, "function")?;
    let transfer = address_arg(args, "transfer")?;
    let input_length = bounded(args, "input_length", DEFAULT_INPUT, 1, MAX_INPUT)?;
    let arguments = argument_list(args)?;
    let defaults = Budget::defaults();
    let budget = Budget {
        steps: bounded(args, "max_steps", defaults.steps, 1, 1_000_000)?,
        work: bounded(args, "max_work", defaults.work, 1, 16_777_216)?,
        depth: bounded(args, "max_depth", defaults.depth as u64, 0, 4096)? as u32,
    };
    let conflicts = bounded(args, "max_conflicts", Solver::DEFAULT_BUDGET, 1, 268_435_456)?;
    let path = PathBuf::from(path_text);
    // The image is read under the emulator's own image limit, so the
    // solver accepts exactly the images the emulator accepts.
    let (bytes, length, digest) = read_image_for(&path, IMAGE_LIMIT)?;
    let mut lines = Vec::new();
    lines.push(format!("devirtualize_indirect_target report for {}", path.display()));
    lines.push(format!("Target: {length} bytes, sha256 {digest}."));
    // The carrier check comes first: an image outside the domain's
    // carrier is refused by name, not by a parse error.
    if let Some(why) = carrier_refusal(&bytes) {
        lines.push(format!("Outcome: refused ({why})."));
        lines.push("Reason: the image is outside the domain's carrier.".to_string());
        lines.push("Targets: none.".into());
        lines.push("Limitations:".into());
        lines.push("- No target is reported: the image is outside the supported ELF/PE/Mach-O carriers, so the solver has no code to walk.".into());
        return Ok(lines.join("\n"));
    }
    let elf = parse_emu_elf(&bytes)?;
    let entry = entry_state(&elf, function, input_length, &arguments)?;
    let mut explorer = Explorer::new(&elf, input_length as u16)?;
    lines.push(format!(
        "Image: {} {}, {}, {}-bit, {}.",
        elf.format.name(),
        elf.arch.name(),
        elf.abi.name(),
        elf.word_bits,
        match elf.endian {
            Endian::Little => "little-endian",
            Endian::Big => "big-endian",
        }
    ));
    let name = elf.addr_names.get(&entry.entry).cloned();
    match name {
        Some(name) => lines.push(format!("Function: {name} at {:#x}.", entry.entry)),
        None => lines.push(format!("Function: (unnamed) at {:#x}.", entry.entry)),
    }
    lines.push(format!("Transfer site: {transfer:#x}."));
    lines.push(format!(
        "Symbolic input: {input_length} bytes at {:#x}, passed as arg0.",
        entry.buffer_base
    ));
    if !arguments.is_empty() {
        let described: Vec<String> = arguments
            .iter()
            .enumerate()
            .map(|(index, value)| format!("arg{} = {value:#x}", index + 1))
            .collect();
        lines.push(format!("Concrete arguments: {}.", described.join(", ")));
    }
    lines.push(format!(
        "Budgets: {} steps per path, {} instructions per walk, {} branches per path, {conflicts} conflicts.",
        budget.steps, budget.work, budget.depth
    ));
    let outcome = devirt::devirtualize(
        &mut explorer,
        &entry,
        transfer,
        &budget,
        input_length as u16,
        conflicts,
    );
    match outcome {
        DevirtOutcome::Refused(why) => {
            lines.push(format!("Outcome: refused ({}).", why.name()));
            lines.push(format!("Reason: {}.", why.reason()));
            lines.push("Targets: none.".into());
            lines.push("Limitations:".into());
            lines.push("- No target is reported: the walk did not answer the question, so no target set is complete.".into());
            lines.push("- Every value here is the result of REA's model of the image's bytes (its decoder and instruction semantics), not of running the image on the host.".into());
            return Ok(lines.join("\n"));
        }
        DevirtOutcome::Unreachable { paths, constraints } => {
            lines.push("Outcome: unreachable.".into());
            lines.push(format!(
                "Reason: {paths} path(s) reached the transfer and not one of them has a model ({constraints} constraint(s) in total); no input reaches the transfer."
            ));
            lines.push("Targets: none.".into());
            lines.push("Limitations:".into());
            lines.push("- The verdict covers the paths this walk explored; a path the exploration budget cut short would have been reported as a refusal instead.".into());
            return Ok(lines.join("\n"));
        }
        DevirtOutcome::Resolved { class, reached, feasible, target, witness, constraints, trace } => {
            lines.push("Outcome: resolved_target.".into());
            lines.push(format!("Transfer class: {class}."));
            lines.push(format!(
                "Walk: {reached} path(s) reached the transfer; {feasible} feasible, {} with no model.",
                reached - feasible
            ));
            lines.push(format!("Transfer: {target:#x} over every feasible input."));
            let only = ResolvedTarget { target, witness, constraints, trace };
            render_target(&mut lines, &explorer, &only, &path, function, &arguments);
            lines.push("Limitations:".into());
            lines.push("- Every value here is the result of REA's model of the image's bytes (its decoder and instruction semantics), not of running the image on the host.".into());
            lines.push("- The domain covers the instruction classes of the solver's design note; any other class ends the walk with a named refusal.".into());
            lines.push("- The model is checked internally (every constraint is evaluated again under the model's bytes); the external check is the emulate_until call above.".into());
            return Ok(lines.join("\n"));
        }
        DevirtOutcome::TargetSet { class, reached, feasible, entries } => {
            lines.push("Outcome: target_set.".into());
            lines.push(format!("Transfer class: {class}."));
            lines.push(format!(
                "Walk: {reached} path(s) reached the transfer; {feasible} feasible, {} with no model.",
                reached - feasible
            ));
            lines.push(format!(
                "Targets: {} distinct, each resolved by a second exact solve. One concrete run shows only one of them.",
                entries.len()
            ));
            for entry in entries.iter() {
                render_target(&mut lines, &explorer, entry, &path, function, &arguments);
            }
            lines.push("Limitations:".into());
            lines.push("- Every value here is the result of REA's model of the image's bytes (its decoder and instruction semantics), not of running the image on the host.".into());
            lines.push("- The set covers the paths this walk explored; a path the exploration budget cut short would have been reported as a refusal instead.".into());
            lines.push("- The model is checked internally (every constraint is evaluated again under the model's bytes); the external check is the emulate_until call for each target.".into());
            return Ok(lines.join("\n"));
        }
        DevirtOutcome::Open { class, reached, feasible, entries, opens } => {
            lines.push("Outcome: open_target.".into());
            lines.push(format!("Transfer class: {class}."));
            lines.push(format!(
                "Walk: {reached} path(s) reached the transfer; {feasible} feasible, {} with no model.",
                reached - feasible
            ));
            if entries.is_empty() {
                lines.push("Resolved targets: none.".into());
            } else {
                lines.push(format!("Resolved targets: {}.", entries.len()));
                for entry in entries.iter() {
                    render_target(&mut lines, &explorer, entry, &path, function, &arguments);
                }
            }
            lines.push(format!("Open paths: {}.", opens.len()));
            for open in opens.iter() {
                render_open(&mut lines, open);
            }
            lines.push("Limitations:".into());
            lines.push("- The target set is incomplete: at least one feasible path leaves the transfer's target over bytes no constraint decides, and no model of that path is reported as the complete set.".into());
            lines.push("- Every value here is the result of REA's model of the image's bytes (its decoder and instruction semantics), not of running the image on the host.".into());
            return Ok(lines.join("\n"));
        }
    }
}

/// One resolved target: its address, the witness path's constraint
/// chain, the witness input and the check call.
fn render_target(
    lines: &mut Vec<String>,
    explorer: &Explorer,
    entry: &ResolvedTarget,
    path: &PathBuf,
    function: &str,
    arguments: &[u64],
) {
    lines.push(format!("Target: {:#x}.", entry.target));
    lines.push(format!(
        "Witness path: {} constraints over {} instructions.",
        entry.constraints.len(),
        entry.trace.len()
    ));
    lines.push("Constraint chain:".into());
    for (index, constraint) in entry.constraints.iter().enumerate() {
        lines.push(format!(
            "- {index}: {:#x} {}: {}",
            constraint.address,
            constraint.sense.name(),
            explorer.terms.render(constraint.term)
        ));
    }
    lines.push(format!(
        "Solved input: {} bytes, {} constrained and {} free.",
        entry.witness.bytes.len(),
        entry.witness.constrained.len(),
        entry.witness.free.len()
    ));
    for (index, byte) in entry.witness.bytes.iter().enumerate() {
        let state = if entry.witness.constrained.contains(&(index as u16)) {
            "constrained"
        } else {
            "free"
        };
        lines.push(format!("- byte {index}: {byte:#04x} ({state})"));
    }
    lines.push("Check with:".into());
    lines.push(check_call(path, function, entry.target, &entry.witness.bytes, arguments));
}

/// One open path: the bytes it leaves the target over and the two
/// models that show the target is open.
fn render_open(lines: &mut Vec<String>, open: &OpenPath) {
    let mut depends: Vec<String> = Vec::new();
    for index in &open.depends_on {
        depends.push(format!("byte {index}"));
    }
    lines.push(format!(
        "- {} constraints: the target is open over the symbolic input ({}). One model sends the transfer to {:#x}; another model of the same path sends it to {:#x}.",
        open.constraints.len(),
        depends.join(", "),
        open.witness_value,
        open.other_value,
    ));
}

/// The call that checks the answer against the concrete emulator: the
/// emulator must transfer control to the target under the witness's
/// bytes.
fn check_call(
    path: &PathBuf,
    function: &str,
    target: u64,
    bytes: &[u8],
    arguments: &[u64],
) -> String {
    let mut call = format!(
        "emulate_until {{\"path\": \"{}\", \"function\": \"{}\", \"until\": \"{:#x}\", \"args\": [\"hex:",
        path.display(),
        function,
        target
    );
    for byte in bytes {
        call.push_str(&format!("{byte:02x}"));
    }
    call.push_str("\"");
    for value in arguments {
        call.push_str(&format!(", \"{value:#x}\""));
    }
    call.push_str("]}");
    call
}

/// The refusal for an image outside the domain's carrier.
fn carrier_refusal(bytes: &[u8]) -> Option<&'static str> {
    use crate::application::stdio_service::emulation::{parse_emu_elf, Arch};
    match parse_emu_elf(bytes) {
        Ok(elf) => match elf.arch {
            Arch::X86_64 | Arch::AArch64 | Arch::RiscV64 | Arch::RiscV32 | Arch::Mips64
            | Arch::Mips32 => None,
        },
        Err(_) => Some("unsupported_image"),
    }
}

/// The tool's text argument.
fn text_arg<'a>(args: &'a Json, key: &str) -> Result<&'a str> {
    match args.get(key) {
        Err(_) | Ok(Null) => Err(format!("{key} is required")),
        Ok(Str(value)) => Ok(value),
        Ok(_) => Err(format!("{key} must be text")),
    }
}

/// The tool's address argument: hexadecimal, with or without the prefix.
fn address_arg(args: &Json, key: &str) -> Result<u64> {
    let text = text_arg(args, key)?;
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    if digits.is_empty() || digits.len() > 16 {
        return Err(format!("{key} is a hexadecimal address, not {text}"));
    }
    u64::from_str_radix(digits, 16).map_err(|_| format!("{key} is a hexadecimal address, not {text}"))
}

/// The tool's bounded integer argument.
fn bounded(args: &Json, key: &str, default: u64, min: u64, max: u64) -> Result<u64> {
    match args.get(key) {
        Err(_) | Ok(Null) => Ok(default),
        Ok(Num(value)) => {
            let parsed = value
                .parse::<u64>()
                .map_err(|_| format!("{key} must be an integer"))?;
            if parsed < min || parsed > max {
                return Err(format!("{key} {parsed} is outside {min}..={max}"));
            }
            Ok(parsed)
        }
        Ok(_) => Err(format!("{key} must be an integer")),
    }
}

/// The concrete arguments after the buffer.
fn argument_list(args: &Json) -> Result<Vec<u64>> {
    use crate::application::stdio_service::emulation::{
        is_float_literal, parse_float_literal, FloatKind,
    };
    let mut out = Vec::new();
    match args.get("args") {
        Err(_) | Ok(Null) => {}
        Ok(Arr(items)) => {
            for item in items.iter().take(MAX_ARGUMENTS) {
                match item {
                    Num(text) => {
                        if text.contains('.') || text.contains('e') || text.contains('E') {
                            let (bits, kind) = parse_float_literal(text)?;
                            out.push(match kind {
                                FloatKind::F32 => bits & 0xffff_ffff,
                                FloatKind::F64 => bits,
                            });
                        } else if let Ok(value) = text.parse::<u64>() {
                            out.push(value);
                        } else {
                            let (bits, kind) = parse_float_literal(text)?;
                            out.push(match kind {
                                FloatKind::F32 => bits & 0xffff_ffff,
                                FloatKind::F64 => bits,
                            });
                        }
                    }
                    Str(text) => {
                        if is_float_literal(text) {
                            let (bits, kind) = parse_float_literal(text)?;
                            out.push(match kind {
                                FloatKind::F32 => bits & 0xffff_ffff,
                                FloatKind::F64 => bits,
                            });
                        } else {
                            let digits = text
                                .strip_prefix("0x")
                                .or_else(|| text.strip_prefix("0X"))
                                .unwrap_or(text);
                            let value = u64::from_str_radix(digits, 16).or_else(|_| {
                                text.parse::<i128>().map(|v| v as u64).map_err(|_| {
                                    format!("args holds {text}, which is not a number")
                                })
                            })?;
                            out.push(value);
                        }
                    }
                    _ => return Err("args must hold integers or float literals".into()),
                }
            }
        }
        Ok(_) => return Err("args must be an array".into()),
    }
    Ok(out)
}