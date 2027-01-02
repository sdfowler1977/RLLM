#![allow(dead_code)]
use super::{Command, Kind, Opt};
use crate::perf::{self, Workload};
use std::io::{self, Write};

pub const NAME: &str = "perf-bench";

const HELP: &str = "\
rea perf-bench — Measure a named workload and write a bench card.

Each run records wall time, user and system CPU time, minor and major page faults, and the process peak resident set. When the kernel accepts a hardware-counter probe, instruction and cycle counts are included. A refused probe is omitted. One unmeasured warmup run precedes the recorded runs.

Usage: rea perf-bench [options]

Options:
  --workload <all|cand3_dedupe|loopguard_keying|lease_wait>  Workload set (default: all)
  --runs <n>                                                 Measured runs, from 1 to 30 (default: 3)

cand3_dedupe runs the catalog listing dedupe. loopguard_keying runs effective-argument keying. lease_wait grants a free lease through the exploration journal under REA_DATA_DIR, or analysis-data when that variable is unset. A bound session data root, when one is active, is the journal root instead.

The card is a JSON object with schema_version 2, one results entry per workload, a measurements array, and a summary.
";

const SCHEMA: &str = "{\"options\":{\"type\":\"object\",\"properties\":{\"workload\":{\"description\":\"Workload set to measure\",\"type\":\"string\",\"enum\":[\"all\",\"cand3_dedupe\",\"loopguard_keying\",\"lease_wait\"]},\"runs\":{\"description\":\"Measured runs after one warmup, from 1 to 30\",\"type\":\"integer\",\"minimum\":1,\"maximum\":30}},\"additionalProperties\":false}}";

pub static COMMANDS: &[Command] = &[
    Command {
        name: NAME,
        description: "Measure a named workload and write a bench card with per-run wall time, CPU time, page faults, peak resident memory, and summaries.",
        help: HELP,
        schema: SCHEMA,
        operation: "perf_bench",
        session: None,
        args: &[],
        options: &[
            Opt {
                key: "workload",
                flag: "workload",
                kind: Kind::Enum,
                default_json: Some("\"all\""),
                alias: None,
                values: &["all", "cand3_dedupe", "loopguard_keying", "lease_wait"],
            },
            Opt {
                key: "runs",
                flag: "runs",
                kind: Kind::Number,
                default_json: Some("3"),
                alias: None,
                values: &[],
            },
        ],
        bindings: &[],
    },
];

pub fn run(args: Vec<String>) -> i32 {
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let stderr = io::stderr();
    let mut err = stderr.lock();
    run_to(&args, &mut out, &mut err)
}

fn run_to(args: &[String], out: &mut impl Write, err: &mut impl Write) -> i32 {
    match render_invocation(args) {
        Ok(text) => {
            if writeln!(out, "{text}").is_err() {
                1
            } else {
                0
            }
        }
        Err(message) => {
            let _ = writeln!(err, "{message}");
            1
        }
    }
}

fn render_invocation(args: &[String]) -> Result<String, String> {
    if args.iter().skip(1).any(|arg| arg == "--help" || arg == "-h") {
        return Ok(HELP.trim_end().to_owned());
    }
    if args.iter().skip(1).any(|arg| arg == "--schema") {
        return Ok(SCHEMA.to_owned());
    }
    let mut workload = "all".to_owned();
    let mut runs = 3usize;
    let mut index = 1usize;
    while index < args.len() {
        let token = &args[index];
        if token == "--json" {
            index += 1;
            continue;
        }
        if token == "--workload" || token.starts_with("--workload=") {
            let (value, consumed) = take_value(token, "--workload", args, index)?;
            workload = value;
            index += consumed;
            continue;
        }
        if token == "--runs" || token.starts_with("--runs=") {
            let (value, consumed) = take_value(token, "--runs", args, index)?;
            runs = parse_runs(&value)?;
            index += consumed;
            continue;
        }
        return Err(format!("Unknown argument: {token}"));
    }
    let workloads = parse_workloads(&workload)?;
    let card = perf::bench_card(&workloads, runs, None, None)?;
    Ok(card.string())
}

fn take_value(token: &str, flag: &str, args: &[String], index: usize) -> Result<(String, usize), String> {
    if let Some(value) = token.strip_prefix(&format!("{flag}=")) {
        if value.is_empty() {
            return Err(format!("Missing value for flag: {flag}"));
        }
        return Ok((value.to_owned(), 1));
    }
    let value = args.get(index + 1).ok_or_else(|| format!("Missing value for flag: {flag}"))?;
    if value.starts_with('-') {
        return Err(format!("Missing value for flag: {flag}"));
    }
    Ok((value.clone(), 2))
}

fn parse_runs(value: &str) -> Result<usize, String> {
    let runs: usize = value.parse().map_err(|_| format!("Invalid runs: {value}"))?;
    if !(perf::MIN_RUNS..=perf::MAX_RUNS).contains(&runs) {
        return Err(format!("runs must be from {} to {}", perf::MIN_RUNS, perf::MAX_RUNS));
    }
    Ok(runs)
}

fn parse_workloads(name: &str) -> Result<Vec<Workload>, String> {
    let workloads = match name {
        "all" => vec![Workload::Cand3Dedupe, Workload::LoopguardKeying, Workload::LeaseWait],
        "cand3_dedupe" => vec![Workload::Cand3Dedupe],
        "loopguard_keying" => vec![Workload::LoopguardKeying],
        "lease_wait" => vec![Workload::LeaseWait],
        other => return Err(format!("Unknown workload: {other}")),
    };
    Ok(workloads)
}

#[cfg(test)]
mod tests {
    use super::{run_to, COMMANDS, NAME};
    use crate::Json;

    fn invoke(args: &[&str]) -> (i32, String, String) {
        let owned: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let status = run_to(&owned, &mut out, &mut err);
        (
            status,
            String::from_utf8(out).expect("stdout"),
            String::from_utf8(err).expect("stderr"),
        )
    }

    #[test]
    fn cli_perf_bench_is_recognised_and_emits_a_bench_card() {
        assert!(super::super::is_command(NAME));
        let listed: Vec<_> = super::super::commands().into_iter().filter(|command| command.name == NAME).collect();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].operation, "perf_bench");
        crate::parse(COMMANDS[0].schema).expect("schema parses");

        let (help_status, help, help_err) = invoke(&["perf-bench", "--help"]);
        assert_eq!(help_status, 0, "{help_err}");
        assert!(help.contains("cand3_dedupe"));
        assert!(help.contains("loopguard_keying"));
        assert!(help.contains("lease_wait"));

        let (bad_status, _, bad_err) = invoke(&["perf-bench", "--workload", "missing"]);
        assert_eq!(bad_status, 1);
        assert!(bad_err.contains("Unknown workload"));

        let (status, out, err) = invoke(&["perf-bench", "--workload", "cand3_dedupe", "--runs", "2", "--json"]);
        assert_eq!(status, 0, "{err}");
        let card = crate::parse(out.trim()).expect("card json");
        assert_eq!(card.get("schema_version").unwrap().string(), "2");
        let results = card.get("results").unwrap().array().unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].get("name").unwrap().text().unwrap(), "cand3_dedupe");
        let measurements = results[0].get("measurements").unwrap().array().unwrap();
        assert_eq!(measurements.len(), 2);
        assert!(measurements[0].get("time_wall_clock").unwrap().get("value").is_ok());
        assert!(results[0].get("summary").unwrap().get("time_wall_clock").unwrap().get("mean").is_ok());
        assert!(matches!(card.get("schema_version").unwrap(), Json::Num(_)));

        let exit = super::super::run(vec![
            "perf-bench".into(),
            "--workload".into(),
            "cand3_dedupe".into(),
            "--runs".into(),
            "1".into(),
        ]);
        assert_eq!(exit, 0);
    }
}
