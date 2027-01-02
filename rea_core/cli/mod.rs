#![allow(dead_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Boolean,
    Enum,
    Json,
    Number,
    NumberArray,
    String,
    StringArray,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dest {
    Document,
    Opening,
    Operation,
    Session,
}

#[derive(Clone, Copy, Debug)]
pub struct Arg {
    pub key: &'static str,
    pub kind: Kind,
    pub required: bool,
    pub values: &'static [&'static str],
}

#[derive(Clone, Copy, Debug)]
pub struct Opt {
    pub key: &'static str,
    pub flag: &'static str,
    pub kind: Kind,
    pub default_json: Option<&'static str>,
    pub alias: Option<&'static str>,
    pub values: &'static [&'static str],
}

#[derive(Clone, Copy, Debug)]
pub struct Bind {
    pub cli: &'static str,
    pub field: &'static str,
    pub dest: Dest,
    pub selector: Option<&'static str>,
    pub alternative: Option<&'static str>,
    pub alt_prefix: &'static str,
    pub required: bool,
}

#[derive(Debug)]
pub struct Command {
    pub name: &'static str,
    pub description: &'static str,
    pub help: &'static str,
    pub schema: &'static str,
    pub operation: &'static str,
    pub session: Option<&'static str>,
    pub args: &'static [Arg],
    pub options: &'static [Opt],
    pub bindings: &'static [Bind],
}

include!("families.inc.rs");

mod dispatch;
mod invoke;
mod output;
mod builtin;
mod clients;
mod release_diagnostics;
mod results;
mod pe_imports;

#[cfg(test)]
mod seven_command_parity;

pub fn is_command(name: &str) -> bool {
    commands().iter().any(|command| command.name == name)
}

pub fn is_builtin(args: &[String]) -> bool {
    builtin::is_builtin(args)
}

pub fn run_builtin(args: Vec<String>) -> i32 {
    builtin::run_builtin(args)
}

pub fn run(args: Vec<String>) -> i32 {
    if builtin::is_builtin(&args) {
        run_builtin(args)
    } else if args.first().map(String::as_str) == Some(perf_bench::NAME) {
        perf_bench::run(args)
    } else {
        dispatch::run(args)
    }
}
