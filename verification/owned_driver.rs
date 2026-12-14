#![allow(dead_code, unused_imports, unused_variables, unused_mut)]
extern crate self as rea_native;
#[path = "../core/rea_cabi_stub.rs"]
mod rea_cabi_stub;
include!("../core/lib.rs");
pub fn exchange(root: &std::path::Path, line: &str) -> String {
    rea_cabi_stub::exchange(root, line)
}

#[path = "twin/check_report.rs"]
mod check_report;

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(tool) = args.next() else {
        let empty = parse("{}").expect("empty object");
        assert!(rea_owned::run("owned_driver_unknown_tool", &empty).is_none(), "an unknown tool must stay unregistered");
        match rea_owned::run("program_graph_query", &empty) {
            Some(Err(error)) => assert!(error.contains("query") || !error.is_empty(), "{error}"),
            other => panic!("program_graph_query with no query returned {other:?}"),
        }
        check_report::publish("owned_driver", &[
            "an unknown tool stays unregistered",
            "a query tool refuses an empty argument object",
        ]);
        return;
    };
    let path = args.next().expect("args file");
    let a = parse(&std::fs::read_to_string(&path).expect("args readable")).expect("args json");
    match rea_owned::run(&tool, &a) {
        Some(Ok(j)) => println!("{}", j.string()),
        Some(Err(e)) => { eprintln!("TOOL ERROR: {}", e); std::process::exit(2); }
        None => { eprintln!("TOOL NOT REGISTERED"); std::process::exit(3); }
    }
}