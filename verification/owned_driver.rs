#![allow(dead_code, unused_imports, unused_variables, unused_mut)]
extern crate self as rea_native;
#[path = "../core/rea_native_stub.rs"]
mod rea_native_stub;
include!("../core/lib.rs");
pub fn exchange(root: &std::path::Path, line: &str) -> String {
    rea_native_stub::exchange(root, line)
}
fn main() {
    let tool = std::env::args().nth(1).expect("tool");
    let path = std::env::args().nth(2).expect("args file");
    let a = parse(&std::fs::read_to_string(&path).expect("args readable")).expect("args json");
    match rea_owned::run(&tool, &a) {
        Some(Ok(j)) => println!("{}", j.string()),
        Some(Err(e)) => { eprintln!("TOOL ERROR: {}", e); std::process::exit(2); }
        None => { eprintln!("TOOL NOT REGISTERED"); std::process::exit(3); }
    }
}