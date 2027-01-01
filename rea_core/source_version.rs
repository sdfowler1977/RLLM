//! Five decimal source-version components packed in one u64.
//! Component A is 24 bits at shift 40. Components B, C, D, and E are 10 bits
//! each at shifts 30, 20, 10, and 0.
#![cfg_attr(not(test), allow(dead_code))]

pub fn source_version(packed: u64) -> String {
    let a = (packed >> 40) & 0x00FF_FFFF;
    let b = (packed >> 30) & 0x3FF;
    let c = (packed >> 20) & 0x3FF;
    let d = (packed >> 10) & 0x3FF;
    let e = packed & 0x3FF;
    format!("source version {a}.{b}.{c}.{d}.{e}. The sources were not opened.")
}
