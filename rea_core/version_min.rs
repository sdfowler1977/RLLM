//! Mach-O LC_VERSION_MIN packed nibble versions.
//! Each u32 is X.Y.Z. X is the high 16 bits, Y is the next 8 bits, and Z is the low 8 bits.
#![cfg_attr(not(test), allow(dead_code))]

pub fn version_min(platform: &str, minimum: u32, sdk: u32) -> String {
    format!(
        "minimum {platform} version {} sdk {}. The platform was not checked.",
        dotted(minimum),
        dotted(sdk)
    )
}

fn dotted(packed: u32) -> String {
    let x = packed >> 16;
    let y = (packed >> 8) & 0xff;
    let z = packed & 0xff;
    format!("{x}.{y}.{z}")
}
