//! Mach-O build platform, minimum, and SDK versions.
//! Each version u32 is X.Y.Z. X is the high 16 bits, Y is the next 8 bits, and Z is the low 8 bits.
//! The tool count is decimal. The tools were not decoded.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a Mach-O build version without decoding the tools.
pub fn mach_build(platform: u32, minimum: u32, sdk: u32, tools: u32) -> String {
    format!(
        "Mach-O build {} minimum {} sdk {} tools {tools}. The tools were not decoded.",
        platform_name(platform),
        dotted(minimum),
        dotted(sdk)
    )
}

fn platform_name(platform: u32) -> String {
    match platform {
        1 => "macOS".to_string(),
        2 => "iOS".to_string(),
        3 => "tvOS".to_string(),
        4 => "watchOS".to_string(),
        5 => "bridgeOS".to_string(),
        6 => "macCatalyst".to_string(),
        7 => "iOSSimulator".to_string(),
        8 => "tvOSSimulator".to_string(),
        9 => "watchOSSimulator".to_string(),
        10 => "driverKit".to_string(),
        other => format!("platform {other}"),
    }
}

fn dotted(packed: u32) -> String {
    let x = packed >> 16;
    let y = (packed >> 8) & 0xff;
    let z = packed & 0xff;
    format!("{x}.{y}.{z}")
}
