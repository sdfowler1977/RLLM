//! PE optional-header subsystem value.
//! Known names: 1 native, 2 Windows GUI, 3 Windows console, 9 EFI application.
//! Any other value is "subsystem N" with decimal N.
//! The subsystem name is reported. The subsystem was not started.
#![cfg_attr(not(test), allow(dead_code))]

/// Report a PE optional-header subsystem without starting it.
pub fn pe_subsystem(value: u16) -> String {
    let name = match value {
        1 => "native".to_string(),
        2 => "Windows GUI".to_string(),
        3 => "Windows console".to_string(),
        9 => "EFI application".to_string(),
        other => format!("subsystem {other}"),
    };
    format!("PE subsystem {name}. The subsystem was not started.")
}
