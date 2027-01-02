//! Declared routine initializer.
//! The address and module are printed. The initializer is not called.

/// Format one declared routine initializer.
///
/// `wide` keeps both values as 64-bit quantities. Otherwise each value is its
/// low 32 bits. The address is lowercase hexadecimal with no forced width, and
/// the module is decimal.
pub fn routines(init_address: u64, init_module: u64, wide: bool) -> String {
    let address = if wide {
        init_address
    } else {
        init_address & 0xffff_ffff
    };
    let module = if wide {
        init_module
    } else {
        init_module & 0xffff_ffff
    };
    format!("routine init address {address:#x} module {module}. The initializer was not called.")
}
