//! `renameat2` for the static musl targets.
//!
//! The musl libc shipped with the Rust toolchain does not define `renameat2`.
//! `core/desktop.rs` calls that symbol with flag 1 (`RENAME_NOREPLACE`) and then
//! reads errno. This object issues the system call and maps a kernel error onto
//! errno the way libc does: success returns 0, failure returns -1.

#![no_std]

#[cfg(target_arch = "x86_64")]
const SYS_RENAMEAT2: usize = 316;
#[cfg(target_arch = "aarch64")]
const SYS_RENAMEAT2: usize = 276;

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("musl_renameat2 supports x86_64 and aarch64");

unsafe extern "C" {
    fn __errno_location() -> *mut i32;
}

#[no_mangle]
pub unsafe extern "C" fn renameat2(
    olddirfd: i32,
    oldpath: *const i8,
    newdirfd: i32,
    newpath: *const i8,
    flags: u32,
) -> i32 {
    let rc = syscall(
        SYS_RENAMEAT2,
        olddirfd as usize,
        oldpath as usize,
        newdirfd as usize,
        newpath as usize,
        flags as usize,
    );
    if rc < 0 {
        *__errno_location() = (-rc) as i32;
        -1
    } else {
        rc as i32
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn syscall(number: usize, a: usize, b: usize, c: usize, d: usize, e: usize) -> isize {
    let rc: isize;
    core::arch::asm!(
        "syscall",
        inlateout("rax") number => rc,
        in("rdi") a,
        in("rsi") b,
        in("rdx") c,
        in("r10") d,
        in("r8") e,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack),
    );
    rc
}

#[cfg(target_arch = "aarch64")]
unsafe fn syscall(number: usize, a: usize, b: usize, c: usize, d: usize, e: usize) -> isize {
    let rc: isize;
    core::arch::asm!(
        "svc #0",
        in("x8") number,
        inlateout("x0") a => rc,
        in("x1") b,
        in("x2") c,
        in("x3") d,
        in("x4") e,
        options(nostack),
    );
    rc
}
