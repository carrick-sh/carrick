#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

// Exactly 10,000,000 calls to a number Linux lacks on both x86-64 and aarch64.
// The first answer is checked against -ENOSYS (-38).
const ROUNDS: u64 = 10_000_000;
const UNKNOWN_CALL: u64 = 0x7fff;
const ENOSYS_RET: i64 = -38;

#[cfg(target_arch = "x86_64")]
unsafe fn unknown() -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") UNKNOWN_CALL => ret,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    ret
}

#[cfg(target_arch = "x86_64")]
unsafe fn exit_group(code: u64) -> ! {
    unsafe {
        asm!("syscall", in("rax") 231u64, in("rdi") code, options(noreturn, nostack));
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn unknown() -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "svc #0",
            in("x8") UNKNOWN_CALL,
            lateout("x0") ret,
            options(nostack),
        );
    }
    ret
}

#[cfg(target_arch = "aarch64")]
unsafe fn exit_group(code: u64) -> ! {
    unsafe {
        asm!("svc #0", in("x8") 94u64, in("x0") code, options(noreturn, nostack));
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    if unsafe { unknown() } != ENOSYS_RET {
        unsafe { exit_group(1) };
    }
    let mut i = 1u64;
    while i < ROUNDS {
        let _ = core::hint::black_box(unsafe { unknown() });
        i += 1;
    }
    unsafe { exit_group(0) };
}
