#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

const ROUNDS: u64 = 10_000_000;
const UNKNOWN_CALL: u64 = 0x7fff;

#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut i = 0u64;
    while i < ROUNDS {
        let ret: i64;
        unsafe {
            asm!(
                "syscall",
                inlateout("rax") UNKNOWN_CALL => ret,
                lateout("rcx") _,
                lateout("r11") _,
                options(nostack),
            );
            let _ = core::hint::black_box(ret);
        }
        i += 1;
    }
    unsafe {
        asm!("syscall", in("rax") 231u64, in("rdi") 0u64, options(noreturn, nostack));
    }
}

#[cfg(target_arch = "aarch64")]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut i = 0u64;
    while i < ROUNDS {
        let ret: i64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") UNKNOWN_CALL,
                lateout("x0") ret,
                options(nostack),
            );
            let _ = core::hint::black_box(ret);
        }
        i += 1;
    }
    unsafe {
        asm!("svc #0", in("x8") 94u64, in("x0") 0u64, options(noreturn, nostack));
    }
}
