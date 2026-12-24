#![no_std]
#![no_main]

//! Ends with 0, and does nothing else. In the image of the programs that are only recorded, it is `/bin/true`, and it
//! is `/bin/sh` for those that only look whether there is one.

use core::{arch::asm, panic::PanicInfo};

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    // SAFETY: `exit_group` never returns: exit_group(2). Its number on each CPU is from syscalls(2).
    #[cfg(target_arch = "x86_64")]
    unsafe {
        asm!("syscall", in("rax") 231, in("rdi") 0, options(noreturn))
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: as above.
    unsafe {
        asm!("svc #0", in("x8") 94, in("x0") 0, options(noreturn))
    }
}
