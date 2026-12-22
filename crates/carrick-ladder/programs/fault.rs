#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    // SAFETY: intentionally faults by reading address 0; Linux delivers SIGSEGV.
    unsafe {
        // Explicit load from address 0 so the compiler cannot replace UB with ud2.
        asm!("xor eax, eax", "mov al, [rax]", options(noreturn, nostack));
    }
}

#[cfg(target_arch = "aarch64")]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    // SAFETY: intentionally faults by reading address 0; Linux delivers SIGSEGV.
    unsafe {
        // Explicit load from address 0 so the compiler cannot replace UB with brk.
        asm!("mov x0, #0", "ldrb w0, [x0]", options(noreturn, nostack));
    }
}
