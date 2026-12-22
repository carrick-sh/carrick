#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

// Measured on Linux 6.12.115 (x86-64): 2M lines took 0.983s piped to cat > /dev/null;
// 4M lines keeps native runtime above the 1s minimum in DESIGN.md D7.
const LINES: u64 = 4_000_000;
const LINE: &[u8] = b"a short line of output\n";

#[cfg(target_arch = "x86_64")]
unsafe fn write(fd: u64, ptr: *const u8, len: usize) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") 1u64 => ret,
            in("rdi") fd,
            in("rsi") ptr,
            in("rdx") len,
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
unsafe fn write(fd: u64, ptr: *const u8, len: usize) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "svc #0",
            in("x8") 64u64,
            inlateout("x0") fd as i64 => ret,
            in("x1") ptr,
            in("x2") len,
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
    let mut i = 0u64;
    while i < LINES {
        let mut off = 0usize;
        while off < LINE.len() {
            let n = unsafe { write(1, LINE.as_ptr().add(off), LINE.len() - off) };
            if n <= 0 {
                unsafe { exit_group(1) };
            }
            off += n as usize;
        }
        i += 1;
    }
    unsafe { exit_group(0) };
}
