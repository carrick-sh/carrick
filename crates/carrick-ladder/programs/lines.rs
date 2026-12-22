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
    // SAFETY: invokes Linux x86-64 write(fd, ptr, len).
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
    // SAFETY: invokes Linux x86-64 exit_group(code), which does not return.
    unsafe {
        asm!("syscall", in("rax") 231u64, in("rdi") code, options(noreturn, nostack));
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn write(fd: u64, ptr: *const u8, len: usize) -> i64 {
    let ret: i64;
    // SAFETY: invokes Linux aarch64 write(fd, ptr, len).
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
    // SAFETY: invokes Linux aarch64 exit_group(code), which does not return.
    unsafe {
        asm!("svc #0", in("x8") 94u64, in("x0") code, options(noreturn, nostack));
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut i = 0u64;
    while i < LINES {
        let mut rest = LINE;
        while !rest.is_empty() {
            // SAFETY: `rest` points to live readable bytes for `rest.len()`.
            let n = unsafe { write(1, rest.as_ptr(), rest.len()) };
            if n <= 0 {
                // SAFETY: terminates on unexpected write failure.
                unsafe { exit_group(1) };
            }
            if let Some((_, tail)) = rest.split_at_checked(n as usize) {
                rest = tail;
            } else {
                // SAFETY: terminates if write reports more bytes than supplied.
                unsafe { exit_group(1) };
            }
        }
        i += 1;
    }
    // SAFETY: terminates cleanly after writing all lines.
    unsafe { exit_group(0) };
}
