#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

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
        asm!(
            "syscall",
            in("rax") 231u64,
            in("rdi") code,
            options(noreturn, nostack),
        );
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
        asm!(
            "svc #0",
            in("x8") 94u64,
            in("x0") code,
            options(noreturn, nostack),
        );
    }
}

fn write_all(fd: u64, msg: &[u8]) {
    let mut off = 0usize;
    while off < msg.len() {
        let n = unsafe { write(fd, msg.as_ptr().add(off), msg.len() - off) };
        if n <= 0 {
            unsafe { exit_group(1) };
        }
        off += n as usize;
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    write_all(1, b"hello from carrick\n");
    write_all(2, b"hello stderr\n");
    unsafe { exit_group(7) };
}
