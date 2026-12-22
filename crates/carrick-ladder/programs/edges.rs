#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

#[cfg(target_arch = "x86_64")]
const SYS_WRITE: u64 = 1;
#[cfg(target_arch = "x86_64")]
const SYS_EXIT_GROUP: u64 = 231;

#[cfg(target_arch = "aarch64")]
const SYS_WRITE: u64 = 64;
#[cfg(target_arch = "aarch64")]
const SYS_EXIT_GROUP: u64 = 94;

#[cfg(target_arch = "x86_64")]
unsafe fn sc(num: u64, a0: u64, a1: u64, a2: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") num => ret,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    ret
}

#[cfg(target_arch = "aarch64")]
unsafe fn sc(num: u64, a0: u64, a1: u64, a2: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "svc #0",
            in("x8") num,
            inlateout("x0") a0 as i64 => ret,
            in("x1") a1,
            in("x2") a2,
            options(nostack),
        );
    }
    ret
}

#[inline(never)]
fn out(msg: &[u8]) {
    let mut off = 0usize;
    while off < msg.len() {
        let n = unsafe { sc(SYS_WRITE, 1, msg.as_ptr().add(off) as u64, (msg.len() - off) as u64) };
        if n <= 0 {
            unsafe {
                let _ = sc(SYS_EXIT_GROUP, 1, 0, 0);
            }
            loop {}
        }
        off += n as usize;
    }
}

#[inline(never)]
fn line(name: &[u8], val: i64) {
    out(name);
    out(b" ");
    let mut buf = [0u8; 24];
    let mut i = buf.len();
    let neg = val < 0;
    let mut u = if neg {
        val.wrapping_neg() as u64
    } else {
        val as u64
    };
    if u == 0 {
        i = i.saturating_sub(1);
        if let Some(slot) = buf.get_mut(i) {
            *slot = b'0';
        }
    } else {
        while u > 0 {
            i = i.saturating_sub(1);
            if let Some(slot) = buf.get_mut(i) {
                *slot = b'0' + (u % 10) as u8;
            }
            u /= 10;
        }
    }
    if neg {
        i = i.saturating_sub(1);
        if let Some(slot) = buf.get_mut(i) {
            *slot = b'-';
        }
    }
    if let Some(digits) = buf.get(i..) {
        out(digits);
    }
    out(b"\n");
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let msg = b"ok";
    let p = msg.as_ptr() as u64;
    unsafe {
        // Descriptors (low 32 bits as signed int).
        line(b"fd_1_zero", sc(SYS_WRITE, 1, p, 0));
        out(b"fd_1_ok ");
        let r = sc(SYS_WRITE, 1, p, msg.len() as u64);
        line(b"", r);
        line(b"fd_2_zero", sc(SYS_WRITE, 2, p, 0));
        line(b"fd_3", sc(SYS_WRITE, 3, p, 1));
        line(b"fd_neg1", sc(SYS_WRITE, u64::MAX, p, 1));
        line(b"fd_u32max", sc(SYS_WRITE, 0xffff_ffff, p, 1));
        line(b"fd_i32min", sc(SYS_WRITE, 0x8000_0000, p, 1));
        line(b"fd_i32max", sc(SYS_WRITE, 0x7fff_ffff, p, 1));
        line(b"fd_1_bit31", sc(SYS_WRITE, 1 | (1 << 31), p, 0));
        line(b"fd_1_bit32", sc(SYS_WRITE, 1 | (1 << 32), p, 0));
        line(b"fd_1_bit63", sc(SYS_WRITE, 1 | (1 << 63), p, 0));
        line(b"fd_3_bit32", sc(SYS_WRITE, 3 | (1 << 32), p, 1));

        // Descriptor vs address/length precedence.
        line(b"badfd_null_one", sc(SYS_WRITE, 99, 0, 1));
        line(b"badfd_null_zero", sc(SYS_WRITE, 99, 0, 0));
        line(b"badfd_wrap", sc(SYS_WRITE, 99, 0xffff_ffff_ffff_f000, u64::MAX));

        // Addresses (including arm64 48-bit boundary vs carrick's 47-bit limit).
        line(b"null_zero", sc(SYS_WRITE, 1, 0, 0));
        line(b"null_one", sc(SYS_WRITE, 1, 0, 1));
        line(b"unmapped_zero", sc(SYS_WRITE, 1, 0xdead_beef, 0));
        line(b"unmapped_one", sc(SYS_WRITE, 1, 0xdead_beef, 1));
        line(b"top47_zero", sc(SYS_WRITE, 1, 0x0000_7fff_ffff_f000, 0));
        line(b"top47_one", sc(SYS_WRITE, 1, 0x0000_7fff_ffff_f000, 1));
        line(b"last47_zero", sc(SYS_WRITE, 1, 0x0000_7fff_ffff_ffff, 0));
        line(b"last47_one", sc(SYS_WRITE, 1, 0x0000_7fff_ffff_ffff, 1));
        line(b"bit47_zero", sc(SYS_WRITE, 1, 1 << 47, 0));
        line(b"bit47_one", sc(SYS_WRITE, 1, 1 << 47, 1));
        line(b"bit48_zero", sc(SYS_WRITE, 1, 1 << 48, 0));
        line(b"bit48_one", sc(SYS_WRITE, 1, 1 << 48, 1));
        line(b"bit49_zero", sc(SYS_WRITE, 1, 1 << 49, 0));
        line(b"bit49_one", sc(SYS_WRITE, 1, 1 << 49, 1));
        line(b"kern_zero", sc(SYS_WRITE, 1, 0xffff_ffff_ffff_f000, 0));
        line(b"kern_one", sc(SYS_WRITE, 1, 0xffff_ffff_ffff_f000, 1));

        // Overflowing and boundary lengths.
        line(b"len_max", sc(SYS_WRITE, 1, p, u64::MAX));
        line(b"len_i64min", sc(SYS_WRITE, 1, p, 1 << 63));
        line(b"len_i64max", sc(SYS_WRITE, 1, p, i64::MAX as u64));
        line(b"len_cross47", sc(SYS_WRITE, 1, p, 1 << 47));
        line(b"len_cross48", sc(SYS_WRITE, 1, p, 1 << 48));

        // Syscall numbers and high bits.
        line(b"sys_unknown", sc(0x7fff, 0, 0, 0));
        line(b"sys_max", sc(u64::MAX, 0, 0, 0));
        line(b"sys_write_bit32", sc(SYS_WRITE | (1 << 32), 1, p, 0));
        line(b"sys_write_bit63", sc(SYS_WRITE | (1 << 63), 1, p, 0));
        line(b"sys_write_bit31", sc(SYS_WRITE | (1 << 31), 1, p, 0));
        line(b"sys_write_x32", sc(0x4000_0000 | SYS_WRITE, 1, p, 0));

        let _ = sc(SYS_EXIT_GROUP, 0, 0, 0);
    }
    loop {}
}
