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
const SYS_CLOSE: u64 = 3;
#[cfg(target_arch = "x86_64")]
const SYS_EXIT_GROUP: u64 = 231;
#[cfg(target_arch = "x86_64")]
const SYS_PIPE2: u64 = 293;

#[cfg(target_arch = "aarch64")]
const SYS_CLOSE: u64 = 57;
#[cfg(target_arch = "aarch64")]
const SYS_PIPE2: u64 = 59;
#[cfg(target_arch = "aarch64")]
const SYS_WRITE: u64 = 64;
#[cfg(target_arch = "aarch64")]
const SYS_EXIT_GROUP: u64 = 94;

const BSS_LEN: usize = 8192;

#[repr(C, align(4096))]
struct Bss([u8; BSS_LEN]);

// Two 4 KiB pages at the end of the image, with nothing mapped immediately past them.
static mut BSS: Bss = Bss([0; BSS_LEN]);

#[cfg(target_arch = "x86_64")]
unsafe fn sc(num: u64, a0: u64, a1: u64, a2: u64) -> i64 {
    let ret: i64;
    // SAFETY: caller supplies Linux x86-64 syscall arguments; kernel writes only `rax`/`rcx`/`r11`.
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
    // SAFETY: caller supplies Linux aarch64 syscall arguments; kernel returns the answer in `x0`.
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
fn die() -> ! {
    // SAFETY: exit_group(1) terminates the process on unexpected syscall failure.
    unsafe {
        let _ = sc(SYS_EXIT_GROUP, 1, 0, 0);
    }
    loop {}
}

#[inline(never)]
fn out(msg: &[u8]) {
    let mut rest = msg;
    while !rest.is_empty() {
        // SAFETY: `rest` points to live readable bytes for `rest.len()`.
        let n = unsafe { sc(SYS_WRITE, 1, rest.as_ptr() as u64, rest.len() as u64) };
        if n <= 0 {
            die();
        }
        if let Some((_, tail)) = rest.split_at_checked(n as usize) {
            rest = tail;
        } else {
            die();
        }
    }
}

#[inline(never)]
fn line(name: &[u8], val: i64) {
    out(name);
    out(b" ");
    let mut u = if val < 0 {
        out(b"-");
        val.wrapping_neg() as u64
    } else {
        val as u64
    };
    let mut div = 1u64;
    while u / div >= 10 {
        div *= 10;
    }
    while div > 0 {
        let digit = b'0' + (u / div) as u8;
        out(&[digit]);
        u %= div;
        div /= 10;
    }
    out(b"\n");
}

/// Sends a large `write` to a fresh private pipe so no payload bytes ever appear on stdout.
#[inline(never)]
fn write_to_pipe(buf: u64, len: u64) -> i64 {
    let mut fds = [0i32; 2];
    // SAFETY: `fds` is a valid writable 2-element `i32` array for `pipe2`.
    if unsafe { sc(SYS_PIPE2, fds.as_mut_ptr() as u64, 0, 0) } != 0 {
        die();
    }
    // SAFETY: `fds[1]` is the live write end of the pipe created above.
    let ret = unsafe { sc(SYS_WRITE, fds[1] as u64, buf, len) };
    // SAFETY: both descriptors belong to this call and are closed once.
    let closed = unsafe {
        [
            sc(SYS_CLOSE, fds[0] as u64, 0, 0),
            sc(SYS_CLOSE, fds[1] as u64, 0, 0),
        ]
    };
    if closed != [0, 0] {
        die();
    }
    ret
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let bss_ptr = (&raw mut BSS).cast::<u8>() as u64;
    // SAFETY: each call intentionally probes Linux's user-address bounds; none relies on UB.
    unsafe {
        line(b"top47_zero", sc(SYS_WRITE, 1, 0x0000_7fff_ffff_f000, 0));
        line(b"top47_one", sc(SYS_WRITE, 1, 0x0000_7fff_ffff_f000, 1));
        line(
            b"top47_plus1_zero",
            sc(SYS_WRITE, 1, 0x0000_7fff_ffff_f001, 0),
        );
        line(b"last47_zero", sc(SYS_WRITE, 1, 0x0000_7fff_ffff_ffff, 0));
        line(b"last47_one", sc(SYS_WRITE, 1, 0x0000_7fff_ffff_ffff, 1));
        line(b"bit47_zero", sc(SYS_WRITE, 1, 1 << 47, 0));
        line(b"bit47_one", sc(SYS_WRITE, 1, 1 << 47, 1));
        line(b"bit48_zero", sc(SYS_WRITE, 1, 1 << 48, 0));
        line(b"bit48_one", sc(SYS_WRITE, 1, 1 << 48, 1));
        line(b"bit49_zero", sc(SYS_WRITE, 1, 1 << 49, 0));
        line(b"bit49_one", sc(SYS_WRITE, 1, 1 << 49, 1));
        line(b"top56_zero", sc(SYS_WRITE, 1, 0x00ff_ffff_ffff_f000, 0));
        line(
            b"top56_plus1_zero",
            sc(SYS_WRITE, 1, 0x00ff_ffff_ffff_f001, 0),
        );
        line(b"len_cross47", write_to_pipe(bss_ptr, 1 << 47));
        line(b"len_cross48", write_to_pipe(bss_ptr, 1 << 48));
        let _ = sc(SYS_EXIT_GROUP, 0, 0, 0);
    }
    loop {}
}
