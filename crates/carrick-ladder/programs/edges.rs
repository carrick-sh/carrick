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

/// A valid positive descriptor number no launcher leaves open.
const HIGH_FD: u64 = 0x3fff_ffff;
const BSS_LEN: usize = 8192;

#[repr(C, align(4096))]
struct Bss([u8; BSS_LEN]);

// Writable `.bss` section spanning two 4 KiB pages, with nothing mapped immediately past it.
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
fn out(msg: &[u8]) {
    let mut rest = msg;
    while !rest.is_empty() {
        // SAFETY: `rest` points to live readable bytes for `rest.len()`.
        let n = unsafe { sc(SYS_WRITE, 1, rest.as_ptr() as u64, rest.len() as u64) };
        if n <= 0 {
            // SAFETY: exit_group(1) terminates the process on unexpected write failure.
            unsafe {
                let _ = sc(SYS_EXIT_GROUP, 1, 0, 0);
            }
            loop {}
        }
        if let Some((_, tail)) = rest.split_at_checked(n as usize) {
            rest = tail;
        } else {
            // SAFETY: exit_group(1) terminates the process if write reports more bytes than sent.
            unsafe {
                let _ = sc(SYS_EXIT_GROUP, 1, 0, 0);
            }
            loop {}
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

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let msg = b"ok";
    let p = msg.as_ptr() as u64;
    let bss_ptr = (&raw mut BSS).cast::<u8>();
    // SAFETY: `BSS` is an 8,192-byte static in writable `.bss`, accessed only by this single thread.
    let was_zero = unsafe {
        let mut zero = true;
        let mut i = 0usize;
        while i < BSS_LEN {
            if core::ptr::read_volatile(bss_ptr.add(i)) != 0 {
                zero = false;
            }
            i += 1;
        }
        zero
    };
    // SAFETY: `BSS` is 8,192 writable bytes owned by this process.
    unsafe {
        let mut i = 0usize;
        while i < BSS_LEN {
            let b = if i % 64 == 63 { b'\n' } else { b'.' };
            core::ptr::write_volatile(bss_ptr.add(i), b);
            i += 1;
        }
    }
    // SAFETY: each call intentionally probes Linux's syscall ABI handling; none relies on UB.
    unsafe {
        // Descriptors (low 32 bits as signed int).
        line(b"fd_0", sc(SYS_WRITE, 0, p, 1));
        line(b"fd_1_zero", sc(SYS_WRITE, 1, p, 0));
        out(b"fd_1_ok ");
        let r = sc(SYS_WRITE, 1, p, msg.len() as u64);
        line(b"", r);
        line(b"fd_2_zero", sc(SYS_WRITE, 2, p, 0));
        line(b"fd_high", sc(SYS_WRITE, HIGH_FD, p, 1));
        line(b"fd_neg1", sc(SYS_WRITE, u64::MAX, p, 1));
        line(b"fd_u32max", sc(SYS_WRITE, 0xffff_ffff, p, 1));
        line(b"fd_i32min", sc(SYS_WRITE, 0x8000_0000, p, 1));
        line(b"fd_i32max", sc(SYS_WRITE, 0x7fff_ffff, p, 1));
        line(b"fd_1_bit31", sc(SYS_WRITE, 1 | (1 << 31), p, 0));
        line(b"fd_1_bit32", sc(SYS_WRITE, 1 | (1 << 32), p, 0));
        line(b"fd_1_bit63", sc(SYS_WRITE, 1 | (1 << 63), p, 0));
        line(b"fd_high_bit32", sc(SYS_WRITE, HIGH_FD | (1 << 32), p, 1));

        // Descriptor vs address/length precedence.
        line(b"badfd_null_one", sc(SYS_WRITE, HIGH_FD, 0, 1));
        line(b"badfd_null_zero", sc(SYS_WRITE, HIGH_FD, 0, 0));
        line(
            b"badfd_wrap",
            sc(SYS_WRITE, HIGH_FD, 0xffff_ffff_ffff_f000, u64::MAX),
        );

        // Writable `.bss`, cross-page write, and 8 good bytes running into an unmapped hole.
        line(b"bss_was_zero", i64::from(was_zero));
        let bss_ret = sc(SYS_WRITE, 1, bss_ptr as u64, BSS_LEN as u64);
        line(b"bss_8192", bss_ret);
        line(
            b"hole_after_8",
            sc(
                SYS_WRITE,
                1,
                (bss_ptr as u64).wrapping_add((BSS_LEN - 8) as u64),
                16,
            ),
        );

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

        // Exit code > 8 bits (with bit 32 set): Linux keeps only the low 8 bits (0).
        let _ = sc(SYS_EXIT_GROUP, (1u64 << 32) | 256, 0, 0);
    }
    loop {}
}
