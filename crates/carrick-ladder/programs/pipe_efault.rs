#![no_std]
#![no_main]

//! After a `write` into a pipe fails with `EFAULT`, what do `ppoll`, `F_SETPIPE_SZ`
//! and a `write` of 4,097 bytes answer?
//!
//! Used to compare Linux 6.12, Linux 7.0 and carrick (`docs/linux.md`).

use core::{arch::asm, panic::PanicInfo};

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(99)
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "call {main}",
    main = sym main,
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "bl {main}",
    main = sym main,
);

const fn number(x86: u64, arm: u64) -> u64 {
    if cfg!(target_arch = "x86_64") {
        x86
    } else {
        arm
    }
}

const WRITE: u64 = number(1, 64);
const CLOSE: u64 = number(3, 57);
const MMAP: u64 = number(9, 222);
const MPROTECT: u64 = number(10, 226);
const FCNTL: u64 = number(72, 25);
const EXIT_GROUP: u64 = number(231, 94);
const PPOLL: u64 = number(271, 73);
const PIPE2: u64 = number(293, 59);

const O_NONBLOCK: u64 = 0x800;
const F_SETPIPE_SZ: u64 = 1031;
const POLLIN: i16 = 0x0001;
const PROT_NONE: u64 = 0;
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const MAP_PRIVATE: u64 = 0x02;
const MAP_ANONYMOUS: u64 = 0x20;
const NOWHERE: u64 = 0x1000;

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[repr(C)]
struct Timespec {
    sec: i64,
    nsec: i64,
}

fn call<const N: usize>(n: u64, args: [u64; N]) -> i64 {
    let arg = |i: usize| args.get(i).copied().unwrap_or(0);
    let ret: i64;
    #[cfg(target_arch = "x86_64")]
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") n => ret,
            in("rdi") arg(0),
            in("rsi") arg(1),
            in("rdx") arg(2),
            in("r10") arg(3),
            in("r8") arg(4),
            in("r9") arg(5),
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        asm!(
            "svc #0",
            in("x8") n,
            inlateout("x0") arg(0) => ret,
            in("x1") arg(1),
            in("x2") arg(2),
            in("x3") arg(3),
            in("x4") arg(4),
            in("x5") arg(5),
            options(nostack),
        );
    }
    ret
}

fn exit(code: u64) -> ! {
    call(EXIT_GROUP, [code]);
    loop {}
}

fn puts(s: &[u8]) {
    let _ = call(WRITE, [1, s.as_ptr() as u64, s.len() as u64]);
}

fn put_i64(v: i64) {
    let mut buf = [0u8; 24];
    let mut i = buf.len();
    let neg = v < 0;
    let mut n = v.unsigned_abs();
    if n == 0 {
        i -= 1;
        buf[i] = b'0';
    } else {
        while n > 0 {
            i -= 1;
            buf[i] = b'0' + (n % 10) as u8;
            n /= 10;
        }
    }
    if neg {
        i -= 1;
        buf[i] = b'-';
    }
    puts(&buf[i..]);
}

fn label(name: &[u8], val: i64) {
    puts(name);
    puts(b" ");
    put_i64(val);
    puts(b"\n");
}

fn make_pipe() -> [i32; 2] {
    let mut fds = [-1i32; 2];
    let r = call(PIPE2, [fds.as_mut_ptr() as u64, O_NONBLOCK]);
    if r != 0 {
        exit(1);
    }
    fds
}

extern "C" fn main() -> ! {
    let good = [0x42u8; 4097];
    // Two pages: first readable/writable, second PROT_NONE, so `half_end - 4` has 4 valid bytes before a hole.
    let area = call(
        MMAP,
        [
            0,
            8192,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            u64::MAX,
            0,
        ],
    );
    if area < 0 {
        exit(2);
    }
    let guard = (area as u64) + 4096;
    if call(MPROTECT, [guard, 4096, PROT_NONE]) != 0 {
        exit(3);
    }
    let half4 = guard - 4;

    // 1. Empty pipe: EFAULT write, then ppoll and F_SETPIPE_SZ(4096).
    let [r, w] = make_pipe();
    label(b"empty.efault", call(WRITE, [w as u64, NOWHERE, 10]));
    let mut pfd = PollFd {
        fd: r,
        events: POLLIN,
        revents: 0,
    };
    let ts = Timespec { sec: 0, nsec: 0 };
    let pr = call(
        PPOLL,
        [(&raw mut pfd) as u64, 1, (&raw const ts) as u64, 0, 8],
    );
    label(b"empty.ppoll.ret", pr);
    label(b"empty.ppoll.revents", pfd.revents as i64);
    label(
        b"empty.setpipe4k",
        call(FCNTL, [w as u64, F_SETPIPE_SZ, 4096]),
    );
    let _ = call(CLOSE, [r as u64]);
    let _ = call(CLOSE, [w as u64]);

    // 2. Empty 1-page pipe: EFAULT write, then valid write(4097).
    let [r, w] = make_pipe();
    label(
        b"onepage.setpipe4k",
        call(FCNTL, [w as u64, F_SETPIPE_SZ, 4096]),
    );
    label(b"onepage.efault", call(WRITE, [w as u64, NOWHERE, 8192]));
    label(
        b"onepage.write4097",
        call(WRITE, [w as u64, good.as_ptr() as u64, 4097]),
    );
    let _ = call(CLOSE, [r as u64]);
    let _ = call(CLOSE, [w as u64]);

    // 3. Empty default pipe: EFAULT write, then write(HALF4, 4097).
    let [r, w] = make_pipe();
    label(b"half.efault", call(WRITE, [w as u64, NOWHERE, 4096]));
    label(b"half.write4097", call(WRITE, [w as u64, half4, 4097]));
    let _ = call(CLOSE, [r as u64]);
    let _ = call(CLOSE, [w as u64]);

    // 4. Non-empty pipe (5 bytes): EFAULT write (> 1 page), then F_SETPIPE_SZ(4096).
    let [r, w] = make_pipe();
    label(
        b"nonempty.write5",
        call(WRITE, [w as u64, good.as_ptr() as u64, 5]),
    );
    label(b"nonempty.efault", call(WRITE, [w as u64, NOWHERE, 8192]));
    label(
        b"nonempty.setpipe4k",
        call(FCNTL, [w as u64, F_SETPIPE_SZ, 4096]),
    );
    let _ = call(CLOSE, [r as u64]);
    let _ = call(CLOSE, [w as u64]);

    exit(0)
}
