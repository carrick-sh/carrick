#![no_std]
#![no_main]
use core::{arch::asm, panic::PanicInfo};

#[panic_handler]
fn panic(_: &PanicInfo) -> ! { exit_group(99) }

const SYS_READ: u64 = 0;
const SYS_WRITE: u64 = 1;
const SYS_CLOSE: u64 = 3;
const SYS_MMAP: u64 = 9;
const SYS_RT_SIGACTION: u64 = 13;
const SYS_FORK: u64 = 57;
const SYS_WAIT4: u64 = 61;
const SYS_KILL: u64 = 62;
const SYS_EXIT_GROUP: u64 = 231;
const SYS_WAITID: u64 = 247;
const SYS_PIPE2: u64 = 293;

const SIGCHLD: u64 = 17;
const SIG_DFL: u64 = 0;
const SA_NOCLDWAIT: u64 = 2;
const P_PID: u64 = 1;
const WEXITED: u64 = 4;
const WNOWAIT: u64 = 0x0100_0000;
const O_NONBLOCK: u64 = 0o4000;
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const MAP_PRIVATE: u64 = 0x02;
const MAP_ANONYMOUS: u64 = 0x20;
const MAP_FIXED: u64 = 0x10;

#[repr(C)]
struct SigAction { handler: u64, flags: u64, restorer: u64, mask: u64 }

#[inline(always)]
fn sc6(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!("syscall",
            inlateout("rax") n as i64 => ret,
            in("rdi") a, in("rsi") b, in("rdx") c, in("r10") d, in("r8") e, in("r9") f,
            lateout("rcx") _, lateout("r11") _);
    }
    ret
}
fn exit_group(c: u64) -> ! { sc6(SYS_EXIT_GROUP, c, 0, 0, 0, 0, 0); loop {} }
fn prints(s: &[u8]) { sc6(SYS_WRITE, 1, s.as_ptr() as u64, s.len() as u64, 0, 0, 0); }
fn print_i64(mut v: i64) {
    if v < 0 { prints(b"-"); v = -v; }
    let mut u = v as u64;
    let mut buf = [0u8; 24];
    let mut i = buf.len();
    loop { i -= 1; buf[i] = b'0' + (u % 10) as u8; u /= 10; if u == 0 { break; } }
    prints(&buf[i..]);
}
fn kv(k: &[u8], v: i64) { prints(k); prints(b"="); print_i64(v); prints(b"\n"); }

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    // 1. read/write huge counts with low buffer vs stack buffer
    let low = sc6(SYS_MMAP, 0x1000_0000, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, u64::MAX, 0) as u64;
    let mut stk = [0x41u8; 16];
    let mut fds = [-1i32; 2];
    sc6(SYS_PIPE2, &raw mut fds as u64, O_NONBLOCK, 0, 0, 0, 0);
    let (rfd, wfd) = (fds[0] as u64, fds[1] as u64);

    // Check low buffer
    kv(b"wr_low_7ffff000", sc6(SYS_WRITE, wfd, low, 0x7fff_f000, 0, 0, 0));
    kv(b"rd_low_7ffff000", sc6(SYS_READ, rfd, low, 0x7fff_f000, 0, 0, 0));
    kv(b"wr_low_7ffff001", sc6(SYS_WRITE, wfd, low, 0x7fff_f001, 0, 0, 0));
    kv(b"rd_low_7ffff001", sc6(SYS_READ, rfd, low, 0x7fff_f001, 0, 0, 0));
    kv(b"wr_low_80000000", sc6(SYS_WRITE, wfd, low, 0x8000_0000, 0, 0, 0));
    kv(b"rd_low_80000000", sc6(SYS_READ, rfd, low, 0x8000_0000, 0, 0, 0));
    kv(b"wr_low_u64max", sc6(SYS_WRITE, wfd, low, u64::MAX, 0, 0, 0));
    kv(b"rd_low_u64max", sc6(SYS_READ, rfd, low, u64::MAX, 0, 0, 0));

    // Check stack buffer (near top of user space on carrick!)
    kv(b"wr_stk_7ffff000", sc6(SYS_WRITE, wfd, stk.as_ptr() as u64, 0x7fff_f000, 0, 0, 0));
    kv(b"rd_stk_7ffff000", sc6(SYS_READ, rfd, stk.as_mut_ptr() as u64, 0x7fff_f000, 0, 0, 0));
    kv(b"wr_stk_80000000", sc6(SYS_WRITE, wfd, stk.as_ptr() as u64, 0x8000_0000, 0, 0, 0));
    kv(b"rd_stk_80000000", sc6(SYS_READ, rfd, stk.as_mut_ptr() as u64, 0x8000_0000, 0, 0, 0));

    // Check near-USER_END (2^47 - 8192)
    let near = sc6(SYS_MMAP, 0x0000_7fff_ffff_d000, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, u64::MAX, 0) as u64;
    kv(b"near_mmap_ok", (near == 0x0000_7fff_ffff_d000) as i64);
    kv(b"wr_near_8192", sc6(SYS_WRITE, wfd, near, 8192, 0, 0, 0));
    kv(b"rd_near_8192", sc6(SYS_READ, rfd, near, 8192, 0, 0, 0));
    kv(b"wr_near_12288", sc6(SYS_WRITE, wfd, near, 12288, 0, 0, 0));

    sc6(SYS_CLOSE, rfd, 0, 0, 0, 0, 0);
    sc6(SYS_CLOSE, wfd, 0, 0, 0, 0, 0);

    // 2. Check SA_NOCLDWAIT with 1000 dead orphans: is last zombie still visible via kill(last, 0) after ECHILD?
    let act = SigAction { handler: SIG_DFL, flags: SA_NOCLDWAIT, restorer: 0, mask: 0 };
    sc6(SYS_RT_SIGACTION, SIGCHLD, &raw const act as u64, 0, 8, 0, 0);
    let mut alive_after_echild = 0i64;
    for _ in 0..5 {
        let mut pf = [-1i32; 2];
        sc6(SYS_PIPE2, &raw mut pf as u64, 0, 0, 0, 0, 0);
        let p = sc6(SYS_FORK, 0, 0, 0, 0, 0, 0);
        if p == 0 {
            sc6(SYS_CLOSE, pf[0] as u64, 0, 0, 0, 0, 0);
            let mut last = 0i64;
            for _ in 0..1000 {
                let d = sc6(SYS_FORK, 0, 0, 0, 0, 0, 0);
                if d == 0 { exit_group(0); }
                sc6(SYS_WAITID, P_PID, d as u64, 0, WEXITED | WNOWAIT, 0, 0);
                last = d;
            }
            sc6(SYS_WRITE, pf[1] as u64, &raw const last as u64, 8, 0, 0, 0);
            sc6(SYS_CLOSE, pf[1] as u64, 0, 0, 0, 0, 0);
            exit_group(0);
        }
        sc6(SYS_CLOSE, pf[1] as u64, 0, 0, 0, 0, 0);
        let mut last = 0i64;
        sc6(SYS_READ, pf[0] as u64, &raw mut last as u64, 8, 0, 0, 0);
        sc6(SYS_CLOSE, pf[0] as u64, 0, 0, 0, 0, 0);
        let wr = sc6(SYS_WAIT4, (-1i64) as u64, 0, 0, 0, 0, 0);
        if wr == -10 && sc6(SYS_KILL, last as u64, 0, 0, 0, 0, 0) == 0 {
            alive_after_echild += 1;
        }
    }
    kv(b"do1000_alive_after_echild", alive_after_echild);
    exit_group(0);
}
