#![no_std]
#![no_main]
use core::{arch::asm, panic::PanicInfo};

#[panic_handler]
fn panic(_: &PanicInfo) -> ! { exit_group(99) }

const SYS_WRITE: u64 = 1;
const SYS_READ: u64 = 0;
const SYS_CLOSE: u64 = 3;
const SYS_RT_SIGACTION: u64 = 13;
const SYS_RT_SIGPROCMASK: u64 = 14;
const SYS_RT_SIGPENDING: u64 = 127;
const SYS_SCHED_YIELD: u64 = 24;
const SYS_FORK: u64 = 57;
const SYS_WAIT4: u64 = 61;
const SYS_KILL: u64 = 62;
const SYS_EXIT_GROUP: u64 = 231;
const SYS_WAITID: u64 = 247;
const SYS_PIPE2: u64 = 293;

const SIGCHLD: u64 = 17;
const SIG_DFL: u64 = 0;
const SIG_IGN: u64 = 1;
const SIG_BLOCK: u64 = 0;
const SA_NOCLDWAIT: u64 = 2;
const P_PID: u64 = 1;
const WNOHANG: u64 = 1;
const WEXITED: u64 = 4;
const WNOWAIT: u64 = 0x0100_0000;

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
    let blk = 1u64 << (SIGCHLD - 1);
    sc6(SYS_RT_SIGPROCMASK, SIG_BLOCK, &raw const blk as u64, 0, 8, 0, 0);
    let act_nw = SigAction { handler: SIG_DFL, flags: SA_NOCLDWAIT, restorer: 0, mask: 0 };
    let act_ign = SigAction { handler: SIG_IGN, flags: 0, restorer: 0, mask: 0 };

    let mut alive_after_echild = 0i64;
    let mut extra_pend = 0i64;
    let mut saw_zero_cnt = 0i64;
    for _ in 0..5 {
        sc6(SYS_RT_SIGACTION, SIGCHLD, &raw const act_nw as u64, 0, 8, 0, 0);
        let mut pf = [-1i32; 2];
        sc6(SYS_PIPE2, &raw mut pf as u64, 0, 0, 0, 0, 0);
        let p = sc6(SYS_FORK, 0, 0, 0, 0, 0, 0);
        if p == 0 {
            sc6(SYS_CLOSE, pf[0] as u64, 0, 0, 0, 0, 0);
            let act_dfl = SigAction { handler: SIG_DFL, flags: 0, restorer: 0, mask: 0 };
            sc6(SYS_RT_SIGACTION, SIGCHLD, &raw const act_dfl as u64, 0, 8, 0, 0);
            let mut last = 0i64;
            for _ in 0..17 {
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
        let mut saw_zero = false;
        loop {
            let wr = sc6(SYS_WAIT4, (-1i64) as u64, 0, WNOHANG, 0, 0, 0);
            if wr == 0 { saw_zero = true; }
            if wr == -10 { break; }
        }
        if saw_zero { saw_zero_cnt += 1; }
        if sc6(SYS_KILL, p as u64, 0, 0, 0, 0, 0) == 0 { prints(b"p_alive\n"); }
        if sc6(SYS_KILL, last as u64, 0, 0, 0, 0, 0) == 0 { alive_after_echild += 1; }
        sc6(SYS_RT_SIGACTION, SIGCHLD, &raw const act_ign as u64, 0, 8, 0, 0);
        sc6(SYS_RT_SIGACTION, SIGCHLD, &raw const act_nw as u64, 0, 8, 0, 0);
        for _ in 0..2000 { sc6(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, 0); }
        let mut pend = 0u64;
        sc6(SYS_RT_SIGPENDING, &raw mut pend as u64, 8, 0, 0, 0, 0);
        if pend != 0 { extra_pend += 1; }
        while sc6(SYS_KILL, last as u64, 0, 0, 0, 0, 0) == 0 {
            sc6(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, 0);
        }
    }
    kv(b"saw_zero_cnt", saw_zero_cnt);
    kv(b"spin_do17_alive_after_echild", alive_after_echild);
    kv(b"spin_do17_extra_pend", extra_pend);
    exit_group(0);
}
