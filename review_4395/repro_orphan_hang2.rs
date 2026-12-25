#![no_std]
#![no_main]
use core::arch::asm;
use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! { exit_group(99); }

const SYS_WRITE: u64 = 1;
const SYS_RT_SIGACTION: u64 = 13;
const SYS_FORK: u64 = 57;
const SYS_WAIT4: u64 = 61;
const SYS_GETPPID: u64 = 110;
const SYS_EXIT_GROUP: u64 = 231;
const SYS_WAITID: u64 = 247;

const SIGCHLD: u64 = 17;
const SIG_IGN: u64 = 1;
const P_PID: u64 = 1;
const WEXITED: u64 = 4;
const WNOWAIT: u64 = 0x0100_0000;

#[repr(C)]
struct SigAction { handler: u64, flags: u64, restorer: u64, mask: u64 }

#[inline(always)]
fn sc5(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!("syscall",
            inlateout("rax") n as i64 => ret,
            in("rdi") a, in("rsi") b, in("rdx") c, in("r10") d, in("r8") e,
            lateout("rcx") _, lateout("r11") _);
    }
    ret
}
fn exit_group(c: u64) -> ! { sc5(SYS_EXIT_GROUP, c, 0, 0, 0, 0); loop {} }
fn prints(s: &[u8]) { sc5(SYS_WRITE, 1, s.as_ptr() as u64, s.len() as u64, 0, 0); }
fn print_u64(mut v: u64) {
    let mut buf = [0u8; 24];
    let mut i = buf.len();
    loop { i -= 1; buf[i] = b'0' + (v % 10) as u8; v /= 10; if v == 0 { break; } }
    prints(&buf[i..]);
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    // PID 1 ignores SIGCHLD (dead_stay = false in Leaving::leaves_some).
    let act = SigAction { handler: SIG_IGN, flags: 0, restorer: 0, mask: 0 };
    sc5(SYS_RT_SIGACTION, SIGCHLD, &raw const act as u64, 0, 8, 0);

    for round in 0..200u64 {
        let p = sc5(SYS_FORK, 0, 0, 0, 0, 0);
        if p == 0 {
            let dact = SigAction { handler: 0, flags: 0, restorer: 0, mask: 0 };
            sc5(SYS_RT_SIGACTION, SIGCHLD, &raw const dact as u64, 0, 8, 0);
            // 200 dead zombies -> leaves_the_rest spans 13 lock holds.
            for _ in 0..200 {
                let d = sc5(SYS_FORK, 0, 0, 0, 0, 0);
                if d == 0 { exit_group(0); }
                sc5(SYS_WAITID, P_PID, d as u64, 0, WEXITED | WNOWAIT, 0);
            }
            // Living child waits until reparented to PID 1, then immediately exits
            // while p is still inside Leaving::leaves_the_rest.
            let l = sc5(SYS_FORK, 0, 0, 0, 0, 0);
            if l == 0 {
                while sc5(SYS_GETPPID, 0, 0, 0, 0, 0) != 1 {}
                exit_group(0);
            }
            exit_group(0);
        }
        let mut st = 0u32;
        sc5(SYS_WAIT4, (-1i64) as u64, &raw mut st as u64, 0, 0, 0);
        prints(b"round="); print_u64(round); prints(b"\n");
    }
    prints(b"done=200\n");
    exit_group(0);
}
