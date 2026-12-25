#![no_std]
#![no_main]
use core::{arch::asm, ffi::CStr, panic::PanicInfo};

#[panic_handler]
fn panic(_: &PanicInfo) -> ! { exit_group(99) }

core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov rdi, rsp",
    "and rsp, -16",
    "call {main}",
    main = sym main,
);

const SYS_WRITE: u64 = 1;
const SYS_CLOSE: u64 = 3;
const SYS_FSTAT: u64 = 5;
const SYS_SCHED_YIELD: u64 = 24;
const SYS_GETPID: u64 = 39;
const SYS_FORK: u64 = 57;
const SYS_WAIT4: u64 = 61;
const SYS_KILL: u64 = 62;
const SYS_SETPGID: u64 = 109;
const SYS_GETPGID: u64 = 121;
const SYS_GETSID: u64 = 124;
const SYS_TKILL: u64 = 200;
const SYS_EXIT_GROUP: u64 = 231;
const SYS_TGKILL: u64 = 234;
const SYS_WAITID: u64 = 247;
const SYS_SET_ROBUST_LIST: u64 = 273;
const SYS_GET_ROBUST_LIST: u64 = 274;
const SYS_PIPE2: u64 = 293;
const SYS_PRLIMIT64: u64 = 302;

const RLIMIT_NOFILE: u64 = 7;
const P_PID: u64 = 1;
const WNOHANG: u64 = 1;
const WEXITED: u64 = 4;
const SIGKILL: u64 = 9;
const SIGUSR1: u64 = 10;

#[repr(C)]
struct Rlimit { soft: u64, hard: u64 }
#[repr(C)]
struct StatX86 {
    dev: u64, ino: u64, nlink: u64, mode: u32, uid: u32, gid: u32, pad0: u32,
    rdev: u64, size: i64, blksize: i64, blocks: i64,
    atime: i64, atime_ns: i64, mtime: i64, mtime_ns: i64, ctime: i64, ctime_ns: i64,
    res: [i64; 3],
}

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
fn print_i64(mut v: i64) {
    if v < 0 { prints(b"-"); v = -v; }
    let mut u = v as u64;
    let mut buf = [0u8; 24];
    let mut i = buf.len();
    loop { i -= 1; buf[i] = b'0' + (u % 10) as u8; u /= 10; if u == 0 { break; } }
    prints(&buf[i..]);
}
fn kv(k: &[u8], v: i64) { prints(k); prints(b"="); print_i64(v); prints(b"\n"); }

fn pipe_ino(fd: i32) -> i64 {
    let mut st = StatX86 {
        dev: 0, ino: 0, nlink: 0, mode: 0, uid: 0, gid: 0, pad0: 0,
        rdev: 0, size: 0, blksize: 0, blocks: 0,
        atime: 0, atime_ns: 0, mtime: 0, mtime_ns: 0, ctime: 0, ctime_ns: 0,
        res: [0; 3],
    };
    sc5(SYS_FSTAT, fd as u64, &raw mut st as u64, 0, 0, 0);
    st.ino as i64
}

fn make_pipes(n: usize) -> (i64, i64) {
    let mut first = 0;
    let mut last = 0;
    for i in 0..n {
        let mut fds = [-1i32; 2];
        sc5(SYS_PIPE2, &raw mut fds as u64, 0, 0, 0, 0);
        if i == 0 { first = pipe_ino(fds[0]); }
        if i + 1 == n { last = pipe_ino(fds[0]); }
        sc5(SYS_CLOSE, fds[0] as u64, 0, 0, 0, 0);
        sc5(SYS_CLOSE, fds[1] as u64, 0, 0, 0, 0);
    }
    (first, last)
}

unsafe fn cstr(p: u64) -> &'static [u8] {
    unsafe { CStr::from_ptr(p as *const _).to_bytes() }
}

extern "C" fn main(stack: *const u64) -> ! {
    let argc = unsafe { *stack as usize };
    let argv = unsafe { stack.add(1) };
    let mode = if argc >= 2 { unsafe { cstr(*argv.add(1)) } } else { b"a" };

    if mode == b"pipe_a" {
        let (first, last) = make_pipes(50);
        kv(b"a_first_ino", first);
        kv(b"a_last_ino", last);
    } else if mode == b"pipe_b" {
        let (first, last) = make_pipes(1);
        kv(b"b_first_ino", first);
        kv(b"b_last_ino", last);
    } else if mode == b"a" {
        // Set PID 1 distinctive robust list and RLIMIT_NOFILE, spawn 8 living children (PIDs 2..=9).
        let lim = Rlimit { soft: 77, hard: 77 };
        sc5(SYS_PRLIMIT64, 0, RLIMIT_NOFILE, &raw const lim as u64, 0, 0);
        static mut HEAD: [u64; 3] = [0; 3];
        sc5(SYS_SET_ROBUST_LIST, &raw mut HEAD as u64, 24, 0, 0, 0);
        let mut kids = [0i64; 8];
        for i in 0..8 {
            let p = sc5(SYS_FORK, 0, 0, 0, 0, 0);
            if p == 0 {
                // Keep child alive across container B's probe window.
                for _ in 0..200_000 { sc5(SYS_SCHED_YIELD, 0, 0, 0, 0, 0); }
                exit_group(0);
            }
            kids[i] = p;
        }
        sc5(SYS_SETPGID, kids[0] as u64, kids[0] as u64, 0, 0, 0);
        kv(b"a_kid0", kids[0]);
        kv(b"a_kid7", kids[7]);
        // Wait for all 8 children (also verifies none were killed by container B's kill(-1, SIGKILL)!).
        let mut ok_exit = 0i64;
        for &k in &kids {
            let mut st = 0u32;
            let r = sc5(SYS_WAIT4, k as u64, &raw mut st as u64, 0, 0, 0);
            if r == k && st == 0 { ok_exit += 1; }
        }
        kv(b"a_kids_clean_exit", ok_exit);
    } else if mode == b"b" {
        // Wait briefly so container A has created PIDs 2..=9.
        for _ in 0..50_000 { sc5(SYS_SCHED_YIELD, 0, 0, 0, 0, 0); }
        let mut own_lim = Rlimit { soft: 0, hard: 0 };
        sc5(SYS_PRLIMIT64, 0, RLIMIT_NOFILE, 0, &raw mut own_lim as u64, 0);
        kv(b"b_own_nofile", own_lim.soft as i64);
        let mut head = 0u64;
        let mut len = 0u64;
        sc5(SYS_GET_ROBUST_LIST, 0, &raw mut head as u64, &raw mut len as u64, 0, 0);
        kv(b"b_own_robust_head", head as i64);
        kv(b"b_pid", sc5(SYS_GETPID, 0, 0, 0, 0, 0));

        let mut bad = 0i64;
        let lim = Rlimit { soft: 50, hard: 50 };
        let mut old = Rlimit { soft: 0, hard: 0 };
        for p in 2..=15i64 {
            if sc5(SYS_KILL, p as u64, 0, 0, 0, 0) != -3 { bad += 1; }
            if sc5(SYS_KILL, p as u64, SIGKILL, 0, 0, 0) != -3 { bad += 1; }
            if sc5(SYS_KILL, (-p) as u64, SIGUSR1, 0, 0, 0) != -3 { bad += 1; }
            if sc5(SYS_TKILL, p as u64, 0, 0, 0, 0) != -3 { bad += 1; }
            if sc5(SYS_TGKILL, p as u64, p as u64, 0, 0, 0) != -3 { bad += 1; }
            if sc5(SYS_GETPGID, p as u64, 0, 0, 0, 0) != -3 { bad += 1; }
            if sc5(SYS_GETSID, p as u64, 0, 0, 0, 0) != -3 { bad += 1; }
            if sc5(SYS_SETPGID, p as u64, p as u64, 0, 0, 0) != -3 { bad += 1; }
            if sc5(SYS_PRLIMIT64, p as u64, RLIMIT_NOFILE, &raw const lim as u64, &raw mut old as u64, 0) != -3 { bad += 1; }
            if sc5(SYS_GET_ROBUST_LIST, p as u64, &raw mut head as u64, &raw mut len as u64, 0, 0) != -3 { bad += 1; }
            let mut st = 0u32;
            if sc5(SYS_WAIT4, p as u64, &raw mut st as u64, WNOHANG, 0, 0) != -10 { bad += 1; }
            if sc5(SYS_WAITID, P_PID, p as u64, 0, WEXITED | WNOHANG, 0) != -10 { bad += 1; }
        }
        kv(b"b_probe_bad", bad);
        // Spawn a child in B that calls kill(-1, SIGKILL) — must not kill A's children!
        let c = sc5(SYS_FORK, 0, 0, 0, 0, 0);
        if c == 0 {
            sc5(SYS_KILL, (-1i64) as u64, SIGKILL, 0, 0, 0);
            exit_group(0);
        }
        let mut st = 0u32;
        sc5(SYS_WAIT4, c as u64, &raw mut st as u64, 0, 0, 0);
        kv(b"b_kill_all_done", 1);
    }
    exit_group(0);
}
