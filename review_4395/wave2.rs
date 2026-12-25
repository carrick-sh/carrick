#![no_std]
#![no_main]

//! Wave 2 adversarial differential probe for carrick slice 2 (#4395).
//! Covers all 64 signal defaults, delivery priorities, sigaltstack, clone edge cases,
//! exact execve ARG_MAX boundaries, prlimit64/memory limits, pipe/fd/poll/writev/readv corners.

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

const SYS_READ: u64 = 0;
const SYS_WRITE: u64 = 1;
const SYS_CLOSE: u64 = 3;
const SYS_FSTAT: u64 = 5;
const SYS_POLL: u64 = 7;
const SYS_MMAP: u64 = 9;
const SYS_MPROTECT: u64 = 10;
const SYS_MUNMAP: u64 = 11;
const SYS_BRK: u64 = 12;
const SYS_RT_SIGACTION: u64 = 13;
const SYS_RT_SIGPROCMASK: u64 = 14;
const SYS_READV: u64 = 19;
const SYS_WRITEV: u64 = 20;
const SYS_PIPE: u64 = 22;
const SYS_SCHED_YIELD: u64 = 24;
const SYS_DUP: u64 = 32;
const SYS_DUP2: u64 = 33;
const SYS_GETPID: u64 = 39;
const SYS_CLONE: u64 = 56;
const SYS_FORK: u64 = 57;
const SYS_EXECVE: u64 = 59;
const SYS_WAIT4: u64 = 61;
const SYS_KILL: u64 = 62;
const SYS_FCNTL: u64 = 72;
const SYS_SETPGID: u64 = 109;
const SYS_GETPPID: u64 = 110;
const SYS_SETSID: u64 = 112;
const SYS_GETPGID: u64 = 121;
const SYS_RT_SIGPENDING: u64 = 127;
const SYS_SIGALTSTACK: u64 = 131;
const SYS_TKILL: u64 = 200;
const SYS_EXIT_GROUP: u64 = 231;
const SYS_WAITID: u64 = 247;
const SYS_DUP3: u64 = 292;
const SYS_PIPE2: u64 = 293;
const SYS_PRLIMIT64: u64 = 302;
const SYS_GETRANDOM: u64 = 318;
const SYS_CLOSE_RANGE: u64 = 436;

const SIGKILL: u64 = 9;
const SIGUSR1: u64 = 10;
const SIGSEGV: u64 = 11;
const SIGUSR2: u64 = 12;
const SIGPIPE: u64 = 13;
const SIGILL: u64 = 4;
const SIGQUIT: u64 = 3;
const SIGABRT: u64 = 6;
const SIGCHLD: u64 = 17;
const SIGSTOP: u64 = 19;
const SIGTSTP: u64 = 20;
const SIG_DFL: u64 = 0;
const SIG_IGN: u64 = 1;
const SIG_BLOCK: u64 = 0;
const SIG_UNBLOCK: u64 = 1;
const SIG_SETMASK: u64 = 2;
const SA_NOCLDWAIT: u64 = 2;
const SS_ONSTACK: u32 = 1;
const SS_DISABLE: u32 = 2;
const SS_AUTODISARM: u32 = 0x8000_0000;

const WNOHANG: u64 = 1;
const WSTOPPED: u64 = 2;
const WEXITED: u64 = 4;
const WNOWAIT: u64 = 0x0100_0000;
const WALL: u64 = 0x4000_0000;
const WCLONE: u64 = 0x8000_0000;
const P_PID: u64 = 1;

const F_DUPFD: u64 = 0;
const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const F_SETPIPE_SZ: u64 = 1031;
const O_NONBLOCK: u64 = 0o4000;
const O_CLOEXEC: u64 = 0o2000000;
const POLLIN: u16 = 1;
const POLLOUT: u16 = 4;

const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const MAP_PRIVATE: u64 = 0x02;
const MAP_FIXED: u64 = 0x10;
const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
const MAP_ANONYMOUS: u64 = 0x20;
const MAP_LOCKED: u64 = 0x2000;

const RLIMIT_CPU: u64 = 0;
const RLIMIT_DATA: u64 = 2;
const RLIMIT_STACK: u64 = 3;
const RLIMIT_NOFILE: u64 = 7;
const RLIMIT_MEMLOCK: u64 = 8;
const RLIMIT_AS: u64 = 9;
const RLIM_INFINITY: u64 = u64::MAX;

const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
const HIGH: u64 = 1u64 << 32;
const BAD_ADDR: u64 = 0xffff_8000_0000_0000;
const USER_END: u64 = 0x0000_7fff_ffff_f000;
const PAGE: usize = 4096;

#[repr(C)]
#[derive(Clone, Copy)]
struct SigAction { handler: u64, flags: u64, restorer: u64, mask: u64 }
#[repr(C)]
#[derive(Clone, Copy)]
struct SigStack { base: u64, flags: u32, pad: u32, len: u64 }
#[repr(C)]
#[derive(Clone, Copy)]
struct Rlimit { soft: u64, hard: u64 }
#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd { fd: i32, events: u16, revents: u16 }
#[repr(C)]
#[derive(Clone, Copy)]
struct Iovec { base: u64, len: u64 }
#[repr(C)]
#[derive(Clone, Copy)]
struct StatX86 {
    dev: u64, ino: u64, nlink: u64, mode: u32, uid: u32, gid: u32, pad0: u32,
    rdev: u64, size: i64, blksize: i64, blocks: i64,
    atime: i64, atime_ns: i64, mtime: i64, mtime_ns: i64, ctime: i64, ctime_ns: i64,
    res: [i64; 3],
}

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
fn sc0(n: u64) -> i64 { sc6(n, 0, 0, 0, 0, 0, 0) }
fn sc1(n: u64, a: u64) -> i64 { sc6(n, a, 0, 0, 0, 0, 0) }
fn sc2(n: u64, a: u64, b: u64) -> i64 { sc6(n, a, b, 0, 0, 0, 0) }
fn sc3(n: u64, a: u64, b: u64, c: u64) -> i64 { sc6(n, a, b, c, 0, 0, 0) }
fn sc4(n: u64, a: u64, b: u64, c: u64, d: u64) -> i64 { sc6(n, a, b, c, d, 0, 0) }
fn sc5(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64) -> i64 { sc6(n, a, b, c, d, e, 0) }

fn exit_group(code: u64) -> ! { sc1(SYS_EXIT_GROUP, code); loop {} }
fn prints(mut b: &[u8]) {
    while !b.is_empty() {
        let r = sc3(SYS_WRITE, 1, b.as_ptr() as u64, b.len() as u64);
        if r <= 0 { return; }
        b = &b[r as usize..];
    }
}
fn print_i64(v: i64) {
    let mut buf = [0u8; 32];
    let mut i = buf.len();
    let neg = v < 0;
    let mut x = v.unsigned_abs();
    loop { i -= 1; buf[i] = b'0' + (x % 10) as u8; x /= 10; if x == 0 { break; } }
    if neg { i -= 1; buf[i] = b'-'; }
    prints(&buf[i..]);
}
fn print_hex(mut v: u64) {
    prints(b"0x");
    let mut buf = [0u8; 16];
    let mut i = buf.len();
    const H: &[u8] = b"0123456789abcdef";
    loop { i -= 1; buf[i] = H[(v & 0xf) as usize]; v >>= 4; if v == 0 { break; } }
    prints(&buf[i..]);
}
fn kv(k: &[u8], v: i64) { prints(k); prints(b"="); print_i64(v); prints(b"\n"); }
fn kvh(k: &[u8], v: u64) { prints(k); prints(b"="); print_hex(v); prints(b"\n"); }

fn pipe2(flags: u64) -> (i32, i32) {
    let mut fds = [-1i32, -1i32];
    sc2(SYS_PIPE2, &raw mut fds as u64, flags);
    (fds[0], fds[1])
}
fn sig_action(sig: u64, handler: u64, flags: u64) {
    let a = SigAction { handler, flags, restorer: 0, mask: 0 };
    sc4(SYS_RT_SIGACTION, sig, &raw const a as u64, 0, 8);
}
fn sig_block(bits: u64) { sc4(SYS_RT_SIGPROCMASK, SIG_BLOCK, &raw const bits as u64, 0, 8); }
fn sig_unblock(bits: u64) { sc4(SYS_RT_SIGPROCMASK, SIG_UNBLOCK, &raw const bits as u64, 0, 8); }
fn sig_pending() -> u64 {
    let mut p = 0u64;
    sc2(SYS_RT_SIGPENDING, &raw mut p as u64, 8);
    p
}
fn wait_st(pid: i64, opts: u64) -> (i64, u32) {
    let mut st = 0u32;
    let r = sc4(SYS_WAIT4, pid as u64, &raw mut st as u64, opts, 0);
    (r, st & !0x80)
}
fn in_child(f: impl FnOnce()) -> u32 {
    let p = sc0(SYS_FORK);
    if p == 0 { f(); exit_group(0); }
    let (_, st) = wait_st(p, WALL | WSTOPPED);
    if st & 0xff == 0x7f {
        sc2(SYS_KILL, p as u64, SIGKILL);
        wait_st(p, WALL);
    }
    st
}
fn mmap_anon(len: usize) -> u64 {
    sc6(SYS_MMAP, 0, len as u64, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX, 0) as u64
}
fn fmt_u64_cstr(mut v: u64, buf: &mut [u8; 24]) -> u64 {
    let mut i = buf.len() - 1;
    buf[i] = 0;
    loop { i -= 1; buf[i] = b'0' + (v % 10) as u8; v /= 10; if v == 0 { break; } }
    buf[i..].as_ptr() as u64
}
fn parse_u64(s: &[u8]) -> u64 {
    let mut v = 0u64;
    for &b in s { if !(b'0'..=b'9').contains(&b) { break; } v = v * 10 + (b - b'0') as u64; }
    v
}

// 1. ALL 64 signals default action (via kill) + delivery priority!
fn w2_all_signals() {
    for sig in 1..=64u64 {
        if (19..=22).contains(&sig) { continue; }
        let st = in_child(|| {
            let my = sc0(SYS_GETPID) as u64;
            sc2(SYS_KILL, my, sig);
            exit_group(77);
        });
        prints(b"sigdfl ");
        print_i64(sig as i64);
        kvh(b" st", st as u64);
    }
    // Priority tests (unblocking multiple pending signals at once)
    let prio = |label: &[u8], ops: &[(bool, u64)]| {
        let st = in_child(|| {
            let my = sc0(SYS_GETPID) as u64;
            let mut mask = 0u64;
            for &(_, s) in ops { mask |= 1u64 << (s - 1); }
            sig_block(mask);
            for &(is_thread, s) in ops {
                if is_thread { sc2(SYS_TKILL, my, s); } else { sc2(SYS_KILL, my, s); }
            }
            sig_unblock(mask);
            exit_group(77);
        });
        kvh(label, st as u64);
    };
    prio(b"prio_p_usr1_t_usr2", &[(false, SIGUSR1), (true, SIGUSR2)]);
    prio(b"prio_p_usr2_t_usr1", &[(false, SIGUSR2), (true, SIGUSR1)]);
    prio(b"prio_t_usr1_t_segv", &[(true, SIGUSR1), (true, SIGSEGV)]);
    prio(b"prio_t_usr1_p_segv", &[(true, SIGUSR1), (false, SIGSEGV)]);
    prio(b"prio_t_ill_t_segv", &[(true, SIGILL), (true, SIGSEGV)]);
    prio(b"prio_p_quit_p_abrt", &[(false, SIGQUIT), (false, SIGABRT)]);
    prio(b"prio_p_usr1_p_quit", &[(false, SIGUSR1), (false, SIGQUIT)]);
    prio(b"prio_t_usr1_p_ill", &[(true, SIGUSR1), (false, SIGILL)]);
    // Same signal sent via kill AND tkill? Check unblocking order
    let st = in_child(|| {
        let my = sc0(SYS_GETPID) as u64;
        sig_block(1u64 << (SIGUSR1 - 1));
        sig_action(SIGUSR1, SIG_IGN, 0);
        sc2(SYS_KILL, my, SIGUSR1);
        sc2(SYS_TKILL, my, SIGUSR1);
        kvh(b"both_ign_blk_pend", sig_pending());
        sig_action(SIGUSR1, SIG_DFL, 0);
        kvh(b"both_dfl_still_pend", sig_pending());
    });
    kvh(b"both_dfl_st", st as u64);
}

// 2. sigaltstack fresh (run right after execve!)
fn w2_sigaltstack_fresh() {
    let mut s = SigStack { base: 0, flags: 0, pad: 0, len: 0 };
    let sp: u64;
    unsafe { asm!("mov {}, rsp", out(reg) sp) };
    let ad = SigStack { base: sp - 4096, flags: SS_AUTODISARM, pad: 0, len: 16384 };
    kv(b"ssf_ad_set", sc2(SYS_SIGALTSTACK, &raw const ad as u64, 0));
    sc2(SYS_SIGALTSTACK, 0, &raw mut s as u64);
    kvh(b"ssf_ad_in_flags", s.flags as u64);
    let dis = SigStack { base: 0, flags: SS_DISABLE, pad: 0, len: 0 };
    kv(b"ssf_ad_disable", sc2(SYS_SIGALTSTACK, &raw const dis as u64, 0));
    sc2(SYS_SIGALTSTACK, 0, &raw mut s as u64);
    kvh(b"ssf_after_dis_flags", s.flags as u64);
    let sz2047 = SigStack { base: 0x10000, flags: 0, pad: 0, len: 2047 };
    let sz2048 = SigStack { base: 0x10000, flags: 0, pad: 0, len: 2048 };
    kv(b"ssf_2047", sc2(SYS_SIGALTSTACK, &raw const sz2047 as u64, 0));
    kv(b"ssf_2048", sc2(SYS_SIGALTSTACK, &raw const sz2048 as u64, 0));
    let f3 = SigStack { base: 0x10000, flags: 3, pad: 0, len: 16384 };
    let f4 = SigStack { base: 0x10000, flags: 4, pad: 0, len: 16384 };
    let fad3 = SigStack { base: 0x10000, flags: SS_AUTODISARM | 3, pad: 0, len: 16384 };
    let fad2 = SigStack { base: 0x10000, flags: SS_AUTODISARM | SS_DISABLE, pad: 0, len: 16384 };
    let fad1 = SigStack { base: 0x10000, flags: SS_AUTODISARM | SS_ONSTACK, pad: 0, len: 16384 };
    kv(b"ssf_f3", sc2(SYS_SIGALTSTACK, &raw const f3 as u64, 0));
    kv(b"ssf_f4", sc2(SYS_SIGALTSTACK, &raw const f4 as u64, 0));
    kv(b"ssf_fad3", sc2(SYS_SIGALTSTACK, &raw const fad3 as u64, 0));
    kv(b"ssf_fad2", sc2(SYS_SIGALTSTACK, &raw const fad2 as u64, 0));
    kv(b"ssf_fad1", sc2(SYS_SIGALTSTACK, &raw const fad1 as u64, 0));
    sc2(SYS_SIGALTSTACK, 0, &raw mut s as u64);
    kvh(b"ssf_fad1_read", s.flags as u64);
    // sp == base + len + 1 (not onstack!)
    let sp2: u64;
    unsafe { asm!("mov {}, rsp", out(reg) sp2) };
    let below = SigStack { base: sp2 - 16385, flags: 0, pad: 0, len: 16384 };
    sc2(SYS_SIGALTSTACK, &raw const below as u64, 0);
    sc2(SYS_SIGALTSTACK, 0, &raw mut s as u64);
    kvh(b"ssf_below_flags", s.flags as u64);
}

// 3. clone extra edge cases
fn w2_clone_extra(exec_path: u64, env: u64) {
    // Non-init clone(SIGSTOP) — does parent stop or ignore?
    let st = in_child(|| {
        let c = sc5(SYS_CLONE, SIGSTOP, 0, 0, 0, 0);
        if c == 0 { exit_group(1); }
        let (r, cst) = wait_st(c, WCLONE);
        kv(b"noninit_clone_sigstop_reaped", (r == c) as i64);
        kvh(b"noninit_clone_sigstop_cst", cst as u64);
        exit_group(5);
    });
    kvh(b"noninit_clone_sigstop_pst", st as u64);

    // clone(SIGUSR1) with SIGUSR1 ignored (NOT blocked): child stays zombie!
    in_child(|| {
        sig_action(SIGUSR1, SIG_IGN, 0);
        let c = sc5(SYS_CLONE, SIGUSR1, 0, 0, 0, 0);
        if c == 0 { exit_group(6); }
        let (r, cst) = wait_st(c, WCLONE);
        kv(b"clone_usr1_ign_stays", (r == c) as i64);
        kvh(b"clone_usr1_ign_cst", cst as u64);
    });

    // clone(SIGUSR1) + parent ignores SIGCHLD + parent calls execve -> child exits -> auto-reaped!
    in_child(|| {
        let (rfd, wfd) = pipe2(0);
        sig_action(SIGCHLD, SIG_IGN, 0);
        let c = sc5(SYS_CLONE, SIGUSR1, 0, 0, 0, 0);
        if c == 0 {
            let mut b = [0u8; 1];
            sc3(SYS_READ, rfd as u64, b.as_mut_ptr() as u64, 1);
            exit_group(7);
        }
        let mut cb = [0u8; 24];
        let mut wb = [0u8; 24];
        let av = [c"/wave2".as_ptr() as u64, c"after_exec_ign".as_ptr() as u64, fmt_u64_cstr(c as u64, &mut cb), fmt_u64_cstr(wfd as u64, &mut wb), 0];
        sc3(SYS_EXECVE, exec_path, av.as_ptr() as u64, env);
        exit_group(99);
    });

    // clone(SIGUSR1) + parent calls execve -> plain wait4(-1, WNOHANG) does NOT see child, WCLONE DOES!
    in_child(|| {
        let (rfd, wfd) = pipe2(0);
        let c = sc5(SYS_CLONE, SIGUSR1, 0, 0, 0, 0);
        if c == 0 {
            let mut b = [0u8; 1];
            sc3(SYS_READ, rfd as u64, b.as_mut_ptr() as u64, 1);
            exit_group(8);
        }
        let mut cb = [0u8; 24];
        let mut wb = [0u8; 24];
        let av = [c"/wave2".as_ptr() as u64, c"after_exec_vis".as_ptr() as u64, fmt_u64_cstr(c as u64, &mut cb), fmt_u64_cstr(wfd as u64, &mut wb), 0];
        sc3(SYS_EXECVE, exec_path, av.as_ptr() as u64, env);
        exit_group(99);
    });

    // clone(64) blocked
    in_child(|| {
        sig_block(1u64 << 63);
        let c = sc5(SYS_CLONE, 64, 0, 0, 0, 0);
        if c == 0 { exit_group(9); }
        let (r, _) = wait_st(c, WCLONE);
        kv(b"clone_64_ok", (r == c) as i64);
        kvh(b"clone_64_pend", sig_pending());
    });

    // clone(SIGCHLD, bad stack) -> parent succeeds, child faults SIGSEGV
    let c = sc5(SYS_CLONE, SIGCHLD, BAD_ADDR, 0, 0, 0);
    if c == 0 { exit_group(99); }
    let (r, st) = wait_st(c, 0);
    kv(b"clone_badstack_ok", (r == c) as i64);
    kvh(b"clone_badstack_st", st as u64);

    // clone(SIGCHLD, unaligned stack)
    let stk = mmap_anon(8192);
    let c = sc5(SYS_CLONE, SIGCHLD, stk + 8191, 0, 0, 0);
    if c == 0 { exit_group(12); }
    let (r, st) = wait_st(c, 0);
    kv(b"clone_oddstack_ok", (r == c) as i64);
    kvh(b"clone_oddstack_st", st as u64);

    // clone(0) orphan -> PID 1 gets SIGCHLD and sees it with plain wait4
    sig_block(1u64 << (SIGCHLD - 1));
    let p = sc0(SYS_FORK);
    if p == 0 {
        let g = sc5(SYS_CLONE, 0, 0, 0, 0, 0);
        if g == 0 {
            for _ in 0..20 { sc0(SYS_SCHED_YIELD); }
            exit_group(13);
        }
        exit_group(14);
    }
    wait_st(p, 0);
    let (gr, gst) = wait_st(-1, 0);
    kv(b"orphan_clone0_plain_ok", (gr > 0) as i64);
    kvh(b"orphan_clone0_st", gst as u64);
    kvh(b"orphan_clone0_pend", sig_pending());
    sig_unblock(1u64 << (SIGCHLD - 1));

    // clone(SIGCHLD) with CLONE_PARENT_SETTID alone -> ENOSYS on carrick
    let _ = CLONE_PARENT_SETTID;
}

// 4. execve exact ARG_MAX boundaries & error order & >128 fds
fn w2_exec_edges(exec_path: u64, env: u64) {
    // Allocate 7 MiB buffer for huge argv tests
    let pool = mmap_anon(7 * 1024 * 1024);
    let chunk = 128 * 1024 - 1; // MAX_ARG_STRLEN - 1
    // Fill chunks of 128 KiB
    let nchunks = 52;
    let mut ptrs = [0u64; 64];
    for i in 0..nchunks {
        let base = pool + (i * 128 * 1024) as u64;
        unsafe {
            for j in 0..chunk { (base as *mut u8).add(j).write(b'a'); }
            (base as *mut u8).add(chunk).write(0);
        }
        ptrs[i] = base;
    }

    // Check RLIMIT_STACK = 4096 exact boundary: path + empty arg + buf
    let path_len = unsafe { CStr::from_ptr(exec_path as *const _).to_bytes_with_nul().len() };
    let try_slim_len = |slim: u64, total_str_bytes: usize| -> i64 {
        let buf = pool + (6 * 1024 * 1024) as u64;
        let slen = total_str_bytes - path_len; // includes NUL for arg1 and arg0="e" (2)
        if slen < 10 || slen > 131072 { return -999; }
        let arg1_bytes = slen - 2; // arg0="e\0" (2 bytes), arg1 has arg1_bytes incl NUL
        unsafe {
            for j in 0..(arg1_bytes - 1) { (buf as *mut u8).add(j).write(b'b'); }
            (buf as *mut u8).add(arg1_bytes - 1).write(0);
        }
        let lim = Rlimit { soft: slim, hard: RLIM_INFINITY };
        let st = in_child(|| {
            sc4(SYS_PRLIMIT64, 0, RLIMIT_STACK, &raw const lim as u64, 0);
            let av = [c"e".as_ptr() as u64, buf, 0];
            let r = sc3(SYS_EXECVE, exec_path, av.as_ptr() as u64, 0);
            exit_group(if r == 0 { 0 } else { (-r) as u64 });
        });
        (st >> 8) as i64
    };
    // Exact boundary at RLIMIT_STACK=4096: behind = 4096 - 8 = 4088!
    kv(b"ex_4096_at_4087", try_slim_len(4096, 4087));
    kv(b"ex_4096_at_4088", try_slim_len(4096, 4088));
    kv(b"ex_4096_at_4089", try_slim_len(4096, 4089));
    // Exact boundary at RLIMIT_STACK=8192: behind = 8184!
    kv(b"ex_8192_at_8184", try_slim_len(8192, 8184));
    kv(b"ex_8192_at_8185", try_slim_len(8192, 8185));

    // RLIMIT_STACK = RLIM_INFINITY: test 2.0 MiB, 5.9 MiB, 6.1 MiB!
    let try_huge = |slim: u64, chunks: usize| -> i64 {
        let mut av = [0u64; 64];
        av[0] = c"e".as_ptr() as u64;
        for i in 0..chunks { av[1 + i] = ptrs[i]; }
        av[1 + chunks] = 0;
        let lim = Rlimit { soft: slim, hard: RLIM_INFINITY };
        let st = in_child(|| {
            sc4(SYS_PRLIMIT64, 0, RLIMIT_STACK, &raw const lim as u64, 0);
            let r = sc3(SYS_EXECVE, exec_path, av.as_ptr() as u64, 0);
            exit_group(if r == 0 { 0 } else { (-r) as u64 });
        });
        (st >> 8) as i64
    };
    kv(b"ex_8m_15ch", try_huge(8 << 20, 15));  // ~1.875 MiB
    kv(b"ex_8m_16ch", try_huge(8 << 20, 16));  // 2 MiB + path -> E2BIG!
    kv(b"ex_inf_17ch", try_huge(RLIM_INFINITY, 17)); // ~2.125 MiB
    kv(b"ex_inf_47ch", try_huge(RLIM_INFINITY, 47)); // ~5.875 MiB
    kv(b"ex_inf_49ch", try_huge(RLIM_INFINITY, 49)); // ~6.125 MiB

    // Error ordering: envp before argv!
    let too_long = ptrs[0];
    unsafe { (too_long as *mut u8).add(chunk).write(b'a'); (too_long as *mut u8).add(chunk + 1).write(0); }
    let bad_list = [BAD_ADDR, 0];
    let long_list = [too_long, 0];
    let bad_then_long = [BAD_ADDR, too_long, 0];
    let long_then_bad = [too_long, BAD_ADDR, 0];
    kv(b"ex_env_long_arg_bad", sc3(SYS_EXECVE, exec_path, bad_list.as_ptr() as u64, long_list.as_ptr() as u64));
    kv(b"ex_env_bad_arg_long", sc3(SYS_EXECVE, exec_path, long_list.as_ptr() as u64, bad_list.as_ptr() as u64));
    kv(b"ex_env_bad_then_long", sc3(SYS_EXECVE, exec_path, 0, bad_then_long.as_ptr() as u64));
    kv(b"ex_env_long_then_bad", sc3(SYS_EXECVE, exec_path, 0, long_then_bad.as_ptr() as u64));
    kv(b"ex_bad_argvlist_long_env", sc3(SYS_EXECVE, exec_path, BAD_ADDR, long_list.as_ptr() as u64));
    kv(b"ex_empty_argv_bad_envlist", sc3(SYS_EXECVE, exec_path, 0, BAD_ADDR));
    unsafe { (too_long as *mut u8).add(chunk).write(0); }

    // String & pointer list crossing page boundary into unmapped page
    let pg = mmap_anon(2 * PAGE);
    sc2(SYS_MUNMAP, pg + PAGE as u64, PAGE as u64);
    let end_p = pg + PAGE as u64;
    unsafe {
        ((end_p - 1) as *mut u8).write(0);
    }
    kv(b"ex_path_nul_at_end", sc3(SYS_EXECVE, end_p - 1, 0, 0));
    unsafe { ((end_p - 1) as *mut u8).write(b'x'); }
    kv(b"ex_path_cross_hole", sc3(SYS_EXECVE, end_p - 1, 0, 0));
    let hole_arg = [end_p - 1, 0];
    kv(b"ex_arg_cross_hole", sc3(SYS_EXECVE, exec_path, hole_arg.as_ptr() as u64, 0));
    unsafe { ((end_p - 8) as *mut u64).write(c"e".as_ptr() as u64); }
    kv(b"ex_argv_list_cross_hole", sc3(SYS_EXECVE, exec_path, end_p - 8, 0));

    // >128 open fds across execve + fd 500 surviving lowered RLIMIT_NOFILE
    in_child(|| {
        for fd in 10..210u64 {
            sc2(SYS_DUP2, 0, fd);
            if fd & 1 == 0 {
                sc3(SYS_FCNTL, fd, F_SETFD, 1);
            }
        }
        sc2(SYS_DUP2, 0, 500);
        let lim = Rlimit { soft: 20, hard: 1024 };
        sc4(SYS_PRLIMIT64, 0, RLIMIT_NOFILE, &raw const lim as u64, 0);
        let av = [c"check_fds".as_ptr() as u64, 0];
        sc3(SYS_EXECVE, exec_path, av.as_ptr() as u64, env);
        exit_group(99);
    });
}

// 5. prlimit64 / memory / MAP_LOCKED / RLIMIT_NOFILE=0 / RLIMIT_CPU
fn w2_limits_mem() {
    in_child(|| {
        let z = Rlimit { soft: 0, hard: 0 };
        sc4(SYS_PRLIMIT64, 0, RLIMIT_DATA, &raw const z as u64, 0);
        kv(b"lim_d0_mmap_rw", sc6(SYS_MMAP, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX, 0));
        let ro = sc6(SYS_MMAP, 0, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX, 0);
        kv(b"lim_d0_mmap_ro_ok", (ro > 0) as i64);
        kv(b"lim_d0_mprot_rw", sc3(SYS_MPROTECT, ro as u64, 4096, PROT_READ | PROT_WRITE));
        let rep = sc6(SYS_MMAP, ro as u64, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, u64::MAX, 0);
        kv(b"lim_d0_fixed_over_ro_ok", (rep == ro) as i64);
    });
    in_child(|| {
        let ml = Rlimit { soft: 4096, hard: 4096 };
        sc4(SYS_PRLIMIT64, 0, RLIMIT_MEMLOCK, &raw const ml as u64, 0);
        kv(b"ml4k_mmap_8k", sc6(SYS_MMAP, 0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_LOCKED, u64::MAX, 0));
        let ok = sc6(SYS_MMAP, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_LOCKED, u64::MAX, 0);
        kv(b"ml4k_mmap_4k_ok", (ok > 0) as i64);
        let ml0 = Rlimit { soft: 0, hard: 0 };
        sc4(SYS_PRLIMIT64, 0, RLIMIT_MEMLOCK, &raw const ml0 as u64, 0);
        kv(b"ml0_noreplace_over_exist", sc6(SYS_MMAP, ok as u64, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_LOCKED | MAP_FIXED_NOREPLACE, u64::MAX, 0));
        kv(b"ml0_nonanon_fd0", sc6(SYS_MMAP, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_LOCKED, 0, 0));
    });
    in_child(|| {
        let old_bad = Rlimit { soft: 100, hard: 50 };
        kv(b"prl_bad_and_badold", sc4(SYS_PRLIMIT64, 0, RLIMIT_NOFILE, &raw const old_bad as u64, BAD_ADDR));
        let mut r = Rlimit { soft: 0, hard: 0 };
        kv(b"prl_res16", sc4(SYS_PRLIMIT64, 0, 16, 0, &raw mut r as u64));
        kv(b"prl_resm1", sc4(SYS_PRLIMIT64, 0, (-1i64) as u64, 0, &raw mut r as u64));
        let cpu_ok = Rlimit { soft: 1u64 << 32, hard: 1u64 << 32 };
        let cpu_up = Rlimit { soft: 1u64 << 32, hard: (1u64 << 32) + 1 };
        kv(b"prl_cpu_eq", sc4(SYS_PRLIMIT64, 0, RLIMIT_CPU, &raw const cpu_ok as u64, 0));
        kv(b"prl_cpu_eq_again", sc4(SYS_PRLIMIT64, 0, RLIMIT_CPU, &raw const cpu_ok as u64, 0));
        kv(b"prl_cpu_up", sc4(SYS_PRLIMIT64, 0, RLIMIT_CPU, &raw const cpu_up as u64, 0));
    });
    // RLIMIT_NOFILE = 0
    in_child(|| {
        let z = Rlimit { soft: 0, hard: 0 };
        sc4(SYS_PRLIMIT64, 0, RLIMIT_NOFILE, &raw const z as u64, 0);
        kv(b"nf0_dup0", sc1(SYS_DUP, 0));
        let mut fds = [0i32; 2];
        kv(b"nf0_pipe", sc1(SYS_PIPE, fds.as_mut_ptr() as u64));
        kv(b"nf0_fdupfd0", sc3(SYS_FCNTL, 0, F_DUPFD, 0));
        let mut pfd = [PollFd { fd: 0, events: POLLIN, revents: 0 }];
        kv(b"nf0_poll0", sc3(SYS_POLL, pfd.as_mut_ptr() as u64, 0, 0));
        kv(b"nf0_poll1", sc3(SYS_POLL, pfd.as_mut_ptr() as u64, 1, 0));
        kv(b"nf0_dup2_1_0", sc2(SYS_DUP2, 1, 0));
        kv(b"nf0_dup2_1_1", sc2(SYS_DUP2, 1, 1));
        kv(b"nf0_close0", sc1(SYS_CLOSE, 0));
    });
    // Parent changes child's RLIMIT_NOFILE remotely!
    let (rfd, wfd) = pipe2(0);
    let (rfd2, wfd2) = pipe2(0);
    let c = sc0(SYS_FORK);
    if c == 0 {
        let mut b = [0u8; 1];
        sc3(SYS_READ, rfd as u64, b.as_mut_ptr() as u64, 1);
        let mut lim = Rlimit { soft: 0, hard: 0 };
        sc4(SYS_PRLIMIT64, 0, RLIMIT_NOFILE, 0, &raw mut lim as u64);
        kv(b"remote_child_nofile_soft", lim.soft as i64);
        kv(b"remote_child_dup2_over", sc2(SYS_DUP2, 0, 20));
        sc3(SYS_WRITE, wfd2 as u64, b"1".as_ptr() as u64, 1);
        exit_group(0);
    }
    let lim10 = Rlimit { soft: 10, hard: 100 };
    kv(b"remote_set_nofile", sc4(SYS_PRLIMIT64, c as u64, RLIMIT_NOFILE, &raw const lim10 as u64, 0));
    sc3(SYS_WRITE, wfd as u64, b"1".as_ptr() as u64, 1);
    let mut b = [0u8; 1];
    sc3(SYS_READ, rfd2 as u64, b.as_mut_ptr() as u64, 1);
    wait_st(c, 0);
    sc1(SYS_CLOSE, rfd as u64); sc1(SYS_CLOSE, wfd as u64);
    sc1(SYS_CLOSE, rfd2 as u64); sc1(SYS_CLOSE, wfd2 as u64);
    // RLIMIT_AS replacing same-size mapping vs larger
    in_child(|| {
        let mut cur = Rlimit { soft: 0, hard: 0 };
        let a = sc6(SYS_MMAP, 0, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX, 0);
        // Set RLIMIT_AS to 1 byte (can't map new, can't exceed)
        let tiny = Rlimit { soft: 1, hard: 1 };
        sc4(SYS_PRLIMIT64, 0, RLIMIT_AS, &raw const tiny as u64, &raw mut cur as u64);
        kv(b"as1_mmap_new", sc6(SYS_MMAP, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX, 0));
        // Overwriting same range when already over RLIMIT_AS still fails ENOMEM because has.addresses > 1
        kv(b"as1_mmap_replace", sc6(SYS_MMAP, a as u64, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, u64::MAX, 0));
        // mprotect RO->RW when RLIMIT_AS exceeded AND RLIMIT_DATA=0!
        sc3(SYS_MPROTECT, a as u64, 4096, PROT_READ);
        let z = Rlimit { soft: 0, hard: 0 };
        sc4(SYS_PRLIMIT64, 0, RLIMIT_DATA, &raw const z as u64, 0);
        kv(b"as1_d0_mprot_rw", sc3(SYS_MPROTECT, a as u64, 4096, PROT_READ | PROT_WRITE));
    });
    let _ = SYS_BRK;
}

// 6. More pipe, fd, poll, writev, readv, sigpipe, fstat corners
fn w2_io_corners() {
    let big = mmap_anon(8192);
    let mut rb = [0u8; 8192];
    // Pipe page packing boundaries
    let (rfd, wfd) = pipe2(O_NONBLOCK);
    sc3(SYS_FCNTL, wfd as u64, F_SETPIPE_SZ, 4096);
    kv(b"pack_100a", sc3(SYS_WRITE, wfd as u64, big, 100));
    kv(b"pack_100b", sc3(SYS_WRITE, wfd as u64, big, 100));
    kv(b"pack_3000", sc3(SYS_WRITE, wfd as u64, big, 3000));
    kv(b"pack_5000_fail", sc3(SYS_WRITE, wfd as u64, big, 5000));
    kv(b"pack_4992_fit", sc3(SYS_WRITE, wfd as u64, big, 4992));
    kv(b"pack_read_100", sc3(SYS_READ, rfd as u64, rb.as_mut_ptr() as u64, 100));
    kv(b"pack_write_1_nowrap", sc3(SYS_WRITE, wfd as u64, big, 1));
    kv(b"pack_read_rest", sc3(SYS_READ, rfd as u64, rb.as_mut_ptr() as u64, 8192));
    // write 0 on full nonblock pipe, read 0 on empty nonblock pipe
    sc3(SYS_WRITE, wfd as u64, big, 4096);
    kv(b"nb_full_wr0", sc3(SYS_WRITE, wfd as u64, big, 0));
    sc3(SYS_READ, rfd as u64, rb.as_mut_ptr() as u64, 4096);
    kv(b"nb_empty_rd0", sc3(SYS_READ, rfd as u64, rb.as_mut_ptr() as u64, 0));
    sc1(SYS_CLOSE, rfd as u64); sc1(SYS_CLOSE, wfd as u64);

    // 2-page pipe: write 100, write 4000 (doesn't fit 3996), check shrink to 4096 -> EBUSY
    let (rfd, wfd) = pipe2(O_NONBLOCK);
    sc3(SYS_FCNTL, wfd as u64, F_SETPIPE_SZ, 8192);
    sc3(SYS_WRITE, wfd as u64, big, 100);
    sc3(SYS_WRITE, wfd as u64, big, 4000);
    kv(b"two_page_shrink_ebusy", sc3(SYS_FCNTL, wfd as u64, F_SETPIPE_SZ, 4096));
    sc1(SYS_CLOSE, rfd as u64); sc1(SYS_CLOSE, wfd as u64);

    // SIGPIPE check on write(broken, NULL, 1) when SIGPIPE blocked
    in_child(|| {
        sig_block(1u64 << (SIGPIPE - 1));
        let (rfd, wfd) = pipe2(0);
        sc1(SYS_CLOSE, rfd as u64);
        kv(b"sp_null1_ret", sc3(SYS_WRITE, wfd as u64, 0, 1));
        kvh(b"sp_null1_pend", sig_pending());
        sc1(SYS_CLOSE, wfd as u64);
    });

    // Shared flags vs per-fd cloexec & pipe r/w independence
    let (rfd, wfd) = pipe2(0);
    let dw = sc1(SYS_DUP, wfd as u64);
    sc3(SYS_FCNTL, dw as u64, F_SETFL, O_NONBLOCK);
    sc3(SYS_FCNTL, dw as u64, F_SETFD, 1);
    kvh(b"dup_w_fl", sc2(SYS_FCNTL, wfd as u64, F_GETFL) as u64);
    kvh(b"dup_r_fl", sc2(SYS_FCNTL, rfd as u64, F_GETFL) as u64);
    kv(b"dup_w_fd", sc2(SYS_FCNTL, wfd as u64, F_GETFD));
    kv(b"dup_dw_fd", sc2(SYS_FCNTL, dw as u64, F_GETFD));
    // fstat same ino for both ends, different for second pipe
    let mut s1 = [0u8; 144];
    let mut s2 = [0u8; 144];
    let mut s3 = [0u8; 144];
    let (r2, w2) = pipe2(0);
    sc2(SYS_FSTAT, rfd as u64, s1.as_mut_ptr() as u64);
    sc2(SYS_FSTAT, wfd as u64, s2.as_mut_ptr() as u64);
    sc2(SYS_FSTAT, r2 as u64, s3.as_mut_ptr() as u64);
    let st1 = unsafe { *(s1.as_ptr() as *const StatX86) };
    let st2 = unsafe { *(s2.as_ptr() as *const StatX86) };
    let st3 = unsafe { *(s3.as_ptr() as *const StatX86) };
    kv(b"pipe_same_dev", (st1.dev == st2.dev) as i64);
    kv(b"pipe_same_ino", (st1.ino == st2.ino) as i64);
    kv(b"pipe_diff_ino", (st1.ino != st3.ino) as i64);
    sc1(SYS_CLOSE, dw as u64); sc1(SYS_CLOSE, rfd as u64); sc1(SYS_CLOSE, wfd as u64);
    sc1(SYS_CLOSE, r2 as u64); sc1(SYS_CLOSE, w2 as u64);

    // Upper bits & negative args on close/dup/dup2/dup3/fcntl/close_range/pipe
    kv(b"close_m1", sc1(SYS_CLOSE, (-1i64) as u64));
    kv(b"dup_m1", sc1(SYS_DUP, (-1i64) as u64));
    let dh = sc1(SYS_DUP, HIGH | 0);
    kv(b"dup_high0_ok", (dh >= 3) as i64);
    kv(b"close_high", sc1(SYS_CLOSE, HIGH | dh as u64));
    kv(b"close_twice", sc1(SYS_CLOSE, dh as u64));
    kv(b"dup2_high", sc2(SYS_DUP2, HIGH | 0, HIGH | 50));
    kv(b"dup3_high_same", sc3(SYS_DUP3, 0, HIGH | 0, 0));
    kv(b"dup3_high_flag0", sc3(SYS_DUP3, 0, 50, HIGH));
    kv(b"dup3_high_flag1", sc3(SYS_DUP3, 0, 50, HIGH | 1));
    kv(b"fcntl_high_cmd", sc2(SYS_FCNTL, 0, HIGH | F_GETFD));
    kv(b"cr_0_0_not_closing_all", sc3(SYS_CLOSE_RANGE, 50, 50, 0));
    kv(b"cr_high_50", sc3(SYS_CLOSE_RANGE, HIGH | 50, HIGH | 50, 0));
    kv(b"pipe_badptr", sc1(SYS_PIPE, BAD_ADDR));
    in_child(|| {
        let z = Rlimit { soft: 0, hard: 0 };
        sc4(SYS_PRLIMIT64, 0, RLIMIT_NOFILE, &raw const z as u64, 0);
        kv(b"pipe_emfile_badptr", sc1(SYS_PIPE, BAD_ADDR));
    });

    // read/write at USER_END, len=0, len=1<<63, wrong direction
    kv(b"rd_stdout_0", sc3(SYS_READ, 1, big, 0));
    kv(b"wr_stdin_0", sc3(SYS_WRITE, 0, big, 0));
    kv(b"rd_stdin_neg", sc3(SYS_READ, 0, big, 1u64 << 63));
    kv(b"wr_stdout_neg", sc3(SYS_WRITE, 1, big, 1u64 << 63));
    kv(b"rd_stdin_userend_0", sc3(SYS_READ, 0, USER_END, 0));
    kv(b"rd_stdin_userend_1", sc3(SYS_READ, 0, USER_END, 1));
    kv(b"wr_stdout_userend_0", sc3(SYS_WRITE, 1, USER_END, 0));
    kv(b"wr_stdout_userend_1", sc3(SYS_WRITE, 1, USER_END, 1));
    // readv/writev > 0x7fff_f000 on /dev/null
    let big_iov = [Iovec { base: 0, len: 0x4000_0000 }, Iovec { base: 0, len: 0x4000_0000 }];
    kvh(b"rdv_cap", sc3(SYS_READV, 0, big_iov.as_ptr() as u64, 2) as u64);
    kv(b"rdv_cnt_m1", sc3(SYS_READV, 0, 0, (-1i64) as u64));
    kv(b"wrv_cnt_high0", sc3(SYS_WRITEV, 1, 0, HIGH));
    kv(b"wrv_cnt_high1025", sc3(SYS_WRITEV, 1, 0, HIGH | 1025));

    // poll with 600 fds (2 pages -> LongList)
    let pmem = mmap_anon(2 * PAGE);
    let pfds = pmem as *mut PollFd;
    for i in 0..600usize {
        unsafe { *pfds.add(i) = PollFd { fd: -1, events: POLLIN, revents: 0 }; }
    }
    unsafe { *pfds.add(599) = PollFd { fd: 99, events: POLLIN, revents: 0 }; }
    kv(b"poll_600_ret", sc3(SYS_POLL, pmem, 600, 0));
    kvh(b"poll_600_last_rev", unsafe { (*pfds.add(599)).revents } as u64);
    // poll crossing into unmapped page
    sc2(SYS_MUNMAP, pmem + PAGE as u64, PAGE as u64);
    kv(b"poll_600_hole", sc3(SYS_POLL, pmem, 600, 0));

    // RO memory destinations for read and getrandom
    let ro = mmap_anon(2 * PAGE);
    sc3(SYS_MPROTECT, ro, 2 * PAGE as u64, PROT_READ);
    let (rfd, wfd) = pipe2(O_NONBLOCK);
    sc3(SYS_WRITE, wfd as u64, big, 10);
    kv(b"rd_to_ro", sc3(SYS_READ, rfd as u64, ro, 10));
    kv(b"grnd_to_ro", sc3(SYS_GETRANDOM, ro, 10, 0));
    // First page RW, second page RO
    sc3(SYS_MPROTECT, ro, PAGE as u64, PROT_READ | PROT_WRITE);
    kv(b"grnd_rw_then_ro", sc3(SYS_GETRANDOM, ro, 4100, 0));
    sc1(SYS_CLOSE, rfd as u64); sc1(SYS_CLOSE, wfd as u64);
}

// 7. Additional setpgid edge cases
fn w2_pgid_extra() {
    in_child(|| {
        let p = sc0(SYS_FORK);
        if p == 0 {
            sc2(SYS_SETPGID, 0, 0);
            let ppid = sc0(SYS_GETPPID) as u64;
            sc2(SYS_SETPGID, 0, ppid);
            kv(b"spg_rejoin_then_setsid", (sc0(SYS_SETSID) == sc0(SYS_GETPID)) as i64);
            exit_group(0);
        }
        wait_st(p, 0);
    });
    in_child(|| {
        let c1 = sc0(SYS_FORK);
        if c1 == 0 { exit_group(0); }
        sc5(SYS_WAITID, P_PID, c1 as u64, 0, WEXITED | WNOWAIT, 0);
        let c2 = sc0(SYS_FORK);
        if c2 == 0 { loop {} }
        kv(b"spg_move_c1_own", sc2(SYS_SETPGID, c1 as u64, c1 as u64));
        kv(b"spg_move_c2_to_zombie_c1", sc2(SYS_SETPGID, c2 as u64, c1 as u64));
        wait_st(c1, 0);
        kv(b"spg_c2_still_in_c1", (sc1(SYS_GETPGID, c2 as u64) == c1) as i64);
        sc2(SYS_KILL, c2 as u64, SIGKILL);
        wait_st(c2, 0);
        // Now c1 is fully gone
        kv(b"spg_self_to_reaped_c1", sc2(SYS_SETPGID, 0, c1 as u64));
    });
}

unsafe fn skip_ptrs(mut p: *const u64) -> *const u64 {
    unsafe { while *p != 0 { p = p.add(1); } p.add(1) }
}
unsafe fn cstr_bytes(p: u64) -> &'static [u8] {
    if p == 0 { return b""; }
    unsafe { CStr::from_ptr(p as *const _).to_bytes() }
}
unsafe fn get_aux(env: *const u64, key: u64) -> u64 {
    unsafe { let mut p = skip_ptrs(env); while *p != 0 { if *p == key { return *p.add(1); } p = p.add(2); } 0 }
}

extern "C" fn main(stack: *const u64) -> ! {
    unsafe {
        let argc = *stack as usize;
        let argv = stack.add(1);
        let env = skip_ptrs(argv);
        let exec_path = get_aux(env, 31);
        let arg0 = if argc >= 1 { cstr_bytes(*argv) } else { b"" };
        let arg1 = if argc >= 2 { cstr_bytes(*argv.add(1)) } else { b"e" };
        let arg2 = if argc >= 3 { cstr_bytes(*argv.add(2)) } else { b"" };
        let arg3 = if argc >= 4 { cstr_bytes(*argv.add(3)) } else { b"" };

        if arg0 == b"e" || arg1 == b"e" {
            // Note: argv[0] == "e" is used by execve boundary checks!
            exit_group(0);
        } else if arg1 == b"ssf" {
            w2_sigaltstack_fresh();
        } else if arg1 == b"after_exec_ign" {
            let c = parse_u64(arg2) as i64;
            let wfd = parse_u64(arg3) as i32;
            sc3(SYS_WRITE, wfd as u64, b"1".as_ptr() as u64, 1);
            kv(b"ex_ign_clone_usr1_wait", sc4(SYS_WAIT4, c as u64, 0, WCLONE, 0));
        } else if arg1 == b"after_exec_vis" {
            let c = parse_u64(arg2) as i64;
            let wfd = parse_u64(arg3) as i32;
            sc3(SYS_WRITE, wfd as u64, b"1".as_ptr() as u64, 1);
            // Wait until c is zombie via WNOWAIT|WCLONE
            sc5(SYS_WAITID, P_PID, c as u64, 0, WEXITED | WNOWAIT | WCLONE, 0);
            kv(b"ex_vis_plain_wnohang", sc4(SYS_WAIT4, (-1i64) as u64, 0, WNOHANG, 0));
            let (r, st) = wait_st(-1, WCLONE);
            kv(b"ex_vis_wclone_ok", (r == c) as i64);
            kvh(b"ex_vis_wclone_st", st as u64);
        } else if arg1 == b"check_fds" {
            let mut bad = 0i64;
            for fd in 10..210u64 {
                let r = sc2(SYS_FCNTL, fd, F_GETFD);
                let want = if fd & 1 == 0 { -9 } else { 0 };
                if r != want { bad += 1; }
            }
            kv(b"exec_200fds_bad", bad);
            kv(b"exec_fd500_ok", sc2(SYS_FCNTL, 500, F_GETFD));
        } else {
            prints(b"=== w2_all_signals ===\n");
            w2_all_signals();
            prints(b"=== w2_sigaltstack_fresh ===\n");
            in_child(|| {
                let av = [c"/wave2".as_ptr() as u64, c"ssf".as_ptr() as u64, 0];
                sc3(SYS_EXECVE, exec_path, av.as_ptr() as u64, env as u64);
                exit_group(99);
            });
            prints(b"=== w2_clone_extra ===\n");
            w2_clone_extra(exec_path, env as u64);
            prints(b"=== w2_exec_edges ===\n");
            w2_exec_edges(exec_path, env as u64);
            prints(b"=== w2_limits_mem ===\n");
            w2_limits_mem();
            prints(b"=== w2_io_corners ===\n");
            w2_io_corners();
            prints(b"=== w2_pgid_extra ===\n");
            w2_pgid_extra();
        }
        exit_group(0);
    }
}
