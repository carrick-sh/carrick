#![no_std]
#![no_main]

//! Comprehensive differential review probe for carrick slice 2 (#4395).
//! Pure x86-64 raw syscalls, no libc.

use core::{arch::asm, ffi::CStr, panic::PanicInfo, ptr};

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit_group(99)
}

core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov rdi, rsp",
    "and rsp, -16",
    "call {main}",
    main = sym main,
);

// x86-64 syscall numbers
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
const SYS_EXIT: u64 = 60;
const SYS_WAIT4: u64 = 61;
const SYS_KILL: u64 = 62;
const SYS_FCNTL: u64 = 72;
const SYS_UMASK: u64 = 95;
const SYS_SETPGID: u64 = 109;
const SYS_GETPPID: u64 = 110;
const SYS_GETPGRP: u64 = 111;
const SYS_SETSID: u64 = 112;
const SYS_GETPGID: u64 = 121;
const SYS_GETSID: u64 = 124;
const SYS_RT_SIGPENDING: u64 = 127;
const SYS_SIGALTSTACK: u64 = 131;
const SYS_PRCTL: u64 = 157;
const SYS_ARCH_PRCTL: u64 = 158;
const SYS_GETTID: u64 = 186;
const SYS_TKILL: u64 = 200;
const SYS_EXIT_GROUP: u64 = 231;
const SYS_TGKILL: u64 = 234;
const SYS_WAITID: u64 = 247;
const SYS_PPOLL: u64 = 271;
const SYS_SET_ROBUST_LIST: u64 = 273;
const SYS_GET_ROBUST_LIST: u64 = 274;
const SYS_DUP3: u64 = 292;
const SYS_PIPE2: u64 = 293;
const SYS_PRLIMIT64: u64 = 302;
const SYS_GETRANDOM: u64 = 318;
const SYS_CLOSE_RANGE: u64 = 436;

// Signals
const SIGHUP: u64 = 1;
const SIGINT: u64 = 2;
const SIGQUIT: u64 = 3;
const SIGKILL: u64 = 9;
const SIGUSR1: u64 = 10;
const SIGSEGV: u64 = 11;
const SIGPIPE: u64 = 13;
const SIGTERM: u64 = 15;
const SIGCHLD: u64 = 17;
const SIGCONT: u64 = 18;
const SIGSTOP: u64 = 19;
const SIGTSTP: u64 = 20;
const SIGTTIN: u64 = 21;
const SIGTTOU: u64 = 22;

const SIG_DFL: u64 = 0;
const SIG_IGN: u64 = 1;
const SIG_BLOCK: u64 = 0;
const SIG_UNBLOCK: u64 = 1;
const SIG_SETMASK: u64 = 2;
const SA_NOCLDSTOP: u64 = 1;
const SA_NOCLDWAIT: u64 = 2;
const SA_UNSUPPORTED: u64 = 0x400;
const SA_IMMUTABLE: u64 = 0x0080_0000;

const SS_ONSTACK: u32 = 1;
const SS_DISABLE: u32 = 2;
const SS_AUTODISARM: u32 = 0x8000_0000;

// Wait options
const WNOHANG: u64 = 1;
const WSTOPPED: u64 = 2;
const WEXITED: u64 = 4;
const WCONTINUED: u64 = 8;
const WNOWAIT: u64 = 0x0100_0000;
const WNOTHREAD: u64 = 0x2000_0000;
const WALL: u64 = 0x4000_0000;
const WCLONE: u64 = 0x8000_0000;

const P_ALL: u64 = 0;
const P_PID: u64 = 1;
const P_PGID: u64 = 2;
const P_PIDFD: u64 = 3;

// fcntl / open flags
const F_DUPFD: u64 = 0;
const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const F_DUPFD_CLOEXEC: u64 = 1030;
const F_SETPIPE_SZ: u64 = 1031;
const F_GETPIPE_SZ: u64 = 1032;

const O_APPEND: u64 = 0o2000;
const O_NONBLOCK: u64 = 0o4000;
const O_ASYNC: u64 = 0o20000;
const O_DIRECT: u64 = 0o40000;
const O_CLOEXEC: u64 = 0o2000000;
const O_NOATIME: u64 = 0o1000000;

const CLOSE_RANGE_UNSHARE: u64 = 2;
const CLOSE_RANGE_CLOEXEC: u64 = 4;

const POLLIN: u16 = 1;
const POLLOUT: u16 = 4;
const POLLERR: u16 = 8;
const POLLHUP: u16 = 0x10;
const POLLNVAL: u16 = 0x20;
const POLLRDNORM: u16 = 0x40;
const POLLWRNORM: u16 = 0x100;

const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const MAP_PRIVATE: u64 = 0x02;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
const MAP_LOCKED: u64 = 0x2000;

const RLIMIT_CPU: u64 = 0;
const RLIMIT_DATA: u64 = 2;
const RLIMIT_STACK: u64 = 3;
const RLIMIT_CORE: u64 = 4;
const RLIMIT_NPROC: u64 = 6;
const RLIMIT_NOFILE: u64 = 7;
const RLIMIT_MEMLOCK: u64 = 8;
const RLIMIT_AS: u64 = 9;
const RLIM_INFINITY: u64 = u64::MAX;

const PR_GET_DUMPABLE: u64 = 3;
const PR_SET_DUMPABLE: u64 = 4;
const PR_SET_NAME: u64 = 15;

const ARCH_SET_GS: u64 = 0x1001;
const ARCH_SET_FS: u64 = 0x1002;
const ARCH_GET_FS: u64 = 0x1003;
const ARCH_GET_GS: u64 = 0x1004;
const ARCH_GET_CPUID: u64 = 0x1011;

const CLONE_VM: u64 = 0x100;
const CLONE_FILES: u64 = 0x400;
const CLONE_THREAD: u64 = 0x10000;

const BAD_ADDR: u64 = 0xffff_8000_0000_0000;
const UNMAPPED: u64 = 0x1000;
const HIGH: u64 = 1u64 << 32;
const PAGE: usize = 4096;

#[repr(C)]
#[derive(Clone, Copy)]
struct SigAction {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SigStack {
    base: u64,
    flags: u32,
    pad: u32,
    len: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Rlimit {
    soft: u64,
    hard: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd {
    fd: i32,
    events: u16,
    revents: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TimeSpec {
    sec: i64,
    nsec: i64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Iovec {
    base: u64,
    len: u64,
}

#[inline(always)]
fn sc6(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") n as i64 => ret,
            in("rdi") a,
            in("rsi") b,
            in("rdx") c,
            in("r10") d,
            in("r8") e,
            in("r9") f,
            lateout("rcx") _,
            lateout("r11") _,
        );
    }
    ret
}
fn sc0(n: u64) -> i64 {
    sc6(n, 0, 0, 0, 0, 0, 0)
}
fn sc1(n: u64, a: u64) -> i64 {
    sc6(n, a, 0, 0, 0, 0, 0)
}
fn sc2(n: u64, a: u64, b: u64) -> i64 {
    sc6(n, a, b, 0, 0, 0, 0)
}
fn sc3(n: u64, a: u64, b: u64, c: u64) -> i64 {
    sc6(n, a, b, c, 0, 0, 0)
}
fn sc4(n: u64, a: u64, b: u64, c: u64, d: u64) -> i64 {
    sc6(n, a, b, c, d, 0, 0)
}
fn sc5(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64) -> i64 {
    sc6(n, a, b, c, d, e, 0)
}

fn exit_group(code: u64) -> ! {
    sc1(SYS_EXIT_GROUP, code);
    loop {}
}
fn write_all(fd: u64, mut b: &[u8]) {
    while !b.is_empty() {
        let r = sc3(SYS_WRITE, fd, b.as_ptr() as u64, b.len() as u64);
        if r <= 0 {
            return;
        }
        b = &b[r as usize..];
    }
}
fn prints(s: &[u8]) {
    write_all(1, s);
}
fn print_i64(v: i64) {
    let mut buf = [0u8; 32];
    let mut i = buf.len();
    let neg = v < 0;
    let mut x = v.unsigned_abs();
    loop {
        i -= 1;
        buf[i] = b'0' + (x % 10) as u8;
        x /= 10;
        if x == 0 {
            break;
        }
    }
    if neg {
        i -= 1;
        buf[i] = b'-';
    }
    prints(&buf[i..]);
}
fn print_hex(mut v: u64) {
    prints(b"0x");
    let mut buf = [0u8; 16];
    let mut i = buf.len();
    const H: &[u8] = b"0123456789abcdef";
    loop {
        i -= 1;
        buf[i] = H[(v & 0xf) as usize];
        v >>= 4;
        if v == 0 {
            break;
        }
    }
    prints(&buf[i..]);
}
fn kv(label: &[u8], val: i64) {
    prints(label);
    prints(b"=");
    print_i64(val);
    prints(b"\n");
}
fn kvh(label: &[u8], val: u64) {
    prints(label);
    prints(b"=");
    print_hex(val);
    prints(b"\n");
}

fn fork() -> i64 {
    sc0(SYS_FORK)
}
fn wait_status(pid: i64, opts: u64) -> (i64, u32) {
    let mut st = 0xdead_beefu32;
    let r = sc4(SYS_WAIT4, pid as u64, &raw mut st as u64, opts, 0);
    // strip core dump bit 0x80 for comparisons
    (r, st & !0x80)
}
fn wait_raw(pid: i64, opts: u64) -> (i64, u32) {
    let mut st = 0xdead_beefu32;
    let r = sc4(SYS_WAIT4, pid as u64, &raw mut st as u64, opts, 0);
    (r, st)
}
fn wait_tag(label: &[u8], pid: i64, opts: u64) -> i64 {
    let (r, st) = wait_status(pid, opts);
    prints(label);
    prints(b"=");
    if r == pid && pid > 0 {
        prints(b"MATCH");
    } else if r > 0 {
        prints(b"CHILD");
    } else {
        print_i64(r);
    }
    prints(b":");
    kvh(b"st", st as u64);
    r
}
fn reset_signals() {
    let dfl = SigAction {
        handler: SIG_DFL,
        flags: 0,
        restorer: 0,
        mask: 0,
    };
    for s in 1..=64u64 {
        if s == SIGKILL || s == SIGSTOP {
            continue;
        }
        sc4(SYS_RT_SIGACTION, s, &raw const dfl as u64, 0, 8);
    }
    let zero = 0u64;
    sc4(SYS_RT_SIGPROCMASK, SIG_SETMASK, &raw const zero as u64, 0, 8);
}
fn sig_set_action(sig: u64, handler: u64, flags: u64, mask: u64) -> i64 {
    let act = SigAction {
        handler,
        flags,
        restorer: 0,
        mask,
    };
    sc4(SYS_RT_SIGACTION, sig, &raw const act as u64, 0, 8)
}
fn sig_get_action(sig: u64) -> (i64, SigAction) {
    let mut old = SigAction {
        handler: 0xaa,
        flags: 0xaa,
        restorer: 0xaa,
        mask: 0xaa,
    };
    let r = sc4(SYS_RT_SIGACTION, sig, 0, &raw mut old as u64, 8);
    (r, old)
}
fn sig_block(bits: u64) -> i64 {
    sc4(SYS_RT_SIGPROCMASK, SIG_BLOCK, &raw const bits as u64, 0, 8)
}
fn sig_unblock(bits: u64) -> i64 {
    sc4(SYS_RT_SIGPROCMASK, SIG_UNBLOCK, &raw const bits as u64, 0, 8)
}
fn sig_setmask(bits: u64) -> i64 {
    sc4(SYS_RT_SIGPROCMASK, SIG_SETMASK, &raw const bits as u64, 0, 8)
}
fn sig_pending() -> u64 {
    let mut p = 0x5555_5555_5555_5555u64;
    let r = sc2(SYS_RT_SIGPENDING, &raw mut p as u64, 8);
    if r != 0 {
        return 0xffff_0000_0000_0000 | (r as u64 & 0xffff);
    }
    p
}
fn pipe2(flags: u64) -> (i32, i32) {
    let mut fds = [-1i32, -1i32];
    let r = sc2(SYS_PIPE2, &raw mut fds as u64, flags);
    if r != 0 {
        kv(b"pipe2_fail", r);
        exit_group(98);
    }
    (fds[0], fds[1])
}
fn sync_send(wfd: i32) {
    let b = [1u8];
    sc3(SYS_WRITE, wfd as u64, b.as_ptr() as u64, 1);
}
fn sync_wait(rfd: i32) {
    let mut b = [0u8];
    sc3(SYS_READ, rfd as u64, b.as_mut_ptr() as u64, 1);
}
fn in_child(f: impl FnOnce()) -> (i64, u32) {
    let pid = fork();
    if pid == 0 {
        f();
        exit_group(0);
    }
    let (r, st) = wait_status(pid, WALL | WSTOPPED);
    if st & 0xff == 0x7f {
        sc2(SYS_KILL, pid as u64, SIGKILL);
        wait_status(pid, WALL);
    }
    (r, st)
}
fn mmap_anon(len: usize) -> u64 {
    sc6(
        SYS_MMAP,
        0,
        len as u64,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        u64::MAX,
        0,
    ) as u64
}
fn mmap_with_hole(good_bytes: usize) -> (u64, u64) {
    let pages = (good_bytes + PAGE - 1) / PAGE + 1;
    let base = mmap_anon(pages * PAGE);
    // volatile touch first pages
    let total = pages * PAGE;
    // unmap last page to create hole
    let hole = base + ((pages - 1) * PAGE) as u64;
    sc2(SYS_MUNMAP, hole, PAGE as u64);
    for i in 0..good_bytes {
        unsafe {
            ((hole - good_bytes as u64) as *mut u8)
                .add(i)
                .write_volatile(b'A' + (i % 26) as u8);
        }
    }
    let _ = total;
    (hole - good_bytes as u64, hole)
}

fn eq(a: &[u8], b: &[u8]) -> bool {
    a == b
}

// ============================================================
// TEST 1: Ignored + blocked signals, stop/cont cancellation
// ============================================================
fn t_sig_ign_blocked() {
    // Run in a child so parent PID 1 rules don't mask normal behavior
    let (r, st) = in_child(|| {
        let my = sc0(SYS_GETPID) as u64;
        for &sig in &[SIGUSR1, SIGQUIT, SIGCHLD, SIGCONT, SIGTSTP, SIGTTIN, SIGTTOU] {
            let bit = 1u64 << (sig - 1);
            let (r1, st1) = in_child(|| {
                let my = sc0(SYS_GETPID) as u64;
                let a = sig_set_action(sig, SIG_IGN, 0, 0);
                let b = sig_block(bit);
                let k = sc2(SYS_KILL, my, sig);
                let p1 = sig_pending();
                prints(b"ignblk kill sig=");
                print_i64(sig as i64);
                prints(b" act=");
                print_i64(a);
                prints(b" blk=");
                print_i64(b);
                prints(b" k=");
                print_i64(k);
                kvh(b" p", p1);
            });
            let _ = (r1, st1);

            let (r2, st2) = in_child(|| {
                let my = sc0(SYS_GETPID) as u64;
                sig_set_action(sig, SIG_IGN, 0, 0);
                sig_block(bit);
                let tk = sc2(SYS_TKILL, my, sig);
                let p2 = sig_pending();
                prints(b"ignblk tkill sig=");
                print_i64(sig as i64);
                prints(b" tk=");
                print_i64(tk);
                kvh(b" p", p2);
            });
            let _ = (r2, st2);
        }

        // Same for SIGSTOP: can't be ignored or blocked!
        let (sr, sst) = in_child(|| {
            let my = sc0(SYS_GETPID) as u64;
            let a = sig_set_action(SIGSTOP, SIG_IGN, 0, 0);
            let b = sig_block(1u64 << (SIGSTOP - 1));
            kv(b"ignblk_stop_act", a);
            kv(b"ignblk_stop_blk", b);
            let k = sc2(SYS_KILL, my, SIGSTOP);
            kv(b"ignblk_stop_k", k);
        });
        kv(b"ignblk_stop_wait_ok", (sr > 0) as i64);
        kvh(b"ignblk_stop_st", sst as u64);
        // SIG_IGN -> discard pending; block first, send, then set SIG_IGN
        for &sig in &[SIGUSR1, SIGQUIT, SIGCHLD, SIGCONT, SIGTSTP] {
            reset_signals();
            let bit = 1u64 << (sig - 1);
            sig_block(bit);
            sc2(SYS_KILL, my, sig);
            let p_before = sig_pending();
            sig_set_action(sig, SIG_IGN, 0, 0);
            let p_after = sig_pending();
            prints(b"blk_then_ign sig=");
            print_i64(sig as i64);
            prints(b" bef=");
            print_hex(p_before);
            kvh(b" aft", p_after);
        }

        // Block SIGCHLD, send via kill, then set SIG_DFL (should discard pending!)
        reset_signals();
        sig_block(1u64 << (SIGCHLD - 1));
        sc2(SYS_KILL, my, SIGCHLD);
        kvh(b"sigchld_pend_before_dfl", sig_pending());
        sig_set_action(SIGCHLD, SIG_DFL, 0, 0);
        kvh(b"sigchld_pend_after_dfl", sig_pending());

        // Block SIGUSR1, set SIG_IGN, clone(SIGUSR1), child exits!
        reset_signals();
        sig_block(1u64 << (SIGUSR1 - 1));
        sig_set_action(SIGUSR1, SIG_IGN, 0, 0);
        let c = sc5(SYS_CLONE, SIGUSR1, 0, 0, 0, 0);
        if c == 0 {
            exit_group(3);
        }
        wait_tag(b"clone_usr1_ign_blk_wait", c, WCLONE);
        kvh(b"clone_usr1_ign_blk_pend", sig_pending());

        // Block SIGUSR1, set SIG_DFL, clone(SIGUSR1), child exits, then set SIG_IGN
        reset_signals();
        sig_block(1u64 << (SIGUSR1 - 1));
        let c = sc5(SYS_CLONE, SIGUSR1, 0, 0, 0, 0);
        if c == 0 {
            exit_group(4);
        }
        wait_tag(b"clone_usr1_blk_wait", c, WCLONE);
        kvh(b"clone_usr1_blk_pend1", sig_pending());
        sig_set_action(SIGUSR1, SIG_IGN, 0, 0);
        kvh(b"clone_usr1_blk_pend2", sig_pending());

        // SIGSTOP/SIGTSTP vs SIGCONT cancellation while blocked
        reset_signals();
        sig_block((1u64 << (SIGTSTP - 1)) | (1u64 << (SIGCONT - 1)));
        kv(b"kill_tstp_blk", sc2(SYS_KILL, my, SIGTSTP));
        kvh(b"pend_tstp", sig_pending());
        kv(b"kill_cont_blk", sc2(SYS_KILL, my, SIGCONT));
        kvh(b"pend_after_cont", sig_pending());
        kv(b"kill_tstp_blk2", sc2(SYS_KILL, my, SIGTSTP));
        kvh(b"pend_after_tstp2", sig_pending());

        // Now SIGCONT is NOT blocked, SIGTSTP IS blocked: sending SIGCONT clears pending SIGTSTP!
        reset_signals();
        sig_block(1u64 << (SIGTSTP - 1));
        sc2(SYS_KILL, my, SIGTSTP);
        kvh(b"pend_tstp_only", sig_pending());
        kv(b"kill_cont_unblk", sc2(SYS_KILL, my, SIGCONT));
        kvh(b"pend_after_cont_unblk", sig_pending());

        // SIGCONT blocked, SIGTSTP ignored: sending SIGTSTP clears pending SIGCONT?
        reset_signals();
        sig_block(1u64 << (SIGCONT - 1));
        sig_set_action(SIGTSTP, SIG_IGN, 0, 0);
        sc2(SYS_KILL, my, SIGCONT);
        kvh(b"pend_cont_only", sig_pending());
        kv(b"kill_tstp_ign", sc2(SYS_KILL, my, SIGTSTP));
        kvh(b"pend_after_tstp_ign", sig_pending());
        // Check again with SIGTSTP default in a PID 1 check below
    });
    kvh(b"t_sig_ign_blocked_end", ((r > 0) as u64) << 32 | st as u64);

    // Same SIGSTOP/SIGCONT cancellation as PID 1 (not blocked)
    reset_signals();
    let me = sc0(SYS_GETPID) as u64;
    sig_block(1u64 << (SIGCONT - 1));
    sc2(SYS_KILL, me, SIGCONT);
    kvh(b"init_pend_cont", sig_pending());
    kv(b"init_kill_stop", sc2(SYS_KILL, me, SIGSTOP));
    kvh(b"init_pend_after_stop", sig_pending());
}

// ============================================================
// TEST 2: rt_sigaction, rt_sigprocmask, rt_sigpending, sigaltstack
// ============================================================
fn t_sig_actions(exec_path: u64, env: u64) {
    reset_signals();
    let act = SigAction {
        handler: 0x1111,
        flags: SA_UNSUPPORTED | SA_IMMUTABLE,
        restorer: 0,
        mask: 0,
    };
    kv(b"sa_unsup_set", sc4(SYS_RT_SIGACTION, SIGUSR1, &raw const act as u64, 0, 8));
    let (r, old) = sig_get_action(SIGUSR1);
    kv(b"sa_unsup_get", r);
    kvh(b"sa_unsup_flags", old.flags);

    let act2 = SigAction {
        handler: 0x2222,
        flags: u64::MAX,
        restorer: 0x3333,
        mask: u64::MAX,
    };
    sc4(SYS_RT_SIGACTION, SIGUSR1, &raw const act2 as u64, 0, 8);
    let (_, old2) = sig_get_action(SIGUSR1);
    kvh(b"sa_all_flags", old2.flags);
    kvh(b"sa_all_mask", old2.mask);

    // rt_sigaction error order: mask_len, new EFAULT, signal EINVAL, SIGKILL/SIGSTOP EINVAL
    kv(b"sa_ord1", sc4(SYS_RT_SIGACTION, 999, BAD_ADDR, BAD_ADDR, 7));
    kv(b"sa_ord2", sc4(SYS_RT_SIGACTION, 999, BAD_ADDR, BAD_ADDR, 8));
    kv(b"sa_ord3", sc4(SYS_RT_SIGACTION, SIGKILL, BAD_ADDR, BAD_ADDR, 8));
    kv(b"sa_ord4", sc4(SYS_RT_SIGACTION, 0, &raw const act as u64, BAD_ADDR, 8));
    kv(b"sa_ord5", sc4(SYS_RT_SIGACTION, 65, 0, BAD_ADDR, 8));
    kv(b"sa_ord6", sc4(SYS_RT_SIGACTION, SIGKILL, 0, BAD_ADDR, 8));
    kv(b"sa_ord7", sc4(SYS_RT_SIGACTION, SIGKILL, &raw const act as u64, BAD_ADDR, 8));
    kv(b"sa_ord8", sc4(SYS_RT_SIGACTION, SIGUSR1, &raw const act as u64, BAD_ADDR, 8));
    let (_, old3) = sig_get_action(SIGUSR1);
    kvh(b"sa_after_old_fault", old3.handler);

    // rt_sigprocmask error orders
    kv(b"sp_ord1", sc4(SYS_RT_SIGPROCMASK, 99, BAD_ADDR, BAD_ADDR, 7));
    kv(b"sp_ord2", sc4(SYS_RT_SIGPROCMASK, 99, BAD_ADDR, BAD_ADDR, 8));
    kv(b"sp_ord3", sc4(SYS_RT_SIGPROCMASK, 99, 0, BAD_ADDR, 8));
    kv(b"sp_ord4", sc4(SYS_RT_SIGPROCMASK, 99, 0, 0, 8));
    let m = 0x10u64;
    kv(b"sp_ord5", sc4(SYS_RT_SIGPROCMASK, 99, &raw const m as u64, BAD_ADDR, 8));
    kv(b"sp_ord6", sc4(SYS_RT_SIGPROCMASK, SIG_SETMASK, &raw const m as u64, BAD_ADDR, 8));
    let mut om = 0u64;
    sc4(SYS_RT_SIGPROCMASK, SIG_BLOCK, 0, &raw mut om as u64, 8);
    kvh(b"sp_after_old_fault", om);
    kv(b"sp_high_len", sc4(SYS_RT_SIGPROCMASK, SIG_BLOCK, 0, 0, HIGH | 8));

    // rt_sigpending error orders
    kv(b"pend_len9_bad", sc2(SYS_RT_SIGPENDING, BAD_ADDR, 9));
    kv(b"pend_len8_bad", sc2(SYS_RT_SIGPENDING, BAD_ADDR, 8));
    kv(b"pend_len0_bad", sc2(SYS_RT_SIGPENDING, BAD_ADDR, 0));
    kv(b"pend_len7_bad", sc2(SYS_RT_SIGPENDING, BAD_ADDR, 7));
    kv(b"pend_high_len", sc2(SYS_RT_SIGPENDING, &raw mut om as u64, HIGH | 8));

    // sigaltstack edge cases
    let mut old_ss = SigStack { base: 9, flags: 9, pad: 9, len: 9 };
    let ss_dis_on = SigStack { base: 0, flags: SS_DISABLE | SS_ONSTACK, pad: 0, len: 0 };
    kv(b"ss_dis_on", sc2(SYS_SIGALTSTACK, &raw const ss_dis_on as u64, &raw mut old_ss as u64));
    let ss_dis_ad = SigStack { base: 0x5000, flags: SS_DISABLE | SS_AUTODISARM, pad: 0, len: 10 };
    kv(b"ss_dis_ad", sc2(SYS_SIGALTSTACK, &raw const ss_dis_ad as u64, 0));
    sc2(SYS_SIGALTSTACK, 0, &raw mut old_ss as u64);
    kvh(b"ss_dis_ad_flags", old_ss.flags as u64);
    kvh(b"ss_dis_ad_base", old_ss.base);
    kvh(b"ss_dis_ad_len", old_ss.len);

    // SS_ONSTACK with short len
    let ss_on_short = SigStack { base: 0x5000, flags: SS_ONSTACK, pad: 0, len: 100 };
    kv(b"ss_on_short", sc2(SYS_SIGALTSTACK, &raw const ss_on_short as u64, 0));
    // SS_ONSTACK with valid len
    let ss_on_ok = SigStack { base: 0x5000, flags: SS_ONSTACK, pad: 0, len: 16384 };
    kv(b"ss_on_ok", sc2(SYS_SIGALTSTACK, &raw const ss_on_ok as u64, 0));
    sc2(SYS_SIGALTSTACK, 0, &raw mut old_ss as u64);
    kvh(b"ss_on_ok_flags", old_ss.flags as u64);

    // base=0, len=16384
    let ss_zero = SigStack { base: 0, flags: 0, pad: 0, len: 16384 };
    kv(b"ss_zero_base", sc2(SYS_SIGALTSTACK, &raw const ss_zero as u64, 0));
    sc2(SYS_SIGALTSTACK, 0, &raw mut old_ss as u64);
    kvh(b"ss_zero_flags", old_ss.flags as u64);

    // Current SP boundary checks
    let cur_sp: u64;
    unsafe { asm!("mov {}, rsp", out(reg) cur_sp) };
    // sp == base (should NOT be onstack)
    let ss_eq_base = SigStack { base: cur_sp, flags: 0, pad: 0, len: 16384 };
    sc2(SYS_SIGALTSTACK, &raw const ss_eq_base as u64, 0);
    sc2(SYS_SIGALTSTACK, 0, &raw mut old_ss as u64);
    kvh(b"ss_sp_eq_base", old_ss.flags as u64);
    // sp == base + len (should be onstack!)
    let ss_eq_end = SigStack { base: cur_sp - 16384, flags: 0, pad: 0, len: 16384 };
    sc2(SYS_SIGALTSTACK, &raw const ss_eq_end as u64, 0);
    sc2(SYS_SIGALTSTACK, 0, &raw mut old_ss as u64);
    kvh(b"ss_sp_eq_end", old_ss.flags as u64);
    // trying to change while onstack -> EPERM
    kv(b"ss_change_onstack", sc2(SYS_SIGALTSTACK, &raw const ss_zero as u64, 0));
    // bad old while onstack -> EPERM before EFAULT
    kv(b"ss_onstack_bad_old", sc2(SYS_SIGALTSTACK, &raw const ss_zero as u64, BAD_ADDR));
    // bad new while onstack -> EFAULT before EPERM
    kv(b"ss_onstack_bad_new", sc2(SYS_SIGALTSTACK, BAD_ADDR, BAD_ADDR));
    // SS_AUTODISARM with sp inside stack!
    let ss_ad_in = SigStack { base: cur_sp - 4096, flags: SS_AUTODISARM, pad: 0, len: 16384 };
    // Can't set while on previous stack; test in child with fresh stack via execve
    let _ = ss_ad_in;
    let (r, st) = in_child(|| {
        let mut s = SigStack { base: 0, flags: 0, pad: 0, len: 0 };
        let sp: u64;
        unsafe { asm!("mov {}, rsp", out(reg) sp) };
        let ad = SigStack { base: sp - 4096, flags: SS_AUTODISARM, pad: 0, len: 16384 };
        kv(b"ss_ad_set", sc2(SYS_SIGALTSTACK, &raw const ad as u64, 0));
        sc2(SYS_SIGALTSTACK, 0, &raw mut s as u64);
        kvh(b"ss_ad_in_flags", s.flags as u64);
        let other = SigStack { base: 0x8000, flags: 0, pad: 0, len: 16384 };
        kv(b"ss_ad_replace", sc2(SYS_SIGALTSTACK, &raw const other as u64, 0));
        // Fork child inherits sigaltstack
        let (cr, cst) = in_child(|| {
            let mut cs = SigStack { base: 0, flags: 0, pad: 0, len: 0 };
            sc2(SYS_SIGALTSTACK, 0, &raw mut cs as u64);
            kv(b"ss_fork_base_eq", (cs.base == other.base) as i64);
            kvh(b"ss_fork_flags", cs.flags as u64);
            kvh(b"ss_fork_len", cs.len);
        });
        let _ = (cr, cst);
    });
    let _ = (r, st);

    // Check SS_AUTODISARM + SIG_IGN + SA_NOCLDWAIT across execve!
    let (_, _) = in_child(|| {
        let ad = SigStack { base: 0x8000, flags: SS_AUTODISARM, pad: 0, len: 16384 };
        sc2(SYS_SIGALTSTACK, &raw const ad as u64, 0);
        sig_set_action(SIGCHLD, SIG_IGN, SA_NOCLDWAIT, 1u64 << (SIGUSR1 - 1));
        sig_set_action(SIGUSR1, 0x1111, SA_NOCLDWAIT, 1u64 << (SIGINT - 1));
        let a0 = c"/probe".as_ptr() as u64;
        let a1 = c"after_exec_sig".as_ptr() as u64;
        let argv = [a0, a1, 0u64];
        kv(b"exec_fail_check", sc3(SYS_EXECVE, exec_path, argv.as_ptr() as u64, env));
    });
    // Also handler + SA_NOCLDWAIT on SIGCHLD across execve
    let (_, _) = in_child(|| {
        sig_set_action(SIGCHLD, 0x1111, SA_NOCLDWAIT, 0);
        let a0 = c"/probe".as_ptr() as u64;
        let a1 = c"after_exec_sig2".as_ptr() as u64;
        let argv = [a0, a1, 0u64];
        sc3(SYS_EXECVE, exec_path, argv.as_ptr() as u64, env);
    });
}

fn t_after_exec_sig() {
    let mut s = SigStack { base: 9, flags: 9, pad: 9, len: 9 };
    sc2(SYS_SIGALTSTACK, 0, &raw mut s as u64);
    kvh(b"exec_ss_base", s.base);
    kvh(b"exec_ss_flags", s.flags as u64);
    kvh(b"exec_ss_len", s.len);
    let (_, c) = sig_get_action(SIGCHLD);
    kvh(b"exec_sigchld_handler", c.handler);
    kvh(b"exec_sigchld_flags", c.flags);
    kvh(b"exec_sigchld_mask", c.mask);
    let (_, u) = sig_get_action(SIGUSR1);
    kvh(b"exec_sigusr1_handler", u.handler);
    kvh(b"exec_sigusr1_flags", u.flags);
    kvh(b"exec_sigusr1_mask", u.mask);
}
fn t_after_exec_sig2() {
    let (_, c) = sig_get_action(SIGCHLD);
    kvh(b"exec2_sigchld_handler", c.handler);
    kvh(b"exec2_sigchld_flags", c.flags);
    let (r, st) = in_child(|| exit_group(5));
    kv(b"exec2_child_reaped", (r > 0) as i64);
    kvh(b"exec2_child_st", st as u64);
}

// ============================================================
// TEST 3: kill / tkill / tgkill errors and edge cases
// ============================================================
fn t_kill_errors() {
    reset_signals();
    let me = sc0(SYS_GETPID) as u64;
    let tid = sc0(SYS_GETTID) as u64;
    kv(b"init_kill_m1_0", sc2(SYS_KILL, (-1i64) as u64, 0));
    kv(b"init_kill_m1_999", sc2(SYS_KILL, (-1i64) as u64, 999));
    kv(b"init_kill_intmin_0", sc2(SYS_KILL, i32::MIN as i64 as u64, 0));
    kv(b"init_kill_intmin_999", sc2(SYS_KILL, i32::MIN as i64 as u64, 999));
    kv(b"init_kill_99999_999", sc2(SYS_KILL, 99999, 999));
    kv(b"init_kill_0_0", sc2(SYS_KILL, 0, 0));
    kv(b"init_kill_0_999", sc2(SYS_KILL, 0, 999));
    kv(b"init_kill_high_me", sc2(SYS_KILL, HIGH | me, 0));
    kv(b"init_kill_self_kill", sc2(SYS_KILL, me, SIGKILL));
    kv(b"init_kill_self_term", sc2(SYS_KILL, me, SIGTERM));
    kv(b"init_kill_self_quit", sc2(SYS_KILL, me, SIGQUIT));
    kv(b"init_kill_self_stop", sc2(SYS_KILL, me, SIGSTOP));
    kv(b"init_kill_self_tstp", sc2(SYS_KILL, me, SIGTSTP));
    kv(b"init_kill_self_ttin", sc2(SYS_KILL, me, SIGTTIN));
    kv(b"init_kill_self_ttou", sc2(SYS_KILL, me, SIGTTOU));
    kv(b"init_kill_self_cont", sc2(SYS_KILL, me, SIGCONT));

    // tkill / tgkill
    kv(b"tkill_0_0", sc2(SYS_TKILL, 0, 0));
    kv(b"tkill_m1_0", sc2(SYS_TKILL, (-1i64) as u64, 0));
    kv(b"tkill_99999_999", sc2(SYS_TKILL, 99999, 999));
    kv(b"tkill_me_999", sc2(SYS_TKILL, tid, 999));
    kv(b"tkill_high_me", sc2(SYS_TKILL, HIGH | tid, 0));
    kv(b"tkill_m1_999", sc2(SYS_TKILL, (-1i64) as u64, 999));

    kv(b"tgkill_0_t_0", sc3(SYS_TGKILL, 0, tid, 0));
    kv(b"tgkill_p_0_0", sc3(SYS_TGKILL, me, 0, 0));
    kv(b"tgkill_m1_t_0", sc3(SYS_TGKILL, (-1i64) as u64, tid, 0));
    kv(b"tgkill_p_m1_0", sc3(SYS_TGKILL, me, (-1i64) as u64, 0));
    kv(b"tgkill_99999_t_999", sc3(SYS_TGKILL, 99999, tid, 999));
    kv(b"tgkill_99999_99999_999", sc3(SYS_TGKILL, 99999, 99999, 999));
    kv(b"tgkill_me_me_999", sc3(SYS_TGKILL, me, tid, 999));
    kv(b"tgkill_high", sc3(SYS_TGKILL, HIGH | me, HIGH | tid, 0));

    // Child alone calls kill(-1, 0) (only PID 1 and self exist)
    in_child(|| {
        let cm = sc0(SYS_GETPID) as u64;
        kv(b"child_kill_m1_0", sc2(SYS_KILL, (-1i64) as u64, 0));
        kv(b"child_kill_m1_999", sc2(SYS_KILL, (-1i64) as u64, 999));
        // Wrong tgid in tgkill
        kv(b"tgkill_wrong_tgid_999", sc3(SYS_TGKILL, 1, cm, 999));
        kv(b"tgkill_wrong_tgid_0", sc3(SYS_TGKILL, 1, cm, 0));
    });

    // Zombie targets
    let (rfd, wfd) = pipe2(0);
    let c = fork();
    if c == 0 {
        sc0(SYS_SETSID);
        sync_send(wfd);
        exit_group(7);
    }
    sync_wait(rfd);
    // Wait with WNOWAIT so c is definitely a zombie
    sc5(SYS_WAITID, P_PID, c as u64, 0, WEXITED | WNOWAIT, 0);
    kv(b"zombie_kill_0", sc2(SYS_KILL, c as u64, 0));
    kv(b"zombie_kill_999", sc2(SYS_KILL, c as u64, 999));
    kv(b"zombie_kill_sigkill", sc2(SYS_KILL, c as u64, SIGKILL));
    kv(b"zombie_kill_sigstop", sc2(SYS_KILL, c as u64, SIGSTOP));
    kv(b"zombie_kill_sigtstp", sc2(SYS_KILL, c as u64, SIGTSTP));
    kv(b"zombie_kill_pgid_0", sc2(SYS_KILL, (-(c)) as u64, 0));
    kv(b"zombie_kill_pgid_999", sc2(SYS_KILL, (-(c)) as u64, 999));
    kv(b"zombie_tkill_0", sc2(SYS_TKILL, c as u64, 0));
    kv(b"zombie_tgkill_0", sc3(SYS_TGKILL, c as u64, c as u64, 0));
    wait_tag(b"zombie_reap", c, 0);
    kv(b"reaped_kill_0", sc2(SYS_KILL, c as u64, 0));
    kv(b"reaped_kill_pgid_0", sc2(SYS_KILL, (-(c)) as u64, 0));
    sc1(SYS_CLOSE, rfd as u64);
    sc1(SYS_CLOSE, wfd as u64);

    // Child ignoring SIGSTOP vs blocking SIGSTOP: Linux vs carrick
    // (carrick docs say ENOSYS for stopping signals unless target ignores/holds back/is PID 1)
    let (rfd, wfd) = pipe2(0);
    let (rfd2, wfd2) = pipe2(0);
    let c = fork();
    if c == 0 {
        sig_set_action(SIGTSTP, SIG_IGN, 0, 0);
        sync_send(wfd);
        sync_wait(rfd2);
        exit_group(0);
    }
    sync_wait(rfd);
    kv(b"kill_child_ign_tstp", sc2(SYS_KILL, c as u64, SIGTSTP));
    sync_send(wfd2);
    wait_tag(b"child_ign_tstp_reap", c, 0);
    sc1(SYS_CLOSE, rfd as u64);
    sc1(SYS_CLOSE, wfd as u64);
    sc1(SYS_CLOSE, rfd2 as u64);
    sc1(SYS_CLOSE, wfd2 as u64);

    let (rfd, wfd) = pipe2(0);
    let (rfd2, wfd2) = pipe2(0);
    let c = fork();
    if c == 0 {
        sig_block(1u64 << (SIGTSTP - 1));
        sync_send(wfd);
        sync_wait(rfd2);
        kvh(b"child_blk_tstp_pend", sig_pending());
        exit_group(0);
    }
    sync_wait(rfd);
    kv(b"kill_child_blk_tstp", sc2(SYS_KILL, c as u64, SIGTSTP));
    sync_send(wfd2);
    wait_tag(b"child_blk_tstp_reap", c, 0);
    sc1(SYS_CLOSE, rfd as u64);
    sc1(SYS_CLOSE, wfd as u64);
    sc1(SYS_CLOSE, rfd2 as u64);
    sc1(SYS_CLOSE, wfd2 as u64);

    // SIGQUIT when ignored vs blocked vs default
    let (rfd, wfd) = pipe2(0);
    let (rfd2, wfd2) = pipe2(0);
    let c = fork();
    if c == 0 {
        sig_set_action(SIGQUIT, SIG_IGN, 0, 0);
        sync_send(wfd);
        sync_wait(rfd2);
        exit_group(11);
    }
    sync_wait(rfd);
    kv(b"kill_child_ign_quit", sc2(SYS_KILL, c as u64, SIGQUIT));
    sync_send(wfd2);
    wait_tag(b"child_ign_quit_reap", c, 0);
    sc1(SYS_CLOSE, rfd as u64);
    sc1(SYS_CLOSE, wfd as u64);
    sc1(SYS_CLOSE, rfd2 as u64);
    sc1(SYS_CLOSE, wfd2 as u64);

    let (rfd, wfd) = pipe2(0);
    let (rfd2, wfd2) = pipe2(0);
    let c = fork();
    if c == 0 {
        sync_send(wfd);
        sync_wait(rfd2);
        exit_group(12);
    }
    sync_wait(rfd);
    kv(b"kill_child_dfl_quit", sc2(SYS_KILL, c as u64, SIGQUIT));
    wait_tag(b"child_dfl_quit_reap", c, 0);
    sc1(SYS_CLOSE, rfd as u64);
    sc1(SYS_CLOSE, wfd as u64);
    sc1(SYS_CLOSE, rfd2 as u64);
    sc1(SYS_CLOSE, wfd2 as u64);

    // kill(-1, 0) with a 3rd process alive
    in_child(|| {
        let (rfd, wfd) = pipe2(0);
        let (rfd2, wfd2) = pipe2(0);
        let c = fork();
        if c == 0 {
            sync_send(wfd);
            sync_wait(rfd2);
            exit_group(0);
        }
        sync_wait(rfd);
        kv(b"child_with_3rd_kill_m1_0", sc2(SYS_KILL, (-1i64) as u64, 0));
        sync_send(wfd2);
        wait_tag(b"child_3rd_reap", c, 0);
        sc1(SYS_CLOSE, rfd as u64);
        sc1(SYS_CLOSE, wfd as u64);
        sc1(SYS_CLOSE, rfd2 as u64);
        sc1(SYS_CLOSE, wfd2 as u64);
    });
}

// ============================================================
// TEST 4: clone with various exit signals & execve & orphans
// ============================================================
fn t_clone_signals(exec_path: u64, env: u64) {
    reset_signals();
    // PID 1 calling clone(SIGKILL): does child's SIGKILL kill PID 1?
    let c = sc5(SYS_CLONE, SIGKILL, 0, 0, 0, 0);
    if c == 0 {
        exit_group(1);
    }
    wait_tag(b"init_clone_sigkill_wclone", c, WCLONE);

    // PID 1 calling clone(SIGSTOP): does child stop PID 1?
    let c = sc5(SYS_CLONE, SIGSTOP, 0, 0, 0, 0);
    if c == 0 {
        exit_group(2);
    }
    wait_tag(b"init_clone_sigstop_wclone", c, WCLONE);

    // Non-init calling clone(SIGKILL): parent should die with SIGKILL!
    let (r, st) = in_child(|| {
        let c = sc5(SYS_CLONE, SIGKILL, 0, 0, 0, 0);
        if c == 0 {
            exit_group(3);
        }
        sc4(SYS_WAIT4, c as u64, 0, WCLONE, 0);
        exit_group(44);
    });
    kv(b"noninit_clone_sigkill_ok", (r > 0) as i64);
    kvh(b"noninit_clone_sigkill_st", st as u64);

    // clone(SIGTSTP) when parent ignores SIGTSTP
    in_child(|| {
        sig_set_action(SIGTSTP, SIG_IGN, 0, 0);
        let c = sc5(SYS_CLONE, SIGTSTP, 0, 0, 0, 0);
        if c == 0 {
            exit_group(4);
        }
        wait_tag(b"clone_sigtstp_ign_wclone", c, WCLONE);
    });

    // clone(SIGTSTP) when parent blocks SIGTSTP
    in_child(|| {
        sig_block(1u64 << (SIGTSTP - 1));
        let c = sc5(SYS_CLONE, SIGTSTP, 0, 0, 0, 0);
        if c == 0 {
            exit_group(5);
        }
        wait_tag(b"clone_sigtstp_blk_wclone", c, WCLONE);
        kvh(b"clone_sigtstp_blk_pend", sig_pending());
    });

    // clone(0), clone(65), clone(255), clone(HIGH | SIGCHLD), clone(HIGH | SIGUSR1), clone(1<<63)
    for &fl in &[0u64, 65, 255, HIGH | SIGCHLD, HIGH | SIGUSR1, 1u64 << 63] {
        in_child(|| {
            if fl & 0xff == SIGUSR1 {
                sig_block(1u64 << (SIGUSR1 - 1));
            }
            let c = sc5(SYS_CLONE, fl, 0, 0, 0, 0);
            if c == 0 {
                exit_group(6);
            }
            let (r_plain, _) = wait_status(c, WNOHANG);
            prints(b"clone fl=");
            print_hex(fl);
            prints(b" spawned=");
            print_i64((c > 0) as i64);
            prints(b" plain_wnohang=");
            print_i64(if r_plain == c { 1 } else { r_plain });
            let (r_wall, st) = wait_status(c, WALL);
            prints(b" wall=");
            print_i64((r_wall == c) as i64);
            kvh(b" st", st as u64);
            if fl & 0xff == SIGUSR1 {
                kvh(b"clone_high_usr1_pend", sig_pending());
            }
        });
    }

    // clone(SIGUSR1) with SIG_IGN on SIGCHLD and SA_NOCLDWAIT on SIGCHLD: child stays!
    in_child(|| {
        sig_block(1u64 << (SIGUSR1 - 1));
        sig_set_action(SIGCHLD, SIG_IGN, SA_NOCLDWAIT, 0);
        let c = sc5(SYS_CLONE, SIGUSR1, 0, 0, 0, 0);
        if c == 0 {
            exit_group(7);
        }
        wait_tag(b"clone_usr1_sigchld_ign_wait", c, WCLONE);
    });

    // clone(SIGUSR1) + parent calls execve before child exits!
    in_child(|| {
        let (rfd, wfd) = pipe2(0);
        let c = sc5(SYS_CLONE, SIGUSR1, 0, 0, 0, 0);
        if c == 0 {
            // wait until parent is ready after exec
            sync_wait(rfd);
            exit_group(8);
        }
        let mut num = [0u8; 24];
        let pstr = fmt_u64_cstr(c as u64, &mut num);
        let mut wnum = [0u8; 24];
        let wstr = fmt_u64_cstr(wfd as u64, &mut wnum);
        let a0 = c"/probe".as_ptr() as u64;
        let a1 = c"after_exec_clone_parent".as_ptr() as u64;
        let argv = [a0, a1, pstr, wstr, 0u64];
        sc3(SYS_EXECVE, exec_path, argv.as_ptr() as u64, env);
        exit_group(99);
    });

    // clone(0) + child calls execve before exiting!
    in_child(|| {
        let (rfd, wfd) = pipe2(0);
        let (rfd2, wfd2) = pipe2(0);
        sig_block(1u64 << (SIGCHLD - 1));
        let c = sc5(SYS_CLONE, 0, 0, 0, 0, 0);
        if c == 0 {
            let a0 = c"/probe".as_ptr() as u64;
            let a1 = c"wait_byte_exit".as_ptr() as u64;
            let mut rb = [0u8; 24];
            let mut wb = [0u8; 24];
            let argv = [a0, a1, fmt_u64_cstr(rfd as u64, &mut rb), fmt_u64_cstr(wfd2 as u64, &mut wb), 0];
            sc3(SYS_EXECVE, exec_path, argv.as_ptr() as u64, env);
            exit_group(99);
        }
        sync_wait(rfd2); // child has execed!
        sync_send(wfd);
        wait_tag(b"clone0_exec_child_plain", c, 0);
        kvh(b"clone0_exec_child_pend", sig_pending());
        sc1(SYS_CLOSE, rfd as u64);
        sc1(SYS_CLOSE, wfd as u64);
        sc1(SYS_CLOSE, rfd2 as u64);
        sc1(SYS_CLOSE, wfd2 as u64);
    });

    // clone(0) + bad parent_tid and bad child_tid (ignored, child still created!)
    let c = sc5(SYS_CLONE, SIGCHLD, 0, BAD_ADDR, BAD_ADDR, 0);
    if c == 0 {
        exit_group(10);
    }
    wait_tag(b"clone_bad_tids", c, 0);

    // Unsupported clone flags -> ENOSYS on carrick (only run on carrick or handle child cleanly)
    // Skip CLONE_VM/CLONE_FILES on Linux because they share stack/fd table!
    kv(b"clone_thread", sc5(SYS_CLONE, CLONE_THREAD | CLONE_VM | SIGCHLD, 0, 0, 0, 0));

    // Orphan of clone(SIGUSR1): grandchild sends SIGCHLD to PID 1, seen by plain wait4
    reset_signals();
    sig_block(1u64 << (SIGCHLD - 1) | 1u64 << (SIGUSR1 - 1));
    let (rfd, wfd) = pipe2(0);
    let p = fork();
    if p == 0 {
        let g = sc5(SYS_CLONE, SIGUSR1, 0, 0, 0, 0);
        if g == 0 {
            sync_wait(rfd);
            exit_group(13);
        }
        exit_group(14);
    }
    wait_tag(b"orphan_parent_reap", p, 0);
    sync_send(wfd);
    let (gr, gst) = wait_status(-1, 0);
    kv(b"orphan_grandchild_plain_ok", (gr > 0) as i64);
    kvh(b"orphan_grandchild_st", gst as u64);
    kvh(b"orphan_grandchild_pend", sig_pending());
    sc1(SYS_CLOSE, rfd as u64);
    sc1(SYS_CLOSE, wfd as u64);
    reset_signals();

    // Dead orphan when PID 1 has SA_NOCLDWAIT (does PID 1 get SIGCHLD?)
    sig_block(1u64 << (SIGCHLD - 1));
    sig_set_action(SIGCHLD, SIG_DFL, SA_NOCLDWAIT, 0);
    let p = fork();
    if p == 0 {
        let g = fork();
        if g == 0 {
            exit_group(15);
        }
        // wait until g is a zombie before p exits
        sc5(SYS_WAITID, P_PID, g as u64, 0, WEXITED | WNOWAIT, 0);
        exit_group(16);
    }
    // Wait until both p and orphan g are gone
    kv(b"dead_orphan_nocldwait_wait", sc4(SYS_WAIT4, (-1i64) as u64, 0, 0, 0));
    kvh(b"dead_orphan_nocldwait_pend", sig_pending());
    reset_signals();
}

fn fmt_u64_cstr<'a>(mut v: u64, buf: &'a mut [u8; 24]) -> u64 {
    let mut i = buf.len() - 1;
    buf[i] = 0;
    loop {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    buf[i..].as_ptr() as u64
}
fn parse_u64(s: &[u8]) -> u64 {
    let mut v = 0u64;
    for &b in s {
        if !(b'0'..=b'9').contains(&b) {
            break;
        }
        v = v * 10 + (b - b'0') as u64;
    }
    v
}
fn t_after_exec_clone_parent(c: i64, wfd: i32) {
    sig_block(1u64 << (SIGCHLD - 1) | 1u64 << (SIGUSR1 - 1));
    sync_send(wfd);
    let (r_wcl, st) = wait_status(c, WCLONE);
    kv(b"exec_parent_clone_usr1_wclone_ok", (r_wcl == c) as i64);
    kvh(b"exec_parent_clone_usr1_st", st as u64);
    kvh(b"exec_parent_clone_usr1_pend", sig_pending());
}

// ============================================================
// TEST 5: wait4 & waitid options, error order, siginfo bytes
// ============================================================
fn t_wait_options() {
    reset_signals();
    // wait4 invalid options
    kv(b"w4_wexited", sc4(SYS_WAIT4, (-1i64) as u64, 0, WEXITED, 0));
    kv(b"w4_wnowait", sc4(SYS_WAIT4, (-1i64) as u64, 0, WNOWAIT, 0));
    kv(b"w4_bad_opt", sc4(SYS_WAIT4, (-1i64) as u64, 0, 0x100, 0));
    kv(b"w4_high_opt_0", sc4(SYS_WAIT4, (-1i64) as u64, 0, HIGH, 0));
    kv(b"w4_high_opt_bad", sc4(SYS_WAIT4, (-1i64) as u64, 0, HIGH | 0x100, 0));
    kv(b"w4_intmin", sc4(SYS_WAIT4, i32::MIN as i64 as u64, 0, 0, 0));
    kv(b"w4_ord_opt_pid", sc4(SYS_WAIT4, i32::MIN as i64 as u64, BAD_ADDR, 0x100, 0));
    kv(b"w4_ord_pid_badst", sc4(SYS_WAIT4, i32::MIN as i64 as u64, BAD_ADDR, 0, 0));
    kv(b"w4_ord_nobody_badst", sc4(SYS_WAIT4, (-1i64) as u64, BAD_ADDR, 0, 0));
    kv(b"w4_wall_wclone", sc4(SYS_WAIT4, (-1i64) as u64, 0, WALL | WCLONE, 0));

    // wait4 with bad status and WNOHANG on living child
    let (rfd, wfd) = pipe2(0);
    let c = fork();
    if c == 0 {
        sync_wait(rfd);
        exit_group(21);
    }
    kv(b"w4_wnohang_live_badst", sc4(SYS_WAIT4, c as u64, BAD_ADDR, WNOHANG, 0));
    kv(b"w4_high_pid_wnohang", sc4(SYS_WAIT4, HIGH | c as u64, 0, WNOHANG, 0));
    sync_send(wfd);
    // wait until c is zombie
    sc5(SYS_WAITID, P_PID, c as u64, 0, WEXITED | WNOWAIT, 0);
    kv(b"w4_zombie_badst", sc4(SYS_WAIT4, c as u64, BAD_ADDR, 0, 0));
    kv(b"w4_zombie_after_badst", sc4(SYS_WAIT4, c as u64, 0, 0, 0));
    sc1(SYS_CLOSE, rfd as u64);
    sc1(SYS_CLOSE, wfd as u64);

    // wait4 with only clone child living
    let (rfd, wfd) = pipe2(0);
    let c = sc5(SYS_CLONE, 0, 0, 0, 0, 0);
    if c == 0 {
        sync_wait(rfd);
        exit_group(22);
    }
    kv(b"w4_clone_live_plain_wnohang", sc4(SYS_WAIT4, (-1i64) as u64, 0, WNOHANG, 0));
    kv(b"w4_clone_live_wclone_wnohang", sc4(SYS_WAIT4, (-1i64) as u64, 0, WCLONE | WNOHANG, 0));
    kv(b"w4_clone_live_wall_wclone", sc4(SYS_WAIT4, (-1i64) as u64, 0, WALL | WCLONE | WNOHANG, 0));
    sync_send(wfd);
    sc5(SYS_WAITID, P_PID, c as u64, 0, WEXITED | WNOWAIT | WCLONE, 0);
    kv(b"w4_clone_dead_plain", sc4(SYS_WAIT4, c as u64, 0, 0, 0));
    let (r, st) = wait_status(c, WALL | WCLONE);
    kv(b"w4_clone_dead_wall_wclone_ok", (r == c) as i64);
    kvh(b"w4_clone_dead_wall_wclone_st", st as u64);
    sc1(SYS_CLOSE, rfd as u64);
    sc1(SYS_CLOSE, wfd as u64);

    // wait4 FIFO order: c1, c2; c2 exits before c1
    let (rfd, wfd) = pipe2(0);
    let c1 = fork();
    if c1 == 0 {
        sync_wait(rfd);
        exit_group(31);
    }
    let c2 = fork();
    if c2 == 0 {
        exit_group(32);
    }
    sc5(SYS_WAITID, P_PID, c2 as u64, 0, WEXITED | WNOWAIT, 0);
    sync_send(wfd);
    sc5(SYS_WAITID, P_PID, c1 as u64, 0, WEXITED | WNOWAIT, 0);
    let (f1, s1) = wait_status(-1, 0);
    let (f2, s2) = wait_status(-1, 0);
    kv(b"w4_fifo_first_is_c1", (f1 == c1) as i64);
    kvh(b"w4_fifo_s1", s1 as u64);
    kv(b"w4_fifo_second_is_c2", (f2 == c2) as i64);
    kvh(b"w4_fifo_s2", s2 as u64);
    sc1(SYS_CLOSE, rfd as u64);
    sc1(SYS_CLOSE, wfd as u64);

    // waitid options & error orders
    kv(b"wid_opt0", sc5(SYS_WAITID, P_ALL, 0, 0, 0, 0));
    kv(b"wid_wnohang_only", sc5(SYS_WAITID, P_ALL, 0, 0, WNOHANG, 0));
    kv(b"wid_bad_type", sc5(SYS_WAITID, 4, 0, 0, WEXITED, 0));
    kv(b"wid_pid0", sc5(SYS_WAITID, P_PID, 0, 0, WEXITED, 0));
    kv(b"wid_pidm1", sc5(SYS_WAITID, P_PID, (-1i64) as u64, 0, WEXITED, 0));
    kv(b"wid_pgidm1", sc5(SYS_WAITID, P_PGID, (-1i64) as u64, 0, WEXITED, 0));
    kv(b"wid_all_idm1", sc5(SYS_WAITID, P_ALL, (-1i64) as u64, 0, WEXITED, 0));
    kv(b"wid_pidfd_m1", sc5(SYS_WAITID, P_PIDFD, (-1i64) as u64, 0, WEXITED, 0));
    kv(b"wid_pidfd_999", sc5(SYS_WAITID, P_PIDFD, 999, 0, WEXITED, 0));
    kv(b"wid_pidfd_0", sc5(SYS_WAITID, P_PIDFD, 0, 0, WEXITED, 0));
    kv(b"wid_bad_opt_bad_info", sc5(SYS_WAITID, P_ALL, 0, BAD_ADDR, 0, 0));
    kv(b"wid_pidfd_999_bad_info", sc5(SYS_WAITID, P_PIDFD, 999, BAD_ADDR, WEXITED, 0));
    kv(b"wid_nobody_bad_info", sc5(SYS_WAITID, P_ALL, 0, BAD_ADDR, WEXITED, 0));
    kv(b"wid_nobody_ok", sc5(SYS_WAITID, P_ALL, 0, 0, WEXITED, 0));
    kv(b"wid_wstopped_nobody", sc5(SYS_WAITID, P_ALL, 0, 0, WSTOPPED, 0));
    kv(b"wid_wcont_nobody", sc5(SYS_WAITID, P_ALL, 0, 0, WCONTINUED, 0));

    // waitid WSTOPPED (without WEXITED) with living child vs zombie-only child!
    let (rfd, wfd) = pipe2(0);
    let c = fork();
    if c == 0 {
        sync_wait(rfd);
        exit_group(41);
    }
    kv(b"wid_wstopped_live_wnohang", sc5(SYS_WAITID, P_ALL, 0, 0, WSTOPPED | WNOHANG, 0));
    kv(b"wid_wstopped_live_badinfo_wnohang", sc5(SYS_WAITID, P_ALL, 0, BAD_ADDR, WSTOPPED | WNOHANG, 0));
    sync_send(wfd);
    sc5(SYS_WAITID, P_PID, c as u64, 0, WEXITED | WNOWAIT, 0);
    kv(b"wid_wstopped_zombie_only", sc5(SYS_WAITID, P_ALL, 0, 0, WSTOPPED, 0));
    kv(b"wid_wstopped_zombie_wnohang", sc5(SYS_WAITID, P_ALL, 0, 0, WSTOPPED | WNOHANG, 0));
    // WNOWAIT + WEXITED with 0xaa-filled 128-byte siginfo
    let mut info = [0xaau8; 128];
    kv(b"wid_wnowait_exited", sc5(SYS_WAITID, P_PID, c as u64, info.as_mut_ptr() as u64, WEXITED | WNOWAIT, 0));
    dump_siginfo(b"wid_info_exit", &info, c as u32);
    // Reap with waitid(NULL)
    kv(b"wid_null_reap", sc5(SYS_WAITID, P_PID, c as u64, 0, WEXITED, 0));
    // WNOHANG with no child ready vs nobody: check 0xaa bytes
    let mut info2 = [0xaau8; 128];
    kv(b"wid_nobody_info", sc5(SYS_WAITID, P_ALL, 0, info2.as_mut_ptr() as u64, WEXITED | WNOHANG, 0));
    dump_siginfo(b"wid_info_nobody", &info2, 0);
    sc1(SYS_CLOSE, rfd as u64);
    sc1(SYS_CLOSE, wfd as u64);

    // waitid on SIGKILLed child
    let (rfd, wfd) = pipe2(0);
    let c = fork();
    if c == 0 {
        sync_send(wfd);
        loop {}
    }
    sync_wait(rfd);
    sc2(SYS_KILL, c as u64, SIGKILL);
    let mut info3 = [0xaau8; 128];
    kv(b"wid_sigkill", sc5(SYS_WAITID, P_PID, c as u64, info3.as_mut_ptr() as u64, WEXITED, 0));
    dump_siginfo(b"wid_info_kill", &info3, c as u32);
    sc1(SYS_CLOSE, rfd as u64);
    sc1(SYS_CLOSE, wfd as u64);

    // waitid on SIGQUITed child (check si_code: CLD_KILLED=2 vs CLD_DUMPED=3)
    let (rfd, wfd) = pipe2(0);
    let c = fork();
    if c == 0 {
        sync_send(wfd);
        loop {}
    }
    sync_wait(rfd);
    sc2(SYS_KILL, c as u64, SIGQUIT);
    let mut info4 = [0xaau8; 128];
    kv(b"wid_sigquit", sc5(SYS_WAITID, P_PID, c as u64, info4.as_mut_ptr() as u64, WEXITED, 0));
    dump_siginfo(b"wid_info_quit", &info4, c as u32);
    sc1(SYS_CLOSE, rfd as u64);
    sc1(SYS_CLOSE, wfd as u64);

    // waitid with WEXITED | WNOWAIT under SA_NOCLDWAIT
    in_child(|| {
        sig_set_action(SIGCHLD, SIG_DFL, SA_NOCLDWAIT, 0);
        let c = fork();
        if c == 0 {
            exit_group(1);
        }
        kv(b"wid_nocldwait_wnowait", sc5(SYS_WAITID, P_PID, c as u64, 0, WEXITED | WNOWAIT, 0));
    });
    // wait4 with __WNOTHREAD
    in_child(|| {
        let c = fork();
        if c == 0 {
            exit_group(2);
        }
        wait_tag(b"w4_wnothread", c, WNOTHREAD);
    });
}

fn dump_siginfo(label: &[u8], info: &[u8; 128], expect_pid: u32) {
    let rd = |o: usize| u32::from_ne_bytes([info[o], info[o + 1], info[o + 2], info[o + 3]]);
    let pid_ok = if expect_pid == 0 {
        rd(16) == 0
    } else {
        rd(16) == expect_pid
    };
    let rest_aa = info[12..16].iter().all(|&b| b == 0xaa) && info[28..128].iter().all(|&b| b == 0xaa);
    prints(label);
    prints(b" sig=");
    print_i64(rd(0) as i64);
    prints(b" err=");
    print_i64(rd(4) as i64);
    prints(b" code=");
    print_i64(rd(8) as i64);
    prints(b" pid_ok=");
    print_i64(pid_ok as i64);
    prints(b" uid=");
    print_i64(rd(20) as i64);
    prints(b" st=");
    print_i64(rd(24) as i64);
    kv(b" untouched_aa", rest_aa as i64);
}

// ============================================================
// TEST 6: pgid / sid / setsid / setpgid matrix
// ============================================================
fn t_pgid_sid(exec_path: u64, env: u64) {
    reset_signals();
    kv(b"init_ppid", sc0(SYS_GETPPID));
    kv(b"init_pgid_eq_pid", (sc1(SYS_GETPGID, 0) == sc0(SYS_GETPID)) as i64);
    kv(b"init_pgrp_eq_pid", (sc0(SYS_GETPGRP) == sc0(SYS_GETPID)) as i64);
    kv(b"init_sid_eq_pid", (sc1(SYS_GETSID, 0) == sc0(SYS_GETPID)) as i64);
    kv(b"getpgid_m1", sc1(SYS_GETPGID, (-1i64) as u64));
    kv(b"getsid_m1", sc1(SYS_GETSID, (-1i64) as u64));
    kv(b"getpgid_99999", sc1(SYS_GETPGID, 99999));
    kv(b"getsid_99999", sc1(SYS_GETSID, 99999));
    kv(b"getpgid_high_0", (sc1(SYS_GETPGID, HIGH) == sc0(SYS_GETPID)) as i64);
    kv(b"getsid_high_0", (sc1(SYS_GETSID, HIGH) == sc0(SYS_GETPID)) as i64);
    kv(b"init_setsid", sc0(SYS_SETSID));

    // setpgid error order matrix
    kv(b"spg_m1_0", sc2(SYS_SETPGID, (-1i64) as u64, 0));
    kv(b"spg_m1_1", sc2(SYS_SETPGID, (-1i64) as u64, 1));
    kv(b"spg_0_m1", sc2(SYS_SETPGID, 0, (-1i64) as u64));
    kv(b"spg_intmin_0", sc2(SYS_SETPGID, i32::MIN as i64 as u64, 0));
    kv(b"spg_intmin_1", sc2(SYS_SETPGID, i32::MIN as i64 as u64, 1));
    kv(b"spg_99999_m1", sc2(SYS_SETPGID, 99999, (-1i64) as u64));
    kv(b"spg_99999_99999", sc2(SYS_SETPGID, 99999, 99999));
    kv(b"spg_leader_0", sc2(SYS_SETPGID, 0, 0));
    kv(b"spg_leader_self", sc2(SYS_SETPGID, 0, sc0(SYS_GETPID) as u64));

    // Child leaves its own group while grandchild/zombie holds it, then tries setsid
    let (rfd, wfd) = pipe2(0);
    let c = fork();
    if c == 0 {
        let ppid = sc0(SYS_GETPPID) as u64;
        kv(b"c_setpgid_self", sc2(SYS_SETPGID, 0, 0));
        kv(b"c_setsid_own_grp", sc0(SYS_SETSID));
        let g = fork();
        if g == 0 {
            sync_wait(rfd);
            exit_group(0);
        }
        kv(b"c_leave_own_grp", sc2(SYS_SETPGID, 0, ppid));
        kv(b"c_setsid_live_grp", sc0(SYS_SETSID));
        sync_send(wfd);
        sc5(SYS_WAITID, P_PID, g as u64, 0, WEXITED | WNOWAIT, 0);
        kv(b"c_setsid_zombie_grp", sc0(SYS_SETSID));
        wait_tag(b"c_reap_g", g, 0);
        kv(b"c_setsid_after_reap", (sc0(SYS_SETSID) == sc0(SYS_GETPID)) as i64);
        exit_group(0);
    }
    wait_tag(b"setsid_test_reap", c, 0);
    sc1(SYS_CLOSE, rfd as u64);
    sc1(SYS_CLOSE, wfd as u64);

    // Group/session outlives leader!
    let (rfd, wfd) = pipe2(0);
    let (rfd2, wfd2) = pipe2(0);
    let a = fork();
    if a == 0 {
        let sa = sc0(SYS_SETSID) as u64;
        let b = fork();
        if b == 0 {
            kv(b"b_own_grp", sc2(SYS_SETPGID, 0, 0));
            let gb = sc1(SYS_GETPGID, 0) as u64;
            let g = fork();
            if g == 0 {
                sync_wait(rfd);
                kv(b"g_sid_eq_sa", (sc1(SYS_GETSID, 0) as u64 == sa) as i64);
                kv(b"g_pgid_eq_gb", (sc1(SYS_GETPGID, 0) as u64 == gb) as i64);
                kv(b"g_join_dead_sa_grp", sc2(SYS_SETPGID, 0, sa));
                kv(b"g_stay_gb", sc2(SYS_SETPGID, 0, gb));
                sync_send(wfd2);
                exit_group(0);
            }
            exit_group(0);
        }
        wait_tag(b"a_reap_b", b, 0);
        // a exits; g is reparented to init, wait until g finishes via pipe
        exit_group(0);
    }
    wait_tag(b"a_reap", a, 0);
    sync_send(wfd);
    sync_wait(rfd2);
    wait_tag(b"g_reap", -1, 0);
    sc1(SYS_CLOSE, rfd as u64);
    sc1(SYS_CLOSE, wfd as u64);
    sc1(SYS_CLOSE, rfd2 as u64);
    sc1(SYS_CLOSE, wfd2 as u64);

    // setpgid on execed child, other-session child, zombie child, sibling, clone(0) child
    let (rfd, wfd) = pipe2(0);
    let (rfd2, wfd2) = pipe2(0);
    let c = fork();
    if c == 0 {
        let a0 = c"/probe".as_ptr() as u64;
        let a1 = c"wait_byte_exit".as_ptr() as u64;
        let mut rb = [0u8; 24];
        let mut wb = [0u8; 24];
        let argv = [a0, a1, fmt_u64_cstr(rfd as u64, &mut rb), fmt_u64_cstr(wfd2 as u64, &mut wb), 0];
        sc3(SYS_EXECVE, exec_path, argv.as_ptr() as u64, env);
        exit_group(99);
    }
    sync_wait(rfd2); // c has definitely execed!
    kv(b"spg_execed_nonexist", sc2(SYS_SETPGID, c as u64, 99999));
    kv(b"spg_execed_m1", sc2(SYS_SETPGID, c as u64, (-1i64) as u64));
    kv(b"spg_execed_self_high", sc2(SYS_SETPGID, HIGH | c as u64, HIGH));
    sync_send(wfd);
    sc5(SYS_WAITID, P_PID, c as u64, 0, WEXITED | WNOWAIT, 0);
    kv(b"spg_zombie_execed", sc2(SYS_SETPGID, c as u64, c as u64));
    kv(b"getpgid_zombie", (sc1(SYS_GETPGID, c as u64) == sc1(SYS_GETPGID, 0)) as i64);
    kv(b"getsid_zombie", (sc1(SYS_GETSID, c as u64) == sc1(SYS_GETSID, 0)) as i64);
    wait_tag(b"spg_execed_reap", c, 0);
    sc1(SYS_CLOSE, rfd as u64);
    sc1(SYS_CLOSE, wfd as u64);
    sc1(SYS_CLOSE, rfd2 as u64);
    sc1(SYS_CLOSE, wfd2 as u64);

    // Other-session execed child: EPERM before EACCES!
    let (rfd, wfd) = pipe2(0);
    let (rfd2, wfd2) = pipe2(0);
    let c = fork();
    if c == 0 {
        sc0(SYS_SETSID);
        let a0 = c"/probe".as_ptr() as u64;
        let a1 = c"wait_byte_exit".as_ptr() as u64;
        let mut rb = [0u8; 24];
        let mut wb = [0u8; 24];
        let argv = [a0, a1, fmt_u64_cstr(rfd as u64, &mut rb), fmt_u64_cstr(wfd2 as u64, &mut wb), 0];
        sc3(SYS_EXECVE, exec_path, argv.as_ptr() as u64, env);
        exit_group(99);
    }
    sync_wait(rfd2);
    kv(b"spg_othersess_execed", sc2(SYS_SETPGID, c as u64, c as u64));
    kv(b"spg_self_to_othersess_grp", sc2(SYS_SETPGID, 0, c as u64));
    sync_send(wfd);
    wait_tag(b"spg_othersess_reap", c, 0);
    sc1(SYS_CLOSE, rfd as u64);
    sc1(SYS_CLOSE, wfd as u64);
    sc1(SYS_CLOSE, rfd2 as u64);
    sc1(SYS_CLOSE, wfd2 as u64);

    // Zombie unexeced child & clone(0) child
    let z = fork();
    if z == 0 {
        exit_group(0);
    }
    sc5(SYS_WAITID, P_PID, z as u64, 0, WEXITED | WNOWAIT, 0);
    kv(b"spg_zombie_unexeced", sc2(SYS_SETPGID, z as u64, z as u64));
    kv(b"spg_zombie_pgid_eq_z", (sc1(SYS_GETPGID, z as u64) == z) as i64);
    wait_tag(b"spg_zombie_unexeced_reap", z, 0);

    let cl = sc5(SYS_CLONE, 0, 0, 0, 0, 0);
    if cl == 0 {
        loop {}
    }
    kv(b"spg_clone0", sc2(SYS_SETPGID, cl as u64, cl as u64));
    sc2(SYS_KILL, cl as u64, SIGKILL);
    wait_tag(b"spg_clone0_reap", cl, WCLONE);

    // Sibling move -> ESRCH
    let (rfd, wfd) = pipe2(0);
    let (rfd2, wfd2) = pipe2(0);
    let s1 = fork();
    if s1 == 0 {
        sync_wait(rfd);
        exit_group(0);
    }
    let s2 = fork();
    if s2 == 0 {
        kv(b"spg_sibling", sc2(SYS_SETPGID, s1 as u64, s1 as u64));
        sync_send(wfd2);
        exit_group(0);
    }
    sync_wait(rfd2);
    sync_send(wfd);
    wait_tag(b"spg_s1_reap", s1, 0);
    wait_tag(b"spg_s2_reap", s2, 0);
    sc1(SYS_CLOSE, rfd as u64);
    sc1(SYS_CLOSE, wfd as u64);
    sc1(SYS_CLOSE, rfd2 as u64);
    sc1(SYS_CLOSE, wfd2 as u64);

    // PGID/SID/umask/rlimit persistence across execve
    in_child(|| {
        sc2(SYS_SETPGID, 0, 0);
        sc1(SYS_UMASK, 0o077);
        let pg = sc1(SYS_GETPGID, 0) as u64;
        let si = sc1(SYS_GETSID, 0) as u64;
        let a0 = c"/probe".as_ptr() as u64;
        let a1 = c"after_exec_ids".as_ptr() as u64;
        let mut pb = [0u8; 24];
        let mut sb = [0u8; 24];
        let argv = [a0, a1, fmt_u64_cstr(pg, &mut pb), fmt_u64_cstr(si, &mut sb), 0];
        sc3(SYS_EXECVE, exec_path, argv.as_ptr() as u64, env);
        exit_group(99);
    });
}

fn t_after_exec_ids(expect_pg: u64, expect_si: u64) {
    kv(b"exec_pgid_kept", (sc1(SYS_GETPGID, 0) as u64 == expect_pg) as i64);
    kv(b"exec_sid_kept", (sc1(SYS_GETSID, 0) as u64 == expect_si) as i64);
    kv(b"exec_umask_kept", sc1(SYS_UMASK, 0o022));
}

// ============================================================
// TEST 7: pipes, fds, dup, fcntl, close_range, poll, ppoll, SIGPIPE, write/read holes
// ============================================================
fn t_pipes_fd() {
    reset_signals();
    // pipe2 flags & errors
    let mut fds = [0i32; 2];
    kv(b"pipe2_bad_flag", sc2(SYS_PIPE2, fds.as_mut_ptr() as u64, 1));
    kv(b"pipe2_bad_flag_bad_ptr", sc2(SYS_PIPE2, BAD_ADDR, 1));
    kv(b"pipe2_high_cloexec", sc2(SYS_PIPE2, fds.as_mut_ptr() as u64, HIGH | O_CLOEXEC));
    kv(b"pipe2_high_cloexec_fd", sc2(SYS_FCNTL, fds[0] as u64, F_GETFD));
    sc1(SYS_CLOSE, fds[0] as u64);
    sc1(SYS_CLOSE, fds[1] as u64);

    // fcntl F_GETFL / F_SETFL / F_SETFD / F_DUPFD / F_GETPIPE_SZ / F_SETPIPE_SZ
    kvh(b"fcntl_0_getfl", sc2(SYS_FCNTL, 0, F_GETFL) as u64);
    kv(b"fcntl_0_setfl_async", sc3(SYS_FCNTL, 0, F_SETFL, O_ASYNC));
    kvh(b"fcntl_0_getfl_after_async", sc2(SYS_FCNTL, 0, F_GETFL) as u64);
    kv(b"fcntl_0_setfl_direct", sc3(SYS_FCNTL, 0, F_SETFL, O_DIRECT));
    kv(b"fcntl_0_setfl_append", sc3(SYS_FCNTL, 0, F_SETFL, O_APPEND | O_NONBLOCK));
    kvh(b"fcntl_0_getfl_after_app", sc2(SYS_FCNTL, 0, F_GETFL) as u64);
    sc3(SYS_FCNTL, 0, F_SETFL, 0);

    let (rfd, wfd) = pipe2(0);
    kvh(b"fcntl_r_getfl", sc2(SYS_FCNTL, rfd as u64, F_GETFL) as u64);
    kvh(b"fcntl_w_getfl", sc2(SYS_FCNTL, wfd as u64, F_GETFL) as u64);
    kv(b"fcntl_w_setfl_append", sc3(SYS_FCNTL, wfd as u64, F_SETFL, O_APPEND | 3)); // 3=O_ACCMODE ignored
    kvh(b"fcntl_w_getfl_after", sc2(SYS_FCNTL, wfd as u64, F_GETFL) as u64);
    kv(b"fcntl_r_setfd_ffff", sc3(SYS_FCNTL, rfd as u64, F_SETFD, 0xffff));
    kv(b"fcntl_r_getfd_after", sc2(SYS_FCNTL, rfd as u64, F_GETFD));
    kv(b"fcntl_r_setfd_0", sc3(SYS_FCNTL, rfd as u64, F_SETFD, 0));

    // F_DUPFD edge cases
    kv(b"fdupfd_m1", sc3(SYS_FCNTL, 0, F_DUPFD, (-1i64) as u64));
    kv(b"fdupfd_1024", sc3(SYS_FCNTL, 0, F_DUPFD, 1024));
    kv(b"fdupfd_closed_1024", sc3(SYS_FCNTL, 99, F_DUPFD, 1024));
    let d1 = sc3(SYS_FCNTL, 0, F_DUPFD, HIGH | 50);
    kv(b"fdupfd_high_50", d1);
    if d1 >= 0 {
        sc1(SYS_CLOSE, d1 as u64);
    }

    // F_DUPFD above lowered RLIMIT_NOFILE
    in_child(|| {
        let d = sc2(SYS_DUP2, 0, 10);
        kv(b"dup2_10", d);
        let lim = Rlimit { soft: 5, hard: 1024 };
        kv(b"prlim_nofile_5", sc4(SYS_PRLIMIT64, 0, RLIMIT_NOFILE, &raw const lim as u64, 0));
        kv(b"dup2_10_10_above", sc2(SYS_DUP2, 10, 10));
        kv(b"dup2_10_5_eq", sc2(SYS_DUP2, 10, 5));
        kv(b"fdupfd_10_from_10", sc3(SYS_FCNTL, 10, F_DUPFD, 10));
        kv(b"fdupfd_10_from_4", sc3(SYS_FCNTL, 10, F_DUPFD, 4));
        // poll with nfds=6 > RLIMIT_NOFILE=5
        let mut pfd = [PollFd { fd: 0, events: POLLIN, revents: 0 }; 6];
        kv(b"poll_6_above_lim5", sc3(SYS_POLL, pfd.as_mut_ptr() as u64, 6, 0));
        // pipe2 EMFILE with 0 fds left and bad ptr
        kv(b"pipe2_emfile_badptr", sc2(SYS_PIPE2, BAD_ADDR, 0));
        sc1(SYS_CLOSE, 10);
    });

    // F_GETPIPE_SZ / F_SETPIPE_SZ
    kv(b"pipesize_0", sc2(SYS_FCNTL, 0, F_GETPIPE_SZ));
    kv(b"setpipesize_0_m1", sc3(SYS_FCNTL, 0, F_SETPIPE_SZ, (-1i64) as u64));
    kv(b"pipesize_r", sc2(SYS_FCNTL, rfd as u64, F_GETPIPE_SZ));
    kv(b"pipesize_w", sc2(SYS_FCNTL, wfd as u64, F_GETPIPE_SZ));
    for &sz in &[0u64, 1, 4095, 4096, 4097, 8192, 65536, 1048576, 1u64 << 31, (1u64 << 31) + 1, (-1i64) as u64, HIGH | 8192] {
        prints(b"setpipesize ");
        print_hex(sz);
        kv(b" r", sc3(SYS_FCNTL, wfd as u64, F_SETPIPE_SZ, sz));
    }
    // Shrinking with 100 bytes in 1 page -> 4096 OK; with 2 bytes across 2 pages -> EBUSY?
    sc3(SYS_FCNTL, wfd as u64, F_SETPIPE_SZ, 65536);
    let b1 = [b'x'; 100];
    sc3(SYS_WRITE, wfd as u64, b1.as_ptr() as u64, 100);
    kv(b"setpipesize_shrink_100b", sc3(SYS_FCNTL, wfd as u64, F_SETPIPE_SZ, 4096));
    let mut drain = [0u8; 200];
    sc3(SYS_READ, rfd as u64, drain.as_mut_ptr() as u64, 200);
    sc3(SYS_FCNTL, wfd as u64, F_SETPIPE_SZ, 8192);
    let big = [b'y'; 4096];
    sc3(SYS_WRITE, wfd as u64, big.as_ptr() as u64, 4096);
    let b2 = [b'z'; 1];
    sc3(SYS_WRITE, wfd as u64, b2.as_ptr() as u64, 1);
    kv(b"setpipesize_shrink_4097b", sc3(SYS_FCNTL, wfd as u64, F_SETPIPE_SZ, 4096));
    sc1(SYS_CLOSE, rfd as u64);
    sc1(SYS_CLOSE, wfd as u64);

    // dup / dup2 / dup3
    kv(b"dup2_m1_m1", sc2(SYS_DUP2, (-1i64) as u64, (-1i64) as u64));
    kv(b"dup2_0_m1", sc2(SYS_DUP2, 0, (-1i64) as u64));
    kv(b"dup2_0_1024", sc2(SYS_DUP2, 0, 1024));
    kv(b"dup2_99_99", sc2(SYS_DUP2, 99, 99));
    let d5 = sc2(SYS_DUP2, 0, 5);
    sc3(SYS_FCNTL, 5, F_SETFD, 1);
    kv(b"dup2_5_5_keeps_cloexec", sc2(SYS_DUP2, 5, 5));
    kv(b"dup2_5_5_fd", sc2(SYS_FCNTL, 5, F_GETFD));
    kv(b"dup2_5_6_clears_cloexec", sc2(SYS_DUP2, 5, 6));
    kv(b"dup2_5_6_fd", sc2(SYS_FCNTL, 6, F_GETFD));
    kv(b"dup3_0_5_clears_cloexec", sc3(SYS_DUP3, 0, 5, 0));
    kv(b"dup3_5_fd_after_clear", sc2(SYS_FCNTL, 5, F_GETFD));
    kv(b"dup3_0_5_sets_cloexec", sc3(SYS_DUP3, 0, 5, O_CLOEXEC));
    kv(b"dup3_5_fd_after_set", sc2(SYS_FCNTL, 5, F_GETFD));
    sc1(SYS_CLOSE, 5);
    sc1(SYS_CLOSE, 6);
    kv(b"dup3_m1_m1_0", sc3(SYS_DUP3, (-1i64) as u64, (-1i64) as u64, 0));
    kv(b"dup3_m1_m2_0", sc3(SYS_DUP3, (-1i64) as u64, (-2i64) as u64, 0));
    kv(b"dup3_0_0_0", sc3(SYS_DUP3, 0, 0, 0));
    kv(b"dup3_0_0_1", sc3(SYS_DUP3, 0, 0, 1));
    kv(b"dup3_0_1024_0", sc3(SYS_DUP3, 0, 1024, 0));
    let _ = d5;

    // close_range
    kv(b"cr_inv_range", sc3(SYS_CLOSE_RANGE, 10, 5, 0));
    kv(b"cr_inv_flag", sc3(SYS_CLOSE_RANGE, 10, 20, 1));
    kv(b"cr_inv_both", sc3(SYS_CLOSE_RANGE, 20, 10, 1));
    kv(b"cr_high_cloexec", sc3(SYS_CLOSE_RANGE, 50, 60, HIGH | CLOSE_RANGE_CLOEXEC));
    kv(b"cr_unshare_cloexec", sc3(SYS_CLOSE_RANGE, 50, 60, CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC));

    // poll / ppoll
    let mut p0 = [PollFd { fd: 0, events: POLLIN | POLLOUT, revents: 0xffff }];
    kv(b"poll_null_ret", sc3(SYS_POLL, p0.as_mut_ptr() as u64, 1, 0));
    kvh(b"poll_null_rev", p0[0].revents as u64);

    let (rfd, wfd) = pipe2(0);
    let mut pr = [PollFd { fd: rfd, events: 0, revents: 0xffff }];
    kv(b"poll_r_empty_ret", sc3(SYS_POLL, pr.as_mut_ptr() as u64, 1, 0));
    kvh(b"poll_r_empty_rev", pr[0].revents as u64);
    sc3(SYS_WRITE, wfd as u64, b"a".as_ptr() as u64, 1);
    pr[0].events = POLLIN | POLLOUT;
    kv(b"poll_r_data_ret", sc3(SYS_POLL, pr.as_mut_ptr() as u64, 1, 0));
    kvh(b"poll_r_data_rev", pr[0].revents as u64);
    sc1(SYS_CLOSE, wfd as u64);
    pr[0].events = 0;
    kv(b"poll_r_data_hup_ret", sc3(SYS_POLL, pr.as_mut_ptr() as u64, 1, 0));
    kvh(b"poll_r_data_hup_rev", pr[0].revents as u64);
    pr[0].events = POLLIN;
    kv(b"poll_r_data_hup_in_ret", sc3(SYS_POLL, pr.as_mut_ptr() as u64, 1, 0));
    kvh(b"poll_r_data_hup_in_rev", pr[0].revents as u64);
    sc3(SYS_READ, rfd as u64, drain.as_mut_ptr() as u64, 1);
    pr[0].events = 0;
    kv(b"poll_r_hup_empty_ret", sc3(SYS_POLL, pr.as_mut_ptr() as u64, 1, 0));
    kvh(b"poll_r_hup_empty_rev", pr[0].revents as u64);
    sc1(SYS_CLOSE, rfd as u64);

    // poll on broken pipe write end (non-full vs full)
    let (rfd, wfd) = pipe2(0);
    sc3(SYS_FCNTL, wfd as u64, F_SETPIPE_SZ, 4096);
    sc1(SYS_CLOSE, rfd as u64);
    let mut pw = [PollFd { fd: wfd, events: POLLOUT, revents: 0xffff }];
    kv(b"poll_w_broken_empty_ret", sc3(SYS_POLL, pw.as_mut_ptr() as u64, 1, 0));
    kvh(b"poll_w_broken_empty_rev", pw[0].revents as u64);
    sc1(SYS_CLOSE, wfd as u64);

    let (rfd, wfd) = pipe2(0);
    sc3(SYS_FCNTL, wfd as u64, F_SETPIPE_SZ, 4096);
    sc3(SYS_WRITE, wfd as u64, big.as_ptr() as u64, 4096);
    sc1(SYS_CLOSE, rfd as u64);
    pw[0].fd = wfd;
    pw[0].events = POLLOUT;
    kv(b"poll_w_broken_full_ret", sc3(SYS_POLL, pw.as_mut_ptr() as u64, 1, 0));
    kvh(b"poll_w_broken_full_rev", pw[0].revents as u64);
    sc1(SYS_CLOSE, wfd as u64);

    // poll errors & ppoll errors
    let mut pinv = [
        PollFd { fd: -1, events: POLLIN, revents: 0xffff },
        PollFd { fd: -5, events: POLLIN, revents: 0xffff },
        PollFd { fd: 99, events: 0, revents: 0xffff },
    ];
    kv(b"poll_neg_inv_ret", sc3(SYS_POLL, pinv.as_mut_ptr() as u64, 3, 0));
    kvh(b"poll_neg1_rev", pinv[0].revents as u64);
    kvh(b"poll_neg5_rev", pinv[1].revents as u64);
    kvh(b"poll_99_rev", pinv[2].revents as u64);
    kv(b"poll_0_badptr", sc3(SYS_POLL, BAD_ADDR, 0, 0));
    kv(b"poll_1025_badptr", sc3(SYS_POLL, BAD_ADDR, 1025, 0));
    kv(b"poll_0_t0", sc3(SYS_POLL, 0, 0, 0));

    let t0 = TimeSpec { sec: 0, nsec: 0 };
    let t_neg = TimeSpec { sec: -1, nsec: 0 };
    let t_ns = TimeSpec { sec: 0, nsec: 1_000_000_000 };
    kv(b"ppoll_t_neg", sc5(SYS_PPOLL, 0, 0, &raw const t_neg as u64, 0, 8));
    kv(b"ppoll_t_ns", sc5(SYS_PPOLL, 0, 0, &raw const t_ns as u64, 0, 8));
    kv(b"ppoll_nullmask_len7", sc5(SYS_PPOLL, 0, 0, &raw const t0 as u64, 0, 7));
    kv(b"ppoll_badmask_len7", sc5(SYS_PPOLL, 0, 0, &raw const t0 as u64, BAD_ADDR, 7));
    kv(b"ppoll_badmask_len8", sc5(SYS_PPOLL, 0, 0, &raw const t0 as u64, BAD_ADDR, 8));
    kv(b"ppoll_1025_badfds_badt", sc5(SYS_PPOLL, BAD_ADDR, 1025, BAD_ADDR, 0, 8));
    kv(b"ppoll_1025_badfds_t0", sc5(SYS_PPOLL, BAD_ADDR, 1025, &raw const t0 as u64, 0, 8));
    // ppoll with tmo_p in read-only memory!
    let ro = mmap_anon(PAGE);
    unsafe { *(ro as *mut TimeSpec) = TimeSpec { sec: 0, nsec: 0 } };
    sc3(SYS_MPROTECT, ro, PAGE as u64, PROT_READ);
    kv(b"ppoll_ro_tmo", sc5(SYS_PPOLL, p0.as_mut_ptr() as u64, 1, ro, 0, 8));
    sc2(SYS_MUNMAP, ro, PAGE as u64);

    // SIGPIPE & write/read edge cases
    let (rfd, wfd) = pipe2(0);
    sc1(SYS_CLOSE, rfd as u64);
    kv(b"wr_broken_0_buf", sc3(SYS_WRITE, wfd as u64, b1.as_ptr() as u64, 0));
    kv(b"wr_broken_0_null", sc3(SYS_WRITE, wfd as u64, 0, 0));
    kv(b"wr_broken_0_kern", sc3(SYS_WRITE, wfd as u64, BAD_ADDR, 0));
    kv(b"wr_broken_1_null", sc3(SYS_WRITE, wfd as u64, 0, 1));
    // As PID 1, SIGPIPE doesn't kill us!
    kv(b"wr_broken_1_init", sc3(SYS_WRITE, wfd as u64, b1.as_ptr() as u64, 1));
    let iov0 = [Iovec { base: 0, len: 0 }];
    kv(b"wrv_broken_0_len", sc3(SYS_WRITEV, wfd as u64, iov0.as_ptr() as u64, 1));
    kv(b"wrv_broken_0_cnt", sc3(SYS_WRITEV, wfd as u64, iov0.as_ptr() as u64, 0));
    let iov_null1 = [Iovec { base: 0, len: 1 }];
    kv(b"wrv_broken_null1", sc3(SYS_WRITEV, wfd as u64, iov_null1.as_ptr() as u64, 1));
    sc1(SYS_CLOSE, wfd as u64);

    // SIGPIPE in non-init child: default dies, blocked stays pending, ignored returns EPIPE
    let (r, st) = in_child(|| {
        let (rfd, wfd) = pipe2(0);
        sc1(SYS_CLOSE, rfd as u64);
        sc3(SYS_WRITE, wfd as u64, b"x".as_ptr() as u64, 1);
        exit_group(55);
    });
    kv(b"sigpipe_dfl_ok", (r > 0) as i64);
    kvh(b"sigpipe_dfl_st", st as u64);

    in_child(|| {
        sig_block(1u64 << (SIGPIPE - 1));
        let (rfd, wfd) = pipe2(0);
        sc1(SYS_CLOSE, rfd as u64);
        kv(b"sigpipe_blk_ret", sc3(SYS_WRITE, wfd as u64, b"x".as_ptr() as u64, 1));
        kvh(b"sigpipe_blk_pend", sig_pending());
        // With O_NONBLOCK too
        sc3(SYS_FCNTL, wfd as u64, F_SETFL, O_NONBLOCK);
        kv(b"sigpipe_nb_ret", sc3(SYS_WRITE, wfd as u64, b"x".as_ptr() as u64, 1));
        // write(broken, NULL, 1) when SIGPIPE is blocked -> check if SIGPIPE was raised!
        reset_signals();
        sig_block(1u64 << (SIGPIPE - 1));
        kv(b"sigpipe_null1_ret", sc3(SYS_WRITE, wfd as u64, 0, 1));
        kvh(b"sigpipe_null1_pend", sig_pending());
        sc1(SYS_CLOSE, wfd as u64);
    });

    in_child(|| {
        sig_set_action(SIGPIPE, SIG_IGN, 0, 0);
        let (rfd, wfd) = pipe2(0);
        sc1(SYS_CLOSE, rfd as u64);
        kv(b"sigpipe_ign_ret", sc3(SYS_WRITE, wfd as u64, b"x".as_ptr() as u64, 1));
        sc1(SYS_CLOSE, wfd as u64);
    });

    // Partial write + SIGPIPE when reader closes after reading part of a large write
    in_child(|| {
        sig_block(1u64 << (SIGPIPE - 1));
        let (rfd, wfd) = pipe2(0);
        sc3(SYS_FCNTL, wfd as u64, F_SETPIPE_SZ, 4096);
        let buf = mmap_anon(128 * 1024);
        let (sync_r, sync_w) = pipe2(0);
        let c = fork();
        if c == 0 {
            sc1(SYS_CLOSE, wfd as u64);
            let mut tmp = [0u8; 4096];
            sync_send(sync_w);
            sc3(SYS_READ, rfd as u64, tmp.as_mut_ptr() as u64, 4096);
            sc1(SYS_CLOSE, rfd as u64);
            exit_group(0);
        }
        sc1(SYS_CLOSE, rfd as u64);
        sync_wait(sync_r);
        let wr = sc3(SYS_WRITE, wfd as u64, buf, 128 * 1024);
        kv(b"partial_wr_sigpipe_gt0", (wr > 0) as i64);
        kvh(b"partial_wr_sigpipe_pend", sig_pending());
        wait_tag(b"partial_wr_reap", c, 0);
        sc1(SYS_CLOSE, wfd as u64);
        sc1(SYS_CLOSE, sync_r as u64);
        sc1(SYS_CLOSE, sync_w as u64);
    });

    // Non-empty pipe last page + write of 4097 bytes (and with hole!)
    let (rfd, wfd) = pipe2(0);
    sc3(SYS_FCNTL, wfd as u64, F_SETPIPE_SZ, 4096);
    sc3(SYS_FCNTL, wfd as u64, F_SETFL, O_NONBLOCK);
    sc3(SYS_WRITE, wfd as u64, b1.as_ptr() as u64, 100);
    let (ptr_h, _hole) = mmap_with_hole(4096);
    // Write 4097 bytes (odd=1) with hole at byte 4096 when 100 bytes in last page!
    kv(b"wr_nonempty_4097_hole", sc3(SYS_WRITE, wfd as u64, ptr_h, 4097));
    // Re-read and check how many bytes actually went into the pipe!
    let mut rbuf = [0u8; 8192];
    kv(b"wr_nonempty_4097_in_pipe", sc3(SYS_READ, rfd as u64, rbuf.as_mut_ptr() as u64, 8192));
    // Write 5000 bytes (odd=904) into full-slot non-empty O_NONBLOCK pipe with 100 bytes used!
    sc3(SYS_WRITE, wfd as u64, b1.as_ptr() as u64, 100);
    let bigbuf = mmap_anon(8192);
    kv(b"wr_nonempty_nb_5000", sc3(SYS_WRITE, wfd as u64, bigbuf, 5000));
    kv(b"wr_nonempty_nb_5000_in_pipe", sc3(SYS_READ, rfd as u64, rbuf.as_mut_ptr() as u64, 8192));
    sc1(SYS_CLOSE, rfd as u64);
    sc1(SYS_CLOSE, wfd as u64);

    // Mid-buffer bad pointers in read & write on empty/nonempty pipe & stdin
    let (rfd, wfd) = pipe2(O_NONBLOCK);
    kv(b"rd_empty_nb_null_10", sc3(SYS_READ, rfd as u64, 0, 10));
    kv(b"rd_empty_nb_kern_10", sc3(SYS_READ, rfd as u64, BAD_ADDR, 10));
    kv(b"rd_empty_nb_0_null", sc3(SYS_READ, rfd as u64, 0, 0));
    kv(b"rd_empty_nb_0_kern", sc3(SYS_READ, rfd as u64, BAD_ADDR, 0));
    kv(b"rd_stdin_null_10", sc3(SYS_READ, 0, 0, 10));
    kv(b"rd_stdin_kern_10", sc3(SYS_READ, 0, BAD_ADDR, 10));
    // Write 4096 + 100 bytes, then read into buffer with 4096 good bytes then hole
    sc3(SYS_WRITE, wfd as u64, bigbuf, 4196);
    kv(b"rd_nonempty_hole_4096", sc3(SYS_READ, rfd as u64, ptr_h, 4196));
    kv(b"rd_left_after_4096", sc3(SYS_READ, rfd as u64, rbuf.as_mut_ptr() as u64, 4196));
    // Write 200 bytes, read into buffer with 100 good bytes then hole
    let (ptr_100, _) = mmap_with_hole(100);
    sc3(SYS_WRITE, wfd as u64, bigbuf, 200);
    kv(b"rd_nonempty_hole_100", sc3(SYS_READ, rfd as u64, ptr_100, 200));
    kv(b"rd_left_after_hole_100", sc3(SYS_READ, rfd as u64, rbuf.as_mut_ptr() as u64, 200));
    // Write into empty pipe with 100 good bytes then hole
    kv(b"wr_empty_hole_100", sc3(SYS_WRITE, wfd as u64, ptr_100, 200));
    kv(b"wr_empty_hole_4096", sc3(SYS_WRITE, wfd as u64, ptr_h, 5000));
    kv(b"rd_after_wr_4096", sc3(SYS_READ, rfd as u64, rbuf.as_mut_ptr() as u64, 8192));
    sc1(SYS_CLOSE, rfd as u64);
    sc1(SYS_CLOSE, wfd as u64);

    // Blocking read of unmapped user buffer when writer closes without writing!
    let (rfd, wfd) = pipe2(0);
    let c = fork();
    if c == 0 {
        sc1(SYS_CLOSE, rfd as u64);
        for _ in 0..100 {
            sc0(SYS_SCHED_YIELD);
        }
        sc1(SYS_CLOSE, wfd as u64);
        exit_group(0);
    }
    sc1(SYS_CLOSE, wfd as u64);
    kv(b"rd_blk_unmapped_eof", sc3(SYS_READ, rfd as u64, UNMAPPED, 10));
    wait_tag(b"rd_blk_unmapped_eof_reap", c, 0);
    sc1(SYS_CLOSE, rfd as u64);

    // readv / writev mid-list bad pointers and errors
    let (rfd, wfd) = pipe2(O_NONBLOCK);
    kv(b"wrv_bad_fd_bad_cnt", sc3(SYS_WRITEV, 0, BAD_ADDR, 1025));
    kv(b"wrv_1025_bad_list", sc3(SYS_WRITEV, wfd as u64, BAD_ADDR, 1025));
    kv(b"wrv_0_bad_list", sc3(SYS_WRITEV, wfd as u64, BAD_ADDR, 0));
    let iov_neg = [Iovec { base: BAD_ADDR, len: (-1i64) as u64 }];
    kv(b"wrv_neg_and_badbase", sc3(SYS_WRITEV, wfd as u64, iov_neg.as_ptr() as u64, 1));
    let iov_mix = [
        Iovec { base: bigbuf, len: 10 },
        Iovec { base: 0, len: 0 },
        Iovec { base: BAD_ADDR, len: 0 },
    ];
    kv(b"wrv_0len_kern", sc3(SYS_WRITEV, wfd as u64, iov_mix.as_ptr() as u64, 3));
    let iov_mix2 = [
        Iovec { base: bigbuf, len: 10 },
        Iovec { base: bigbuf, len: (-1i64) as u64 },
    ];
    kv(b"rdv_neg_len", sc3(SYS_READV, rfd as u64, iov_mix2.as_ptr() as u64, 2));
    kv(b"rdv_0_bad_list", sc3(SYS_READV, rfd as u64, BAD_ADDR, 0));
    sc1(SYS_CLOSE, rfd as u64);
    sc1(SYS_CLOSE, wfd as u64);

    // F_SETPIPE_SZ growing wakes sleeping writer!
    let (rfd, wfd) = pipe2(0);
    sc3(SYS_FCNTL, wfd as u64, F_SETPIPE_SZ, 4096);
    sc3(SYS_WRITE, wfd as u64, bigbuf, 4096);
    let (sr, sw) = pipe2(0);
    let c = fork();
    if c == 0 {
        sync_send(sw);
        let r = sc3(SYS_WRITE, wfd as u64, bigbuf, 4096);
        kv(b"grow_wakes_writer_ret", r);
        exit_group(0);
    }
    sync_wait(sr);
    for _ in 0..200 {
        sc0(SYS_SCHED_YIELD);
    }
    kv(b"grow_wakes_setpipesize", sc3(SYS_FCNTL, wfd as u64, F_SETPIPE_SZ, 8192));
    wait_tag(b"grow_wakes_reap", c, 0);
    sc1(SYS_CLOSE, rfd as u64);
    sc1(SYS_CLOSE, wfd as u64);
    sc1(SYS_CLOSE, sr as u64);
    sc1(SYS_CLOSE, sw as u64);

    // readv across two buffers where second is unmapped
    let (rfd, wfd) = pipe2(O_NONBLOCK);
    sc3(SYS_WRITE, wfd as u64, bigbuf, 4100);
    let mut b_page = [0u8; 4096];
    let riov = [
        Iovec { base: b_page.as_mut_ptr() as u64, len: 4096 },
        Iovec { base: UNMAPPED, len: 4 },
    ];
    kv(b"rdv_second_unmapped", sc3(SYS_READV, rfd as u64, riov.as_ptr() as u64, 2));
    kv(b"rdv_left_after", sc3(SYS_READ, rfd as u64, rbuf.as_mut_ptr() as u64, 100));
    sc1(SYS_CLOSE, rfd as u64);
    sc1(SYS_CLOSE, wfd as u64);
}

// ============================================================
// TEST 8: execve, prlimit64, prctl, robust_list, arch_prctl, getrandom
// ============================================================
fn t_exec_limits_prctl(exec_path: u64, env: u64) {
    reset_signals();
    // execve error orders
    kv(b"ex_null_path", sc3(SYS_EXECVE, 0, BAD_ADDR, BAD_ADDR));
    kv(b"ex_empty_path", sc3(SYS_EXECVE, c"".as_ptr() as u64, BAD_ADDR, BAD_ADDR));
    kv(b"ex_noent_badargv", sc3(SYS_EXECVE, c"/no/such".as_ptr() as u64, BAD_ADDR, BAD_ADDR));
    // path length 4095 vs 4096
    let mut p4096 = [b'a'; 4097];
    for i in (0..4096).step_by(200) {
        p4096[i] = b'/';
    }
    p4096[4095] = 0;
    kv(b"ex_path_4095", sc3(SYS_EXECVE, p4096.as_ptr() as u64, 0, 0));
    p4096[4095] = b'a';
    p4096[4096] = 0;
    kv(b"ex_path_4096", sc3(SYS_EXECVE, p4096.as_ptr() as u64, 0, 0));
    // argv=NULL, envp=NULL -> succeeds with 1 empty arg!
    let (nr, nst) = in_child(|| {
        kv(b"ex_null_argv_envp", sc3(SYS_EXECVE, exec_path, 0, 0));
        exit_group(99);
    });
    kv(b"ex_null_argv_envp_ok", (nr > 0) as i64);
    kvh(b"ex_null_argv_envp_st", nst as u64);
    // argv=[BAD], envp=[BAD] -> which error?
    let bad_list = [BAD_ADDR, 0];
    kv(b"ex_bad_argstr", sc3(SYS_EXECVE, exec_path, bad_list.as_ptr() as u64, 0));
    // string length 131071 vs 131072
    let big = mmap_anon(131072 + 4096);
    unsafe {
        for i in 0..131071 {
            (big as *mut u8).add(i).write(b'x');
        }
        (big as *mut u8).add(131071).write(0);
    }
    let a1 = [c"/probe".as_ptr() as u64, c"exit9".as_ptr() as u64, big, 0];
    in_child(|| {
        kv(b"ex_str_131071", sc3(SYS_EXECVE, exec_path, a1.as_ptr() as u64, 0));
        exit_group(99);
    });
    unsafe {
        (big as *mut u8).add(131071).write(b'x');
        (big as *mut u8).add(131072).write(0);
    }
    kv(b"ex_str_131072", sc3(SYS_EXECVE, exec_path, a1.as_ptr() as u64, 0));

    // execve with RLIMIT_STACK = 0, 4096, 8192, RLIM_INFINITY
    for &slim in &[0u64, 4096, 8192, 131072, RLIM_INFINITY] {
        in_child(|| {
            let lim = Rlimit { soft: slim, hard: RLIM_INFINITY };
            let r = sc4(SYS_PRLIMIT64, 0, RLIMIT_STACK, &raw const lim as u64, 0);
            prints(b"ex_slim ");
            print_hex(slim);
            prints(b" set=");
            print_i64(r);
            // Try passing 100000 bytes (fits in 128 KiB, doesn't fit in 4096/8192)
            unsafe {
                (big as *mut u8).add(100_000).write(0);
            }
            let av = [c"/probe".as_ptr() as u64, c"exit9".as_ptr() as u64, big, 0];
            let er = sc3(SYS_EXECVE, exec_path, av.as_ptr() as u64, 0);
            kv(b" er", er);
        });
    }

    // prlimit64 error orders & behaviors
    let bad_lim = Rlimit { soft: 20, hard: 10 };
    let raise_bad_lim = Rlimit { soft: RLIM_INFINITY, hard: 1_000_000 };
    let raise_lim = Rlimit { soft: 100, hard: 1_000_000 };
    kv(b"prl_badnew_badpid", sc4(SYS_PRLIMIT64, 99999, 99, BAD_ADDR, BAD_ADDR));
    kv(b"prl_badpid_badres", sc4(SYS_PRLIMIT64, 99999, 99, 0, BAD_ADDR));
    kv(b"prl_badres", sc4(SYS_PRLIMIT64, 0, 99, 0, BAD_ADDR));
    kv(b"prl_soft_gt_hard_and_raise", sc4(SYS_PRLIMIT64, 0, RLIMIT_NOFILE, &raw const raise_bad_lim as u64, 0));
    kv(b"prl_soft_gt_hard", sc4(SYS_PRLIMIT64, 0, RLIMIT_NOFILE, &raw const bad_lim as u64, 0));
    kv(b"prl_raise_hard", sc4(SYS_PRLIMIT64, 0, RLIMIT_NOFILE, &raw const raise_lim as u64, 0));
    kv(b"prl_neg_pid", sc4(SYS_PRLIMIT64, (-1i64) as u64, RLIMIT_NOFILE, 0, 0));
    in_child(|| {
        let mut old = Rlimit { soft: 0, hard: 0 };
        let new = Rlimit { soft: 500, hard: 5000 };
        kv(b"prl_new_good_old_bad", sc4(SYS_PRLIMIT64, 0, RLIMIT_NOFILE, &raw const new as u64, BAD_ADDR));
        kv(b"prl_get_after", sc4(SYS_PRLIMIT64, HIGH, HIGH | RLIMIT_NOFILE, 0, &raw mut old as u64));
        kv(b"prl_soft_after", old.soft as i64);
        kv(b"prl_hard_after", old.hard as i64);
        // RLIMIT_NPROC = 0 for root
        let np = Rlimit { soft: 0, hard: 0 };
        kv(b"prl_nproc_0", sc4(SYS_PRLIMIT64, 0, RLIMIT_NPROC, &raw const np as u64, 0));
        let (cr, cst) = in_child(|| exit_group(3));
        kv(b"prl_nproc_0_fork_ok", (cr > 0) as i64);
        kvh(b"prl_nproc_0_fork_st", cst as u64);
        // RLIMIT_MEMLOCK = 0 -> EPERM on MAP_LOCKED
        let ml = Rlimit { soft: 0, hard: 0 };
        kv(b"prl_memlock_0", sc4(SYS_PRLIMIT64, 0, RLIMIT_MEMLOCK, &raw const ml as u64, 0));
        kv(b"mmap_locked_0", sc6(SYS_MMAP, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_LOCKED, u64::MAX, 0));
        // RLIMIT_DATA = 0 (soft=0, hard=inf): mmap should still work!
        let dt = Rlimit { soft: 0, hard: RLIM_INFINITY };
        kv(b"prl_data_0", sc4(SYS_PRLIMIT64, 0, RLIMIT_DATA, &raw const dt as u64, 0));
        let mp = sc6(SYS_MMAP, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX, 0);
        kv(b"mmap_under_data_0_ok", (mp > 0) as i64);
        // RLIMIT_DATA = 0, hard = 4096: mmap 8192 should fail ENOMEM!
        let dt2 = Rlimit { soft: 0, hard: 4096 };
        sc4(SYS_PRLIMIT64, 0, RLIMIT_DATA, &raw const dt2 as u64, 0);
        kv(b"mmap_under_data_hard_4096", sc6(SYS_MMAP, 0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX, 0));
    });

    // RLIMIT_CPU = 1<<32
    in_child(|| {
        let cpu_big = Rlimit { soft: 1u64 << 32, hard: RLIM_INFINITY };
        kv(b"prl_cpu_big", sc4(SYS_PRLIMIT64, 0, RLIMIT_CPU, &raw const cpu_big as u64, 0));
    });

    // prlimit64 on zombie child
    let z = fork();
    if z == 0 {
        exit_group(0);
    }
    sc5(SYS_WAITID, P_PID, z as u64, 0, WEXITED | WNOWAIT, 0);
    let mut zo = Rlimit { soft: 0, hard: 0 };
    let zn = Rlimit { soft: 123, hard: 456 };
    kv(b"prl_zombie_set", sc4(SYS_PRLIMIT64, z as u64, RLIMIT_NOFILE, &raw const zn as u64, &raw mut zo as u64));
    kv(b"prl_zombie_old_soft", zo.soft as i64);
    sc4(SYS_PRLIMIT64, z as u64, RLIMIT_NOFILE, 0, &raw mut zo as u64);
    kv(b"prl_zombie_new_soft", zo.soft as i64);
    wait_tag(b"prl_zombie_reap", z, 0);

    // prctl dumpable + robust_list
    kv(b"prctl_get_dump", sc1(SYS_PRCTL, PR_GET_DUMPABLE));
    kv(b"prctl_set_dump_2", sc2(SYS_PRCTL, PR_SET_DUMPABLE, 2));
    kv(b"prctl_set_dump_high1", sc2(SYS_PRCTL, PR_SET_DUMPABLE, HIGH | 1));
    kv(b"prctl_set_name", sc2(SYS_PRCTL, PR_SET_NAME, c"foo".as_ptr() as u64));
    kv(b"prctl_999", sc2(SYS_PRCTL, 999, 0));

    kv(b"srl_bad_len", sc2(SYS_SET_ROBUST_LIST, 0x1234, 23));
    kv(b"srl_ok", sc2(SYS_SET_ROBUST_LIST, 0x1234, 24));
    let mut rhead = 0xaaaa_u64;
    let mut rlen = 0xbbbb_u64;
    kv(b"grl_self", sc3(SYS_GET_ROBUST_LIST, 0, &raw mut rhead as u64, &raw mut rlen as u64));
    kvh(b"grl_self_head", rhead);
    kv(b"grl_self_len", rlen as i64);
    kv(b"grl_m1", sc3(SYS_GET_ROBUST_LIST, (-1i64) as u64, BAD_ADDR, BAD_ADDR));
    kv(b"grl_99999", sc3(SYS_GET_ROBUST_LIST, 99999, BAD_ADDR, BAD_ADDR));
    rlen = 0xcccc;
    kv(b"grl_bad_head", sc3(SYS_GET_ROBUST_LIST, 0, BAD_ADDR, &raw mut rlen as u64));
    kv(b"grl_len_written_on_bad_head", rlen as i64);

    // Fork resets child's robust list to 0, keeps dumpable=0
    in_child(|| {
        kv(b"srl_p", sc2(SYS_SET_ROBUST_LIST, 0x5678, 24));
        kv(b"prctl_p_dump0", sc2(SYS_PRCTL, PR_SET_DUMPABLE, 0));
        let (rfd, wfd) = pipe2(0);
        let (rfd2, wfd2) = pipe2(0);
        let c = fork();
        if c == 0 {
            let mut ch = 99u64;
            let mut cl = 99u64;
            kv(b"grl_child_self", sc3(SYS_GET_ROBUST_LIST, 0, &raw mut ch as u64, &raw mut cl as u64));
            kvh(b"grl_child_self_head", ch);
            kv(b"prctl_child_dump", sc1(SYS_PRCTL, PR_GET_DUMPABLE));
            sc2(SYS_SET_ROBUST_LIST, 0x9abc, 24);
            sync_send(wfd);
            sync_wait(rfd2);
            exit_group(0);
        }
        sync_wait(rfd);
        // Same uid=0, non-dumpable child -> EPERM on Linux (without CAP_SYS_PTRACE) or 0? Compare!
        let mut ch = 99u64;
        let mut cl = 99u64;
        kv(b"grl_other_dump0", sc3(SYS_GET_ROBUST_LIST, c as u64, &raw mut ch as u64, &raw mut cl as u64));
        sync_send(wfd2);
        sc5(SYS_WAITID, P_PID, c as u64, 0, WEXITED | WNOWAIT, 0);
        kv(b"grl_zombie_dump0", sc3(SYS_GET_ROBUST_LIST, c as u64, &raw mut ch as u64, &raw mut cl as u64));
        wait_tag(b"grl_c_reap", c, 0);
        sc1(SYS_CLOSE, rfd as u64);
        sc1(SYS_CLOSE, wfd as u64);
        sc1(SYS_CLOSE, rfd2 as u64);
        sc1(SYS_CLOSE, wfd2 as u64);
        // execve resets dumpable to 1 and robust_list to 0
        let a0 = c"/probe".as_ptr() as u64;
        let a1 = c"after_exec_dump".as_ptr() as u64;
        let argv = [a0, a1, 0];
        sc3(SYS_EXECVE, exec_path, argv.as_ptr() as u64, env);
        exit_group(99);
    });

    // Zombie with dumpable=1 has robust_list=0
    let z = fork();
    if z == 0 {
        sc2(SYS_SET_ROBUST_LIST, 0xdead, 24);
        exit_group(0);
    }
    sc5(SYS_WAITID, P_PID, z as u64, 0, WEXITED | WNOWAIT, 0);
    let mut zh = 99u64;
    let mut zl = 99u64;
    kv(b"grl_zombie_dump1", sc3(SYS_GET_ROBUST_LIST, z as u64, &raw mut zh as u64, &raw mut zl as u64));
    kvh(b"grl_zombie_dump1_head", zh);
    wait_tag(b"grl_z_reap", z, 0);

    // arch_prctl
    kv(b"ap_bad_code_bad_addr", sc2(SYS_ARCH_PRCTL, 0x9999, BAD_ADDR));
    kv(b"ap_set_fs_bad", sc2(SYS_ARCH_PRCTL, ARCH_SET_FS, BAD_ADDR));
    kv(b"ap_get_fs_bad", sc2(SYS_ARCH_PRCTL, ARCH_GET_FS, BAD_ADDR));
    in_child(|| {
        let mut v = 0u64;
        kv(b"ap_set_fs", sc2(SYS_ARCH_PRCTL, ARCH_SET_FS, 0x1234000));
        kv(b"ap_set_gs", sc2(SYS_ARCH_PRCTL, ARCH_SET_GS, 0x5678000));
        kv(b"ap_get_fs", sc2(SYS_ARCH_PRCTL, ARCH_GET_FS, &raw mut v as u64));
        kvh(b"ap_fs_val", v);
        kv(b"ap_get_gs", sc2(SYS_ARCH_PRCTL, ARCH_GET_GS, &raw mut v as u64));
        kvh(b"ap_gs_val", v);
        in_child(|| {
            let mut cv = 0u64;
            sc2(SYS_ARCH_PRCTL, ARCH_GET_FS, &raw mut cv as u64);
            kvh(b"ap_child_fs", cv);
            sc2(SYS_ARCH_PRCTL, ARCH_GET_GS, &raw mut cv as u64);
            kvh(b"ap_child_gs", cv);
        });
        let a0 = c"/probe".as_ptr() as u64;
        let a1 = c"after_exec_fs".as_ptr() as u64;
        let argv = [a0, a1, 0];
        sc3(SYS_EXECVE, exec_path, argv.as_ptr() as u64, env);
        exit_group(99);
    });
    let _ = ARCH_GET_CPUID;

    // getrandom
    for fl in 0..=7u64 {
        let mut b = [0u8; 4];
        prints(b"grnd fl=");
        print_i64(fl as i64);
        let r = sc3(SYS_GETRANDOM, b.as_mut_ptr() as u64, 4, fl);
        if r == 4 {
            kv(b" r", 4);
        } else {
            kv(b" r", r);
        }
    }
    kv(b"grnd_high_0", sc3(SYS_GETRANDOM, 0, 0, HIGH));
    kv(b"grnd_0_kern", sc3(SYS_GETRANDOM, BAD_ADDR, 0, 0));
    kv(b"grnd_len_msb", sc3(SYS_GETRANDOM, 4096, 1u64 << 63, 0));
    let (ptr_g, _) = mmap_with_hole(4196);
    kv(b"grnd_hole_4196", sc3(SYS_GETRANDOM, ptr_g, 5000, 0));
    // umask
    let old_u = sc1(SYS_UMASK, HIGH | 0o1777);
    kvh(b"umask_old", old_u as u64);
    kvh(b"umask_now", sc1(SYS_UMASK, 0o022) as u64);
}

fn t_after_exec_dump() {
    kv(b"exec_dumpable", sc1(SYS_PRCTL, PR_GET_DUMPABLE));
    let mut h = 99u64;
    let mut l = 99u64;
    sc3(SYS_GET_ROBUST_LIST, 0, &raw mut h as u64, &raw mut l as u64);
    kvh(b"exec_robust_head", h);
}
fn t_after_exec_fs() {
    let mut v = 99u64;
    sc2(SYS_ARCH_PRCTL, ARCH_GET_FS, &raw mut v as u64);
    kvh(b"exec_fs", v);
    sc2(SYS_ARCH_PRCTL, ARCH_GET_GS, &raw mut v as u64);
    kvh(b"exec_gs", v);
}

// ============================================================
// Entry & dispatch
// ============================================================
unsafe fn skip_ptrs(mut p: *const u64) -> *const u64 {
    unsafe {
        while *p != 0 {
            p = p.add(1);
        }
        p.add(1)
    }
}
unsafe fn cstr_bytes(p: u64) -> &'static [u8] {
    if p == 0 {
        return b"";
    }
    unsafe { CStr::from_ptr(p as *const _).to_bytes() }
}
unsafe fn get_aux(env: *const u64, key: u64) -> u64 {
    unsafe {
        let mut p = skip_ptrs(env);
        while *p != 0 {
            if *p == key {
                return *p.add(1);
            }
            p = p.add(2);
        }
        0
    }
}

extern "C" fn main(stack: *const u64) -> ! {
    unsafe {
        let argc = *stack as usize;
        let argv = stack.add(1);
        let env = skip_ptrs(argv);
        let exec_path = get_aux(env, 31); // AT_EXECFN
        let arg1 = if argc >= 2 { cstr_bytes(*argv.add(1)) } else { b"argc0" };
        let arg2 = if argc >= 3 { cstr_bytes(*argv.add(2)) } else { b"" };
        let arg3 = if argc >= 4 { cstr_bytes(*argv.add(3)) } else { b"" };

        if eq(arg1, b"argc0") || arg1.is_empty() {
            kv(b"exec_empty_arg_argc", argc as i64);
            exit_group(8);
        } else if eq(arg1, b"exit9") {
            exit_group(9);
        } else if eq(arg1, b"wait_byte_exit") {
            let rfd = parse_u64(arg2) as i32;
            let wfd = parse_u64(arg3) as i32;
            sync_send(wfd);
            sync_wait(rfd);
            exit_group(0);
        } else if eq(arg1, b"after_exec_sig") {
            t_after_exec_sig();
            exit_group(0);
        } else if eq(arg1, b"after_exec_sig2") {
            t_after_exec_sig2();
            exit_group(0);
        } else if eq(arg1, b"after_exec_dump") {
            t_after_exec_dump();
            exit_group(0);
        } else if eq(arg1, b"after_exec_fs") {
            t_after_exec_fs();
            exit_group(0);
        } else if eq(arg1, b"after_exec_ids") {
            t_after_exec_ids(parse_u64(arg2), parse_u64(arg3));
            exit_group(0);
        } else if eq(arg1, b"after_exec_clone_parent") {
            t_after_exec_clone_parent(parse_u64(arg2) as i64, parse_u64(arg3) as i32);
            exit_group(0);
        } else if eq(arg1, b"sig_ign_blocked") {
            t_sig_ign_blocked();
        } else if eq(arg1, b"sig_actions") {
            t_sig_actions(exec_path, env as u64);
        } else if eq(arg1, b"kill_errors") {
            t_kill_errors();
        } else if eq(arg1, b"clone_signals") {
            t_clone_signals(exec_path, env as u64);
        } else if eq(arg1, b"wait_options") {
            t_wait_options();
        } else if eq(arg1, b"pgid_sid") {
            t_pgid_sid(exec_path, env as u64);
        } else if eq(arg1, b"pipes_fd") {
            t_pipes_fd();
        } else if eq(arg1, b"exec_limits_prctl") {
            t_exec_limits_prctl(exec_path, env as u64);
        } else {
            prints(b"=== sig_ign_blocked ===\n");
            t_sig_ign_blocked();
            prints(b"=== sig_actions ===\n");
            t_sig_actions(exec_path, env as u64);
            prints(b"=== kill_errors ===\n");
            t_kill_errors();
            prints(b"=== clone_signals ===\n");
            t_clone_signals(exec_path, env as u64);
            prints(b"=== wait_options ===\n");
            t_wait_options();
            prints(b"=== pgid_sid ===\n");
            t_pgid_sid(exec_path, env as u64);
            prints(b"=== pipes_fd ===\n");
            t_pipes_fd();
            prints(b"=== exec_limits_prctl ===\n");
            t_exec_limits_prctl(exec_path, env as u64);
        }
        // Reap anything left just in case
        let _ = ptr::null::<u8>();
        exit_group(0);
    }
}
