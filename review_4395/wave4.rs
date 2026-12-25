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

const SYS_READ: u64 = 0;
const SYS_WRITE: u64 = 1;
const SYS_CLOSE: u64 = 3;
const SYS_MMAP: u64 = 9;
const SYS_MPROTECT: u64 = 10;
const SYS_RT_SIGACTION: u64 = 13;
const SYS_RT_SIGPROCMASK: u64 = 14;
const SYS_READV: u64 = 19;
const SYS_WRITEV: u64 = 20;
const SYS_SCHED_YIELD: u64 = 24;
const SYS_DUP2: u64 = 33;
const SYS_GETPID: u64 = 39;
const SYS_CLONE: u64 = 56;
const SYS_FORK: u64 = 57;
const SYS_EXECVE: u64 = 59;
const SYS_WAIT4: u64 = 61;
const SYS_KILL: u64 = 62;
const SYS_FCNTL: u64 = 72;
const SYS_SETPGID: u64 = 109;
const SYS_SETSID: u64 = 112;
const SYS_GETPGID: u64 = 121;
const SYS_GETSID: u64 = 124;
const SYS_RT_SIGPENDING: u64 = 127;
const SYS_TKILL: u64 = 200;
const SYS_EXIT_GROUP: u64 = 231;
const SYS_TGKILL: u64 = 234;
const SYS_WAITID: u64 = 247;
const SYS_PPOLL: u64 = 271;
const SYS_PIPE2: u64 = 293;
const SYS_CLOSE_RANGE: u64 = 436;

const SIGKILL: u64 = 9;
const SIGUSR1: u64 = 10;
const SIGCHLD: u64 = 17;
const SIGSTOP: u64 = 19;
const SIGTSTP: u64 = 20;
const SIGTTIN: u64 = 21;
const SIGTTOU: u64 = 22;
const SIG_DFL: u64 = 0;
const SIG_IGN: u64 = 1;
const SIG_BLOCK: u64 = 0;
const SIG_UNBLOCK: u64 = 1;
const SA_NOCLDWAIT: u64 = 2;

const WNOHANG: u64 = 1;
const WSTOPPED: u64 = 2;
const WEXITED: u64 = 4;
const WNOWAIT: u64 = 0x0100_0000;
const WALL: u64 = 0x4000_0000;
const WCLONE: u64 = 0x8000_0000;
const P_ALL: u64 = 0;
const P_PID: u64 = 1;
const P_PGID: u64 = 2;

const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const F_DUPFD_CLOEXEC: u64 = 1030;
const O_WRONLY: u64 = 1;
const O_CREAT: u64 = 0o100;
const O_APPEND: u64 = 0o2000;
const O_NONBLOCK: u64 = 0o4000;
const O_CLOEXEC: u64 = 0o2000000;
const CLOSE_RANGE_UNSHARE: u64 = 2;
const CLOSE_RANGE_CLOEXEC: u64 = 4;

const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const MAP_PRIVATE: u64 = 0x02;
const MAP_ANONYMOUS: u64 = 0x20;
const BAD_ADDR: u64 = 0xdead_beef;
const PAGE: usize = 4096;

#[repr(C)]
struct SigAction { handler: u64, flags: u64, restorer: u64, mask: u64 }
#[repr(C)]
struct PollFd { fd: i32, events: u16, revents: u16 }
#[repr(C)]
struct TimeSpec { sec: i64, nsec: i64 }
#[repr(C)]
struct Iovec { base: u64, len: u64 }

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

fn exit_group(c: u64) -> ! { sc1(SYS_EXIT_GROUP, c); loop {} }
fn prints(mut b: &[u8]) {
    while !b.is_empty() {
        let r = sc3(SYS_WRITE, 1, b.as_ptr() as u64, b.len() as u64);
        if r <= 0 { return; }
        b = &b[r as usize..];
    }
}
fn print_i64(mut v: i64) {
    if v < 0 { prints(b"-"); v = -v; }
    let mut u = v as u64;
    let mut buf = [0u8; 24];
    let mut i = buf.len();
    loop { i -= 1; buf[i] = b'0' + (u % 10) as u8; u /= 10; if u == 0 { break; } }
    prints(&buf[i..]);
}
fn print_hex(mut v: u64) {
    prints(b"0x");
    let mut buf = [0u8; 16];
    let mut i = buf.len();
    loop {
        i -= 1;
        let d = (v & 0xf) as u8;
        buf[i] = if d < 10 { b'0' + d } else { b'a' + d - 10 };
        v >>= 4;
        if v == 0 { break; }
    }
    prints(&buf[i..]);
}
fn kv(k: &[u8], v: i64) { prints(k); prints(b"="); print_i64(v); prints(b"\n"); }
fn kvh(k: &[u8], v: u64) { prints(k); prints(b"="); print_hex(v); prints(b"\n"); }

fn pipe2(flags: u64) -> (i32, i32) {
    let mut fds = [-1i32; 2];
    sc2(SYS_PIPE2, &raw mut fds as u64, flags);
    (fds[0], fds[1])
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
unsafe fn skip_ptrs(mut p: *const u64) -> *const u64 {
    unsafe { while *p != 0 { p = p.add(1); } p.add(1) }
}
unsafe fn cstr(p: u64) -> &'static [u8] {
    if p == 0 { return b""; }
    unsafe { CStr::from_ptr(p as *const _).to_bytes() }
}
unsafe fn get_aux(env: *const u64, key: u64) -> u64 {
    unsafe { let mut p = skip_ptrs(env); while *p != 0 { if *p == key { return *p.add(1); } p = p.add(2); } 0 }
}

// 1. clone(SIGTSTP/TTIN/TTOU/SIGSTOP) in a NON-orphaned process group!
fn w4_clone_stops_nonorph() {
    for &(name, sig) in &[
        (b"stop".as_slice(), SIGSTOP),
        (b"tstp", SIGTSTP),
        (b"ttin", SIGTTIN),
        (b"ttou", SIGTTOU),
    ] {
        let p = sc0(SYS_FORK);
        if p == 0 {
            // Put self in a new process group inside PID 1's session -> NOT orphaned!
            sc2(SYS_SETPGID, 0, 0);
            let c = sc5(SYS_CLONE, sig, 0, 0, 0, 0);
            if c == 0 { exit_group(1); }
            wait_st(c, WCLONE);
            exit_group(5);
        }
        let (_, st) = wait_st(p, WALL | WSTOPPED);
        if st & 0xff == 0x7f {
            sc2(SYS_KILL, p as u64, SIGKILL);
            wait_st(p, WALL);
        }
        prints(b"nonorph_clone_"); prints(name); prints(b"_pst="); print_hex(st as u64); prints(b"\n");
    }
}

// 2. wait4 / waitid two-mistakes & BAD_ADDR & odd ids
fn w4_wait_edges() {
    kv(b"wid_pid0_bad_opt_bad_info", sc5(SYS_WAITID, P_PID, 0, BAD_ADDR, 0, 0));
    kv(b"wid_pgid0_nochild", sc5(SYS_WAITID, P_PGID, 0, 0, WEXITED | WNOHANG, 0));
    kv(b"wid_pid_min_i32", sc5(SYS_WAITID, P_PID, (i32::MIN as i64) as u64, 0, WEXITED | WNOHANG, 0));
    kv(b"wid_all_id123", sc5(SYS_WAITID, P_ALL, 123, 0, WEXITED | WNOHANG, 0));
    kv(b"wid_badtype", sc5(SYS_WAITID, 99, 0, 0, WEXITED | WNOHANG, 0));
    kv(b"wid_badtype_bad_info", sc5(SYS_WAITID, 99, 0, BAD_ADDR, WEXITED | WNOHANG, 0));
    kv(b"w4_badopt_badptr", sc4(SYS_WAIT4, (-1i64) as u64, BAD_ADDR, 0x100, 0));
    kv(b"w4_nochild_badptr", sc4(SYS_WAIT4, (-1i64) as u64, BAD_ADDR, WNOHANG, 0));
    in_child(|| {
        let c = sc0(SYS_FORK);
        if c == 0 { exit_group(42); }
        let r = sc4(SYS_WAIT4, c as u64, BAD_ADDR, 0, 0);
        kv(b"w4_child_badptr_ret", r);
        kv(b"w4_child_badptr_reaped", sc4(SYS_WAIT4, c as u64, 0, WNOHANG, 0));
    });
    in_child(|| {
        let c = sc0(SYS_FORK);
        if c == 0 { exit_group(42); }
        let r = sc5(SYS_WAITID, P_PID, c as u64, BAD_ADDR, WEXITED, 0);
        kv(b"wid_child_badptr_ret", r);
        kv(b"wid_child_badptr_reaped", sc4(SYS_WAIT4, c as u64, 0, WNOHANG, 0));
    });
}

// 3. fcntl / close_range / ppoll / signals / kill / setpgid edge cases
fn w4_misc_edges(exec_path: u64, env: u64) {
    let (rfd, wfd) = pipe2(0);
    kv(b"fcntl_setfl_pipe", sc3(SYS_FCNTL, wfd as u64, F_SETFL, O_NONBLOCK | O_APPEND | O_CLOEXEC | O_CREAT | O_WRONLY));
    kvh(b"fcntl_getfl_pipe", sc2(SYS_FCNTL, wfd as u64, F_GETFL) as u64);
    kv(b"fcntl_setfd_fff", sc3(SYS_FCNTL, wfd as u64, F_SETFD, 0xfff));
    kvh(b"fcntl_getfd_fff", sc2(SYS_FCNTL, wfd as u64, F_GETFD) as u64);
    let dfd = sc3(SYS_FCNTL, wfd as u64, F_DUPFD_CLOEXEC, 30);
    kv(b"fcntl_dupfd_cloexec", dfd);
    kvh(b"fcntl_dupfd_cloexec_fd", sc2(SYS_FCNTL, dfd as u64, F_GETFD) as u64);
    kv(b"cr_cloexec", sc3(SYS_CLOSE_RANGE, 30, 30, CLOSE_RANGE_CLOEXEC));
    kvh(b"cr_cloexec_fd", sc2(SYS_FCNTL, 30, F_GETFD) as u64);
    kv(b"cr_unshare", sc3(SYS_CLOSE_RANGE, 30, 30, CLOSE_RANGE_UNSHARE));
    kv(b"cr_unshare_after", sc2(SYS_FCNTL, 30, F_GETFD));
    sc1(SYS_CLOSE, rfd as u64);
    sc1(SYS_CLOSE, wfd as u64);

    // ppoll with RO timespec, invalid tv_nsec, mask=0 & mask_len=99, mask=BAD_ADDR & mask_len=8
    let pg = sc6(SYS_MMAP, 0, PAGE as u64, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX, 0) as u64;
    unsafe { (pg as *mut TimeSpec).write(TimeSpec { sec: 0, nsec: 0 }); }
    sc3(SYS_MPROTECT, pg, PAGE as u64, PROT_READ);
    let mut pfd = PollFd { fd: 1, events: 4, revents: 0 };
    kv(b"ppoll_ro_ts", sc5(SYS_PPOLL, &raw mut pfd as u64, 1, pg, 0, 8));
    kv(b"ppoll_null_mask_badlen", sc5(SYS_PPOLL, &raw mut pfd as u64, 1, 0, 0, 99));
    kv(b"ppoll_bad_mask", sc5(SYS_PPOLL, &raw mut pfd as u64, 1, 0, BAD_ADDR, 8));
    let bad_ts = TimeSpec { sec: 0, nsec: 1_000_000_000 };
    kv(b"ppoll_bad_nsec", sc5(SYS_PPOLL, &raw mut pfd as u64, 1, &raw const bad_ts as u64, BAD_ADDR, 99));
    kv(b"ppoll_bad_ts_bad_mask", sc5(SYS_PPOLL, &raw mut pfd as u64, 1, BAD_ADDR, BAD_ADDR, 99));

    // rt_sigprocmask & rt_sigaction edge cases
    let mut oldmask = 0x5555u64;
    kv(b"sigpm_badhow_nullset", sc4(SYS_RT_SIGPROCMASK, 99, 0, &raw mut oldmask as u64, 8));
    kvh(b"sigpm_badhow_old", oldmask);
    let dummy = 0u64;
    kv(b"sigpm_badhow_set", sc4(SYS_RT_SIGPROCMASK, 99, &raw const dummy as u64, 0, 8));
    kv(b"sigpm_badlen", sc4(SYS_RT_SIGPROCMASK, SIG_BLOCK, 0, 0, 4));
    let mut olda = SigAction { handler: 99, flags: 99, restorer: 99, mask: 99 };
    kv(b"sigact_kill_get", sc4(SYS_RT_SIGACTION, SIGKILL, 0, &raw mut olda as u64, 8));
    kv(b"sigact_kill_old_h", olda.handler as i64);
    kv(b"sigact_sig0_get", sc4(SYS_RT_SIGACTION, 0, 0, &raw mut olda as u64, 8));
    kv(b"sigact_sig65_get", sc4(SYS_RT_SIGACTION, 65, 0, &raw mut olda as u64, 8));
    let custom = SigAction { handler: 0x401000, flags: 0x0400_0000 | 0x1000_0000, restorer: 0x402000, mask: 0x1 };
    kv(b"sigact_usr1_set", sc4(SYS_RT_SIGACTION, SIGUSR1, &raw const custom as u64, 0, 8));
    sc4(SYS_RT_SIGACTION, SIGUSR1, 0, &raw mut olda as u64, 8);
    kvh(b"sigact_usr1_flags", olda.flags);
    kvh(b"sigact_usr1_rest", olda.restorer);
    sig_action(SIGUSR1, SIG_DFL, 0);

    // kill / tkill / tgkill / getpgid / getsid / setpgid with odd ids
    kv(b"kill_imin", sc2(SYS_KILL, (i32::MIN as i64) as u64, 0));
    kv(b"tkill_0", sc2(SYS_TKILL, 0, 0));
    kv(b"tkill_m1", sc2(SYS_TKILL, (-1i64) as u64, 0));
    kv(b"tgkill_0_pid", sc3(SYS_TGKILL, 0, sc0(SYS_GETPID) as u64, 0));
    kv(b"tgkill_pid_0", sc3(SYS_TGKILL, sc0(SYS_GETPID) as u64, 0, 0));
    kv(b"getpgid_m1", sc1(SYS_GETPGID, (-1i64) as u64));
    kv(b"getpgid_imin", sc1(SYS_GETPGID, (i32::MIN as i64) as u64));
    kv(b"getsid_m1", sc1(SYS_GETSID, (-1i64) as u64));
    kv(b"setpgid_imin_0", sc2(SYS_SETPGID, (i32::MIN as i64) as u64, 0));
    kv(b"setpgid_0_m1", sc2(SYS_SETPGID, 0, (-1i64) as u64));
    kv(b"setpgid_0_imin", sc2(SYS_SETPGID, 0, (i32::MIN as i64) as u64));

    // setpgid after child execve, across sessions, session leader
    in_child(|| {
        let (rfd, wfd) = pipe2(0);
        let c = sc0(SYS_FORK);
        if c == 0 {
            sc1(SYS_CLOSE, rfd as u64);
            let mut wb = [0u8; 24];
            let mut i = 23; wb[i] = 0;
            let mut v = wfd as u64;
            loop { i -= 1; wb[i] = b'0' + (v % 10) as u8; v /= 10; if v == 0 { break; } }
            let av = [c"/wave4".as_ptr() as u64, c"sleep_pipe".as_ptr() as u64, wb[i..].as_ptr() as u64, 0];
            sc3(SYS_EXECVE, exec_path, av.as_ptr() as u64, env);
            exit_group(99);
        }
        sc1(SYS_CLOSE, wfd as u64);
        let mut b = [0u8; 1];
        sc3(SYS_READ, rfd as u64, b.as_mut_ptr() as u64, 1);
        kv(b"spg_child_after_exec", sc2(SYS_SETPGID, c as u64, c as u64));
        sc2(SYS_KILL, c as u64, SIGKILL);
        wait_st(c, 0);
        sc1(SYS_CLOSE, rfd as u64);

        let s = sc0(SYS_FORK);
        if s == 0 {
            sc0(SYS_SETSID);
            kv(b"spg_sess_leader", sc2(SYS_SETPGID, 0, 0));
            exit_group(0);
        }
        wait_st(s, 0);
    });

    // read/write with count > MAX_RW_COUNT (0x7ffff000) and writev/readv with 0-len iov before bad iov
    let (rfd2, wfd2) = pipe2(O_NONBLOCK);
    let mut dummy_b = [b'a'; 16];
    kv(b"wr_huge_cnt", sc3(SYS_WRITE, wfd2 as u64, dummy_b.as_ptr() as u64, 0x8000_0000));
    kv(b"rd_huge_cnt", sc3(SYS_READ, rfd2 as u64, dummy_b.as_mut_ptr() as u64, 0x8000_0000));
    let iovs = [Iovec { base: BAD_ADDR, len: 0 }, Iovec { base: dummy_b.as_ptr() as u64, len: 4 }];
    kv(b"wrv_zero_bad_then_good", sc3(SYS_WRITEV, wfd2 as u64, iovs.as_ptr() as u64, 2));
    kv(b"rdv_zero_bad_then_good", sc3(SYS_READV, rfd2 as u64, iovs.as_ptr() as u64, 2));
    let iovs2 = [Iovec { base: dummy_b.as_ptr() as u64, len: 4 }, Iovec { base: BAD_ADDR, len: 4 }];
    kv(b"wrv_good_then_bad", sc3(SYS_WRITEV, wfd2 as u64, iovs2.as_ptr() as u64, 2));
    sc1(SYS_CLOSE, rfd2 as u64);
    sc1(SYS_CLOSE, wfd2 as u64);
    let _ = sc2(SYS_DUP2, 0, 0);
}

// 4. Dead orphans n=200 with SA_NOCLDWAIT (runs as PID 1!)
fn w4_dead_orphans_200() {
    let mut alive_after_echild = 0i64;
    let mut extra_pend = 0i64;
    for _ in 0..20 {
        sig_block(1u64 << (SIGCHLD - 1));
        sig_action(SIGCHLD, SIG_DFL, SA_NOCLDWAIT);
        let (rfd, wfd) = pipe2(0);
        let p = sc0(SYS_FORK);
        if p == 0 {
            sc1(SYS_CLOSE, rfd as u64);
            let mut last = 0i64;
            for _ in 0..200 {
                let d = sc0(SYS_FORK);
                if d == 0 { exit_group(0); }
                sc5(SYS_WAITID, P_PID, d as u64, 0, WEXITED | WNOWAIT, 0);
                last = d;
            }
            sc3(SYS_WRITE, wfd as u64, &raw const last as u64, 8);
            sc1(SYS_CLOSE, wfd as u64);
            exit_group(0);
        }
        sc1(SYS_CLOSE, wfd as u64);
        let mut last = 0i64;
        sc3(SYS_READ, rfd as u64, &raw mut last as u64, 8);
        sc1(SYS_CLOSE, rfd as u64);
        let wr = sc4(SYS_WAIT4, (-1i64) as u64, 0, 0, 0);
        if wr != -10 { kv(b"do200_bad_wr", wr); }
        if sc2(SYS_KILL, last as u64, 0) == 0 { alive_after_echild += 1; }
        sig_action(SIGCHLD, SIG_IGN, 0);
        sig_action(SIGCHLD, SIG_DFL, SA_NOCLDWAIT);
        for _ in 0..200 { sc0(SYS_SCHED_YIELD); }
        if sig_pending() != 0 { extra_pend += 1; }
    }
    kv(b"do200_alive_after_echild", alive_after_echild);
    kv(b"do200_extra_pend_after_echild", extra_pend);
    sig_action(SIGCHLD, SIG_DFL, 0);
    sig_unblock(1u64 << (SIGCHLD - 1));
}

fn parse_u64(s: &[u8]) -> u64 {
    let mut v = 0u64;
    for &b in s { if !(b'0'..=b'9').contains(&b) { break; } v = v * 10 + (b - b'0') as u64; }
    v
}

extern "C" fn main(stack: *const u64) -> ! {
    unsafe {
        let argc = *stack as usize;
        let argv = stack.add(1);
        let env = skip_ptrs(argv);
        let exec_path = get_aux(env, 31);
        let arg1 = if argc >= 2 { cstr(*argv.add(1)) } else { b"all" };
        let arg2 = if argc >= 3 { cstr(*argv.add(2)) } else { b"" };
        if arg1 == b"sleep_pipe" {
            let wfd = parse_u64(arg2);
            sc3(SYS_WRITE, wfd, b"x".as_ptr() as u64, 1);
            loop { sc0(SYS_SCHED_YIELD); }
        }
        prints(b"=== w4_clone_stops_nonorph ===\n");
        w4_clone_stops_nonorph();
        prints(b"=== w4_wait_edges ===\n");
        w4_wait_edges();
        prints(b"=== w4_misc_edges ===\n");
        w4_misc_edges(exec_path, env as u64);
        prints(b"=== w4_dead_orphans_200 ===\n");
        w4_dead_orphans_200();
        exit_group(0);
    }
}
