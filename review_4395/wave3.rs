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
const SYS_POLL: u64 = 7;
const SYS_MMAP: u64 = 9;
const SYS_RT_SIGACTION: u64 = 13;
const SYS_RT_SIGPROCMASK: u64 = 14;
const SYS_SCHED_YIELD: u64 = 24;
const SYS_DUP2: u64 = 33;
const SYS_GETPID: u64 = 39;
const SYS_CLONE: u64 = 56;
const SYS_FORK: u64 = 57;
const SYS_EXECVE: u64 = 59;
const SYS_WAIT4: u64 = 61;
const SYS_KILL: u64 = 62;
const SYS_FCNTL: u64 = 72;
const SYS_UMASK: u64 = 95;
const SYS_SETPGID: u64 = 109;
const SYS_GETPPID: u64 = 110;
const SYS_SETSID: u64 = 112;
const SYS_RT_SIGPENDING: u64 = 127;
const SYS_PRCTL: u64 = 157;
const SYS_EXIT_GROUP: u64 = 231;
const SYS_WAITID: u64 = 247;
const SYS_PIPE2: u64 = 293;
const SYS_PRLIMIT64: u64 = 302;

const SIGQUIT: u64 = 3;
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
const P_PID: u64 = 1;
const POLLIN: u16 = 1;

const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const MAP_PRIVATE: u64 = 0x02;
const MAP_ANONYMOUS: u64 = 0x20;
const RLIMIT_DATA: u64 = 2;
const RLIMIT_STACK: u64 = 3;
const RLIMIT_AS: u64 = 9;
const RLIM_INFINITY: u64 = u64::MAX;
const F_SETPIPE_SZ: u64 = 1031;
const F_SETFL: u64 = 4;
const O_NONBLOCK: u64 = 0o4000;

#[repr(C)]
struct SigAction { handler: u64, flags: u64, restorer: u64, mask: u64 }
#[repr(C)]
struct Rlimit { soft: u64, hard: u64 }
#[repr(C)]
struct PollFd { fd: i32, events: u16, revents: u16 }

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

// 1. clone with all 4 stopping signals (non-init, PID 1, blocked/unblocked)
fn w3_clone_stops() {
    for &(name, sig) in &[
        (b"stop".as_slice(), SIGSTOP),
        (b"tstp", SIGTSTP),
        (b"ttin", SIGTTIN),
        (b"ttou", SIGTTOU),
    ] {
        // Non-init parent
        let st = in_child(|| {
            let c = sc5(SYS_CLONE, sig, 0, 0, 0, 0);
            if c == 0 { exit_group(1); }
            wait_st(c, WCLONE);
            exit_group(5);
        });
        prints(b"clone_"); prints(name); prints(b"_noninit_pst="); print_hex(st as u64); prints(b"\n");

        // Blocked then unblocked in non-init parent (for stoppable ones)
        if sig != SIGSTOP {
            let st2 = in_child(|| {
                sig_block(1u64 << (sig - 1));
                let c = sc5(SYS_CLONE, sig, 0, 0, 0, 0);
                if c == 0 { exit_group(1); }
                wait_st(c, WCLONE);
                let pend = sig_pending();
                prints(b"clone_"); prints(name); prints(b"_blk_pend="); print_hex(pend); prints(b"\n");
                sig_unblock(1u64 << (sig - 1));
                exit_group(6);
            });
            prints(b"clone_"); prints(name); prints(b"_unblk_pst="); print_hex(st2 as u64); prints(b"\n");
        }
    }
    // Ignored SIGTSTP in non-init parent
    let st3 = in_child(|| {
        sig_action(SIGTSTP, SIG_IGN, 0);
        let c = sc5(SYS_CLONE, SIGTSTP, 0, 0, 0, 0);
        if c == 0 { exit_group(1); }
        wait_st(c, WCLONE);
        exit_group(7);
    });
    kvh(b"clone_tstp_ign_pst", st3 as u64);

    // Direct child of PID 1 with SIGSTOP
    let c = sc5(SYS_CLONE, SIGSTOP, 0, 0, 0, 0);
    if c == 0 { exit_group(2); }
    let (r, cst) = wait_st(c, WCLONE);
    kv(b"clone_stop_pid1_reaped", (r == c) as i64);
    kvh(b"clone_stop_pid1_cst", cst as u64);
}

// 2. execve edges: argv=[] at RLIMIT_STACK=4096, MAX_ARG_STRLEN exact, RLIMIT_STACK=0, RLIMIT_DATA/AS, path=""
fn w3_exec_edges(exec_path: u64, env: u64) {
    let pool = mmap_anon(256 * 1024);
    let path_len = unsafe { CStr::from_ptr(exec_path as *const _).to_bytes_with_nul().len() };

    // argv=[] with env filling total_str = 4086, 4087, 4088 (plus synthetic empty arg = +1)
    let try_empty_argv = |slim: u64, total_no_empty: usize| -> i64 {
        let elen = total_no_empty - path_len;
        unsafe {
            for i in 0..(elen - 1) { (pool as *mut u8).add(i).write(b'z'); }
            (pool as *mut u8).add(elen - 1).write(0);
        }
        let lim = Rlimit { soft: slim, hard: RLIM_INFINITY };
        let st = in_child(|| {
            sc4(SYS_PRLIMIT64, 0, RLIMIT_STACK, &raw const lim as u64, 0);
            let av = [0u64];
            let ev = [pool, 0];
            let r = sc3(SYS_EXECVE, exec_path, av.as_ptr() as u64, ev.as_ptr() as u64);
            exit_group(if r == 0 { 0 } else { (-r) as u64 });
        });
        (st >> 8) as i64
    };
    kv(b"ex_noarg_4096_at_4086", try_empty_argv(4096, 4086));
    kv(b"ex_noarg_4096_at_4087", try_empty_argv(4096, 4087));
    kv(b"ex_noarg_4096_at_4088", try_empty_argv(4096, 4088));
    // RLIMIT_STACK = 0 -> treated as 1 page (4096) on Linux
    kv(b"ex_noarg_0_at_4086", try_empty_argv(0, 4086));
    kv(b"ex_noarg_0_at_4087", try_empty_argv(0, 4087));
    kv(b"ex_noarg_0_at_4088", try_empty_argv(0, 4088));
    // RLIMIT_STACK = 4097 -> rounds down to 1 page (4096)
    kv(b"ex_noarg_4097_at_4087", try_empty_argv(4097, 4087));
    kv(b"ex_noarg_4097_at_4088", try_empty_argv(4097, 4088));
    // RLIMIT_STACK = 8191 -> rounds down to 1 page (4096)
    kv(b"ex_noarg_8191_at_4087", try_empty_argv(8191, 4087));
    kv(b"ex_noarg_8191_at_4088", try_empty_argv(8191, 4088));

    // MAX_ARG_STRLEN exact: 131071 bytes + NUL (ok) vs 131072 bytes + NUL (E2BIG)
    let try_strlen = |n_chars: usize| -> i64 {
        unsafe {
            for i in 0..n_chars { (pool as *mut u8).add(i).write(b'q'); }
            (pool as *mut u8).add(n_chars).write(0);
        }
        let st = in_child(|| {
            let av = [c"e".as_ptr() as u64, pool, 0];
            let r = sc3(SYS_EXECVE, exec_path, av.as_ptr() as u64, 0);
            exit_group(if r == 0 { 0 } else { (-r) as u64 });
        });
        (st >> 8) as i64
    };
    kv(b"ex_strlen_131071", try_strlen(131071));
    kv(b"ex_strlen_131072", try_strlen(131072));

    // path = "" and path length 4095 vs 4096
    kv(b"ex_path_empty", sc3(SYS_EXECVE, c"".as_ptr() as u64, 0, 0));
    let mut p4095 = [b'a'; 4097];
    p4095[0] = b'/';
    for i in (200..4095).step_by(200) { p4095[i] = b'/'; }
    p4095[4095] = 0;
    kv(b"ex_path_4095", sc3(SYS_EXECVE, p4095.as_ptr() as u64, 0, 0));
    p4095[4095] = b'a';
    p4095[4096] = 0;
    kv(b"ex_path_4096", sc3(SYS_EXECVE, p4095.as_ptr() as u64, 0, 0));

    // RLIMIT_AS = 4096 (too small for execve): documented difference (ENOMEM vs SIGSEGV)
    let st_as = in_child(|| {
        let lim = Rlimit { soft: 4096, hard: RLIM_INFINITY };
        sc4(SYS_PRLIMIT64, 0, RLIMIT_AS, &raw const lim as u64, 0);
        let av = [c"e".as_ptr() as u64, 0];
        let r = sc3(SYS_EXECVE, exec_path, av.as_ptr() as u64, env);
        exit_group(if r == 0 { 0 } else { (-r) as u64 });
    });
    kvh(b"ex_rlim_as_4k_st", st_as as u64);

    // RLIMIT_DATA = 0 (execve still checks data segment size -> ENOMEM vs SIGSEGV)
    let st_d = in_child(|| {
        let lim = Rlimit { soft: 0, hard: RLIM_INFINITY };
        sc4(SYS_PRLIMIT64, 0, RLIMIT_DATA, &raw const lim as u64, 0);
        let av = [c"e".as_ptr() as u64, 0];
        let r = sc3(SYS_EXECVE, exec_path, av.as_ptr() as u64, env);
        exit_group(if r == 0 { 0 } else { (-r) as u64 });
    });
    kvh(b"ex_rlim_data_0_st", st_d as u64);
}

// 3. prctl extra codes, umask inheritance, setsid edges, dead orphans visibility
fn w3_misc(exec_path: u64, env: u64) {
    kv(b"prctl_dump_2", sc5(SYS_PRCTL, 4, 2, 0, 0, 0));
    kv(b"prctl_dump_m1", sc5(SYS_PRCTL, 4, u64::MAX, 0, 0, 0));
    kv(b"prctl_get_pdeath", sc5(SYS_PRCTL, 2, 0, 0, 0, 0));
    kv(b"prctl_set_nnp", sc5(SYS_PRCTL, 38, 1, 0, 0, 0));
    kv(b"prctl_bad_op", sc5(SYS_PRCTL, 9999, 0, 0, 0, 0));

    // umask across fork and execve
    let old = sc1(SYS_UMASK, 0o077);
    kv(b"umask_old", old);
    in_child(|| {
        kv(b"umask_child", sc1(SYS_UMASK, 0o027));
        let av = [c"/wave3".as_ptr() as u64, c"show_umask".as_ptr() as u64, 0];
        sc3(SYS_EXECVE, exec_path, av.as_ptr() as u64, env);
        exit_group(99);
    });
    sc1(SYS_UMASK, old as u64);

    // setsid edge: parent puts child in parent's pgid, child forks grandchild, parent moves child?
    in_child(|| {
        let p = sc0(SYS_FORK);
        if p == 0 {
            sc2(SYS_SETPGID, 0, 0);
            let me = sc0(SYS_GETPID);
            kv(b"setsid_as_pgid_leader", sc0(SYS_SETSID));
            // Child in same pgid -> setsid still fails even after exec?
            let c = sc0(SYS_FORK);
            if c == 0 {
                // c is NOT leader, inherits pgid = me
                kv(b"setsid_nonleader_same_pgid", (sc0(SYS_SETSID) == sc0(SYS_GETPID)) as i64);
                exit_group(0);
            }
            wait_st(c, 0);
            kv(b"setsid_leader_after_child_left", sc0(SYS_SETSID));
            let _ = me;
            exit_group(0);
        }
        wait_st(p, 0);
    });

    // Dead orphans AT_ONCE=16 boundary with SA_NOCLDWAIT on PID 1
    in_child(|| {
        // Test inside PID 1 directly in a dedicated mode below
    });
}

// 4. Dead orphans AT_ONCE=16 boundary (runs as PID 1!)
fn w3_dead_orphans_nocldwait() {
    let mut alive_after_echild = 0i64;
    let mut extra_pend = 0i64;
    for &n in &[15usize, 16, 17, 32, 33] {
        sig_block(1u64 << (SIGCHLD - 1));
        sig_action(SIGCHLD, SIG_DFL, SA_NOCLDWAIT);
        let (rfd, wfd) = pipe2(0);
        let p = sc0(SYS_FORK);
        if p == 0 {
            sc1(SYS_CLOSE, rfd as u64);
            let mut last = 0i64;
            for _ in 0..n {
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
        if wr != -10 { kv(b"do_unexpected_wr", wr); }
        let k = sc2(SYS_KILL, last as u64, 0);
        if k == 0 { alive_after_echild += 1; }
        // Clear pending SIGCHLD
        let p1 = sig_pending();
        sig_action(SIGCHLD, SIG_IGN, 0); // drops pending
        sig_action(SIGCHLD, SIG_DFL, SA_NOCLDWAIT);
        // Yield briefly to see if late leaves_the_rest sends another SIGCHLD
        for _ in 0..20 { sc0(SYS_SCHED_YIELD); }
        let p2 = sig_pending();
        if p2 != 0 { extra_pend += 1; }
        let _ = p1;
    }
    kv(b"do_alive_after_echild", alive_after_echild);
    kv(b"do_extra_pend_after_echild", extra_pend);
    sig_action(SIGCHLD, SIG_DFL, 0);
    sig_unblock(1u64 << (SIGCHLD - 1));
}

// 5. Strict fork beside kill(-grp, SIGQUIT) using done_pipe written AFTER kill returns!
fn w3_fork_kill_strict(rounds: u64) {
    let mut bad_st = 0i64;
    let mut escaped = 0i64;
    for _ in 0..rounds {
        let (done_r, done_w) = pipe2(0);
        let (esc_r, esc_w) = pipe2(0);
        let p = sc0(SYS_FORK);
        if p == 0 {
            sc1(SYS_CLOSE, esc_r as u64);
            sc2(SYS_SETPGID, 0, 0);
            let grp = sc0(SYS_GETPID) as u64;
            let k = sc0(SYS_FORK);
            if k == 0 {
                sc1(SYS_CLOSE, done_r as u64);
                sc1(SYS_CLOSE, esc_w as u64);
                sc2(SYS_SETPGID, 0, 0);
                // Kill -grp, THEN close done_w so all readers wake with EOF!
                sc2(SYS_KILL, (-(grp as i64)) as u64, SIGQUIT);
                sc3(SYS_WRITE, done_w as u64, b"K".as_ptr() as u64, 1);
                sc1(SYS_CLOSE, done_w as u64);
                exit_group(0);
            }
            sc1(SYS_CLOSE, done_w as u64);
            // Fork children continuously; any child whose read(done_r) returns
            // (meaning kill(-grp, SIGQUIT) has ALREADY returned!) escaped!
            for _ in 0..16 {
                let c = sc0(SYS_FORK);
                if c == 0 {
                    let mut b = [0u8; 1];
                    let r = sc3(SYS_READ, done_r as u64, b.as_mut_ptr() as u64, 1);
                    if r >= 0 {
                        sc3(SYS_WRITE, esc_w as u64, b"!".as_ptr() as u64, 1);
                    }
                    exit_group(42);
                }
                if c < 0 { break; }
            }
            // Parent also waits for done_r — must die of SIGQUIT, never reach write!
            let mut b = [0u8; 1];
            let r = sc3(SYS_READ, done_r as u64, b.as_mut_ptr() as u64, 1);
            if r >= 0 {
                sc3(SYS_WRITE, esc_w as u64, b"P".as_ptr() as u64, 1);
            }
            exit_group(43);
        }
        sc1(SYS_CLOSE, done_r as u64);
        sc1(SYS_CLOSE, done_w as u64);
        sc1(SYS_CLOSE, esc_w as u64);
        let (_, st) = wait_st(p, WALL);
        if st != SIGQUIT as u32 { bad_st += 1; }
        // Reap all orphans
        loop {
            let r = sc4(SYS_WAIT4, (-1i64) as u64, 0, WALL, 0);
            if r == -10 { break; }
        }
        let mut buf = [0u8; 32];
        let n = sc3(SYS_READ, esc_r as u64, buf.as_mut_ptr() as u64, buf.len() as u64);
        if n > 0 { escaped += n; }
        sc1(SYS_CLOSE, esc_r as u64);
    }
    kv(b"strict_fk_rounds", rounds as i64);
    kv(b"strict_fk_bad_st", bad_st);
    kv(b"strict_fk_escaped", escaped);
}

// 6. Racy execve beside clone(SIGUSR1) exit (with SA_NOCLDWAIT and with SIG_DFL)
fn w3_exec_clone_race(rounds: u64, exec_path: u64, env: u64) {
    let mut bad = 0i64;
    for round in 0..rounds {
        let nocld = round & 1 == 0;
        let (rfd, wfd) = pipe2(0);
        let p = sc0(SYS_FORK);
        if p == 0 {
            sc1(SYS_CLOSE, rfd as u64);
            if nocld {
                sig_action(SIGCHLD, SIG_DFL, SA_NOCLDWAIT);
            }
            sig_block(1u64 << (SIGUSR1 - 1) | 1u64 << (SIGCHLD - 1));
            let c = sc5(SYS_CLONE, SIGUSR1, 0, 0, 0, 0);
            if c == 0 {
                if round & 2 != 0 { sc0(SYS_SCHED_YIELD); }
                exit_group(3);
            }
            let mut cb = [0u8; 24];
            let mut wb = [0u8; 24];
            let av = [
                c"/wave3".as_ptr() as u64,
                c"ec_check".as_ptr() as u64,
                fmt_u64_cstr(c as u64, &mut cb),
                fmt_u64_cstr(wfd as u64, &mut wb),
                0,
            ];
            sc3(SYS_EXECVE, exec_path, av.as_ptr() as u64, env);
            exit_group(99);
        }
        sc1(SYS_CLOSE, wfd as u64);
        let mut b = [0u8; 1];
        let n = sc3(SYS_READ, rfd as u64, b.as_mut_ptr() as u64, 1);
        sc1(SYS_CLOSE, rfd as u64);
        let (_, st) = wait_st(p, 0);
        if n != 1 || b[0] != b'O' || st != 0 { bad += 1; }
    }
    kv(b"ec_race_rounds", rounds as i64);
    kv(b"ec_race_bad", bad);
}

// 7. Pipe F_SETPIPE_SZ shrink/grow + O_NONBLOCK toggle beside concurrent read/write
fn w3_pipe_resize_race(rounds: u64) {
    let mut bad = 0i64;
    let buf = [0x5au8; 8192];
    for _ in 0..rounds {
        let (rfd, wfd) = pipe2(0);
        let w = sc0(SYS_FORK);
        if w == 0 {
            sc1(SYS_CLOSE, rfd as u64);
            let mut rem = 8192usize;
            while rem > 0 {
                let n = sc3(SYS_WRITE, wfd as u64, buf.as_ptr() as u64, rem.min(1024) as u64);
                if n > 0 { rem -= n as usize; }
                else if n == -11 { sc0(SYS_SCHED_YIELD); }
                else { exit_group(2); }
            }
            sc1(SYS_CLOSE, wfd as u64);
            exit_group(0);
        }
        let s = sc0(SYS_FORK);
        if s == 0 {
            for i in 0..20u64 {
                let sz = if i & 1 == 0 { 4096 } else { 65536 };
                sc3(SYS_FCNTL, wfd as u64, F_SETPIPE_SZ, sz);
                let fl = if i & 2 == 0 { O_NONBLOCK } else { 0 };
                sc3(SYS_FCNTL, wfd as u64, F_SETFL, fl);
                sc0(SYS_SCHED_YIELD);
            }
            exit_group(0);
        }
        sc1(SYS_CLOSE, wfd as u64);
        let mut rbuf = [0u8; 512];
        let mut got = 0usize;
        loop {
            let n = sc3(SYS_READ, rfd as u64, rbuf.as_mut_ptr() as u64, rbuf.len() as u64);
            if n > 0 {
                for &b in &rbuf[..n as usize] {
                    if b != 0x5a { bad += 1; }
                }
                got += n as usize;
            } else if n == -11 {
                sc0(SYS_SCHED_YIELD);
            } else if n == 0 {
                break;
            } else {
                bad += 1;
                break;
            }
        }
        sc1(SYS_CLOSE, rfd as u64);
        wait_st(w, 0);
        wait_st(s, 0);
        if got != 8192 { bad += 1; }
    }
    kv(b"pipe_resize_rounds", rounds as i64);
    kv(b"pipe_resize_bad", bad);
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
        let arg0 = if argc >= 1 { cstr(*argv) } else { b"" };
        let arg1 = if argc >= 2 { cstr(*argv.add(1)) } else { b"e" };
        let arg2 = if argc >= 3 { cstr(*argv.add(2)) } else { b"" };
        let arg3 = if argc >= 4 { cstr(*argv.add(3)) } else { b"" };

        if arg0 == b"e" || arg1 == b"e" {
            exit_group(0);
        } else if arg1 == b"show_umask" {
            kv(b"umask_after_exec", sc1(SYS_UMASK, 0o022));
        } else if arg1 == b"ec_check" {
            let c = parse_u64(arg2) as i64;
            let wfd = parse_u64(arg3) as i32;
            let pend = sig_pending();
            // After execve, c's exit signal became SIGCHLD if it exited AFTER execve,
            // OR it sent SIGUSR1 before execve (so pend has SIGUSR1 or SIGCHLD).
            // Never should pend contain anything else, and if c is still zombie, WCLONE reaps it;
            // if auto-reaped by SA_NOCLDWAIT after execve, wait4 returns -10.
            let r = sc4(SYS_WAIT4, c as u64, 0, WCLONE, 0);
            let ok = (r == c || r == -10) && (pend & !((1u64 << (SIGUSR1 - 1)) | (1u64 << (SIGCHLD - 1))) == 0);
            let _ = sc2(SYS_DUP2, 0, 0);
            sc3(SYS_WRITE, wfd as u64, if ok { b"O" } else { b"X" }.as_ptr() as u64, 1);
        } else if arg1 == b"race" {
            let rounds = if !arg2.is_empty() { parse_u64(arg2) } else { 500 };
            w3_fork_kill_strict(rounds);
            w3_exec_clone_race(rounds, exec_path, env as u64);
            w3_pipe_resize_race(rounds);
        } else {
            prints(b"=== w3_clone_stops ===\n");
            w3_clone_stops();
            prints(b"=== w3_exec_edges ===\n");
            w3_exec_edges(exec_path, env as u64);
            prints(b"=== w3_misc ===\n");
            w3_misc(exec_path, env as u64);
            prints(b"=== w3_dead_orphans_nocldwait ===\n");
            w3_dead_orphans_nocldwait();
        }
        exit_group(0);
    }
}
