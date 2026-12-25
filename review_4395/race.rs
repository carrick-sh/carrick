#![no_std]
#![no_main]

//! Racy & stress differential review probe for carrick slice 2 (#4395).
//! Pure x86-64 raw syscalls, no libc.

use core::{arch::asm, ffi::CStr, panic::PanicInfo};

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

const SYS_READ: u64 = 0;
const SYS_WRITE: u64 = 1;
const SYS_CLOSE: u64 = 3;
const SYS_MMAP: u64 = 9;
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
const SYS_RT_SIGACTION: u64 = 13;
const SYS_RT_SIGPROCMASK: u64 = 14;
const SYS_RT_SIGPENDING: u64 = 127;
const SYS_EXIT_GROUP: u64 = 231;
const SYS_PIPE2: u64 = 293;
const SYS_CLOSE_RANGE: u64 = 436;

const SIGQUIT: u64 = 3;
const SIGKILL: u64 = 9;
const SIGUSR1: u64 = 10;
const SIGPIPE: u64 = 13;
const SIGCHLD: u64 = 17;
const SIG_DFL: u64 = 0;
const SIG_IGN: u64 = 1;
const SIG_BLOCK: u64 = 0;
const SIG_SETMASK: u64 = 2;
const SA_NOCLDWAIT: u64 = 2;

const WNOHANG: u64 = 1;
const WALL: u64 = 0x4000_0000;
const WCLONE: u64 = 0x8000_0000;

const F_SETFL: u64 = 4;
const F_SETPIPE_SZ: u64 = 1031;
const O_NONBLOCK: u64 = 0o4000;
const O_CLOEXEC: u64 = 0o2000000;

const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const MAP_PRIVATE: u64 = 0x02;
const MAP_ANONYMOUS: u64 = 0x20;

const ECHILD: i64 = -10;
const EAGAIN: i64 = -11;
const EPIPE: i64 = -32;

#[repr(C)]
#[derive(Clone, Copy)]
struct SigAction {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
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
fn sc0(n: u64) -> i64 { sc6(n, 0, 0, 0, 0, 0, 0) }
fn sc1(n: u64, a: u64) -> i64 { sc6(n, a, 0, 0, 0, 0, 0) }
fn sc2(n: u64, a: u64, b: u64) -> i64 { sc6(n, a, b, 0, 0, 0, 0) }
fn sc3(n: u64, a: u64, b: u64, c: u64) -> i64 { sc6(n, a, b, c, 0, 0, 0) }
fn sc4(n: u64, a: u64, b: u64, c: u64, d: u64) -> i64 { sc6(n, a, b, c, d, 0, 0) }
fn sc5(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64) -> i64 { sc6(n, a, b, c, d, e, 0) }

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
fn read_exact(fd: i32, buf: &mut [u8]) -> usize {
    let mut got = 0;
    while got < buf.len() {
        let r = sc3(SYS_READ, fd as u64, unsafe { buf.as_mut_ptr().add(got) } as u64, (buf.len() - got) as u64);
        if r <= 0 {
            break;
        }
        got += r as usize;
    }
    got
}
fn prints(s: &[u8]) { write_all(1, s); }
fn print_i64(v: i64) {
    let mut buf = [0u8; 32];
    let mut i = buf.len();
    let neg = v < 0;
    let mut x = v.unsigned_abs();
    loop {
        i -= 1;
        buf[i] = b'0' + (x % 10) as u8;
        x /= 10;
        if x == 0 { break; }
    }
    if neg { i -= 1; buf[i] = b'-'; }
    prints(&buf[i..]);
}
fn kv(label: &[u8], val: i64) {
    prints(label);
    prints(b"=");
    print_i64(val);
    prints(b"\n");
}
fn fail(msg: &[u8], code: i64) -> ! {
    prints(b"FAIL ");
    kv(msg, code);
    exit_group(1);
}
fn pipe2(flags: u64) -> (i32, i32) {
    let mut fds = [-1i32, -1i32];
    let r = sc2(SYS_PIPE2, &raw mut fds as u64, flags);
    if r != 0 { fail(b"pipe2", r); }
    (fds[0], fds[1])
}
fn sig_action(sig: u64, handler: u64, flags: u64) {
    let act = SigAction { handler, flags, restorer: 0, mask: 0 };
    sc4(SYS_RT_SIGACTION, sig, &raw const act as u64, 0, 8);
}
fn sig_block(bits: u64) {
    sc4(SYS_RT_SIGPROCMASK, SIG_BLOCK, &raw const bits as u64, 0, 8);
}
fn sig_setmask(bits: u64) {
    sc4(SYS_RT_SIGPROCMASK, SIG_SETMASK, &raw const bits as u64, 0, 8);
}
fn sig_pending() -> u64 {
    let mut p = 0u64;
    sc2(SYS_RT_SIGPENDING, &raw mut p as u64, 8);
    p
}
fn mmap_anon(len: usize) -> u64 {
    let r = sc6(SYS_MMAP, 0, len as u64, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX, 0);
    if r < 0 { fail(b"mmap", r); }
    r as u64
}
fn reap_all() -> usize {
    let mut n = 0;
    loop {
        let r = sc4(SYS_WAIT4, (-1i64) as u64, 0, WALL, 0);
        if r == ECHILD { return n; }
        if r < 0 { fail(b"reap_all", r); }
        n += 1;
    }
}
fn wait_one(pid: i64, opts: u64) -> (i64, u32) {
    let mut st = 0u32;
    let r = sc4(SYS_WAIT4, pid as u64, &raw mut st as u64, opts, 0);
    (r, st & !0x80)
}
fn spin(n: u32) {
    for _ in 0..n {
        sc0(SYS_SCHED_YIELD);
    }
}

// 1. fork beside kill(-pgid, SIGQUIT) and kill(-pgid, SIGKILL)
fn r_fork_kill(rounds: u64) {
    let mut escaped = 0i64;
    let mut bad_st = 0i64;
    for round in 0..rounds {
        let (rfd, wfd) = pipe2(0);
        let p = sc0(SYS_FORK);
        if p == 0 {
            sc1(SYS_CLOSE, rfd as u64);
            // Put self in a new group
            sc2(SYS_SETPGID, 0, 0);
            let grp = sc0(SYS_GETPID) as u64;
            let k = sc0(SYS_FORK);
            if k == 0 {
                // Move killer outside grp so it doesn't kill itself
                sc2(SYS_SETPGID, 0, 0);
                spin((round & 7) as u32);
                let sig = if round & 1 == 0 { SIGQUIT } else { SIGKILL };
                sc2(SYS_KILL, (-(grp as i64)) as u64, sig);
                exit_group(0);
            }
            // Fork children in grp continuously; each writes 'E' if it finishes after yield
            for _ in 0..16 {
                let c = sc0(SYS_FORK);
                if c == 0 {
                    // Only wait a tiny bit; if group kill already happened BEFORE fork returned,
                    // wait — the parent would have been killed too! If we survive, yield once and exit.
                    // If parent survived a SIGQUIT/SIGKILL to grp and child didn't get it, that's a bug!
                    spin(4);
                    // Signal survivor to outer PID 1
                    sc3(SYS_WRITE, wfd as u64, b"S".as_ptr() as u64, 1);
                    exit_group(0);
                }
                if c < 0 { break; }
            }
            // Wait for k (note: we are in grp, so we should die!)
            spin(64);
            sc3(SYS_WRITE, wfd as u64, b"P".as_ptr() as u64, 1);
            exit_group(77);
        }
        sc1(SYS_CLOSE, wfd as u64);
        let (wr, st) = wait_one(p, WALL);
        if wr != p { fail(b"fork_kill_wait_p", wr); }
        let expect_sig = if round & 1 == 0 { SIGQUIT as u32 } else { SIGKILL as u32 };
        if st != expect_sig {
            bad_st += 1;
        }
        // Wait for any orphaned children of p (reparented to PID 1)
        let _ = reap_all();
        let mut buf = [0u8; 64];
        let mut got = 0;
        loop {
            let n = sc3(SYS_READ, rfd as u64, buf.as_mut_ptr() as u64, buf.len() as u64);
            if n <= 0 { break; }
            got += n;
        }
        // Note: a child created BEFORE kill could theoretically run spin(4) before kill hits it,
        // so check specifically that parent always died with expect_sig!
        let _ = got;
        sc1(SYS_CLOSE, rfd as u64);
    }
    // Separate strict escape check: parent kills its own children with kill(-grp, SIGQUIT),
    // wait — we put children in grp while parent is outside grp; killer kills -grp while parent forks,
    // wait for killer, then check NO child is left after fork returns once kill has fired!
    // (Better: parent checks `sync` from killer and verifies children don't survive!)
    for _ in 0..rounds {
        let (sync_r, sync_w) = pipe2(0);
        let (res_r, res_w) = pipe2(0);
        let p = sc0(SYS_FORK);
        if p == 0 {
            sc1(SYS_CLOSE, sync_r as u64);
            sc1(SYS_CLOSE, res_r as u64);
            // Put self in a new group, fork killer outside grp
            sc2(SYS_SETPGID, 0, 0);
            let grp = sc0(SYS_GETPID) as u64;
            let k = sc0(SYS_FORK);
            if k == 0 {
                sc2(SYS_SETPGID, 0, 0);
                // Tell parent to start forking? No, wait briefly then kill -grp
                let b = [1u8];
                sc3(SYS_WRITE, sync_w as u64, b.as_ptr() as u64, 1);
                sc2(SYS_KILL, (-(grp as i64)) as u64, SIGQUIT);
                exit_group(0);
            }
            // Fork children that loop forever until killed; report via pipe only if killed AFTER exiting?
            // Instead: child writes its pid? No, simpler: parent dies of SIGQUIT, then PID 1 reaps orphans
            // and asserts every orphan died of SIGQUIT (never exited normally)!
            for _ in 0..8 {
                let c = sc0(SYS_FORK);
                if c == 0 {
                    // Loop until killed by SIGQUIT
                    for _ in 0..100000u32 {
                        unsafe { asm!("nop") };
                    }
                    // Escaped!
                    sc3(SYS_WRITE, res_w as u64, b"!".as_ptr() as u64, 1);
                    exit_group(42);
                }
                if c < 0 { break; }
            }
            loop {
                unsafe { asm!("nop") };
            }
        }
        sc1(SYS_CLOSE, sync_w as u64);
        sc1(SYS_CLOSE, res_w as u64);
        let (_, st) = wait_one(p, WALL);
        if st != SIGQUIT as u32 { bad_st += 1; }
        let _ = reap_all();
        let mut b = [0u8; 16];
        let n = sc3(SYS_READ, res_r as u64, b.as_mut_ptr() as u64, b.len() as u64);
        if n > 0 { escaped += n; }
        let mut sb = [0u8; 4];
        sc3(SYS_READ, sync_r as u64, sb.as_mut_ptr() as u64, 4);
        sc1(SYS_CLOSE, sync_r as u64);
        sc1(SYS_CLOSE, res_r as u64);
    }
    kv(b"r_fork_kill_rounds", rounds as i64);
    kv(b"r_fork_kill_bad_st", bad_st);
    kv(b"r_fork_kill_escaped", escaped);
}

// 2. execve while children exit (and clone(0) child execve while parent waits __WCLONE)
fn r_fork_exec_exit(rounds: u64, exec_path: u64, env: u64) {
    let mut bad = 0i64;
    for round in 0..rounds {
        // A: clone(0) child execs while parent waits with __WCLONE
        let p = sc0(SYS_FORK);
        if p == 0 {
            let c = sc5(SYS_CLONE, 0, 0, 0, 0, 0);
            if c == 0 {
                spin((round & 3) as u32);
                let a0 = c"/race".as_ptr() as u64;
                let a1 = c"exit0".as_ptr() as u64;
                let av = [a0, a1, 0];
                sc3(SYS_EXECVE, exec_path, av.as_ptr() as u64, env);
                exit_group(99);
            }
            let (wr, st) = wait_one(c, WCLONE);
            if wr == c {
                // Child exited before execve finished; status must be 0
                if st != 0 { exit_group(2); }
            } else if wr == ECHILD {
                // Child execed before exiting; plain wait4 must now reap it!
                let (wr2, st2) = wait_one(c, 0);
                if wr2 != c || st2 != 0 { exit_group(3); }
            } else {
                exit_group(4);
            }
            exit_group(0);
        }
        let (pr, pst) = wait_one(p, WALL);
        if pr != p || pst != 0 { bad += 1; }

        // B: parent calls execve while children exit (with SA_NOCLDWAIT / SIG_IGN / SIG_DFL)
        let p2 = sc0(SYS_FORK);
        if p2 == 0 {
            match round % 3 {
                0 => sig_action(SIGCHLD, SIG_DFL, SA_NOCLDWAIT),
                1 => sig_action(SIGCHLD, SIG_IGN, 0),
                _ => sig_action(SIGCHLD, SIG_DFL, 0),
            }
            for _ in 0..4 {
                let c = sc0(SYS_FORK);
                if c == 0 {
                    spin((round & 3) as u32);
                    exit_group(5);
                }
            }
            let a0 = c"/race".as_ptr() as u64;
            let a1 = c"reap_check".as_ptr() as u64;
            let av = [a0, a1, 0];
            sc3(SYS_EXECVE, exec_path, av.as_ptr() as u64, env);
            exit_group(99);
        }
        let (pr2, pst2) = wait_one(p2, WALL);
        if pr2 != p2 || pst2 != 0 { bad += 1; }
    }
    kv(b"r_fork_exec_exit_rounds", rounds as i64);
    kv(b"r_fork_exec_exit_bad", bad);
}

// 3. orphans: parents with >16 children (mix of fork, clone(0), clone(SIGUSR1), zombies, execers) exit concurrently
//    while PID 1 toggles SIGCHLD action between SIG_DFL, SIG_IGN, SA_NOCLDWAIT and waits!
fn r_orphans(rounds: u64, exec_path: u64, env: u64) {
    let mut bad = 0i64;
    sig_block(1u64 << (SIGCHLD - 1));
    for round in 0..rounds {
        match round % 3 {
            0 => sig_action(SIGCHLD, SIG_DFL, 0),
            1 => sig_action(SIGCHLD, SIG_IGN, 0),
            _ => sig_action(SIGCHLD, SIG_DFL, SA_NOCLDWAIT),
        }
        let (rfd, wfd) = pipe2(0);
        // Spawn 2 parents, each with 20 children (> AT_ONCE=16!)
        for pi in 0..2u64 {
            let p = sc0(SYS_FORK);
            if p == 0 {
                sc1(SYS_CLOSE, rfd as u64);
                for ci in 0..20u64 {
                    let fl = match ci % 3 {
                        0 => SIGCHLD,
                        1 => 0,
                        _ => SIGUSR1,
                    };
                    let g = sc5(SYS_CLONE, fl, 0, 0, 0, 0);
                    if g == 0 {
                        match ci % 4 {
                            0 => exit_group(1), // likely zombie before parent exits
                            1 => {
                                // execve mid-reparenting!
                                let a0 = c"/race".as_ptr() as u64;
                                let a1 = c"exit0".as_ptr() as u64;
                                let av = [a0, a1, 0];
                                sc3(SYS_EXECVE, exec_path, av.as_ptr() as u64, env);
                                exit_group(99);
                            }
                            2 => {
                                // exit after brief spin (mid-reparenting!)
                                spin((pi + ci) as u32 & 7);
                                exit_group(2);
                            }
                            _ => {
                                // wait for parent exit to close wfd? No, wait on pipe EOF!
                                let mut b = [0u8; 1];
                                sc3(SYS_READ, rfd as u64, b.as_mut_ptr() as u64, 1);
                                exit_group(3);
                            }
                        }
                    }
                    if g < 0 { exit_group(98); }
                }
                exit_group(0);
            }
        }
        // Toggle SIGCHLD while parents exit & reparenting runs!
        if round % 2 == 0 {
            sig_action(SIGCHLD, SIG_IGN, 0);
        }
        // Reap parents/orphans until ECHILD
        let mut guard = 0;
        loop {
            let r = sc4(SYS_WAIT4, (-1i64) as u64, 0, WNOHANG | WALL, 0);
            if r == ECHILD { break; }
            if r == 0 {
                // Close wfd so any waiting grandchildren exit
                if guard == 0 { sc1(SYS_CLOSE, wfd as u64); }
                guard += 1;
                spin(1);
                // Re-toggle occasionally
                if guard == 5 { sig_action(SIGCHLD, SIG_DFL, 0); }
                if guard > 100000 { fail(b"r_orphans_hang", round as i64); }
                continue;
            }
            if r < 0 { bad += 1; break; }
        }
        // Wait: ensure wfd is closed if we exited loop early
        sc1(SYS_CLOSE, wfd as u64);
        sc1(SYS_CLOSE, rfd as u64);
        // Check no SIGUSR1 leaked to PID 1 from orphan clone(SIGUSR1)
        if sig_pending() & (1u64 << (SIGUSR1 - 1)) != 0 {
            bad += 1000;
        }
    }
    sig_setmask(0);
    sig_action(SIGCHLD, SIG_DFL, 0);
    kv(b"r_orphans_rounds", rounds as i64);
    kv(b"r_orphans_bad", bad);
}

// 4. multi-reader multi-writer pipe with F_SETPIPE_SZ resize beside sleepers
fn r_pipe_multi(rounds: u64) {
    let mut bad = 0i64;
    const NW: usize = 4;
    const NR: usize = 4;
    const CHUNKS: usize = 100;
    const CHUNK_LEN: usize = 128; // atomic <= 4096
    const TOTAL: usize = NW * CHUNKS * CHUNK_LEN;

    for round in 0..rounds {
        let (rfd, wfd) = pipe2(0);
        sc3(SYS_FCNTL, wfd as u64, F_SETPIPE_SZ, if round & 1 == 0 { 4096 } else { 8192 });
        let (cr, cw) = pipe2(0);

        // 4 writers
        for wi in 0..NW {
            let pid = sc0(SYS_FORK);
            if pid == 0 {
                sc1(SYS_CLOSE, rfd as u64);
                sc1(SYS_CLOSE, cr as u64);
                sc1(SYS_CLOSE, cw as u64);
                let buf = [b'A' + wi as u8; CHUNK_LEN];
                for _ in 0..CHUNKS {
                    let r = sc3(SYS_WRITE, wfd as u64, buf.as_ptr() as u64, CHUNK_LEN as u64);
                    if r != CHUNK_LEN as i64 { exit_group(2); }
                }
                sc1(SYS_CLOSE, wfd as u64);
                exit_group(0);
            }
        }
        // 4 readers reporting exact byte counts + corruption check
        for _ in 0..NR {
            let pid = sc0(SYS_FORK);
            if pid == 0 {
                sc1(SYS_CLOSE, wfd as u64);
                sc1(SYS_CLOSE, cr as u64);
                let mut buf = [0u8; 4096];
                let mut total = 0usize;
                let mut corrupt = 0u64;
                loop {
                    // Read a multiple of CHUNK_LEN so we can check chunk integrity
                    let r = sc3(SYS_READ, rfd as u64, buf.as_mut_ptr() as u64, (CHUNK_LEN * 8) as u64);
                    if r == 0 { break; }
                    if r < 0 { exit_group(3); }
                    let n = r as usize;
                    if n % CHUNK_LEN != 0 { corrupt += 1; }
                    for chunk in buf[..n].chunks(CHUNK_LEN) {
                        let first = chunk[0];
                        if !chunk.iter().all(|&b| b == first) { corrupt += 1; }
                    }
                    total += n;
                }
                let msg = (total as u64).to_ne_bytes();
                let cmsg = corrupt.to_ne_bytes();
                let mut out = [0u8; 16];
                out[..8].copy_from_slice(&msg);
                out[8..].copy_from_slice(&cmsg);
                write_all(cw as u64, &out);
                sc1(SYS_CLOSE, cw as u64);
                sc1(SYS_CLOSE, rfd as u64);
                exit_group(0);
            }
        }
        // Resizer child
        let resizer = sc0(SYS_FORK);
        if resizer == 0 {
            sc1(SYS_CLOSE, rfd as u64);
            sc1(SYS_CLOSE, cr as u64);
            sc1(SYS_CLOSE, cw as u64);
            for i in 0..20u64 {
                let sz = match i % 3 { 0 => 4096, 1 => 8192, _ => 16384 };
                sc3(SYS_FCNTL, wfd as u64, F_SETPIPE_SZ, sz);
                spin(1);
            }
            sc1(SYS_CLOSE, wfd as u64);
            exit_group(0);
        }
        sc1(SYS_CLOSE, wfd as u64);
        sc1(SYS_CLOSE, rfd as u64);
        sc1(SYS_CLOSE, cw as u64);

        let mut sum_bytes = 0u64;
        let mut sum_corrupt = 0u64;
        for _ in 0..NR {
            let mut m = [0u8; 16];
            if read_exact(cr, &mut m) != 16 { bad += 1; continue; }
            sum_bytes += u64::from_ne_bytes(m[..8].try_into().unwrap());
            sum_corrupt += u64::from_ne_bytes(m[8..].try_into().unwrap());
        }
        sc1(SYS_CLOSE, cr as u64);
        reap_all();
        if sum_bytes != TOTAL as u64 || sum_corrupt != 0 {
            bad += 1;
        }
    }
    kv(b"r_pipe_multi_rounds", rounds as i64);
    kv(b"r_pipe_multi_bad", bad);
}

// 5. Closing last write end beside sleeping readers (via close, execve O_CLOEXEC, dup2, close_range, exit)
fn r_pipe_close_readers(rounds: u64, exec_path: u64, env: u64) {
    let mut bad = 0i64;
    for round in 0..rounds {
        let (rfd, wfd) = pipe2(O_CLOEXEC);
        for _ in 0..4 {
            let r = sc0(SYS_FORK);
            if r == 0 {
                sc1(SYS_CLOSE, wfd as u64);
                let mut b = [0u8; 64];
                let got = sc3(SYS_READ, rfd as u64, b.as_mut_ptr() as u64, 64);
                exit_group(if got == 0 { 0 } else { 2 });
            }
        }
        let w2 = sc1(SYS_DUP, wfd as u64) as i32; // no cloexec on w2
        letCloser(wfd, w2, round, exec_path, env);
        sc1(SYS_CLOSE, rfd as u64);
        loop {
            let (wr, st) = wait_one(-1, WALL);
            if wr == ECHILD { break; }
            if wr < 0 || st != 0 { bad += 1; }
        }
    }
    kv(b"r_pipe_close_readers_rounds", rounds as i64);
    kv(b"r_pipe_close_readers_bad", bad);
}

#[allow(non_snake_case)]
fn letCloser(wfd: i32, w2: i32, round: u64, exec_path: u64, env: u64) {
    let c = sc0(SYS_FORK);
    if c == 0 {
        spin((round & 3) as u32);
        match round % 4 {
            0 => {
                sc1(SYS_CLOSE, w2 as u64);
                let a0 = c"/race".as_ptr() as u64;
                let a1 = c"exit0".as_ptr() as u64;
                let av = [a0, a1, 0];
                sc3(SYS_EXECVE, exec_path, av.as_ptr() as u64, env);
                exit_group(99);
            }
            1 => {
                sc2(SYS_DUP2, 0, wfd as u64);
                sc2(SYS_DUP2, 0, w2 as u64);
                exit_group(0);
            }
            2 => {
                sc3(SYS_CLOSE_RANGE, 3, u32::MAX as u64, 0);
                exit_group(0);
            }
            _ => exit_group(0),
        }
    }
    sc1(SYS_CLOSE, wfd as u64);
    sc1(SYS_CLOSE, w2 as u64);
}

// 6. Closing last read end beside sleeping writers + SIGPIPE
fn r_pipe_close_writers(rounds: u64) {
    let mut bad = 0i64;
    let buf = [b'q'; 4096];
    for round in 0..rounds {
        let (rfd, wfd) = pipe2(0);
        sc3(SYS_FCNTL, wfd as u64, F_SETPIPE_SZ, 4096);
        sc3(SYS_WRITE, wfd as u64, buf.as_ptr() as u64, 4096); // full!
        for _ in 0..4 {
            let w = sc0(SYS_FORK);
            if w == 0 {
                sc1(SYS_CLOSE, rfd as u64);
                sig_block(1u64 << (SIGPIPE - 1));
                let r = sc3(SYS_WRITE, wfd as u64, buf.as_ptr() as u64, 4096);
                let p = sig_pending();
                if r != EPIPE || p & (1u64 << (SIGPIPE - 1)) == 0 {
                    exit_group(2);
                }
                exit_group(0);
            }
        }
        sc1(SYS_CLOSE, wfd as u64);
        spin((round & 7) as u32);
        sc1(SYS_CLOSE, rfd as u64);
        loop {
            let (wr, st) = wait_one(-1, WALL);
            if wr == ECHILD { break; }
            if wr < 0 || st != 0 { bad += 1; }
        }
    }
    kv(b"r_pipe_close_writers_rounds", rounds as i64);
    kv(b"r_pipe_close_writers_bad", bad);
}

// 7. Big 4 MiB write beside reader reading random prefix then closing (hits breathe!)
fn r_sigpipe_big_write(rounds: u64) {
    let mut bad = 0i64;
    let big = mmap_anon(4 * 1024 * 1024);
    for round in 0..rounds {
        let (rfd, wfd) = pipe2(0);
        sc3(SYS_FCNTL, wfd as u64, F_SETPIPE_SZ, 4096);
        let want = ((round * 7919) % (2 * 1024 * 1024)) as usize;
        let reader = sc0(SYS_FORK);
        if reader == 0 {
            sc1(SYS_CLOSE, wfd as u64);
            let mut tmp = [0u8; 4096];
            let mut left = want;
            while left > 0 {
                let n = left.min(4096);
                let r = sc3(SYS_READ, rfd as u64, tmp.as_mut_ptr() as u64, n as u64);
                if r <= 0 { break; }
                left -= r as usize;
            }
            sc1(SYS_CLOSE, rfd as u64);
            exit_group(0);
        }
        sc1(SYS_CLOSE, rfd as u64);
        let writer = sc0(SYS_FORK);
        if writer == 0 {
            sig_block(1u64 << (SIGPIPE - 1));
            let r = sc3(SYS_WRITE, wfd as u64, big, 4 * 1024 * 1024);
            let p = sig_pending();
            let ok = (r == EPIPE || r > 0) && (p & (1u64 << (SIGPIPE - 1)) != 0);
            exit_group(if ok { 0 } else { 2 });
        }
        sc1(SYS_CLOSE, wfd as u64);
        loop {
            let (wr, st) = wait_one(-1, WALL);
            if wr == ECHILD { break; }
            if wr < 0 || st != 0 { bad += 1; }
        }
    }
    kv(b"r_sigpipe_big_write_rounds", rounds as i64);
    kv(b"r_sigpipe_big_write_bad", bad);
}

// 8. wait4(-pgid, 0) beside child moving group and exiting under SA_NOCLDWAIT
fn r_wait_pgid_nocldwait(rounds: u64) {
    let mut bad = 0i64;
    for round in 0..rounds {
        let p = sc0(SYS_FORK);
        if p == 0 {
            sc2(SYS_SETPGID, 0, 0);
            if round & 1 == 0 {
                sig_action(SIGCHLD, SIG_DFL, SA_NOCLDWAIT);
            }
            let c = sc0(SYS_FORK);
            if c == 0 {
                spin((round & 3) as u32);
                exit_group(0);
            }
            let (r, st) = wait_one(0, 0);
            if round & 1 == 0 {
                if r != ECHILD { exit_group(2); }
            } else if r != c || st != 0 {
                exit_group(3);
            }
            exit_group(0);
        }
        let (pr, pst) = wait_one(p, WALL);
        if pr != p || pst != 0 { bad += 1; }
    }
    kv(b"r_wait_pgid_nocldwait_rounds", rounds as i64);
    kv(b"r_wait_pgid_nocldwait_bad", bad);
}

// 9. O_NONBLOCK toggled while writers/readers race on a 4096-byte pipe
fn r_pipe_nonblock_race(rounds: u64) {
    let mut bad = 0i64;
    let buf = [b'z'; 4096];
    for _ in 0..rounds {
        let (rfd, wfd) = pipe2(0);
        sc3(SYS_FCNTL, wfd as u64, F_SETPIPE_SZ, 4096);
        let w = sc0(SYS_FORK);
        if w == 0 {
            sc1(SYS_CLOSE, rfd as u64);
            sig_block(1u64 << (SIGPIPE - 1));
            for _ in 0..20 {
                let r = sc3(SYS_WRITE, wfd as u64, buf.as_ptr() as u64, 4096);
                if r == EPIPE { break; }
                if r == EAGAIN { spin(1); continue; }
                if r < 0 { exit_group(2); }
            }
            exit_group(0);
        }
        let t = sc0(SYS_FORK);
        if t == 0 {
            for i in 0..30u64 {
                sc3(SYS_FCNTL, wfd as u64, F_SETFL, if i & 1 == 0 { O_NONBLOCK } else { 0 });
                spin(1);
            }
            exit_group(0);
        }
        let r = sc0(SYS_FORK);
        if r == 0 {
            sc1(SYS_CLOSE, wfd as u64);
            let mut rb = [0u8; 4096];
            for _ in 0..10 {
                let got = sc3(SYS_READ, rfd as u64, rb.as_mut_ptr() as u64, 4096);
                if got <= 0 { break; }
                spin(1);
            }
            sc1(SYS_CLOSE, rfd as u64);
            exit_group(0);
        }
        sc1(SYS_CLOSE, rfd as u64);
        sc1(SYS_CLOSE, wfd as u64);
        loop {
            let (wr, st) = wait_one(-1, WALL);
            if wr == ECHILD { break; }
            if wr < 0 || st != 0 { bad += 1; }
        }
    }
    kv(b"r_pipe_nonblock_race_rounds", rounds as i64);
    kv(b"r_pipe_nonblock_race_bad", bad);
}

unsafe fn skip_ptrs(mut p: *const u64) -> *const u64 {
    unsafe { while *p != 0 { p = p.add(1); } p.add(1) }
}
unsafe fn cstr_bytes(p: u64) -> &'static [u8] {
    if p == 0 { return b""; }
    unsafe { CStr::from_ptr(p as *const _).to_bytes() }
}
unsafe fn get_aux(env: *const u64, key: u64) -> u64 {
    unsafe {
        let mut p = skip_ptrs(env);
        while *p != 0 { if *p == key { return *p.add(1); } p = p.add(2); }
        0
    }
}
fn parse_u64(s: &[u8]) -> u64 {
    let mut v = 0u64;
    for &b in s {
        if !(b'0'..=b'9').contains(&b) { break; }
        v = v * 10 + (b - b'0') as u64;
    }
    v
}

extern "C" fn main(stack: *const u64) -> ! {
    unsafe {
        let argc = *stack as usize;
        let argv = stack.add(1);
        let env = skip_ptrs(argv);
        let exec_path = get_aux(env, 31);
        let arg1 = if argc >= 2 { cstr_bytes(*argv.add(1)) } else { b"all" };
        let rounds = if argc >= 3 { parse_u64(cstr_bytes(*argv.add(2))) } else { 300 };

        if arg1 == b"exit0" {
            exit_group(0);
        } else if arg1 == b"reap_check" {
            let _ = reap_all();
            exit_group(0);
        } else if arg1 == b"fork_kill" {
            r_fork_kill(rounds);
        } else if arg1 == b"fork_exec_exit" {
            r_fork_exec_exit(rounds, exec_path, env as u64);
        } else if arg1 == b"orphans" {
            r_orphans(rounds, exec_path, env as u64);
        } else if arg1 == b"pipe_multi" {
            r_pipe_multi(rounds);
        } else if arg1 == b"pipe_close_readers" {
            r_pipe_close_readers(rounds, exec_path, env as u64);
        } else if arg1 == b"pipe_close_writers" {
            r_pipe_close_writers(rounds);
        } else if arg1 == b"sigpipe_big_write" {
            r_sigpipe_big_write(rounds);
        } else if arg1 == b"wait_pgid_nocldwait" {
            r_wait_pgid_nocldwait(rounds);
        } else if arg1 == b"pipe_nonblock_race" {
            r_pipe_nonblock_race(rounds);
        } else {
            r_fork_kill(rounds);
            r_fork_exec_exit(rounds, exec_path, env as u64);
            r_orphans(rounds / 3 + 1, exec_path, env as u64);
            r_pipe_multi(rounds / 3 + 1);
            r_pipe_close_readers(rounds, exec_path, env as u64);
            r_pipe_close_writers(rounds);
            r_sigpipe_big_write(rounds / 3 + 1);
            r_wait_pgid_nocldwait(rounds);
            r_pipe_nonblock_race(rounds);
        }
        exit_group(0);
    }
}
