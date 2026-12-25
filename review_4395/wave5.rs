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
const SYS_MPROTECT: u64 = 10;
const SYS_RT_SIGACTION: u64 = 13;
const SYS_RT_SIGPROCMASK: u64 = 14;
const SYS_READV: u64 = 19;
const SYS_WRITEV: u64 = 20;
const SYS_DUP2: u64 = 33;
const SYS_DUP3: u64 = 292;
const SYS_GETPID: u64 = 39;
const SYS_FORK: u64 = 57;
const SYS_EXECVE: u64 = 59;
const SYS_WAIT4: u64 = 61;
const SYS_KILL: u64 = 62;
const SYS_FCNTL: u64 = 72;
const SYS_SETPGID: u64 = 109;
const SYS_RT_SIGPENDING: u64 = 127;
const SYS_SIGALTSTACK: u64 = 131;
const SYS_PRCTL: u64 = 157;
const SYS_TKILL: u64 = 200;
const SYS_EXIT_GROUP: u64 = 231;
const SYS_TGKILL: u64 = 234;
const SYS_WAITID: u64 = 247;
const SYS_PPOLL: u64 = 271;
const SYS_SET_ROBUST_LIST: u64 = 273;
const SYS_GET_ROBUST_LIST: u64 = 274;
const SYS_PIPE2: u64 = 293;
const SYS_PRLIMIT64: u64 = 302;
const SYS_CLOSE_RANGE: u64 = 436;

const SIGKILL: u64 = 9;
const SIGUSR1: u64 = 10;
const SIGCHLD: u64 = 17;
const SIGCONT: u64 = 18;
const SIGTSTP: u64 = 20;
const SIG_IGN: u64 = 1;
const SIG_BLOCK: u64 = 0;

const WNOHANG: u64 = 1;
const WEXITED: u64 = 4;
const WSTOPPED: u64 = 2;
const WCONTINUED: u64 = 8;
const WNOTHREAD: u64 = 0x2000_0000;
const WALL: u64 = 0x4000_0000;
const P_PID: u64 = 1;

const F_SETPIPE_SZ: u64 = 1031;
const F_GETPIPE_SZ: u64 = 1032;
const O_NONBLOCK: u64 = 0o4000;
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const MAP_PRIVATE: u64 = 0x02;
const MAP_ANONYMOUS: u64 = 0x20;
const BAD_ADDR: u64 = 0xdead_beef;
const PAGE: usize = 4096;

#[repr(C)]
struct SigAction { handler: u64, flags: u64, restorer: u64, mask: u64 }
#[repr(C)]
struct SigStack { base: u64, flags: u32, pad: u32, len: u64 }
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
    if st & 0xff == 0x7f { sc2(SYS_KILL, p as u64, SIGKILL); wait_st(p, WALL); }
    st
}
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

extern "C" fn main(stack: *const u64) -> ! {
    let argc = unsafe { *stack as usize };
    let argv = unsafe { stack.add(1) };
    let env = unsafe { skip_ptrs(argv) };
    let exec_path = unsafe { get_aux(env, 31) };
    let arg1 = if argc >= 2 { unsafe { cstr(*argv.add(1)) } } else { b"all" };
    if arg1 == b"dump" {
        kv(b"dump_after_exec", sc5(SYS_PRCTL, 3, 0, 0, 0, 0));
        exit_group(0);
    }
    if arg1 == b"empty" {
        kv(b"empty_argc", argc as i64);
        kv(b"empty_arg0_len", if argc >= 1 { unsafe { cstr(*argv).len() as i64 } } else { -1 });
        exit_group(0);
    }

    // 1. Two mistakes in one call
    kv(b"sa_bad_sig_bad_len", sc4(SYS_RT_SIGACTION, 99, BAD_ADDR, BAD_ADDR, 4));
    kv(b"sa_kill_bad_len", sc4(SYS_RT_SIGACTION, SIGKILL, BAD_ADDR, BAD_ADDR, 4));
    kv(b"sa_kill_bad_act", sc4(SYS_RT_SIGACTION, SIGKILL, BAD_ADDR, BAD_ADDR, 8));
    kv(b"sp_bad_how_bad_len", sc4(SYS_RT_SIGPROCMASK, 99, BAD_ADDR, BAD_ADDR, 4));
    kv(b"sp_bad_how_bad_ptr", sc4(SYS_RT_SIGPROCMASK, 99, BAD_ADDR, BAD_ADDR, 8));
    kv(b"ss_bad_new_bad_old", sc2(SYS_SIGALTSTACK, BAD_ADDR, BAD_ADDR));
    let bad_ss = SigStack { base: 0, flags: 99, pad: 0, len: 10 };
    kv(b"ss_badflag_bad_old", sc2(SYS_SIGALTSTACK, &raw const bad_ss as u64, BAD_ADDR));
    kv(b"dup2_badold_badnew", sc2(SYS_DUP2, 999, (-1i64) as u64));
    kv(b"dup3_badold_badflag", sc3(SYS_DUP3, 999, 999, 999));
    kv(b"dup3_same_badflag", sc3(SYS_DUP3, 0, 0, 999));
    kv(b"cr_inv_badflag", sc3(SYS_CLOSE_RANGE, 10, 5, 999));
    kv(b"fcntl_badfd_badcmd", sc3(SYS_FCNTL, 999, 99999, 0));
    kv(b"kill_badsig_badpid", sc2(SYS_KILL, 99999, 999));
    kv(b"tkill_badsig_badpid", sc2(SYS_TKILL, 99999, 999));
    kv(b"tgkill_badsig_badpid", sc3(SYS_TGKILL, 99999, 99999, 999));
    kv(b"setpgid_badpid_badpgid", sc2(SYS_SETPGID, 99999, (-5i64) as u64));
    kv(b"prl_badpid_badres_badptr", sc4(SYS_PRLIMIT64, 99999, 99, BAD_ADDR, BAD_ADDR));
    kv(b"poll_badptr_0", sc3(SYS_POLL, BAD_ADDR, 0, 0));
    let ts_neg_s = TimeSpec { sec: -1, nsec: 0 };
    let ts_neg_ns = TimeSpec { sec: 0, nsec: -1 };
    let ts_big = TimeSpec { sec: i64::MAX, nsec: 1_000_000_000 };
    kv(b"ppoll_neg_sec", sc5(SYS_PPOLL, 0, 0, &raw const ts_neg_s as u64, 0, 8));
    kv(b"ppoll_neg_nsec", sc5(SYS_PPOLL, 0, 0, &raw const ts_neg_ns as u64, 0, 8));
    kv(b"ppoll_big_sec_bad_ns", sc5(SYS_PPOLL, 0, 0, &raw const ts_big as u64, 0, 0));
    kv(b"wait4_wexited_opt", sc4(SYS_WAIT4, (-1i64) as u64, 0, WEXITED, 0));
    kv(b"wait4_wnothread", sc4(SYS_WAIT4, (-1i64) as u64, 0, WNOHANG | WNOTHREAD, 0));
    kv(b"waitid_all_opts", sc5(SYS_WAITID, P_PID, 99999, 0, WNOHANG | WEXITED | WSTOPPED | WCONTINUED, 0));

    // 2. SIGCONT + SIGTSTP clearing when blocked/ignored
    in_child(|| {
        let bits = (1u64 << (SIGTSTP - 1)) | (1u64 << (SIGCONT - 1));
        sc4(SYS_RT_SIGPROCMASK, SIG_BLOCK, &raw const bits as u64, 0, 8);
        let me = sc0(SYS_GETPID) as u64;
        sc2(SYS_KILL, me, SIGTSTP);
        kvh(b"sc_after_tstp", sig_pending());
        let ign = SigAction { handler: SIG_IGN, flags: 0, restorer: 0, mask: 0 };
        sc4(SYS_RT_SIGACTION, SIGCONT, &raw const ign as u64, 0, 8);
        sc2(SYS_KILL, me, SIGCONT);
        kvh(b"sc_after_ign_cont", sig_pending());
        let dfl = SigAction { handler: 0, flags: 0, restorer: 0, mask: 0 };
        sc4(SYS_RT_SIGACTION, SIGCONT, &raw const dfl as u64, 0, 8);
        sc2(SYS_KILL, me, SIGCONT);
        kvh(b"sc_after_cont", sig_pending());
        sc2(SYS_KILL, me, SIGTSTP);
        kvh(b"sc_after_tstp2", sig_pending());
    });

    // 3. F_SETPIPE_SZ edge values
    let (rfd, wfd) = pipe2(0);
    for &(name, sz) in &[
        (b"0".as_slice(), 0u64),
        (b"1", 1),
        (b"4095", 4095),
        (b"4096", 4096),
        (b"4097", 4097),
        (b"1m", 1u64 << 20),
        (b"1m1", (1u64 << 20) + 1),
        (b"2g", 1u64 << 31),
        (b"2g1", (1u64 << 31) + 1),
        (b"u64m", u64::MAX),
    ] {
        prints(b"psz_"); prints(name); prints(b"=");
        print_i64(sc3(SYS_FCNTL, wfd as u64, F_SETPIPE_SZ, sz));
        prints(b"\n");
    }
    kv(b"psz_get", sc2(SYS_FCNTL, wfd as u64, F_GETPIPE_SZ));
    sc1(SYS_CLOSE, rfd as u64);
    sc1(SYS_CLOSE, wfd as u64);

    // 4. prctl dumpable reset across execve + execve with [""]
    in_child(|| {
        sc5(SYS_PRCTL, 4, 0, 0, 0, 0);
        kv(b"dump_before_exec", sc5(SYS_PRCTL, 3, 0, 0, 0, 0));
        let av = [c"/wave5".as_ptr() as u64, c"dump".as_ptr() as u64, 0];
        sc3(SYS_EXECVE, exec_path, av.as_ptr() as u64, env as u64);
        exit_group(99);
    });
    in_child(|| {
        let av = [c"/wave5".as_ptr() as u64, c"empty".as_ptr() as u64, 0];
        sc3(SYS_EXECVE, exec_path, av.as_ptr() as u64, env as u64);
        exit_group(99);
    });

    // 5. robust_list edges
    kv(b"srl_badlen", sc2(SYS_SET_ROBUST_LIST, 0x1000, 16));
    kv(b"srl_highaddr", sc2(SYS_SET_ROBUST_LIST, 0xffff_ffff_ffff_ff00, 24));
    let mut h = 0u64;
    let mut l = 0u64;
    kv(b"grl_self_ok", sc3(SYS_GET_ROBUST_LIST, 0, &raw mut h as u64, &raw mut l as u64));
    kvh(b"grl_high_h", h);
    let ro = sc6(SYS_MMAP, 0, PAGE as u64, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX, 0) as u64;
    sc3(SYS_MPROTECT, ro, PAGE as u64, PROT_READ);
    sc2(SYS_SET_ROBUST_LIST, 0, 24);
    kv(b"grl_ro_head", sc3(SYS_GET_ROBUST_LIST, 0, ro, &raw mut l as u64));
    kv(b"grl_ro_len", sc3(SYS_GET_ROBUST_LIST, 0, &raw mut h as u64, ro));

    // 6. readv/writev with huge iov_len summing past ByteCount::MAX
    let (r2, w2) = pipe2(O_NONBLOCK);
    let low = sc6(SYS_MMAP, 0x2000_0000, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX, 0) as u64;
    let iov_big = [Iovec { base: low, len: 0x5000_0000 }, Iovec { base: low, len: 0x5000_0000 }];
    kv(b"wrv_sum_gt_max", sc3(SYS_WRITEV, w2 as u64, iov_big.as_ptr() as u64, 2));
    kv(b"rdv_sum_gt_max", sc3(SYS_READV, r2 as u64, iov_big.as_ptr() as u64, 2));
    let iov_u64 = [Iovec { base: low, len: u64::MAX }];
    kv(b"wrv_u64max", sc3(SYS_WRITEV, w2 as u64, iov_u64.as_ptr() as u64, 1));
    kv(b"rdv_u64max", sc3(SYS_READV, r2 as u64, iov_u64.as_ptr() as u64, 1));
    sc1(SYS_CLOSE, r2 as u64);
    sc1(SYS_CLOSE, w2 as u64);

    // 7. fork beside kill(parent, SIGKILL) (500 rounds)
    let mut bad_fk = 0i64;
    for _ in 0..500 {
        let (r3, w3) = pipe2(0);
        let p = sc0(SYS_FORK);
        if p == 0 {
            sc1(SYS_CLOSE, r3 as u64);
            let me = sc0(SYS_GETPID) as u64;
            let k = sc0(SYS_FORK);
            if k == 0 {
                sc2(SYS_KILL, me, SIGKILL);
                exit_group(0);
            }
            for _ in 0..8 {
                let c = sc0(SYS_FORK);
                if c == 0 {
                    // child may survive if forked before kill
                    exit_group(0);
                }
            }
            loop {}
        }
        sc1(SYS_CLOSE, w3 as u64);
        let (_, st) = wait_st(p, WALL);
        if st != SIGKILL as u32 { bad_fk += 1; }
        loop {
            if sc4(SYS_WAIT4, (-1i64) as u64, 0, WALL, 0) == -10 { break; }
        }
        sc1(SYS_CLOSE, r3 as u64);
    }
    kv(b"fork_parent_sigkill_bad", bad_fk);
    let _ = sc2(SYS_DUP2, 0, 0);
    let _ = SIGUSR1;
    exit_group(0);
}
