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
const SYS_MUNMAP: u64 = 11;
const SYS_RT_SIGACTION: u64 = 13;
const SYS_READV: u64 = 19;
const SYS_WRITEV: u64 = 20;
const SYS_DUP2: u64 = 33;
const SYS_FORK: u64 = 57;
const SYS_EXECVE: u64 = 59;
const SYS_WAIT4: u64 = 61;
const SYS_FCNTL: u64 = 72;
const SYS_SETPGID: u64 = 109;
const SYS_SETSID: u64 = 112;
const SYS_SIGALTSTACK: u64 = 131;
const SYS_EXIT_GROUP: u64 = 231;
const SYS_SET_ROBUST_LIST: u64 = 273;
const SYS_DUP3: u64 = 292;
const SYS_PIPE2: u64 = 293;
const SYS_PRLIMIT64: u64 = 302;
const SYS_CLOSE_RANGE: u64 = 436;

const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const MAP_PRIVATE: u64 = 0x02;
const MAP_ANONYMOUS: u64 = 0x20;
const F_SETPIPE_SZ: u64 = 1031;
const RLIMIT_NOFILE: u64 = 7;
const RLIMIT_AS: u64 = 9;
const BAD_ADDR: u64 = 0xdead_beef;
const PAGE: usize = 4096;

#[repr(C)]
struct Rlimit { soft: u64, hard: u64 }
#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd { fd: i32, events: u16, revents: u16 }
#[repr(C)]
#[derive(Clone, Copy)]
struct Iovec { base: u64, len: u64 }
#[repr(C)]
struct SigAction { handler: u64, flags: u64, restorer: u64, mask: u64 }
#[repr(C)]
struct SigStack { base: u64, flags: u32, pad: u32, len: u64 }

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
fn print_u64(mut v: u64) {
    let mut buf = [0u8; 24];
    let mut i = buf.len();
    loop { i -= 1; buf[i] = b'0' + (v % 10) as u8; v /= 10; if v == 0 { break; } }
    prints(&buf[i..]);
}
fn parse_u64(s: &[u8]) -> u64 {
    let mut v = 0u64;
    for &b in s { if !(b'0'..=b'9').contains(&b) { break; } v = v * 10 + (b - b'0') as u64; }
    v
}
unsafe fn skip_ptrs(mut p: *const u64) -> *const u64 {
    unsafe { while *p != 0 { p = p.add(1); } p.add(1) }
}
unsafe fn get_aux(env: *const u64, key: u64) -> u64 {
    unsafe { let mut p = skip_ptrs(env); while *p != 0 { if *p == key { return *p.add(1); } p = p.add(2); } 0 }
}
unsafe fn cstr(p: u64) -> &'static [u8] {
    unsafe { CStr::from_ptr(p as *const _).to_bytes() }
}

extern "C" fn main(stack: *const u64) -> ! {
    let argc = unsafe { *stack as usize };
    let argv = unsafe { stack.add(1) };
    let env = unsafe { skip_ptrs(argv) };
    let exec_path = unsafe { get_aux(env, 31) };
    let arg1 = if argc >= 2 { unsafe { cstr(*argv.add(1)) } } else { b"1000" };
    if arg1 == b"noop" { exit_group(0); }
    let rounds = parse_u64(arg1);

    // Prepare a 130 KiB string for failing execve E2BIG.
    let big = sc6(SYS_MMAP, 0, 140 * 1024, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX, 0) as u64;
    unsafe {
        for i in 0..(130 * 1024) { (big as *mut u8).add(i).write(b'x'); }
        (big as *mut u8).add(130 * 1024).write(0);
    }
    let big_av = [big, 0];
    let bad_av = [BAD_ADDR, 0];

    // Prepare a 2-page buffer with page 2 unmapped for LongList poll EFAULT.
    let pf_pg = sc6(SYS_MMAP, 0, 2 * PAGE as u64, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX, 0) as u64;
    sc6(SYS_MUNMAP, pf_pg + PAGE as u64, PAGE as u64, 0, 0, 0, 0);
    // 600 fds valid buffer
    let pf_ok = sc6(SYS_MMAP, 0, 2 * PAGE as u64, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX, 0) as u64;
    let pf_slice = unsafe { core::slice::from_raw_parts_mut(pf_ok as *mut PollFd, 600) };
    for (i, p) in pf_slice.iter_mut().enumerate() {
        p.fd = if i == 599 { 999 } else { -1 };
        p.events = 1;
        p.revents = 0;
    }

    // Prepare 1 MiB page with hole for pipe write EFAULT mid-buffer.
    let wr_pg = sc6(SYS_MMAP, 0, 2 * PAGE as u64, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX, 0) as u64;
    sc6(SYS_MUNMAP, wr_pg + PAGE as u64, PAGE as u64, 0, 0, 0, 0);

    // Prepare 10 MiB RW mapping? Only map if testing fork ENOMEM on 16 MiB machine (done in child).
    let (mut p0, mut p1) = (-1i32, -1i32);
    let mut fds = [-1i32; 2];
    sc6(SYS_PIPE2, &raw mut fds as u64, 0o4000, 0, 0, 0, 0);
    p0 = fds[0]; p1 = fds[1];

    // Write 4096 bytes so F_SETPIPE_SZ shrink fails with EBUSY.
    let page = [0x42u8; PAGE];
    sc6(SYS_WRITE, p1 as u64, page.as_ptr() as u64, PAGE as u64, 0, 0, 0);
    sc6(SYS_WRITE, p1 as u64, page.as_ptr() as u64, PAGE as u64, 0, 0, 0);

    for r in 0..rounds {
        // 1. Failing execve paths
        sc6(SYS_EXECVE, c"/nope".as_ptr() as u64, 0, 0, 0, 0, 0);
        sc6(SYS_EXECVE, exec_path, big_av.as_ptr() as u64, 0, 0, 0, 0);
        sc6(SYS_EXECVE, exec_path, bad_av.as_ptr() as u64, 0, 0, 0, 0);
        sc6(SYS_EXECVE, exec_path, 0, bad_av.as_ptr() as u64, 0, 0, 0);
        sc6(SYS_EXECVE, BAD_ADDR, 0, 0, 0, 0, 0);

        // 2. Failing pipe2 paths
        sc6(SYS_PIPE2, &raw mut fds as u64, 0x1234, 0, 0, 0, 0);
        sc6(SYS_PIPE2, BAD_ADDR, 0, 0, 0, 0, 0);

        // 3. Failing dup2/dup3/fcntl/F_SETPIPE_SZ/close_range
        sc6(SYS_DUP2, 0, 99999, 0, 0, 0, 0);
        sc6(SYS_DUP3, 0, 0, 0, 0, 0, 0);
        sc6(SYS_DUP3, 0, 5, 1, 0, 0, 0);
        sc6(SYS_FCNTL, p1 as u64, F_SETPIPE_SZ, 4096, 0, 0, 0);
        sc6(SYS_FCNTL, p1 as u64, F_SETPIPE_SZ, 1 << 30, 0, 0, 0);
        sc6(SYS_CLOSE_RANGE, 10, 5, 0, 0, 0, 0);

        // 4. Failing & succeeding LongList poll
        sc6(SYS_POLL, pf_pg, 600, 0, 0, 0, 0);
        sc6(SYS_POLL, pf_ok, 600, 0, 0, 0, 0);
        sc6(SYS_POLL, BAD_ADDR, 1, 0, 0, 0, 0);

        // 5. Failing readv/writev + partial write EFAULT
        let iov_bad = [Iovec { base: wr_pg, len: 10 }, Iovec { base: BAD_ADDR, len: 10 }];
        sc6(SYS_WRITEV, p1 as u64, iov_bad.as_ptr() as u64, 2, 0, 0, 0);
        sc6(SYS_READV, p0 as u64, iov_bad.as_ptr() as u64, 2, 0, 0, 0);
        sc6(SYS_WRITEV, p1 as u64, iov_bad.as_ptr() as u64, 2000, 0, 0, 0);
        sc6(SYS_WRITE, p1 as u64, wr_pg, 5000, 0, 0, 0);

        // 6. Succeeding pipe2 + dup2 + close + fork + wait4 + execve
        if r % 20 == 0 {
            let mut tf = [-1i32; 2];
            sc6(SYS_PIPE2, &raw mut tf as u64, 0, 0, 0, 0, 0);
            let p = sc6(SYS_FORK, 0, 0, 0, 0, 0, 0);
            if p == 0 {
                sc6(SYS_SETSID, 0, 0, 0, 0, 0, 0);
                sc6(SYS_SETPGID, 0, 0, 0, 0, 0, 0);
                static mut H: [u64; 3] = [0; 3];
                sc6(SYS_SET_ROBUST_LIST, &raw mut H as u64, 24, 0, 0, 0, 0);
                let lim = Rlimit { soft: 1, hard: 1 << 30 };
                sc6(SYS_PRLIMIT64, 0, RLIMIT_AS, &raw const lim as u64, 0, 0, 0);
                sc6(SYS_EXECVE, exec_path, c"/leak".as_ptr() as u64, 0, 0, 0, 0); // bad argv ptr -> EFAULT
                let lim2 = Rlimit { soft: 1 << 30, hard: 1 << 30 };
                sc6(SYS_PRLIMIT64, 0, RLIMIT_AS, &raw const lim2 as u64, 0, 0, 0);
                let ss = SigStack { base: big, flags: 0, pad: 0, len: 16384 };
                sc6(SYS_SIGALTSTACK, &raw const ss as u64, 0, 0, 0, 0, 0);
                let act = SigAction { handler: 1, flags: 0, restorer: 0, mask: 0 };
                sc6(SYS_RT_SIGACTION, 10, &raw const act as u64, 0, 8, 0, 0);
                let av = [c"/leak".as_ptr() as u64, c"noop".as_ptr() as u64, 0];
                sc6(SYS_EXECVE, exec_path, av.as_ptr() as u64, 0, 0, 0, 0);
                exit_group(1);
            }
            let mut st = 0u32;
            sc6(SYS_WAIT4, p as u64, &raw mut st as u64, 0, 0, 0, 0);
            // Also drain tf
            sc6(SYS_WRITE, tf[1] as u64, b"x".as_ptr() as u64, 1, 0, 0, 0);
            let mut b = [0u8; 1];
            sc6(SYS_READ, tf[0] as u64, b.as_mut_ptr() as u64, 1, 0, 0, 0);
            sc6(SYS_CLOSE, tf[0] as u64, 0, 0, 0, 0, 0);
            sc6(SYS_CLOSE, tf[1] as u64, 0, 0, 0, 0, 0);
        }
        // 7. Failing pipe2 with EMFILE
        if r % 100 == 0 {
            let p = sc6(SYS_FORK, 0, 0, 0, 0, 0, 0);
            if p == 0 {
                let lim = Rlimit { soft: 6, hard: 6 };
                sc6(SYS_PRLIMIT64, 0, RLIMIT_NOFILE, &raw const lim as u64, 0, 0, 0);
                let mut tf = [-1i32; 2];
                for _ in 0..5 {
                    sc6(SYS_PIPE2, &raw mut tf as u64, 0, 0, 0, 0, 0);
                }
                exit_group(0);
            }
            let mut st = 0u32;
            sc6(SYS_WAIT4, p as u64, &raw mut st as u64, 0, 0, 0, 0);
        }
        // Drain a bit if p1 filled from writev(10)
        if r % 50 == 0 {
            let mut buf = [0u8; PAGE];
            sc6(SYS_READ, p0 as u64, buf.as_mut_ptr() as u64, PAGE as u64, 0, 0, 0);
            sc6(SYS_READ, p0 as u64, buf.as_mut_ptr() as u64, PAGE as u64, 0, 0, 0);
            sc6(SYS_WRITE, p1 as u64, page.as_ptr() as u64, PAGE as u64, 0, 0, 0);
            sc6(SYS_WRITE, p1 as u64, page.as_ptr() as u64, PAGE as u64, 0, 0, 0);
        }
    }
    sc6(SYS_CLOSE, p0 as u64, 0, 0, 0, 0, 0);
    sc6(SYS_CLOSE, p1 as u64, 0, 0, 0, 0, 0);
    prints(b"leak_done="); print_u64(rounds); prints(b"\n");
    exit_group(0);
}
