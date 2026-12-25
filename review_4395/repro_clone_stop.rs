#![no_std]
#![no_main]
use core::{arch::asm, panic::PanicInfo};

#[panic_handler]
fn panic(_: &PanicInfo) -> ! { exit_group(99) }

const SYS_WRITE: u64 = 1;
const SYS_CLONE: u64 = 56;
const SYS_FORK: u64 = 57;
const SYS_WAIT4: u64 = 61;
const SYS_KILL: u64 = 62;
const SYS_SETPGID: u64 = 109;
const SYS_EXIT_GROUP: u64 = 231;

const SIGKILL: u64 = 9;
const SIGSTOP: u64 = 19;
const SIGTSTP: u64 = 20;
const SIGTTIN: u64 = 21;
const SIGTTOU: u64 = 22;
const WSTOPPED: u64 = 2;
const WALL: u64 = 0x4000_0000;
const WCLONE: u64 = 0x8000_0000;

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

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    for &(name, sig) in &[
        (b"SIGSTOP".as_slice(), SIGSTOP),
        (b"SIGTSTP", SIGTSTP),
        (b"SIGTTIN", SIGTTIN),
        (b"SIGTTOU", SIGTTOU),
    ] {
        let p = sc5(SYS_FORK, 0, 0, 0, 0, 0);
        if p == 0 {
            sc5(SYS_SETPGID, 0, 0, 0, 0, 0);
            let c = sc5(SYS_CLONE, sig, 0, 0, 0, 0);
            if c == 0 { exit_group(1); }
            let mut cst = 0u32;
            sc5(SYS_WAIT4, c as u64, &raw mut cst as u64, WCLONE, 0, 0);
            exit_group(5);
        }
        let mut st = 0u32;
        sc5(SYS_WAIT4, p as u64, &raw mut st as u64, WALL | WSTOPPED, 0, 0);
        if st & 0xff == 0x7f {
            sc5(SYS_KILL, p as u64, SIGKILL, 0, 0, 0);
            let mut tmp = 0u32;
            sc5(SYS_WAIT4, p as u64, &raw mut tmp as u64, WALL, 0, 0);
        }
        prints(name); prints(b" parent_status="); print_hex(st as u64); prints(b"\n");
    }
    exit_group(0);
}
