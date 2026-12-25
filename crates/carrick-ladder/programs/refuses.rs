#![no_std]
#![no_main]

//! `refuses CALL [NAME=VALUE]... /PROGRAM [ARGUMENT]...` becomes that program as `start` does, but on a Linux that doesn't
//! have this call: whoever makes it hears ENOSYS, and so do all children. The call is a number. A program that prints
//! the same as on a whole Linux hasn't looked at what the call answered.
//!
//! `refuses calls ...` lets somebody outside of the container hear of each call: `src/listen.rs`. It sends the filter's descriptor
//! through the Unix socket `/listener`, and keeps nothing: no process, no open file. `sendmsg` with the descriptor `SOCKET` goes
//! through unheard, or this program couldn't send its own any more. `exit`, `exit_group` and `rt_sigreturn` do too. A signal can end
//! the wait for the listener, and then the call isn't made: seccomp_unotify(2). Behind `rt_sigreturn` nothing would go on after that.
//!
//! Both use a filter of seccomp(2). A process needs no rights for one once it has given up getting new ones.

use core::{arch::asm, ffi::CStr, panic::PanicInfo};

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(99)
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov rdi, rsp",
    "call {main}",
    main = sym main,
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov x0, sp",
    "bl {main}",
    main = sym main,
);

/// The number of each call on x86-64 and on arm64: syscalls(2).
const fn number(x86: u64, arm: u64) -> u64 {
    if cfg!(target_arch = "x86_64") {
        x86
    } else {
        arm
    }
}
const RT_SIGRETURN: u64 = number(15, 139);
const SOCKET_CALL: u64 = number(41, 198);
const CONNECT: u64 = number(42, 203);
const SENDMSG: u64 = number(46, 211);
const EXIT: u64 = number(60, 93);
const PRCTL: u64 = number(157, 167);
const EXIT_GROUP: u64 = number(231, 94);
const OPENAT: u64 = number(257, 56);
const CLOSE: u64 = number(3, 57);
const DUP3: u64 = number(292, 24);
const SECCOMP: u64 = number(317, 277);
const EXECVEAT: u64 = number(322, 281);

const O_CLOEXEC: u64 = 0o2000000;
const PR_SET_NO_NEW_PRIVS: u64 = 38;
const AF_UNIX: u64 = 1;
const SOCK_STREAM: u64 = 1;
const ENOSYS: u32 = 38;
/// From here on: seccomp(2) and seccomp_unotify(2).
const SECCOMP_SET_MODE_FILTER: u64 = 1;
const SECCOMP_FILTER_FLAG_NEW_LISTENER: u64 = 1 << 3;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
/// The socket's descriptor. **This number belongs to `refuses`:** `sendmsg` with it goes through unheard. No program may use it for a
/// socket of its own. It is closed when the program starts.
const SOCKET: u64 = 1000;

/// What isn't given is 0.
fn call<const N: usize>(n: u64, args: [u64; N]) -> i64 {
    let arg = |which: usize| args.get(which).copied().unwrap_or(0);
    let answer;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: each caller below gives it memory of its own.
    unsafe {
        asm!("syscall", inlateout("rax") n => answer, in("rdi") arg(0), in("rsi") arg(1), in("rdx") arg(2),
            in("r10") arg(3), in("r8") arg(4), lateout("rcx") _, lateout("r11") _)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: each caller below gives it memory of its own.
    unsafe {
        asm!("svc #0", in("x8") n, inlateout("x0") arg(0) => answer, in("x1") arg(1), in("x2") arg(2),
            in("x3") arg(3), in("x4") arg(4))
    }
    answer
}
fn exit(code: u64) -> ! {
    call(EXIT_GROUP, [code]);
    loop {}
}
/// Its answer, or this program ends with 1.
fn must(answer: i64) -> u64 {
    if answer < 0 {
        exit(1)
    }
    answer as u64
}
/// More strings than any program of ours gets.
const MOST: usize = 8;

/// One step of a filter: its code, how many to skip if a comparison holds and if not, and a number.
#[repr(C)]
struct Step(u16, u8, u8, u32);
/// What seccomp(2) takes: how many steps, and where they are.
#[repr(C)]
struct Filter(u16, *const Step);

/// From now on every process that comes from this one has this filter. Each step sees one number: the call's is at 0, and its first
/// argument is at 16.
fn filter<const N: usize>(steps: [Step; N], flags: u64) -> u64 {
    let filter = Filter(N as u16, steps.as_ptr());
    must(call(PRCTL, [PR_SET_NO_NEW_PRIVS, 1]));
    must(call(
        SECCOMP,
        [SECCOMP_SET_MODE_FILTER, flags, &raw const filter as u64],
    ))
}
const fn load(at: u32) -> Step {
    Step(0x20, 0, 0, at)
}
/// Skips so many steps if the loaded number is this one, and otherwise so many.
const fn is(number: u64, then: u8, otherwise: u8) -> Step {
    Step(0x15, then, otherwise, number as u32)
}
const fn verdict(it: u32) -> Step {
    Step(0x06, 0, 0, it)
}
/// Whoever makes this call hears ENOSYS.
fn refuse(number: u32) {
    filter(
        [
            load(0),
            is(number.into(), 0, 1),
            verdict(SECCOMP_RET_ERRNO | ENOSYS),
            verdict(SECCOMP_RET_ALLOW),
        ],
        0,
    );
}
/// Whoever listens outside hears of every call from now on.
fn let_them_hear() {
    let socket = must(call(SOCKET_CALL, [AF_UNIX, SOCK_STREAM | O_CLOEXEC]));
    // A `struct sockaddr_un`: two bytes for the family, and then the path.
    let mut address = [0u8; 12];
    address[0] = AF_UNIX as u8;
    address[2..].copy_from_slice(b"/listener\0");
    must(call(CONNECT, [socket, address.as_ptr() as u64, 12]));
    must(call(DUP3, [socket, SOCKET, O_CLOEXEC]));
    must(call(CLOSE, [socket]));
    let heard = filter(
        [
            load(0),
            is(EXIT, 6, 0),
            is(EXIT_GROUP, 5, 0),
            is(RT_SIGRETURN, 4, 0),
            is(SENDMSG, 0, 2),
            load(16),
            is(SOCKET, 1, 0),
            verdict(SECCOMP_RET_USER_NOTIF),
            verdict(SECCOMP_RET_ALLOW),
        ],
        SECCOMP_FILTER_FLAG_NEW_LISTENER,
    );
    // One byte, and with it the descriptor: a `struct cmsghdr`, which is its length, SOL_SOCKET and SCM_RIGHTS. unix(7)
    let byte = 0u8;
    let data = [&raw const byte as u64, 1];
    let control = [20, 1 | 1 << 32, heard];
    let message = [
        0,
        0,
        data.as_ptr() as u64,
        1,
        control.as_ptr() as u64,
        size_of_val(&control) as u64,
        0,
    ];
    must(call(SENDMSG, [SOCKET, message.as_ptr() as u64, 0]));
}

fn number_in(text: &[u8]) -> Option<u32> {
    text.iter().try_fold(0u32, |number, digit| {
        let digit = digit.checked_sub(b'0').filter(|&digit| digit < 10)?;
        number.checked_mul(10)?.checked_add(u32::from(digit))
    })
}

extern "C" fn main(stack: *const u64) -> ! {
    // SAFETY: that's how a program's first stack is: how many arguments, a pointer to each, and then a null pointer.
    let which = unsafe { CStr::from_ptr(*stack.add(2) as *const _) }.to_bytes();
    let refused = number_in(which);
    let null = c"/dev/null".as_ptr() as u64;
    must(call(DUP3, [must(call(OPENAT, [0, null, O_CLOEXEC])), 0]));

    let mut env = [0u64; MOST + 1];
    // SAFETY: as above.
    let args = unsafe {
        let mut at = stack.add(3);
        for string in &mut env[..MOST] {
            if *at == 0 || !CStr::from_ptr(*at as *const _).to_bytes().contains(&b'=') {
                break;
            }
            *string = *at;
            at = at.add(1);
        }
        at
    };
    match refused {
        Some(number) => refuse(number),
        None => let_them_hear(),
    }
    // SAFETY: as above.
    let program = unsafe { *args };
    // A program may ask for `execve`, and then that is refused. So this is the other one.
    call(EXECVEAT, [0, program, args as u64, env.as_ptr() as u64]);
    exit(127)
}
