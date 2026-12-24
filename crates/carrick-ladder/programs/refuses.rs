#![no_std]
#![no_main]

//! `refuses CALL [NAME=VALUE]... /PROGRAM [ARGUMENT]...` becomes that program as `start` does, but on a Linux that doesn't
//! have this call: whoever makes it hears ENOSYS, and so do all children. The call is a number. A program that prints
//! the same as on a whole Linux hasn't looked at what the call answered.
//!
//! `refuses calls ...` says which calls the program makes. A second process hears of each one, writes its number if it is
//! new, and then lets it through. That is a bit slower, and the program has a child more, so what it prints goes to
//! `/dev/null`. After 40 seconds nobody listens any more. Then the last line is `late`, and all further calls are refused:
//! that ends it. `exit`, `exit_group` and `rt_sigreturn` always go through unheard. A signal can end the wait for the
//! listener, and then the call isn't made: seccomp_unotify(2). Behind `rt_sigreturn` nothing would go on after that.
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
const WRITE: u64 = number(1, 64);
const RT_SIGRETURN: u64 = number(15, 139);
const IOCTL: u64 = number(16, 29);
const EXIT: u64 = number(60, 93);
const CLOSE: u64 = number(3, 57);
const CLONE: u64 = number(56, 220);
const PRCTL: u64 = number(157, 167);
const CLOCK_GETTIME: u64 = number(228, 113);
const EXIT_GROUP: u64 = number(231, 94);
const OPENAT: u64 = number(257, 56);
const PPOLL: u64 = number(271, 73);
const DUP3: u64 = number(292, 24);
const SECCOMP: u64 = number(317, 277);
const EXECVEAT: u64 = number(322, 281);

const O_WRONLY: u64 = 1;
const O_CLOEXEC: u64 = 0o2000000;
const PR_SET_NO_NEW_PRIVS: u64 = 38;
/// Both processes have the same open files, until the program starts.
const CLONE_FILES: u64 = 0x400;
const ENOSYS: u32 = 38;
/// From here on: seccomp(2) and seccomp_unotify(2).
const SECCOMP_SET_MODE_FILTER: u64 = 1;
const SECCOMP_FILTER_FLAG_NEW_LISTENER: u64 = 1 << 3;
/// Once the listener has heard of a call, only a signal that kills ends the wait. This one is from the crates `libc` and
/// `linux-raw-sys`.
const SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV: u64 = 1 << 5;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
const SECCOMP_IOCTL_NOTIF_RECV: u64 = 0xc050_2100;
const SECCOMP_IOCTL_NOTIF_SEND: u64 = 0xc018_2101;
const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u64 = 1;
/// Whoever makes a call sleeps until the listener has answered, so the listener can take over its CPU. That is much faster
/// for a program with many calls. A Linux before 6.6 refuses, and then it is only slower. The manual page doesn't have these
/// two. The numbers are from the crates `libc` and `linux-raw-sys`.
const SECCOMP_IOCTL_NOTIF_SET_FLAGS: u64 = 0x4008_2104;
const SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP: u64 = 1;

/// Where the second process writes.
const OUTPUT: u64 = 100;
const SECONDS: u64 = 40;
/// More than Linux has calls.
const CALLS: usize = 1024;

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

/// From now on `verdict` meets the call with this number. Without a number it meets every call but the three that nobody
/// hears of.
fn filter(only: Option<u32>, verdict: u32, flags: u64) -> u64 {
    // Load the call's number. Go to the verdict or past it. Return.
    let steps = match only {
        Some(number) => [
            Step(0x20, 0, 0, 0),
            Step(0x15, 1, 2, number),
            // Nobody gets here.
            Step(0x06, 0, 0, SECCOMP_RET_ALLOW),
            Step(0x06, 0, 0, verdict),
            Step(0x06, 0, 0, SECCOMP_RET_ALLOW),
            Step(0x06, 0, 0, SECCOMP_RET_ALLOW),
        ],
        None => [
            Step(0x20, 0, 0, 0),
            Step(0x15, 3, 0, EXIT as u32),
            Step(0x15, 2, 0, EXIT_GROUP as u32),
            Step(0x15, 1, 0, RT_SIGRETURN as u32),
            Step(0x06, 0, 0, verdict),
            Step(0x06, 0, 0, SECCOMP_RET_ALLOW),
        ],
    };
    let filter = Filter(steps.len() as u16, steps.as_ptr());
    must(call(PRCTL, [PR_SET_NO_NEW_PRIVS, 1]));
    must(call(
        SECCOMP,
        [SECCOMP_SET_MODE_FILTER, flags, &raw const filter as u64],
    ))
}

fn seconds() -> u64 {
    let mut time = [0u64; 2];
    must(call(CLOCK_GETTIME, [1, time.as_mut_ptr() as u64]));
    time[0]
}

/// Lets every call through that it hears of there, and says which there are.
fn listen(listener: u64) -> ! {
    let mut seen = [false; CALLS];
    let end = seconds() + SECONDS;
    // The first call that it hears is the one with which this program becomes the other.
    let mut started = false;
    loop {
        let left = [end.saturating_sub(seconds()), 0];
        if left[0] == 0 {
            must(call(WRITE, [OUTPUT, b"late\n".as_ptr() as u64, 5]));
            exit(0)
        }
        // A `struct pollfd`: the descriptor, and that we want to read. It isn't there before the filter is.
        let mut poll = [listener | 1 << 32];
        let ready = call(
            PPOLL,
            [poll.as_mut_ptr() as u64, 1, left.as_ptr() as u64, 0, 0],
        );
        if ready != 1 || poll[0] >> 48 != 1 {
            continue;
        }
        // Its number, whose call it is, and flags; then the call, which begins with its own number.
        let mut heard = [0u64; 10];
        if call(
            IOCTL,
            [
                listener,
                SECCOMP_IOCTL_NOTIF_RECV,
                heard.as_mut_ptr() as u64,
            ],
        ) < 0
        {
            continue;
        }
        let [id, _, asked, ..] = heard;
        if !started {
            started = true;
            // The listener is there only now.
            let flags = [
                listener,
                SECCOMP_IOCTL_NOTIF_SET_FLAGS,
                SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP,
            ];
            call(IOCTL, flags);
        } else if let Some(seen @ false) = seen.get_mut(asked as u32 as usize) {
            // Before the call may go on: after its last one the program ends, and takes this process with it.
            *seen = true;
            say(asked as u32)
        }
        let answer = [id, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE << 32];
        call(
            IOCTL,
            [listener, SECCOMP_IOCTL_NOTIF_SEND, answer.as_ptr() as u64],
        );
    }
}
/// Writes a number and a newline.
fn say(mut number: u32) {
    let mut text = [b'\n'; 11];
    let mut at = text.len() - 1;
    loop {
        at -= 1;
        text[at] = b'0' + (number % 10) as u8;
        number /= 10;
        if number == 0 {
            break;
        }
    }
    let text = &text[at..];
    must(call(
        WRITE,
        [OUTPUT, text.as_ptr() as u64, text.len() as u64],
    ));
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
    let open = |how| must(call(OPENAT, [0, c"/dev/null".as_ptr() as u64, how]));
    must(call(DUP3, [open(O_CLOEXEC), 0]));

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
    if refused.is_none() {
        must(call(DUP3, [1, OUTPUT, O_CLOEXEC]));
        let null = open(O_WRONLY | O_CLOEXEC);
        must(call(DUP3, [null, 1]));
        must(call(DUP3, [null, 2]));
        // The filter's descriptor gets the next number, and the other process has to know it: once there is a filter,
        // this one can't say anything any more before somebody listens.
        let next = open(O_CLOEXEC);
        must(call(CLOSE, [next]));
        // Without a signal at its end, the program can't wait for it by mistake.
        if must(call(CLONE, [CLONE_FILES])) == 0 {
            listen(next)
        }
        filter(
            None,
            SECCOMP_RET_USER_NOTIF,
            SECCOMP_FILTER_FLAG_NEW_LISTENER | SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV,
        );
    } else {
        filter(refused, SECCOMP_RET_ERRNO | ENOSYS, 0);
    }
    // SAFETY: as above.
    let program = unsafe { *args };
    // A program may ask for `execve`, and then that is refused. So this is the other one.
    call(EXECVEAT, [0, program, args as u64, env.as_ptr() as u64]);
    exit(127)
}
