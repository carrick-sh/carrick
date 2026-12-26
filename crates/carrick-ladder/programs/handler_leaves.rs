#![no_std]
#![no_main]

//! A handler that never comes back. A program leaves it with `siglongjmp`, or starts another one from there. For the kernel the handler still
//! runs then: sigaction(2) says that its signal is blocked "during execution of the signal handler", and nothing ever ends that but the
//! program itself. So the second Ctrl-C does nothing, or a new program never hears a signal.

use core::{
    ffi::CStr,
    sync::atomic::{AtomicU64, Ordering},
};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SA_ONSTACK: u64 = 0x0800_0000;
const SA_NODEFER: u64 = 0x4000_0000;

/// `stack_t` from sigaltstack(2)
#[repr(C)]
struct Stack {
    at: u64,
    flags: i32,
    size: u64,
}
unsafe extern "C" {
    /// Goes on with this function, on a stack that ends here. Nobody comes back.
    fn goes_to(stack: u64, does: extern "C" fn() -> !) -> !;
}
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl goes_to",
    "goes_to:",
    "mov rsp, rdi",
    "call rsi",
    "ud2"
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl goes_to",
    "goes_to:",
    "mov sp, x0",
    "blr x1",
    "brk #1"
);
const SIZE: usize = 1 << 16;
static mut ALTERNATE: Memory<SIZE> = Memory([0; SIZE]);
static mut ANOTHER: Memory<SIZE> = Memory([0; SIZE]);
fn end_of_stack(memory: *const Memory<SIZE>) -> u64 {
    // Every CPU wants the same 16 bytes.
    (memory as u64 + SIZE as u64) & !15
}

/// What a handler goes on with, and how many have begun.
static GOES_ON: AtomicU64 = AtomicU64::new(0);
static COUNT: AtomicU64 = AtomicU64::new(0);
extern "C" fn handler(_: i32) {
    let count = COUNT.fetch_add(1, Ordering::SeqCst) + 1;
    if count > 1 {
        // The first one hasn't come back, and hears of this one here.
        say(b"    a handler runs again. Its number ", count as i64);
        return;
    }
    // SAFETY: `ask` has put such a function there.
    let goes_on: fn() -> ! = unsafe { core::mem::transmute(GOES_ON.load(Ordering::SeqCst)) };
    goes_on()
}
/// A child has a handler that goes on with this and never comes back.
#[track_caller]
fn ask(words: &[u8], flags: u64, mask: u64, goes_on: fn() -> !) {
    title(words);
    let child = fork();
    if child == 0 {
        GOES_ON.store(goes_on as *const () as u64, Ordering::SeqCst);
        Action {
            handler: handler as *const () as u64,
            flags: flags | SA_RESTORER,
            mask,
            ..Action::heard(0)
        }
        .set(SIGUSR1);
        send(SIGUSR1);
        say(b"  the handler has come back ", 1);
        exit(98)
    }
    say(b"  its end ", end_of(child).into());
}
/// The same signal once more, and then nobody blocks it any more.
fn once_more() -> ! {
    say_set(b"  it blocks ", blocked());
    send(SIGUSR1);
    say(
        b"  the same signal comes. Handlers ",
        COUNT.load(Ordering::SeqCst) as i64,
    );
    say_set(b"    waiting ", waiting());
    block_only(NONE_AT_ALL);
    say(
        b"  nothing is blocked any more. Handlers ",
        COUNT.load(Ordering::SeqCst) as i64,
    );
    exit(5)
}
static PATH: AtomicU64 = AtomicU64::new(0);
fn runs_another() -> ! {
    // SAFETY: `main` has put it there, and it stays.
    let path = unsafe { *(PATH.load(Ordering::SeqCst) as *const &CStr) };
    again(path, c"after")
}
fn after() {
    say_set(b"  the new program blocks ", blocked());
    exit(6)
}
fn makes_others() -> ! {
    extern "C" fn says(_: u64) {
        say_set(b"  a thread that it makes blocks ", blocked())
    }
    Thread::new(says, 0).join();
    let child = fork();
    if child == 0 {
        say_set(b"  a child that it makes blocks ", blocked());
        exit(0)
    }
    ended(child, 0);
    exit(5)
}

fn say_stack(words: &[u8]) {
    let mut now = Stack {
        at: 0,
        flags: 0,
        size: 0,
    };
    must(call(SIGALTSTACK, [0, &raw mut now as u64]));
    let here = 0u8;
    let on_it = (&raw const here as u64).wrapping_sub(now.at) < now.size;
    title(words);
    say(b"    it runs on the stack for handlers ", on_it.into());
    say(b"    and the kernel thinks so ", now.flags.into());
}
fn leaves_the_stack() -> ! {
    say_stack(b"  the handler");
    extern "C" fn elsewhere() -> ! {
        say_stack(b"  it has gone to another stack");
        let new = Stack {
            at: &raw const ALTERNATE as u64,
            flags: 0,
            size: SIZE as u64 / 2,
        };
        say(
            b"  a new stack for handlers ",
            call(SIGALTSTACK, [&raw const new as u64]),
        );
        extern "C" fn second(_: i32) {
            say_stack(b"  a second handler")
        }
        Action {
            handler: second as *const () as u64,
            flags: SA_ONSTACK | SA_RESTORER,
            ..Action::heard(0)
        }
        .set(SIGUSR2);
        send(SIGUSR2);
        say_stack(b"  and it comes back");
        exit(5)
    }
    // SAFETY: nobody else uses that memory, and nobody comes back here.
    unsafe { goes_to(end_of_stack(&raw const ANOTHER), elsewhere) }
}

fn main(start: Start) {
    match start.part {
        b"" => {
            PATH.store(&raw const start.path as u64, Ordering::SeqCst);
            ask(b"a handler never comes back", 0, 0, once_more);
            ask(b"  with SIGTERM in its mask", 0, only(SIGTERM), once_more);
            ask(b"  with SA_NODEFER", SA_NODEFER, 0, once_more);
            ask(b"it runs another program", 0, only(SIGTERM), runs_another);
            ask(b"it makes a thread and a child", 0, 0, makes_others);
            let stack = Stack {
                at: &raw const ALTERNATE as u64,
                flags: 0,
                size: SIZE as u64,
            };
            must(call(SIGALTSTACK, [&raw const stack as u64]));
            ask(
                b"it runs on a stack of its own, and goes to another one",
                SA_ONSTACK,
                0,
                leaves_the_stack,
            );
        }
        b"after" => after(),
        _ => no_such_part(),
    }
}
