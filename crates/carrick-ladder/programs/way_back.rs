#![no_std]
#![no_main]

//! Where a handler goes back to if its program doesn't say so: no `SA_RESTORER`, sigreturn(2). The pages say that a C library brings that.
//! On arm64 real Linux has a place of its own for it, and on x86-64 the program gets SIGSEGV.
//!
//! - Whether such a handler runs, even if it never wants to come back.
//! - Whether it comes back: in the first program, in a child with a copy of its memory, in one that has the same
//!   memory, and in the next program.
//! - What is there: the two instructions by which a debugger knows a signal's frame.
//! - What becomes of the program once it has taken that page out.

use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const EXECVE: u64 = number(59, 221);
/// `CLONE_VM` and `CLONE_VFORK`: the parent sleeps, and its child has its memory.
const IN_ITS_MEMORY: u64 = 0x4100;

/// Where the last handler was to go back to, and how many have run. They come without `SA_RESTORER`.
static BACK: AtomicU64 = AtomicU64::new(0);
static RUNS: AtomicU64 = AtomicU64::new(0);
unsafe extern "C" {
    /// Notes both, and returns.
    fn notes();
}
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl notes",
    "notes:",
    "mov rax, [rsp]",
    "mov [{back}], rax",
    "lock inc qword ptr [{runs}]",
    "ret",
    back = sym BACK,
    runs = sym RUNS,
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl notes",
    "notes:",
    "adrp x9, {back}",
    "add x9, x9, :lo12:{back}",
    "str x30, [x9]",
    "adrp x9, {runs}",
    "add x9, x9, :lo12:{runs}",
    "ldr x10, [x9]",
    "add x10, x10, #1",
    "str x10, [x9]",
    "ret",
    back = sym BACK,
    runs = sym RUNS,
);

/// A signal comes, and this is what the program says once its handler is back. `before` is where the one before went.
fn one_comes(before: u64) {
    RUNS.store(0, SeqCst);
    send(SIGUSR1);
    say(b"    handlers that have run ", RUNS.load(SeqCst) as i64);
    let back = BACK.load(SeqCst);
    // Whoever is here has come back, so there is something.
    // SAFETY: the CPU has just run it.
    let code = unsafe { *(back as *const [u32; 2]) };
    const MOV_X8_139: u32 = 0xd280_1168;
    const SVC_0: u32 = 0xd400_0001;
    say(
        b"    it was mov x8, #139 and svc #0 ",
        (code == [MOV_X8_139, SVC_0]).into(),
    );
    say(b"    in the same place as before ", (back == before).into());
}
/// A handler that ends the program itself.
extern "C" fn ends(_: i32) {
    exit(5)
}
fn say_end(words: &[u8], child: u64) {
    // Whether there is a core dump is for the machine to say. That is the bit 128.
    say(words, (end_of(child) & !128).into())
}
fn is_heard() {
    Action::plain(notes as *const () as u64).set(SIGUSR1)
}

fn main(start: Start) {
    block_only(NONE_AT_ALL);
    is_heard();
    if start.part == b"next" {
        title(b"the next program");
        one_comes(0);
        exit(3)
    }
    title(b"a handler without SA_RESTORER");
    let child = fork();
    if child == 0 {
        Action::plain(ends as *const () as u64).set(SIGUSR1);
        send(SIGUSR1);
        exit(4)
    }
    say_end(
        b"  one that ends its program with 5, and that ends with ",
        child,
    );
    let child = fork();
    if child == 0 {
        one_comes(0);
        exit(3)
    }
    say_end(b"  a child that gets it ends with ", child);

    // From here on it's only about a CPU where the handler comes back.
    let child = fork();
    if child == 0 {
        send(SIGUSR1);
        let first = BACK.load(SeqCst);
        title(b"  the program itself");
        one_comes(first);
        title(b"  its child, with a copy of its memory");
        let child = fork();
        if child == 0 {
            one_comes(first);
            exit(3)
        }
        say_end(b"    it ends with ", child);
        title(b"  its child, in the same memory");
        let child = must(call(CLONE, [IN_ITS_MEMORY | SIGCHLD]));
        if child == 0 {
            one_comes(first);
            exit(3)
        }
        say_end(b"    it ends with ", child);
        title(b"  it takes out the page, and all that is near it");
        let child = fork();
        if child == 0 {
            // Linux's own mapping there has more than one page, and nobody can cut it. Nothing else of this program is so near.
            const NEAR: u64 = 16 * PAGE as u64;
            let page = first & !(PAGE as u64 - 1);
            say(b"    munmap says ", call(MUNMAP, [page - NEAR, 2 * NEAR]));
            send(SIGUSR1);
            say(b"    it goes on ", 1);
            exit(3)
        }
        say_end(b"    it ends with ", child);
        exit(3)
    }
    say_end(b"  and one that asks more about it ends with ", child);

    let child = fork();
    if child == 0 {
        let path = c"/way_back".as_ptr() as u64;
        let args = [path, c"next".as_ptr() as u64, 0];
        call(EXECVE, [path, args.as_ptr() as u64, 0]);
        exit(2)
    }
    say_end(b"  a child that becomes the next program ends with ", child);
}
