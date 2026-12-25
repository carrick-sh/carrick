#![no_std]
#![no_main]

//! mprotect(2): the right to execute is given and taken, as a program does that writes its own code. The page doesn't say what a handler
//! hears when somebody runs what may not be run. Real Linux says that.
//!
//! - `mprotect_exec` asks about one thread and its memory.
//! - `mprotect_exec others` asks about a second thread, which has the same memory, and about a child, which has its own.

use core::sync::atomic::{AtomicU64, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const NONE: u64 = 0;
const READ: u64 = 1;
const WRITE: u64 = 2;
const EXEC: u64 = 4;
const LEN: u64 = PAGE as u64;

#[track_caller]
fn rights(at: u64, rights: u64) {
    must(call(MPROTECT, [at, LEN, rights]));
}
/// Two pages, one after the other, that may be read and written.
#[track_caller]
fn two_pages() -> u64 {
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    let args = [0, 2 * LEN, READ | WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0];
    must(call(MMAP, args))
}

/// A function that gives a number, in two halves: it takes the number, and it goes back.
#[cfg(target_arch = "x86_64")]
mod code {
    pub type Half = [u8; 5];
    pub fn takes(number: u16) -> Half {
        let [low, high] = number.to_le_bytes();
        [0xb8, low, high, 0, 0]
    }
    /// `ret`, five times.
    pub const RETURNS: Half = [0xc3; 5];
    /// This CPU sees by itself that there is new code.
    pub fn is_new(_: u64) {}
}
#[cfg(target_arch = "aarch64")]
mod code {
    pub type Half = u32;
    /// `movz w0, #number`.
    pub fn takes(number: u16) -> Half {
        0x5280_0000 | u32::from(number) << 5
    }
    pub const RETURNS: Half = 0xd65f_03c0;
    /// The CPUs have to hear that there is new code at this address: the "Arm Architecture Reference Manual", "Concurrent
    /// modification and execution of instructions".
    pub fn is_new(at: u64) {
        // SAFETY: that changes nothing in memory, and the address may be read.
        unsafe {
            core::arch::asm!("dc cvau, {0}", "dsb ish", "ic ivau, {0}", "dsb ish", "isb", in(reg) at)
        }
    }
}
const HALF: u64 = size_of::<code::Half>() as u64;
/// Writes a function there that gives this number.
fn write(at: u64, number: u16) {
    // SAFETY: the memory is this program's own, and it may be written, or else a handler hears of it.
    unsafe {
        (at as *mut code::Half).write_volatile(code::takes(number));
        ((at + HALF) as *mut code::Half).write_volatile(code::RETURNS);
    }
    code::is_new(at);
    code::is_new(at + HALF);
}
/// Runs what is there.
fn run(at: u64) -> i64 {
    // SAFETY: a function is there. If it may not be run, somebody hears of it, or the child ends, as it should.
    unsafe { core::mem::transmute::<u64, extern "C" fn() -> u32>(at)() }.into()
}
/// A child runs it. 0 if it can, and otherwise the signal that has ended it.
fn a_child_runs(at: u64) -> i64 {
    let child = fork();
    if child == 0 {
        run(at);
        exit(0)
    }
    (end_of(child) & !128).into()
}

/// The page that a handler gives the right to execute, and how many times it has done that.
static PLACE: AtomicU64 = AtomicU64::new(0);
static TIMES: AtomicU64 = AtomicU64::new(0);
/// Hears of a fault and gives the right. Then the program goes on with the instruction that it couldn't run.
fn gives_the_right(place: u64) {
    extern "C" fn gives(signal: i32, info: *const Info) {
        // SAFETY: the kernel has given it one.
        let info = unsafe { *info };
        let place = PLACE.load(Ordering::SeqCst);
        let address = info.pid as u32 as u64 | u64::from(info.uid) << 32;
        say(b"    a handler hears ", signal.into());
        say(b"      code ", info.code.into());
        say(
            b"      so far behind the page's beginning ",
            is_behind(address, place),
        );
        if TIMES.fetch_add(1, Ordering::SeqCst) == 9 {
            stop(b"  again and again: ", 0)
        }
        rights(place, READ | EXEC);
    }
    PLACE.store(place, Ordering::SeqCst);
    TIMES.store(0, Ordering::SeqCst);
    Action {
        handler: gives as *const () as u64,
        ..Action::heard(0)
    }
    .set(SIGSEGV);
}
fn is_behind(address: u64, place: u64) -> i64 {
    address.wrapping_sub(place) as i64
}

fn one_after_the_other() {
    let at = two_pages();
    write(at, 1);
    title(b"a function is written, and nobody may run it yet");
    say(b"  a child runs it, and ends with ", a_child_runs(at));
    say(b"  PROT_READ ", call(MPROTECT, [at, LEN, READ]));
    say(b"    a child ", a_child_runs(at));
    say(
        b"  PROT_READ and PROT_EXEC ",
        call(MPROTECT, [at, LEN, READ | EXEC]),
    );
    say(b"    a child ", a_child_runs(at));
    say(b"    it gives ", run(at));
    say(b"  PROT_READ again ", call(MPROTECT, [at, LEN, READ]));
    say(b"    a child ", a_child_runs(at));
    say(b"  PROT_NONE ", call(MPROTECT, [at, LEN, NONE]));
    say(b"    a child ", a_child_runs(at));
    title(b"a handler gives the right");
    for (words, now) in [
        (&b"  PROT_READ "[..], READ),
        (b"  PROT_READ and PROT_WRITE ", READ | WRITE),
        (b"  PROT_NONE ", NONE),
    ] {
        rights(at, now);
        gives_the_right(at);
        title(words);
        say(b"    it gives ", run(at));
    }
}
/// New code in the same place, a hundred times. A CPU that keeps the old one gives another number.
fn new_code() {
    let at = two_pages();
    title(b"a hundred functions in the same place, one after the other");
    let mut wrong = 0;
    for number in 0..100 {
        rights(at, READ | WRITE);
        write(at, number);
        rights(at, READ | EXEC);
        wrong += i64::from(run(at) != number.into());
    }
    say(b"  wrong numbers ", wrong);
    rights(at, READ | WRITE | EXEC);
    let mut wrong = 0;
    for number in 100..200 {
        write(at, number);
        wrong += i64::from(run(at) != number.into());
    }
    say(b"  with all three rights, wrong numbers ", wrong);
    title(b"the right to write is gone, and a child writes");
    rights(at, READ | EXEC);
    let child = fork();
    if child == 0 {
        Action::plain(DEFAULT).set(SIGSEGV);
        write(at, 7);
        exit(0)
    }
    say(b"  it ends with ", (end_of(child) & !128).into());
    say(b"  the function gives ", run(at));
}
/// The first half is in one page, and the second one in the next.
fn across_two_pages() {
    let first = two_pages();
    let second = first + LEN;
    let at = second - HALF;
    write(at, 5);
    title(b"a function in two pages, and only the first one may be run");
    rights(first, READ | EXEC);
    rights(second, READ);
    gives_the_right(second);
    say(b"  it gives ", run(at));
    title(b"  only the second one");
    rights(first, READ);
    gives_the_right(first);
    // Where the function begins, which depends on how long the CPU's instructions are.
    say(b"  it gives ", run(at));
}
unsafe extern "C" {
    /// A function with a page of its own. It gives 3.
    fn in_its_own_page();
}
#[cfg(target_arch = "x86_64")]
macro_rules! gives_3 {
    () => {
        "mov eax, 3"
    };
}
#[cfg(target_arch = "aarch64")]
macro_rules! gives_3 {
    () => {
        "mov w0, #3"
    };
}
core::arch::global_asm!(
    ".pushsection .text.own,\"ax\"",
    ".balign 4096",
    ".globl in_its_own_page",
    "in_its_own_page:",
    gives_3!(),
    "ret",
    ".balign 4096",
    ".popsection",
);
/// The program's own code, in a page of its own. It comes from a file, and the file doesn't change.
fn in_a_file() {
    let at = in_its_own_page as *const () as u64;
    title(b"a page of the program's own code");
    say(b"  it gives ", run(at));
    let child = fork();
    if child == 0 {
        rights(at, READ | WRITE);
        write(at, 4);
        rights(at, READ | EXEC);
        say(b"  a child writes new code there, and it gives ", run(at));
        exit(0)
    }
    ended(child, 0);
    say(b"  its parent's gives ", run(at));
    rights(at, READ);
    gives_the_right(at);
    title(b"  the right is taken");
    say(b"  it gives ", run(at));
}

/// A second thread runs the function all the time, while the first one takes the right and gives it back.
fn a_second_thread() {
    /// How many times it has run the function, what it has heard, and how many times the right was given back.
    static RUNS: AtomicU64 = AtomicU64::new(0);
    static WRONG: AtomicU64 = AtomicU64::new(0);
    static FAULTS: AtomicU64 = AtomicU64::new(0);
    static BACK: AtomicU64 = AtomicU64::new(0);
    static ENOUGH: AtomicU64 = AtomicU64::new(0);
    extern "C" fn waits(_: i32) {
        let number = FAULTS.fetch_add(1, Ordering::SeqCst) + 1;
        until(|| BACK.load(Ordering::SeqCst) >= number);
    }
    extern "C" fn runs_it(at: u64) {
        while ENOUGH.load(Ordering::SeqCst) == 0 {
            WRONG.fetch_add(u64::from(run(at) != 6), Ordering::SeqCst);
            RUNS.fetch_add(1, Ordering::SeqCst);
        }
    }
    let at = two_pages();
    write(at, 6);
    rights(at, READ | EXEC);
    Action {
        handler: waits as *const () as u64,
        ..Action::heard(0)
    }
    .set(SIGSEGV);
    let thread = Thread::new(runs_it, at);
    title(b"a second thread runs a function, and the first one takes the right 50 times");
    for number in 1..=50 {
        let before = RUNS.load(Ordering::SeqCst);
        until(|| RUNS.load(Ordering::SeqCst) > before);
        rights(at, READ);
        // It has heard that now, or it hears it as soon as it runs the function once more.
        until(|| FAULTS.load(Ordering::SeqCst) == number);
        rights(at, READ | EXEC);
        BACK.store(number, Ordering::SeqCst);
    }
    let before = RUNS.load(Ordering::SeqCst);
    until(|| RUNS.load(Ordering::SeqCst) > before);
    ENOUGH.store(1, Ordering::SeqCst);
    thread.join();
    say(
        b"  a handler has heard of that ",
        FAULTS.load(Ordering::SeqCst) as i64,
    );
    say(b"  wrong numbers ", WRONG.load(Ordering::SeqCst) as i64);
}
/// "A child process created via fork(2) inherits copies of its parent's memory protections."
fn a_child() {
    Action::plain(DEFAULT).set(SIGSEGV);
    let at = two_pages();
    write(at, 8);
    rights(at, READ | EXEC);
    title(b"a child has a copy of the rights");
    let child = fork();
    if child == 0 {
        say(b"  a function gives there ", run(at));
        rights(at, READ);
        say(
            b"  it takes the right. A child of its own ends with ",
            a_child_runs(at),
        );
        exit(0)
    }
    ended(child, 0);
    say(b"  its parent has the right still. It gives ", run(at));
    let (ready, last) = (Pipe::new(), Pipe::new());
    let child = fork();
    if child == 0 {
        ready.writer().give(1);
        last.reader().take();
        say(
            b"  the parent takes it, and the child has it still ",
            run(at),
        );
        rights(at, READ | WRITE);
        write(at, 9);
        rights(at, READ | EXEC);
        say(
            b"  the child writes another function, which gives ",
            run(at),
        );
        exit(0)
    }
    ready.reader().take();
    rights(at, READ);
    last.writer().give(1);
    ended(child, 0);
    say(b"  a child of the parent ends with ", a_child_runs(at));
    rights(at, READ | EXEC);
    say(b"  the parent gives it back. Its function gives ", run(at));
}

fn main(start: Start) {
    no_core_dumps();
    match start.part {
        b"" => {
            one_after_the_other();
            new_code();
            across_two_pages();
            in_a_file()
        }
        b"others" => {
            a_second_thread();
            a_child()
        }
        _ => no_such_part(),
    }
}
