#![no_std]
#![no_main]

//! A handler finds the CPU's own words for a fault in its context: on x86-64 the kind of trap, an error code and CR2, and on arm64 an
//! address and a syndrome. sigaction(2) doesn't say what is there if the signal is none of a fault's. Real Linux has answered: what the
//! CPU said about the thread's last mistake, however long ago that was.
//!
//! So this makes a mistake, and a handler mends it. Then something else happens, and at the end a signal comes that somebody has sent.
//! It never says where something is, but only what is there.

use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SIGILL: u64 = 4;
const SIGTRAP: u64 = 5;
const BOTH: u64 = 3;
const PRIVATE_ANONYMOUS: u64 = 0x22;
const NO_DESCRIPTOR: u64 = 999;

/// A place in `ucontext_t`, in words of eight bytes.
const PROGRAM_COUNTER: usize = if cfg!(target_arch = "x86_64") { 21 } else { 55 };
#[cfg(target_arch = "x86_64")]
const WORDS: [(&[u8], usize); 3] = [
    (b"      error code ", 24),
    (b"      trap ", 25),
    (b"      CR2: ", 27),
];

/// The page that the last mistake was about.
static TOUCHED: AtomicU64 = AtomicU64::new(0);
/// How often a handler has mended something.
static MENDED: AtomicU64 = AtomicU64::new(0);

fn hears(signal: u64, handler: extern "C" fn(i32, &Info, *mut u64)) {
    Action {
        handler: handler as *const () as u64,
        mask: EVERY_ONE,
        ..Action::heard(0)
    }
    .set(signal)
}
/// Now everybody may use the page.
extern "C" fn mends(_: i32, _: &Info, _: *mut u64) {
    MENDED.fetch_add(1, SeqCst);
    must(call(MPROTECT, [TOUCHED.load(SeqCst), PAGE as u64, BOTH]));
}
/// The program goes on behind the instruction, which is this long.
extern "C" fn skips(_: i32, _: &Info, context: *mut u64) {
    const LEN: u64 = number(2, 4);
    goes_on_behind(LEN, context)
}
/// The same for a breakpoint. x86-64 is behind it already.
extern "C" fn skips_a_breakpoint(_: i32, _: &Info, context: *mut u64) {
    const LEFT: u64 = number(0, 4);
    goes_on_behind(LEFT, context)
}
fn goes_on_behind(len: u64, context: *mut u64) {
    MENDED.fetch_add(1, SeqCst);
    // SAFETY: the kernel has put a whole context there, and nobody else uses it now.
    unsafe { *context.add(PROGRAM_COUNTER) += len }
}
fn say_address(words: &[u8], at: u64) {
    title(words);
    title(if at == 0 {
        b"        0"
    } else if at == TOUCHED.load(SeqCst) {
        b"        the page of the last mistake about memory"
    } else {
        b"        something else"
    })
}
#[cfg(target_arch = "x86_64")]
extern "C" fn tells(signal: i32, _: &Info, context: *mut u64) {
    say(b"    signal ", signal.into());
    // SAFETY: the kernel has put a whole context there.
    let [error, trap, address] = WORDS.map(|(_, at)| unsafe { *context.add(at) });
    say(WORDS[0].0, error as i64);
    say(WORDS[1].0, trap as i64);
    say_address(WORDS[2].0, address)
}
#[cfg(target_arch = "aarch64")]
extern "C" fn tells(signal: i32, _: &Info, context: *mut u64) {
    /// ESR_ELx, if there is a record of it: `struct esr_context`.
    const ITS_NAME: u64 = 0x4553_5201;
    const ADDRESS: usize = 22;
    const RECORDS: usize = 58;
    say(b"    signal ", signal.into());
    // SAFETY: the kernel has put a whole context there, and the records end with an empty one.
    let word = |at: usize| unsafe { *context.add(at) };
    say_address(b"      the fault's address: ", word(ADDRESS));
    let mut at = RECORDS;
    loop {
        let [name, len] = [word(at) & 0xffff_ffff, word(at) >> 32];
        match (name, len) {
            (ITS_NAME, _) => {
                let syndrome = word(at + 1);
                say(
                    b"      a syndrome. Its class ",
                    (syndrome >> 26 & 0x3f) as i64,
                );
                say(b"        a write ", (syndrome >> 6 & 1) as i64);
                // For a page of its own that depends on what is beside it. Its half has 48 bits.
                if word(ADDRESS) >> 48 != 0 {
                    say(b"        its kind ", (syndrome & 0x3f) as i64)
                }
                return;
            }
            (0, _) | (_, 0) => return title(b"      no syndrome"),
            _ => at += len as usize / 8,
        }
    }
}
/// To this very thread. A signal to the process could go to another one.
#[track_caller]
fn sends_itself() {
    let thread = must(call(GETTID, []));
    must(call(TKILL, [thread, SIGUSR1]));
}
/// It writes to a page that nobody may use, and a handler mends that.
fn a_mistake() {
    let page = must(call(
        MMAP,
        [0, PAGE as u64, 0, PRIVATE_ANONYMOUS, u64::MAX, 0],
    ));
    TOUCHED.store(page, SeqCst);
    let before = MENDED.load(SeqCst);
    // SAFETY: the page is this program's own, and its handler lets it write there.
    unsafe {
        (page as *mut u8).write_volatile(7);
        let is = (page as *const u8).read_volatile();
        say(b"    the page has ", is.into());
    }
    say(
        b"    the handler has run ",
        (MENDED.load(SeqCst) - before) as i64,
    )
}
fn no_such_instruction() {
    // SAFETY: a handler goes on behind it.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("ud2");
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("udf #0");
    }
}
fn a_breakpoint() {
    // SAFETY: a handler goes on behind it.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("int3");
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("brk #0");
    }
}
/// In neither half on any CPU. With a fifth level of page tables on x86-64 a program's half has 56 bits, so `1 << 53` is an address like any
/// other there, and its mistake is another one. An arm64 ignores the top byte.
const NEITHER_HALF: u64 = number(1 << 62, 1 << 54);
/// It reads at an address that no program can have. The instruction is as long as `skips` wants it.
fn reads_outside(at: u64) {
    hears(SIGSEGV, skips);
    // SAFETY: nothing is read, and a handler goes on behind it.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("mov al, [rax]", inout("rax") at => _);
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("ldrb w8, [x8]", inout("x8") at => _);
    }
}
/// A child makes a mistake, then does this, and then sends itself a signal.
fn after(words: &[u8], does: impl FnOnce()) {
    title(words);
    let child = fork();
    if child == 0 {
        a_mistake();
        does();
        sends_itself();
        exit(0)
    }
    ended(child, 0)
}
extern "C" fn sends_itself_one(_: u64) {
    sends_itself()
}
extern "C" fn makes_its_own(_: u64) {
    no_such_instruction()
}

fn main(start: Start) {
    if start.part == b"again" {
        // Nobody has made a mistake in this program yet. The handlers have gone with the old program, and so has the page.
        hears(SIGUSR1, tells);
        sends_itself();
        exit(0)
    }
    hears(SIGSEGV, mends);
    hears(SIGILL, skips);
    hears(SIGTRAP, skips_a_breakpoint);
    hears(SIGUSR1, tells);
    after(b"nothing else happens", || {});
    after(b"a call can't read what it should", || {
        let answer = call(WRITE, [1, NOWHERE, 1]);
        say(b"    it answers ", answer)
    });
    after(b"a call has a wrong number", || {
        say(b"    it answers ", call(CLOSE, [NO_DESCRIPTOR]))
    });
    after(b"it writes to a new page", || {
        let page = must(call(
            MMAP,
            [0, PAGE as u64, BOTH, PRIVATE_ANONYMOUS, u64::MAX, 0],
        ));
        // SAFETY: the page is this program's own.
        unsafe { (page as *mut u8).write_volatile(1) }
    });
    after(
        b"it comes to an instruction that doesn't exist",
        no_such_instruction,
    );
    after(b"it makes a mistake about memory after that", || {
        no_such_instruction();
        a_mistake()
    });
    after(b"it comes to a breakpoint", a_breakpoint);
    for (words, at) in [
        (
            &b"it reads at an address that no program can have"[..],
            0xffff_8000_0000_1000,
        ),
        (b"and at the last page of all", !0xfff),
        (b"and between the two halves", NEITHER_HALF),
    ] {
        after(words, || reads_outside(at))
    }
    after(b"a new thread sends itself the signal first", || {
        Thread::new(sends_itself_one, 0).join()
    });
    after(b"a new thread makes another mistake", || {
        Thread::new(makes_its_own, 0).join()
    });
    after(b"a child sends itself the signal first", || {
        let child = fork();
        if child == 0 {
            sends_itself();
            exit(0)
        }
        ended(child, 0)
    });
    title(b"another program begins");
    let child = fork();
    if child == 0 {
        a_mistake();
        again(start.path, c"again")
    }
    ended(child, 0)
}
