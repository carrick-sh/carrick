#![no_std]
#![no_main]

//! sigaltstack(2) and sigreturn(2): what the frame of a handler says about the other stack, and what becomes of that on the way back. The
//! pages don't say it. Real Linux does, on each CPU.
//!
//! - What `uc_stack` has in it, in a first handler and in one that comes over it.
//! - Which `uc_stack` counts on the way back, if a handler has changed it.
//! - Whether a frame may end just where that stack ends.
//!
//! Where a handler runs, and what `sigaltstack` says to it there, is in `sigaltstack handler`.

use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SS_DISABLE: u32 = 2;
const SS_AUTODISARM: u32 = 1 << 31;
const SA_ONSTACK: u64 = 0x0800_0000;

/// `stack_t`.
#[repr(C)]
#[derive(Clone, Copy)]
struct Stack {
    at: u64,
    flags: u32,
    gap: u32,
    size: u64,
}
/// Large enough for every CPU.
const SIZE: u64 = 1 << 16;
/// A stack in the middle of memory that anybody may write to.
static mut LOW: Memory<{ 6 * PAGE }> = Memory([0; 6 * PAGE]);

impl Stack {
    const fn of(at: u64, flags: u32, size: u64) -> Stack {
        Stack {
            at,
            flags,
            gap: 0,
            size,
        }
    }
    #[track_caller]
    fn mapped() -> Stack {
        const READ_WRITE: u64 = 3;
        const PRIVATE_ANONYMOUS: u64 = 0x22;
        let args = [0, SIZE, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0];
        Stack::of(must(call(MMAP, args)), 0, SIZE)
    }
    #[track_caller]
    fn set(&self) {
        must(call(SIGALTSTACK, [&raw const *self as u64, 0]));
    }
    /// What this thread has now.
    #[track_caller]
    fn now() -> Stack {
        let mut now = Stack::of(0xa5, 0xa5, 0xa5);
        must(call(SIGALTSTACK, [0, &raw mut now as u64]));
        now
    }
    /// Which of the two it is, or 0 for another place.
    fn say(&self, words: &[u8]) {
        title(words);
        let of = [&FIRST, &SECOND].map(|one| one.load(SeqCst));
        let which = of.iter().position(|at| *at == self.at && *at != 0);
        say(b"      flags ", self.flags.into());
        say(b"      at ", which.map_or(0, |at| at as i64 + 1));
        say(b"      size ", self.size as i64);
    }
}
static FIRST: AtomicU64 = AtomicU64::new(0);
static SECOND: AtomicU64 = AtomicU64::new(0);

/// `ucontext_t`, as far as anybody needs it here.
#[repr(C)]
struct Context {
    flags: u64,
    link: u64,
    stack: Stack,
}
type Handler = extern "C" fn(i32, &Info, &mut Context);
fn hears(signal: u64, handler: Handler, flags: u64) {
    Action {
        handler: handler as *const () as u64,
        mask: NONE_AT_ALL,
        ..Action::heard(flags)
    }
    .set(signal)
}
fn both() -> [Stack; 2] {
    let both = [Stack::mapped(), Stack::mapped()];
    FIRST.store(both[0].at, SeqCst);
    SECOND.store(both[1].at, SeqCst);
    both
}

fn what_a_frame_says() {
    extern "C" fn first(_: i32, _: &Info, context: &mut Context) {
        context.stack.say(b"    the first handler's frame");
        send(SIGUSR2);
    }
    extern "C" fn second(_: i32, _: &Info, context: &mut Context) {
        context.stack.say(b"    the frame of the one over it");
    }
    let [one, _] = both();
    for (words, flags, on_it) in [
        (&b"handlers run on the other stack"[..], 0, SA_ONSTACK),
        (b"handlers run on the program's own", 0, 0),
        (
            b"SS_AUTODISARM, and handlers run on the other stack",
            SS_AUTODISARM,
            SA_ONSTACK,
        ),
    ] {
        title(words);
        Stack { flags, ..one }.set();
        hears(SIGUSR1, first, on_it);
        hears(SIGUSR2, second, on_it);
        send(SIGUSR1);
        Stack::now().say(b"    afterwards");
        Stack::of(0, SS_DISABLE, 0).set();
    }
}

/// What the next handler writes into its frame.
static mut WRITES: Stack = Stack::of(0, 0, 0);
fn what_a_handler_changes() {
    extern "C" fn writes(_: i32, _: &Info, context: &mut Context) {
        // SAFETY: nobody writes to it while a handler runs.
        context.stack = unsafe { *&raw const WRITES };
    }
    let [one, another] = both();
    for (words, on_it) in [
        (&b"a handler on the other stack"[..], SA_ONSTACK),
        (b"a handler on the program's own", 0),
    ] {
        title(words);
        for (words, stack) in [
            (&b"    it writes another one into its frame"[..], another),
            (
                b"    it writes SS_DISABLE",
                Stack::of(another.at, SS_DISABLE, SIZE),
            ),
            (b"    a wrong flag", Stack::of(another.at, 4, SIZE)),
            (b"    one that is too small", Stack::of(another.at, 0, 1)),
        ] {
            one.set();
            hears(SIGUSR1, writes, on_it);
            // SAFETY: no handler runs now.
            unsafe { *&raw mut WRITES = stack };
            send(SIGUSR1);
            Stack::now().say(words);
        }
    }
}

/// `tgkill`, while the stack pointer is there.
fn sends_itself(signal: u64, top: u64) -> i64 {
    let [process, thread] = [GETPID, GETTID].map(|which| must(call(which, [])));
    let answer: i64;
    // SAFETY: the call uses no stack. Afterwards, the old one is there again. A handler has room there, or the program ends.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!(
            "xchg rsp, {top}",
            "syscall",
            "xchg rsp, {top}",
            top = inout(reg) top => _,
            inout("rax") TGKILL => answer,
            in("rdi") process,
            in("rsi") thread,
            in("rdx") signal,
            out("rcx") _,
            out("r11") _,
        );
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!(
            "mov {old}, sp",
            "mov sp, {top}",
            "svc #0",
            "mov sp, {old}",
            old = out(reg) _,
            top = in(reg) top,
            in("x8") TGKILL,
            inout("x0") process => answer,
            in("x1") thread,
            in("x2") signal,
        );
    }
    answer
}
/// Where the first handler has its stack pointer when the second signal comes.
static TOP: AtomicU64 = AtomicU64::new(0);
/// The lowest address of the second handler's frame.
static BOTTOM: AtomicU64 = AtomicU64::new(0);
/// How much a frame needs depends on the CPU. So this measures one first, and then it moves the end of the stack to where such a frame ends.
/// Everybody may write below, so only the kernel can say that there is no room.
fn a_frame_ends_with_the_stack() {
    extern "C" fn first(_: i32, _: &Info, _: &mut Context) {
        must(sends_itself(SIGUSR2, TOP.load(SeqCst)));
    }
    extern "C" fn second(_: i32, info: &Info, context: &mut Context) {
        let bottom = if cfg!(target_arch = "x86_64") {
            // The address that the handler returns to is below it.
            &raw const *context as u64 - 8
        } else {
            &raw const *info as u64
        };
        BOTTOM.store(bottom, SeqCst);
    }
    let low = &raw mut LOW as u64;
    let end = low + size_of::<Memory<{ 6 * PAGE }>>() as u64;
    let sends = |at: u64, top: u64| {
        // On the way to its second handler, the first one has its own frame on the program's stack.
        Stack::of(at, 0, end - at).set();
        TOP.store(top, SeqCst);
        BOTTOM.store(0, SeqCst);
        hears(SIGUSR1, first, 0);
        hears(SIGUSR2, second, SA_ONSTACK);
        send(SIGUSR1);
    };
    // Far from the end of the stack. The places behind are as far from a multiple of 64.
    // What is above is enough for the shortest stack that `sigaltstack` takes on any CPU.
    let top = end - 2 * PAGE as u64;
    sends(low, top);
    let bottom = BOTTOM.load(SeqCst);
    title(b"a frame on the other stack, for a signal that comes while the thread is on it");
    for (words, below) in [
        (&b"  it ends 64 bytes above the end of the stack"[..], 64),
        (b"  it ends just there", 0),
        (b"  it ends 64 bytes below", -64i64),
    ] {
        title(words);
        let child = fork();
        if child == 0 {
            sends(bottom.wrapping_add_signed(-below), top);
            say(
                b"    the handler has run, and its frame is at the same place ",
                (BOTTOM.load(SeqCst) == bottom).into(),
            );
            exit(0)
        }
        // Whether there is a core dump is for the machine to say. That is the bit 128.
        say(b"    it ends with ", (end_of(child) & !128).into());
    }
}

fn main(_: Start) {
    block_only(NONE_AT_ALL);
    what_a_frame_says();
    what_a_handler_changes();
    a_frame_ends_with_the_stack()
}
