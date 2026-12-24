#![no_std]
#![no_main]

//! sigaltstack(2): a stack of their own for handlers. Real Linux says what the page leaves open: what the old settings are after
//! SS_DISABLE, which of two mistakes wins, and what holds after a call that can't write the old settings.
//!
//! - `sigaltstack` asks about the call itself.
//! - `sigaltstack handler` asks where a handler runs, and what the call says there.
//! - `sigaltstack exec` asks what a child and a new program have of it.
//!
//! How small a stack may be depends on the CPU, so the sizes here are too small or large enough for every one. What a thread with the
//! same memory has of it is for `clone`.

use core::{
    ffi::CStr,
    sync::atomic::{AtomicU64, Ordering},
};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SS_ONSTACK: u32 = 1;
const SS_DISABLE: u32 = 2;
const SS_AUTODISARM: u32 = 1 << 31;
const SA_ONSTACK: u64 = 0x0800_0000;
const SA_NODEFER: u64 = 0x4000_0000;

/// `stack_t`.
#[repr(C)]
#[derive(Clone, Copy, PartialEq)]
struct Stack {
    at: u64,
    flags: u32,
    gap: u32,
    size: u64,
}
const SIZE: u64 = 1 << 16;
/// Enough for every CPU.
static mut ROOM: Memory<{ SIZE as usize }> = Memory([0; SIZE as usize]);
static mut ANOTHER: Memory<{ SIZE as usize }> = Memory([0; SIZE as usize]);
fn room() -> u64 {
    &raw const ROOM as u64
}
fn another() -> u64 {
    &raw const ANOTHER as u64
}
impl Stack {
    const NONE: Stack = Stack::of(0, SS_DISABLE, 0);
    const fn of(at: u64, flags: u32, size: u64) -> Stack {
        Stack {
            at,
            flags,
            gap: 0,
            size,
        }
    }
    /// This stack is used from now on.
    #[track_caller]
    fn set(self) {
        must(sigaltstack(address(&self), 0));
    }
    /// The flags are a number, and the bit 31 is one of them.
    fn say(&self) {
        say(b"      flags ", self.flags.into());
        say(b"      at ", {
            if self.at == room() {
                1
            } else if self.at == another() {
                2
            } else {
                self.at as i64
            }
        });
        say(b"      size ", self.size as i64);
    }
}
fn sigaltstack(new: u64, old: u64) -> i64 {
    call(SIGALTSTACK, [new, old])
}
fn address(stack: &Stack) -> u64 {
    &raw const *stack as u64
}
#[track_caller]
fn now() -> Stack {
    let mut old = Stack::of(9, 9, 9);
    must(sigaltstack(0, &raw mut old as u64));
    old
}
/// Sets it, and says what there is afterwards.
fn try_it(words: &[u8], stack: Stack) {
    say(words, sigaltstack(address(&stack), 0));
    now().say();
}

fn the_call() {
    title(b"a program begins");
    now().say();
    title(b"the first one");
    let mut old = Stack::of(9, 9, 9);
    let first = Stack::of(room(), 0, SIZE);
    say(
        b"  is set ",
        sigaltstack(address(&first), &raw mut old as u64),
    );
    title(b"    before");
    old.say();
    title(b"    now");
    now().say();
    let second = Stack::of(another(), 0, SIZE / 2);
    say(
        b"a second one ",
        sigaltstack(address(&second), &raw mut old as u64),
    );
    title(b"    before");
    old.say();
    title(b"    now");
    now().say();
    say(b"neither a new one nor an old one ", sigaltstack(0, 0));
    title(b"both in the same place");
    let mut both = first;
    let at = &raw mut both as u64;
    say(b"  ", sigaltstack(at, at));
    title(b"    there is now");
    both.say();
    now().say();
}
fn flags() {
    title(b"flags");
    for (words, flags) in [
        (&b"  none "[..], 0),
        (b"  SS_ONSTACK ", SS_ONSTACK),
        (b"  SS_DISABLE ", SS_DISABLE),
        (b"  SS_AUTODISARM ", SS_AUTODISARM),
        (
            b"  SS_AUTODISARM and SS_ONSTACK ",
            SS_AUTODISARM | SS_ONSTACK,
        ),
        (
            b"  SS_AUTODISARM and SS_DISABLE ",
            SS_AUTODISARM | SS_DISABLE,
        ),
        (b"  SS_ONSTACK and SS_DISABLE ", SS_ONSTACK | SS_DISABLE),
        (b"  4 ", 4),
        (b"  SS_DISABLE and 4 ", SS_DISABLE | 4),
        (b"  2^30 ", 1 << 30),
        (b"  every bit ", u32::MAX),
    ] {
        Stack::of(another(), 0, SIZE).set();
        try_it(words, Stack::of(room(), flags, SIZE));
    }
}
fn sizes() {
    title(b"sizes");
    const WRONG: u32 = 4;
    for (words, stack) in [
        (&b"  0 "[..], Stack::of(room(), 0, 0)),
        (b"  1 ", Stack::of(room(), 0, 1)),
        (b"  1000 ", Stack::of(room(), 0, 1000)),
        (b"  0, with SS_DISABLE ", Stack::of(room(), SS_DISABLE, 0)),
        (
            b"  0, with SS_AUTODISARM ",
            Stack::of(room(), SS_AUTODISARM, 0),
        ),
        (b"  0, with a wrong flag ", Stack::of(room(), WRONG, 0)),
        (b"  2^30 ", Stack::of(room(), 0, 1 << 30)),
        (b"  where nothing is ", Stack::of(NOWHERE, 0, SIZE)),
        (b"  at address 0 ", Stack::of(0, 0, SIZE)),
        (b"  the kernel's ", Stack::of(KERNELS, 0, SIZE)),
    ] {
        Stack::of(another(), 0, SIZE).set();
        try_it(words, stack);
    }
    // The program's own stack is in such a one, so it's on it from now on, and can't leave it.
    let child = fork();
    if child == 0 {
        try_it(b"  the largest number ", Stack::of(room(), 0, u64::MAX));
        try_it(b"    and then another one ", Stack::of(another(), 0, SIZE));
        exit(0)
    }
    ended(child, 0);
}
fn addresses() {
    title(b"wrong addresses");
    let good = Stack::of(room(), 0, SIZE);
    let small = Stack::of(room(), 0, 0);
    let read_only = READ_ONLY.as_ptr() as u64;
    for (words, new, old) in [
        (&b"  a new one nowhere "[..], NOWHERE, 0),
        (b"  in the kernel ", KERNELS, 0),
        (b"  an old one nowhere ", 0, NOWHERE),
        (b"  in the kernel ", 0, KERNELS),
        (b"  where one may only read ", 0, read_only),
        (
            b"  a good new one, and the old one nowhere ",
            address(&good),
            NOWHERE,
        ),
        (
            b"  one that is too small, and the old one nowhere ",
            address(&small),
            NOWHERE,
        ),
    ] {
        Stack::of(another(), 0, SIZE).set();
        say(words, sigaltstack(new, old));
        now().say();
    }
    say(b"  written there ", changed_where_one_may_only_read());
    Stack::of(another(), 0, SIZE).set();
    let mut old = Memory([OLD; PAGE]);
    let place = old.0.as_mut_ptr() as u64;
    title(b"what is written of the old one");
    say(b"  a good new one ", sigaltstack(address(&good), place));
    say(
        b"    is anything behind it ",
        changed(&old.0[size_of::<Stack>()..]),
    );
    old.0.fill(OLD);
    say(
        b"  one that is too small ",
        sigaltstack(address(&small), place),
    );
    say(b"    bytes ", changed(&old.0));
}

/// Where the handler before this one runs, or 0.
static BEFORE: AtomicU64 = AtomicU64::new(0);
/// Where this function's own variables are: 0 on the program's stack, 1 or 2 on one of the others.
#[inline(never)]
fn say_where() {
    let mine = 0u8;
    let at = &raw const mine as u64;
    let on = |stack: u64| (stack..stack + SIZE).contains(&at);
    say(b"    it runs on ", {
        if on(room()) {
            1
        } else if on(another()) {
            2
        } else {
            0
        }
    });
}
extern "C" fn looks(_: i32) {
    say_where();
    now().say();
}
/// Tries to change its own stack.
extern "C" fn changes(_: i32) {
    say_where();
    for (words, stack) in [
        (&b"    another one "[..], Stack::of(another(), 0, SIZE)),
        (b"    SS_DISABLE ", Stack::NONE),
        (b"    one that is too small ", Stack::of(another(), 0, 0)),
        (b"    a wrong flag ", Stack::of(another(), 4, SIZE)),
        (b"    the same one ", Stack::of(room(), 0, SIZE)),
        (
            b"    the same one, shorter ",
            Stack::of(room(), 0, SIZE / 2),
        ),
    ] {
        try_it(words, stack);
    }
}
/// Meets a second signal while it runs.
extern "C" fn meets_another(_: i32) {
    let mine = 0u8;
    BEFORE.store(&raw const mine as u64, Ordering::Relaxed);
    say_where();
    title(b"    a second handler");
    send(SIGUSR2);
    title(b"    and the first one goes on");
    looks(0);
}
/// If it began at the top of the stack again, it would destroy what the first one has there.
extern "C" fn comes_second(_: i32) {
    let mine = 0u8;
    let before = BEFORE.load(Ordering::Relaxed);
    looks(0);
    say(
        b"      below the first one's ",
        ((&raw const mine as u64) < before).into(),
    );
}
/// Its own stack isn't in use, so that it can have another one.
extern "C" fn takes_another(_: i32) {
    looks(0);
    try_it(b"    another one ", Stack::of(another(), 0, SIZE));
    title(b"    a second handler");
    send(SIGUSR2);
}
fn handler(signal: u64, handler: extern "C" fn(i32), flags: u64) {
    Action {
        handler: handler as *const () as u64,
        flags: flags | SA_RESTORER,
        mask: NONE_AT_ALL,
        ..Action::heard(0)
    }
    .set(signal);
}
fn in_a_handler() {
    block_only(NONE_AT_ALL);
    let usual = Stack::of(room(), 0, SIZE);
    for (words, stack, flags) in [
        (&b"SA_ONSTACK"[..], usual, SA_ONSTACK),
        (b"without SA_ONSTACK", usual, 0),
        (
            b"SA_ONSTACK, and there is no such stack",
            Stack::NONE,
            SA_ONSTACK,
        ),
        (
            b"SS_AUTODISARM",
            Stack::of(room(), SS_AUTODISARM, SIZE),
            SA_ONSTACK,
        ),
        (
            b"SS_AUTODISARM, without SA_ONSTACK",
            Stack::of(room(), SS_AUTODISARM, SIZE),
            0,
        ),
    ] {
        title(words);
        stack.set();
        handler(SIGUSR1, looks, flags);
        send(SIGUSR1);
        title(b"    afterwards");
        now().say();
    }
    title(b"a handler on that stack tries to change it");
    usual.set();
    handler(SIGUSR1, changes, SA_ONSTACK);
    send(SIGUSR1);
    title(b"    afterwards");
    now().say();
    for (words, flags) in [
        (
            &b"a handler on that stack meets a second signal"[..],
            SA_ONSTACK,
        ),
        (b"the second handler doesn't ask for that stack", 0),
    ] {
        title(words);
        usual.set();
        handler(SIGUSR1, meets_another, SA_ONSTACK);
        handler(SIGUSR2, comes_second, flags | SA_NODEFER);
        send(SIGUSR1);
        title(b"    afterwards");
        now().say();
    }
    title(b"SS_AUTODISARM, and the handler takes another stack");
    Stack::of(room(), SS_AUTODISARM, SIZE).set();
    handler(SIGUSR1, takes_another, SA_ONSTACK);
    handler(SIGUSR2, looks, SA_ONSTACK);
    send(SIGUSR1);
    title(b"    afterwards");
    now().say();
}
/// "The kernel automatically aligns the address given in ss.ss_sp to a suitable address boundary." For both CPUs that is one of 16.
extern "C" fn says_whether_its_stack_is_aligned(_: i32) {
    #[repr(align(16))]
    struct Aligned(u8);
    say_where();
    // The compiler relies on the stack that it's given, so this is at a multiple of 16 only if that is right.
    let mine = Aligned(0);
    let at = core::hint::black_box(&raw const mine as u64);
    say(b"      its variables are aligned ", (at % 16 == 0).into());
    core::hint::black_box(mine.0);
}
fn at_an_odd_address() {
    title(b"a stack that begins at an odd address, and has an odd length");
    Stack::of(another() + 1, 0, SIZE - 2).set();
    handler(SIGUSR1, says_whether_its_stack_is_aligned, SA_ONSTACK);
    send(SIGUSR1);
    let now = now();
    say(
        b"    the address is still odd ",
        (now.at == another() + 1).into(),
    );
    say(b"    its size ", now.size as i64);
}
/// The page's own use of it: a program has used up its stack, and wants to hear of it.
extern "C" fn hears_of_the_end(_: i32) {
    say_where();
    exit(7)
}
#[inline(never)]
fn uses_it_up(deeper: u64) -> u64 {
    let much = core::hint::black_box([deeper as u8; PAGE]);
    // Something is done after the call, so that it can't be a loop.
    uses_it_up(deeper + 1) + u64::from(core::hint::black_box(&much)[0])
}
fn without_a_stack() {
    const RLIMIT_STACK: u64 = 3;
    /// More than a program has to begin with.
    const LIMIT: u64 = 1 << 20;
    let usual = Stack::of(room(), 0, SIZE);
    let nowhere = Stack::of(NOWHERE, 0, SIZE);
    for (words, stack, flags) in [
        (
            &b"a child has used up its stack, with SA_ONSTACK"[..],
            usual,
            SA_ONSTACK,
        ),
        (b"  without SA_ONSTACK", usual, 0),
        (
            b"  with SA_ONSTACK, and there is no such stack",
            Stack::NONE,
            SA_ONSTACK,
        ),
        (
            b"  with SA_ONSTACK, and nothing is there",
            nowhere,
            SA_ONSTACK,
        ),
    ] {
        title(words);
        let child = fork();
        if child == 0 {
            let mut limits = [0u64; 2];
            let at = limits.as_mut_ptr() as u64;
            must(call(PRLIMIT64, [0, RLIMIT_STACK, 0, at]));
            limits[0] = LIMIT.min(limits[1]);
            must(call(PRLIMIT64, [0, RLIMIT_STACK, at]));
            stack.set();
            handler(SIGSEGV, hears_of_the_end, flags);
            uses_it_up(0);
        }
        // Whether there is a core dump is for the machine to say. That is the bit 128.
        say(b"    it ends with ", (end_of(child) & !128).into());
    }
    title(b"a handler wants a stack where nothing is");
    let child = fork();
    if child == 0 {
        nowhere.set();
        handler(SIGUSR1, looks, SA_ONSTACK);
        send(SIGUSR1);
        exit(0)
    }
    say(b"    the child ends with ", (end_of(child) & !128).into());
}
fn before_exec(path: &CStr) {
    Stack::of(room(), SS_AUTODISARM, SIZE).set();
    let child = fork();
    if child == 0 {
        title(b"a child has its parent's");
        now().say();
        Stack::NONE.set();
        exit(0)
    }
    ended(child, 0);
    title(b"its parent has it still");
    now().say();
    again(path, c"after")
}

fn main(start: Start) {
    match start.part {
        b"" => {
            the_call();
            flags();
            sizes();
            addresses();
        }
        b"handler" => {
            no_core_dumps();
            in_a_handler();
            at_an_odd_address();
            without_a_stack();
        }
        b"exec" => before_exec(start.path),
        b"after" => {
            title(b"a new program begins");
            now().say()
        }
        _ => no_such_part(),
    }
}
