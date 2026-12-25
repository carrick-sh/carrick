#![no_std]
#![no_main]

//! sigaction(2): what a signal does to a process. Real Linux says what the page leaves open: what holds after a call that can't write
//! the old action, and which of two mistakes wins.
//!
//! - `rt_sigaction` asks about the call itself, and what it takes and gives back.
//! - `rt_sigaction handler` asks what holds while a handler runs, and what the flags do.
//! - `rt_sigaction children` asks what SIGCHLD tells, and what becomes of children that nobody wants to hear of.
//! - `rt_sigaction fault` asks about a signal that comes from a wrong address.
//! - `rt_sigaction traps` asks about the others that the CPU causes. What they tell isn't the same on both CPUs.
//! - `rt_sigaction exec` asks what a child has of its parent's, and what is left when a program begins (fork(2), execve(2)).
//!
//! What each signal does by itself is in `kill`.

use core::sync::atomic::{AtomicUsize, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const MUNMAP: u64 = number(11, 215);

const SA_NOCLDSTOP: u64 = 1;
const SA_NOCLDWAIT: u64 = 2;
const SA_UNSUPPORTED: u64 = 0x400;
const SA_RESTART: u64 = 0x1000_0000;
const SA_NODEFER: u64 = 0x4000_0000;
const SA_RESETHAND: u64 = 0x8000_0000;
/// The page has these names for the bits of the flags. SA_ONSTACK is for `sigaltstack`.
const FLAGS: [u64; 10] = [0, 1, 2, 10, 11, 26, 27, 28, 30, 31];

fn action(signal: u64, new: u64, old: u64, len: u64) -> i64 {
    call(RT_SIGACTION, [signal, new, old, len])
}
fn address(action: &Action) -> u64 {
    &raw const *action as u64
}
/// What a signal does now.
fn now(signal: u64) -> Action {
    let mut old = Action::UNKNOWN;
    must(action(signal, 0, &raw mut old as u64, SET_LEN));
    old
}
/// The flags without the one that says where a handler returns to: that is no question of this page.
fn say_action(action: &Action) {
    let handler = action.handler;
    let whose = [DEFAULT, IGNORE, hear as *const () as u64];
    say(
        b"      0 by default, 1 ignored, 2 the handler: ",
        whose
            .iter()
            .position(|one| *one == handler)
            .map_or(-1, |which| which as i64),
    );
    say(b"      flags ", (action.flags & !SA_RESTORER) as i64);
    say_set(b"      mask ", action.mask);
}
fn me() -> u64 {
    must(call(GETPID, []))
}

fn what_it_gives_back() {
    let two = only(1) | only(LAST_SIGNAL);
    let heard = Action {
        mask: two,
        ..Action::heard(SA_RESTART)
    };
    // Whoever has started this program may have ignored some.
    Action::plain(DEFAULT).set(SIGUSR1);
    title(b"SIGUSR1");
    for (words, new) in [
        (&b"  a handler "[..], heard),
        (b"  ignored ", Action::plain(IGNORE)),
        (
            b"  by default, and a mask and a flag that it has no use for ",
            Action {
                mask: two,
                flags: SA_RESTART,
                ..Action::plain(DEFAULT)
            },
        ),
        (b"  by default ", Action::plain(DEFAULT)),
    ] {
        let mut old = Action::UNKNOWN;
        say(
            words,
            action(SIGUSR1, address(&new), &raw mut old as u64, SET_LEN),
        );
        title(b"    what it was");
        say_action(&old);
        title(b"    what it is now");
        say_action(&now(SIGUSR1));
    }
    let every_one = Action {
        mask: EVERY_ONE,
        ..heard
    };
    every_one.set(SIGUSR1);
    title(b"a mask of every signal");
    say_action(&now(SIGUSR1));
    title(b"both in the same place");
    let mut both = Action::plain(IGNORE);
    let at = &raw mut both as u64;
    say(b"  SIGUSR1 ", action(SIGUSR1, at, at, SET_LEN));
    say(
        b"    there is now the handler ",
        (both == every_one_as_told()).into(),
    );
    say_action(&now(SIGUSR1));
}
/// The one above, as the kernel gives it back.
fn every_one_as_told() -> Action {
    Action {
        mask: !(only(SIGKILL) | only(SIGSTOP)),
        ..Action::heard(SA_RESTART)
    }
}
/// "Dynamically probing for flag bit support": a flag that the kernel doesn't know isn't there afterwards.
fn flags() {
    title(b"each flag that the page names, one at a time");
    for bit in FLAGS {
        say(b"  bit ", bit as i64);
        let new = Action {
            flags: 1 << bit,
            ..Action::plain(IGNORE)
        };
        say(b"    ", action(SIGUSR1, address(&new), 0, SET_LEN));
        say(
            b"    it is there afterwards ",
            (now(SIGUSR1).flags >> bit & 1) as i64,
        );
    }
    let new = Action {
        flags: !SA_RESTORER,
        ..Action::plain(IGNORE)
    };
    say(
        b"every bit, without SA_RESTORER ",
        action(SIGUSR1, address(&new), 0, SET_LEN),
    );
    let left = now(SIGUSR1).flags;
    say(
        b"  SA_UNSUPPORTED is there afterwards ",
        (left & SA_UNSUPPORTED != 0).into(),
    );
}
fn numbers() {
    let new = Action::plain(DEFAULT);
    title(b"which signals there are");
    for (words, signal) in [
        (&b"  0 "[..], 0),
        (b"  1 ", 1),
        (b"  32 ", 32),
        (b"  64 ", 64),
        (b"  65 ", 65),
        (b"  -1 ", -1i64 as u64),
        (b"  2^31 ", 1 << 31),
        // It's an int.
        (b"  2^32 + 10 ", HIGH | SIGUSR1),
        (b"  SIGKILL ", SIGKILL),
        (b"  SIGSTOP ", SIGSTOP),
    ] {
        say(words, action(signal, address(&new), 0, SET_LEN));
        let mut old = Memory([OLD; PAGE]);
        say(
            b"    what does it do ",
            action(signal, 0, old.0.as_mut_ptr() as u64, SET_LEN),
        );
        say(b"      bytes ", changed(&old.0));
        say(b"    neither of them ", action(signal, 0, 0, SET_LEN));
    }
}
fn mistakes() {
    Action::plain(IGNORE).set(SIGUSR1);
    let heard = Action::heard(0);
    let new = address(&heard);
    title(b"wrong lengths");
    for (words, len) in [
        (&b"  0 "[..], 0),
        (b"  4 ", 4),
        (b"  7 ", 7),
        (b"  9 ", 9),
        (b"  16 ", 16),
        (b"  128 ", 128),
        (b"  2^32 + 8 ", HIGH | 8),
        (b"  the largest number ", u64::MAX),
    ] {
        let mut old = Memory([OLD; PAGE]);
        say(words, action(SIGUSR1, new, old.0.as_mut_ptr() as u64, len));
        say(b"    bytes of the old action ", changed(&old.0));
        say(
            b"    it is as before ",
            (now(SIGUSR1).handler == IGNORE).into(),
        );
    }
    title(b"wrong addresses");
    let read_only = READ_ONLY.as_ptr() as u64;
    for (words, signal, new, old, len) in [
        (
            &b"  a new action nowhere "[..],
            SIGUSR1,
            NOWHERE,
            0,
            SET_LEN,
        ),
        (b"  in the kernel ", SIGUSR1, KERNELS, 0, SET_LEN),
        (b"  and a signal that there isn't ", 65, NOWHERE, 0, SET_LEN),
        (b"  and SIGKILL ", SIGKILL, NOWHERE, 0, SET_LEN),
        (b"  and a wrong length ", SIGUSR1, NOWHERE, 0, 4),
        (
            b"  no new action, and an old one nowhere ",
            SIGUSR1,
            0,
            NOWHERE,
            SET_LEN,
        ),
        (b"  and a signal that there isn't ", 65, 0, NOWHERE, SET_LEN),
        (
            b"  the old one where one may only read ",
            SIGUSR1,
            0,
            read_only,
            SET_LEN,
        ),
        (
            b"  a new action, and the old one nowhere ",
            SIGUSR1,
            new,
            NOWHERE,
            SET_LEN,
        ),
    ] {
        Action::plain(IGNORE).set(SIGUSR1);
        say(words, action(signal, new, old, len));
        say(
            b"    it is as before ",
            (now(SIGUSR1).handler == IGNORE).into(),
        );
    }
    say(b"  written there ", changed_where_one_may_only_read());
}

/// What each entry of a list says: the signal, and what was blocked meanwhile.
fn say_each_heard() {
    say(b"  heard ", how_many());
    heard(|info, blocked| {
        say(b"    signal ", info.signal.into());
        say_set(b"      blocked meanwhile ", blocked);
    });
    say_set(b"    blocked afterwards ", blocked());
}
fn while_it_runs() {
    block_only(only(3));
    for (words, flags, mask) in [
        (&b"SIGUSR1, no mask"[..], 0, NONE_AT_ALL),
        (b"SIGUSR1, and SIGTERM in the mask", 0, only(SIGTERM)),
        (b"SIGUSR1, and SA_NODEFER", SA_NODEFER, NONE_AT_ALL),
        (
            b"SIGUSR1, SA_NODEFER and SIGTERM",
            SA_NODEFER,
            only(SIGTERM),
        ),
        (
            b"SIGUSR1, SA_NODEFER and SIGUSR1",
            SA_NODEFER,
            only(SIGUSR1),
        ),
        (
            b"SIGUSR1, and SIGKILL and SIGSTOP in the mask",
            0,
            only(SIGKILL) | only(SIGSTOP),
        ),
    ] {
        title(words);
        Action {
            mask,
            ..Action::heard(flags)
        }
        .set(SIGUSR1);
        send(SIGUSR1);
        say_each_heard();
    }
    block_only(NONE_AT_ALL);
}
/// How many of these handlers run now, and how many have done so at once.
static INSIDE: AtomicUsize = AtomicUsize::new(0);
static MOST: AtomicUsize = AtomicUsize::new(0);
/// Sends its own signal again, the first two times.
extern "C" fn sends_it_again(signal: i32, info: *const Info, context: u64) {
    let inside = INSIDE.fetch_add(1, Ordering::Relaxed) + 1;
    MOST.fetch_max(inside, Ordering::Relaxed);
    hear(signal, info, context);
    if how_many() < 3 {
        send(SIGUSR1);
    }
    INSIDE.fetch_sub(1, Ordering::Relaxed);
}
/// Does as somebody who reads the page would: it asks what its own signal does now.
extern "C" fn what_is_it_now(signal: i32, info: *const Info, context: u64) {
    hear(signal, info, context);
    say(
        b"    in the handler, it's by default ",
        (now(SIGUSR1).handler == DEFAULT).into(),
    );
}
fn handler_flags() {
    for (words, flags) in [
        (&b"a handler that sends its own signal, twice"[..], 0),
        (b"with SA_NODEFER", SA_NODEFER),
    ] {
        MOST.store(0, Ordering::Relaxed);
        Action {
            handler: sends_it_again as *const () as u64,
            mask: NONE_AT_ALL,
            ..Action::heard(flags)
        }
        .set(SIGUSR1);
        title(words);
        send(SIGUSR1);
        say_heard(b"  heard ");
        say(b"  so many at once ", MOST.load(Ordering::Relaxed) as i64);
    }
    title(b"SA_RESETHAND");
    let once = Action {
        handler: what_is_it_now as *const () as u64,
        mask: NONE_AT_ALL,
        ..Action::heard(SA_RESETHAND)
    };
    once.set(SIGUSR1);
    let child = fork();
    if child == 0 {
        send(SIGUSR1);
        say_each_heard();
        let after = now(SIGUSR1);
        say(
            b"  what is left of its flags ",
            ((after.flags ^ once.flags) == 0).into(),
        );
        // That one ends it.
        send(SIGUSR1);
        exit(0)
    }
    say(
        b"  the second one ends the child with ",
        end_of(child).into(),
    );
    title(b"a handler that wants only the number");
    static NUMBER: AtomicUsize = AtomicUsize::new(0);
    extern "C" fn only_the_number(signal: i32) {
        NUMBER.store(signal as usize, Ordering::Relaxed);
    }
    Action {
        handler: only_the_number as *const () as u64,
        flags: SA_RESTORER,
        ..Action::heard(0)
    }
    .set(SIGUSR2);
    send(SIGUSR2);
    say(b"  gets ", NUMBER.load(Ordering::Relaxed) as i64);
    title(b"SIGUSR1 comes from this process");
    Action::heard(0).set(SIGUSR1);
    send(SIGUSR1);
    heard(|info, _| info.say(me()));
}
/// A signal that is ignored doesn't wait either, and what waits is gone when somebody ignores it.
fn ignored() {
    Action::heard(0).set(SIGUSR1);
    block_only(EVERY_ONE);
    title(b"a blocked signal waits for its handler");
    send(SIGUSR1);
    block_only(NONE_AT_ALL);
    say_heard(b"  heard ");
    for (words, signal, action) in [
        (&b"it waits, and then it's ignored"[..], SIGUSR1, IGNORE),
        (b"it waits, and it's ignored by default", SIGURG, DEFAULT),
    ] {
        title(words);
        Action::heard(0).set(signal);
        block_only(EVERY_ONE);
        send(signal);
        Action::plain(action).set(signal);
        Action::heard(0).set(signal);
        block_only(NONE_AT_ALL);
        say_heard(b"  heard, with a handler again ");
    }
    for (words, signal, action) in [
        (
            &b"it comes while it's blocked and ignored"[..],
            SIGUSR1,
            IGNORE,
        ),
        (
            b"it comes while it's blocked, and ignored by default",
            SIGURG,
            DEFAULT,
        ),
    ] {
        title(words);
        Action::plain(action).set(signal);
        block_only(EVERY_ONE);
        send(signal);
        Action::heard(0).set(signal);
        block_only(NONE_AT_ALL);
        say_heard(b"  heard, with a handler afterwards ");
    }
}
/// SA_RESTART says whether a `read` that waits goes on after a signal: signal(7).
fn restart() {
    let counts = Counts::new();
    let mut got = 0;
    title(b"a `read` waits, and signals come");
    counts.action(0).set(SIGUSR1);
    let caller = Caller::new(SIGUSR1);
    say(b"  without SA_RESTART ", Pipe::silent().read_to(&mut got));
    caller.enough();
    counts.action(SA_RESTART).set(SIGUSR1);
    let pipe = Pipe::new();
    let child = fork();
    if child == 0 {
        // Its parent hears some more first.
        counts.wait_for_more(20);
        pipe.writer().give(7);
        exit(0)
    }
    let reader = pipe.reader();
    let caller = Caller::new(SIGUSR1);
    say(b"  with SA_RESTART ", reader.read_to(&mut got));
    say(b"    it has read ", got as i64);
    // The child needs those signals, also if `read` hasn't waited for it.
    ended(child, 0);
    caller.enough();
    Action::plain(DEFAULT).set(SIGUSR1);
}

/// The rest of what SIGCHLD tells: the end of the child, or the signal that has stopped it.
fn say_child(info: &Info, child: u64) {
    info.say(child);
    say(b"      status ", i64::from(info.value as i32));
}
/// Waits for a signal that is blocked now, and comes for sure.
fn wait_for_signals(count: i64) {
    while how_many() < count {
        let none = NONE_AT_ALL;
        if call(RT_SIGSUSPEND, [&raw const none as u64, SET_LEN]) != -4 {
            exit(3)
        }
    }
}
fn children() {
    const WUNTRACED: u64 = 2;
    const WCONTINUED: u64 = 8;
    const WNOHANG: u64 = 1;
    let any = u64::MAX;
    // The status of a child, or an error.
    let wait = |child: u64, options: u64| -> i64 {
        let mut status = 0u32;
        let answer = call(WAIT4, [child, &raw mut status as u64, options]);
        if answer < 0 { answer } else { status.into() }
    };
    block_only(only(SIGCHLD));
    title(b"SIGCHLD, when a child ends with 5");
    Action::heard(0).set(SIGCHLD);
    let child = fork();
    if child == 0 {
        exit(5)
    }
    wait_for_signals(1);
    heard(|info, _| say_child(info, child));
    say(
        b"  its parent waits, and it has ended with ",
        end_of(child).into(),
    );
    title(b"when SIGKILL ends it");
    let child = fork();
    if child == 0 {
        send(SIGKILL);
    }
    wait_for_signals(1);
    heard(|info, _| say_child(info, child));
    say(b"  its parent waits ", end_of(child).into());
    for (words, flags) in [
        (&b"when it stops, goes on and is killed"[..], 0),
        (b"with SA_NOCLDSTOP", SA_NOCLDSTOP),
    ] {
        title(words);
        Action::heard(flags).set(SIGCHLD);
        let pipe = Pipe::new();
        let child = fork();
        if child == 0 {
            send(SIGSTOP);
            pipe.writer().give(1);
            exit(Pipe::silent().read_to(&mut 0).unsigned_abs())
        }
        // The signal comes first here. A wait may already see what has happened to the child when its signal is still on its way.
        let tells = |words: &[u8], options: u64, comes: bool| {
            if comes {
                wait_for_signals(1);
            }
            say(words, wait(child, options));
            block_only(NONE_AT_ALL);
            heard(|info, _| say_child(info, child));
            block_only(only(SIGCHLD));
        };
        tells(b"  its parent waits ", WUNTRACED, flags == 0);
        say_must(b"  its parent sends SIGCONT ", call(KILL, [child, SIGCONT]));
        pipe.reader().take();
        tells(b"  and waits ", WCONTINUED, flags == 0);
        say_must(b"  its parent sends SIGKILL ", call(KILL, [child, SIGKILL]));
        tells(b"  and waits ", 0, true);
    }
    for (words, action) in [
        (&b"SIGCHLD is ignored"[..], Action::plain(IGNORE)),
        (b"a handler, and SA_NOCLDWAIT", Action::heard(SA_NOCLDWAIT)),
        (
            b"by default, and SA_NOCLDWAIT",
            Action {
                flags: SA_NOCLDWAIT,
                ..Action::plain(DEFAULT)
            },
        ),
    ] {
        title(words);
        action.set(SIGCHLD);
        let pipe = Pipe::new();
        let child = fork();
        if child == 0 {
            pipe.writer().give(1);
            exit(5)
        }
        say(b"  a wait for any child ", wait(any, 0));
        pipe.reader().take();
        say(b"  once more, with WNOHANG ", wait(any, WNOHANG));
        block_only(NONE_AT_ALL);
        say_heard(b"  heard ");
        block_only(only(SIGCHLD));
    }
    title(b"by default, a child waits for its parent");
    Action::plain(DEFAULT).set(SIGCHLD);
    let child = fork();
    if child == 0 {
        exit(5)
    }
    say(b"  ", end_of(child).into());
}

/// The address of a fault is where a signal that somebody has sent has its sender: sigaction(2) says that this may be a union.
fn say_fault(info: &Info, at: u64) {
    say(b"    signal ", info.signal.into());
    say(b"      errno ", info.error.into());
    say(b"      code ", info.code.into());
    let address = u64::from(info.pid as u32) | u64::from(info.uid) << 32;
    say(b"      the address is right ", (address == at).into());
}
/// The page that `mend` makes usable.
static FAULTY: AtomicUsize = AtomicUsize::new(0);
/// Whoever has met the page goes on afterwards, as if nothing had been.
extern "C" fn mend(signal: i32, info: *const Info, context: u64) {
    hear(signal, info, context);
    let at = FAULTY.load(Ordering::Relaxed) as u64;
    map(at, 3);
}
/// A page at this address, that may be used like this.
fn map(at: u64, rights: u64) {
    const PRIVATE_ANONYMOUS_FIXED: u64 = 0x32;
    let args = [
        at,
        PAGE as u64,
        rights,
        PRIVATE_ANONYMOUS_FIXED,
        u64::MAX,
        0,
    ];
    must(call(MMAP, args));
}
fn fault() {
    let at = must(call(MMAP, [0, PAGE as u64, 3, 0x22, u64::MAX, 0]));
    FAULTY.store(at as usize, Ordering::Relaxed);
    let mending = Action {
        handler: mend as *const () as u64,
        ..Action::heard(0)
    };
    mending.set(SIGSEGV);
    let byte = (at + 100) as *mut u8;
    title(b"a read where nothing is");
    must(call(MUNMAP, [at, PAGE as u64]));
    // SAFETY: the handler puts a page there.
    say(b"  has read ", unsafe { byte.read_volatile() }.into());
    heard(|info, _| say_fault(info, byte as u64));
    title(b"a write where nothing is");
    must(call(MUNMAP, [at, PAGE as u64]));
    // SAFETY: the handler puts a page there.
    unsafe { byte.write_volatile(7) };
    // SAFETY: it's still there.
    say(b"  has written ", unsafe { byte.read_volatile() }.into());
    heard(|info, _| say_fault(info, byte as u64));
    title(b"a write where one may only read");
    map(at, 1);
    // SAFETY: the handler puts another page there.
    unsafe { byte.write_volatile(8) };
    // SAFETY: it's still there.
    say(b"  has written ", unsafe { byte.read_volatile() }.into());
    heard(|info, _| say_fault(info, byte as u64));
    title(b"a read where one may do nothing");
    map(at, 0);
    // SAFETY: the handler puts another page there.
    say(b"  has read ", unsafe { byte.read_volatile() }.into());
    heard(|info, _| say_fault(info, byte as u64));
    say(b"a call with an address there ", {
        map(at, 0);
        call(RT_SIGPROCMASK, [BLOCK, at, 0, SET_LEN])
    });
    say_heard(b"  heard ");
    // POSIX doesn't say what comes then: a process that can neither hear of it nor go on.
    title(b"a read where nothing is");
    for (words, action, set) in [
        (
            &b"  by default, a child ends with "[..],
            Action::plain(DEFAULT),
            0,
        ),
        (b"  SIGSEGV is ignored ", Action::plain(IGNORE), 0),
        (b"  it's blocked ", mending, only(SIGSEGV)),
    ] {
        let child = fork();
        if child == 0 {
            must(call(MUNMAP, [at, PAGE as u64]));
            action.set(SIGSEGV);
            block_only(set);
            // SAFETY: nothing is there, and that ends this child.
            unsafe { byte.read_volatile() };
            exit(0)
        }
        // The bit 128 says that there is a core dump. That is for the machine to say.
        say(words, (end_of(child) & !128).into());
    }
    title(b"somebody sends SIGSEGV");
    Action::plain(IGNORE).set(SIGSEGV);
    send(SIGSEGV);
    title(b"  it can be ignored");
    Action::heard(0).set(SIGSEGV);
    send(SIGSEGV);
    heard(|info, _| info.say(me()));
}

/// Where the instruction is that the CPU stumbles over.
static INSTRUCTION: AtomicUsize = AtomicUsize::new(0);
/// Does this instruction, after it has said where that is.
macro_rules! instruction {
    ($x86:literal, $arm:literal) => {{
        let place = INSTRUCTION.as_ptr();
        // SAFETY: whoever does this is a child, and its handler ends it. If the CPU goes on, it goes on here, with other numbers in two
        // registers that nobody uses.
        #[cfg(target_arch = "x86_64")]
        unsafe {
            core::arch::asm!("lea rax, [rip + 2f]", "mov [rcx], rax", "xor edx, edx", "2:", $x86, in("rcx") place, out("rax") _, out("rdx") _)
        };
        // SAFETY: the same.
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!("adr x9, 2f", "str x9, [x10]", "2:", $arm, in("x10") place, out("x9") _)
        };
    }};
}
/// Says what it hears, and ends the child: whoever goes back would meet the same again.
extern "C" fn says_and_ends(_: i32, info: *const Info, _: u64) {
    // SAFETY: the kernel gives it a whole one.
    let info = unsafe { &*info };
    let at = INSTRUCTION.load(Ordering::Relaxed) as u64;
    let address = u64::from(info.pid as u32) | u64::from(info.uid) << 32;
    say(b"    signal ", info.signal.into());
    say(b"      errno ", info.error.into());
    say(b"      code ", info.code.into());
    say(b"      it tells the right address ", (address == at).into());
    let without_a_tag = at & (1 << 56) - 1;
    say(
        b"      it tells the lower 56 bits of it ",
        (address == without_a_tag).into(),
    );
    say(b"      it tells 0 ", (address == 0).into());
    exit(0)
}
fn traps(path: &core::ffi::CStr) {
    let page = must(call(MMAP, [0, PAGE as u64, 3, 0x22, u64::MAX, 0]));
    let beyond = beyond_the_end(path);
    // Whoever reads or runs something says itself where that is.
    fn reads(at: u64) {
        INSTRUCTION.store(at as usize, Ordering::Relaxed);
        // SAFETY: it isn't. This ends the child, as it should.
        unsafe { (at as *const u8).read_volatile() };
    }
    fn runs(at: u64) {
        INSTRUCTION.store(at as usize, Ordering::Relaxed);
        // SAFETY: the same.
        unsafe { core::mem::transmute::<u64, extern "C" fn()>(at)() }
    }
    for (words, does) in [
        (
            &b"an instruction that there isn't"[..],
            &(|| instruction!("ud2", "udf #0")) as &dyn Fn(),
        ),
        (b"a breakpoint", &|| instruction!("int3", "brk #0")),
        (b"an instruction that only the kernel may use", &|| {
            instruction!("hlt", "msr daifset, #2")
        }),
        (b"a division by 0", &|| {
            instruction!("div edx", "udiv x9, x9, xzr")
        }),
        // An x86-64 CPU has no such address, and says nothing of it. For arm64 the upper byte is a tag, and not a part of the address.
        (b"a read where nothing is, and bit 62 is there too", &|| {
            reads(1 << 62 | NOWHERE)
        }),
        (b"a read of the kernel's memory", &|| reads(KERNELS)),
        (b"a read beyond the end of a file", &|| reads(beyond)),
        (b"it runs what isn't there", &|| runs(NOWHERE)),
        (b"it runs a page that isn't for that", &|| runs(page)),
    ] {
        title(words);
        for signal in [4, 5, 7, 8, SIGSEGV] {
            Action {
                handler: says_and_ends as *const () as u64,
                ..Action::heard(0)
            }
            .set(signal);
        }
        for (words, blocked) in [
            (&b"  the child ends with "[..], NONE_AT_ALL),
            (b"  the same, and every signal is blocked ", EVERY_ONE),
        ] {
            let child = fork();
            if child == 0 {
                block_only(blocked);
                does();
                title(b"    nothing happens");
                exit(0)
            }
            // The bit 128 says that there is a core dump. That is for the machine to say.
            say(words, (end_of(child) & !128).into());
        }
    }
}
/// A page of a file that has ended before it: mmap(2) has SIGBUS for that.
fn beyond_the_end(path: &core::ffi::CStr) -> u64 {
    const AT_FDCWD: u64 = -100i64 as u64;
    const LSEEK: u64 = number(8, 62);
    const SEEK_END: u64 = 2;
    let page = PAGE as u64;
    let file = must(call(OPENAT, [AT_FDCWD, path.as_ptr() as u64, 0]));
    let len = must(call(LSEEK, [file, 0, SEEK_END])).next_multiple_of(page);
    const MAP_PRIVATE: u64 = 2;
    must(call(MMAP, [0, len + page, 1, MAP_PRIVATE, file, 0])) + len
}

/// What a program finds is told by another start of it.
fn before_exec(path: &core::ffi::CStr) {
    Action::heard(SA_RESTART).set(SIGUSR1);
    Action::plain(IGNORE).set(SIGUSR2);
    Action::plain(DEFAULT).set(SIGURG);
    let child = fork();
    if child == 0 {
        title(b"a child has its parent's");
        say_three();
        Action::plain(DEFAULT).set(SIGUSR2);
        exit(0)
    }
    ended(child, 0);
    title(b"its parent has them still");
    say_three();
    block_only(only(SIGUSR1) | only(SIGUSR2));
    send(SIGUSR1);
    again(path, c"after")
}
fn say_three() {
    for (words, signal) in [
        (&b"  SIGUSR1"[..], SIGUSR1),
        (b"  SIGUSR2", SIGUSR2),
        (b"  SIGURG", SIGURG),
    ] {
        title(words);
        say_action(&now(signal));
    }
}
fn after_exec() {
    title(b"a new program begins");
    say_three();
    say_set(b"blocked are ", blocked());
    Action::heard(0).set(SIGUSR1);
    block_only(NONE_AT_ALL);
    say_heard(b"  a signal that has waited since before comes ");
}

fn main(start: Start) {
    match start.part {
        b"" => {
            what_it_gives_back();
            flags();
            numbers();
            mistakes();
        }
        b"handler" => {
            block_only(NONE_AT_ALL);
            while_it_runs();
            handler_flags();
            ignored();
            restart();
        }
        b"children" => children(),
        b"fault" => {
            no_core_dumps();
            block_only(NONE_AT_ALL);
            fault();
        }
        b"traps" => {
            no_core_dumps();
            traps(start.path)
        }
        b"exec" => before_exec(start.path),
        b"after" => after_exec(),
        _ => no_such_part(),
    }
}
