#![no_std]
#![no_main]

//! clone3: clone(2) with its arguments in a structure, which may grow. Real Linux says what the page leaves open.
//!
//! What a flag does is asked in `clone`. Here are the structure, the mistakes that only this call knows, and what only it can do.
//!
//! A user who has no rights gets EPERM for a namespace, a cgroup or a number of one's own choice, so nobody asks for them. In a
//! container of Docker everybody gets ENOSYS for the whole call, because Docker's list of allowed calls says so.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const CLONE3: u64 = 435;
const CLONE_PIDFD: u64 = 0x1000;
const CLONE_PARENT: u64 = 0x8000;
const CLONE_DETACHED: u64 = 0x40_0000;
const CLONE_CHILD_SETTID: u64 = 0x100_0000;
const CLONE_CLEAR_SIGHAND: u64 = 1 << 32;
const CLONE_INTO_CGROUP: u64 = 1 << 33;
const WALL: u64 = 0x4000_0000;
/// Of the structure that the page shows, and of the first one that there was.
const LEN: u64 = size_of::<CloneArgs>() as u64;
const FIRST_LEN: u64 = 64;

fn at(args: &CloneArgs) -> u64 {
    &raw const *args as u64
}
/// The call's answer if that is an error. Otherwise there is a child, which ends at once, and this says how a wait for it went: 1.
fn clone3(args: u64, len: u64) -> i64 {
    let child = call(CLONE3, [args, len]);
    if child == 0 {
        exit(0)
    }
    if child < 0 {
        return child;
    }
    let mut status = 0u32;
    let args = [child as u64, &raw mut status as u64, WALL];
    let answer = is(call(WAIT4, args), child as u64);
    must(-i64::from(status));
    answer
}
/// The same for the structure as it is today.
fn asks(args: CloneArgs) -> i64 {
    clone3(at(&args), LEN)
}
const FORK: CloneArgs = CloneArgs::FORK;

/// As much as a program may give, and one byte more.
#[repr(C, align(4096))]
struct Long {
    args: CloneArgs,
    rest: [u8; PAGE - LEN as usize + 1],
}
fn lengths() {
    title(b"the length of the structure");
    let mut long = Long {
        args: FORK,
        rest: [0; PAGE - LEN as usize + 1],
    };
    let place = &raw const long as u64;
    for (words, len) in [
        (&b"  0 "[..], 0),
        (b"  1 ", 1),
        (b"  63 ", 63),
        (b"  64, the first there was ", FIRST_LEN),
        (b"  65 ", 65),
        (b"  80, the second ", 80),
        (b"  87 ", 87),
        (b"  88 ", 88),
        (b"  4096 ", PAGE as u64),
        (b"  4097 ", PAGE as u64 + 1),
        (b"  2^64 - 1 ", u64::MAX),
    ] {
        say(words, clone3(place, len));
        say(b"    and nowhere ", clone3(NOWHERE, len));
    }
    title(b"there is something behind it");
    *long.rest.last_mut().unwrap_or(&mut 0) = 1;
    say(
        b"  behind the 4096 bytes ",
        clone3(&raw const long as u64, PAGE as u64),
    );
    let last = PAGE - LEN as usize - 1;
    long.rest[last] = 1;
    say(
        b"  in the last of them ",
        clone3(&raw const long as u64, PAGE as u64),
    );
    say(
        b"  one gives one byte less ",
        clone3(&raw const long as u64, PAGE as u64 - 1),
    );
    title(b"what is behind the length doesn't count");
    let wrong = CloneArgs {
        set_tid_size: 1000,
        ..FORK
    };
    say(
        b"  a wrong number at 72, and the length is 64 ",
        clone3(at(&wrong), FIRST_LEN),
    );
    say(b"    80 ", clone3(at(&wrong), 80));
    title(b"a structure that ends where a page ends");
    const MMAP_PRIVATE: u64 = 0x22;
    let pages = must(call(
        MMAP,
        [0, 2 * PAGE as u64, 3, MMAP_PRIVATE, u64::MAX, 0],
    ));
    let next = pages + PAGE as u64;
    must(call(MPROTECT, [next, PAGE as u64, 0]));
    let place = next - LEN;
    // SAFETY: the first page is there, it's this program's, and nobody else has it.
    unsafe { (place as *mut CloneArgs).write(FORK) };
    say(b"  nobody may use the next one ", clone3(place, LEN));
    say(b"    and the length is 8 more ", clone3(place, LEN + 8));
    must(call(MPROTECT, [pages, PAGE as u64, 1]));
    say(b"  one may only read it ", clone3(place, LEN));
    say(b"in the kernel ", clone3(KERNELS, LEN));
}
fn mistakes() {
    title(b"flags");
    for (words, flags) in [
        (&b"  none "[..], 0),
        (b"  1, which is where `clone` has a signal ", 1),
        (b"  SIGCHLD ", SIGCHLD),
        (b"  CLONE_DETACHED ", CLONE_DETACHED),
        (b"  2^63 ", 1 << 63),
        (b"  CLONE_SIGHAND without CLONE_VM ", CLONE_SIGHAND),
        (b"  CLONE_THREAD alone ", CLONE_THREAD),
        (b"  CLONE_CLEAR_SIGHAND ", CLONE_CLEAR_SIGHAND),
        (
            b"    and CLONE_SIGHAND, and CLONE_VM ",
            CLONE_CLEAR_SIGHAND | CLONE_SIGHAND | CLONE_VM,
        ),
    ] {
        say(words, asks(CloneArgs { flags, ..FORK }));
    }
    title(b"the signal at the end");
    for (words, exit_signal) in [
        (&b"  0 "[..], 0),
        (b"  SIGURG ", SIGURG),
        (b"  64, the last ", LAST_SIGNAL),
        (b"  65 ", LAST_SIGNAL + 1),
        (b"  255 ", 255),
        (b"  256 ", 256),
        (b"  2^32 more than SIGCHLD ", HIGH | SIGCHLD),
        (b"  2^64 - 1 ", u64::MAX),
    ] {
        // Nobody hears 64: it would end this program.
        block_only(EVERY_ONE);
        say(
            words,
            asks(CloneArgs {
                exit_signal,
                ..FORK
            }),
        );
    }
    for (words, flags) in [
        (&b"  SIGCHLD from a thread "[..], A_THREAD),
        (b"  SIGCHLD from a sibling ", CLONE_PARENT),
    ] {
        say(words, asks(CloneArgs { flags, ..FORK }));
    }
    title(b"the stack");
    let stack = Memory([0; 4096]);
    let own = &raw const stack as u64;
    for (words, stack, stack_size) in [
        (&b"  a length, and no stack "[..], 0, 4096),
        (b"  a stack without a length ", own, 0),
        (b"  in the kernel ", KERNELS, 4096),
        (b"  its end is behind the last address ", own, u64::MAX),
    ] {
        say(
            words,
            asks(CloneArgs {
                stack,
                stack_size,
                ..FORK
            }),
        );
    }
    title(b"numbers of one's own choice: `set_tid`");
    let one = 1u32;
    let one = &raw const one as u64;
    for (words, set_tid, set_tid_size) in [
        (&b"  a list, and no length "[..], one, 0),
        (b"  a length, and no list ", 0, 1),
        (b"  1000 of them ", one, 1000),
    ] {
        say(
            words,
            asks(CloneArgs {
                set_tid,
                set_tid_size,
                ..FORK
            }),
        );
    }
    title(b"another cgroup: CLONE_INTO_CGROUP");
    let gone = must(call(DUP, [1]));
    must(call(CLOSE, [gone]));
    for (words, cgroup) in [
        (&b"  a descriptor that is closed "[..], gone),
        (b"  one that is no cgroup ", 1),
        (b"  -1 ", u64::MAX),
        (b"  2^31 ", 1 << 31),
    ] {
        let args = CloneArgs {
            flags: CLONE_INTO_CGROUP,
            cgroup,
            ..FORK
        };
        say(words, asks(args));
        say(
            b"    and the length is 80, so there is no room for it ",
            clone3(at(&args), 80),
        );
    }
    title(b"a wait for any child: none is left");
    say(b"  ", call(WAIT4, [u64::MAX, 0, WALL]));
}
/// `clone` has only one place for two of these.
fn places() {
    title(b"all three numbers at once");
    let mut numbers = [7u32; 3];
    let [parent_tid, child_tid, pidfd] = numbers.each_mut().map(|one| &raw mut *one as u64);
    let next = must(call(DUP, [1]));
    must(call(CLOSE, [next]));
    let args = CloneArgs {
        flags: CLONE_PARENT_SETTID | CLONE_CHILD_SETTID | CLONE_PIDFD,
        parent_tid,
        child_tid,
        pidfd,
        ..FORK
    };
    let look = || {
        // SAFETY: that is the array above.
        [parent_tid, child_tid, pidfd]
            .map(|at| u64::from(unsafe { (at as *const u32).read_volatile() }))
    };
    let child = call(CLONE3, [at(&args), LEN]);
    if child == 0 {
        let [parent, own, pidfd] = look();
        let me = must(call(GETPID, []));
        say(
            b"  the child sees its number for its parent ",
            (parent == me).into(),
        );
        say(b"    its own ", (own == me).into());
        say(b"    the descriptor ", (pidfd == next).into());
        exit(0)
    }
    ended(must(child), 0);
    let [parent, own, descriptor] = look();
    say(
        b"  its parent sees its own ",
        (parent == child as u64).into(),
    );
    say(b"    the child's ", (own == child as u64).into());
    say(b"    the descriptor ", (descriptor == next).into());
    must(call(CLOSE, [next]));
    title(b"there is no place for them");
    for (words, place) in [(&b"  nowhere"[..], NOWHERE), (b"  in the kernel", KERNELS)] {
        title(words);
        let args = CloneArgs {
            parent_tid: place,
            child_tid: place,
            pidfd: place,
            ..FORK
        };
        for (words, flags) in [
            (&b"    CLONE_PARENT_SETTID "[..], CLONE_PARENT_SETTID),
            (b"    CLONE_CHILD_SETTID ", CLONE_CHILD_SETTID),
            (b"    CLONE_PIDFD ", CLONE_PIDFD),
        ] {
            say(words, asks(CloneArgs { flags, ..args }));
        }
    }
}
/// A child with the memory of its parent, and a stack of its own: that begins at its lowest address.
fn stacks() {
    static HERE: AtomicU32 = AtomicU32::new(1);
    static CHANGED: AtomicU32 = AtomicU32::new(0);
    extern "C" fn changes(to: u64) {
        CHANGED.store(to as u32, Ordering::SeqCst);
    }
    title(b"CLONE_VM");
    let args = CloneArgs {
        flags: CLONE_VM,
        ..FORK
    };
    ended(must(args.does(changes, 1)), 0);
    say(
        b"  what the child has written ",
        CHANGED.load(Ordering::SeqCst).into(),
    );
    title(b"a thread");
    let args = CloneArgs {
        flags: A_THREAD | CLONE_CHILD_CLEARTID,
        exit_signal: 0,
        child_tid: &raw const HERE as u64,
        ..FORK
    };
    let thread = must(args.does(changes, 2));
    // The kernel puts a 0 there when it has gone.
    until(|| HERE.load(Ordering::SeqCst) == 0);
    say(
        b"  what it has written ",
        CHANGED.load(Ordering::SeqCst).into(),
    );
    say(b"  a wait for it ", call(WAIT4, [thread, 0, WALL]));
    title(b"a thread, and CLONE_SETTLS. A C library begins each one like this");
    static TLS: AtomicU64 = AtomicU64::new(0);
    extern "C" fn looks(_: u64) {
        TLS.store(tls(), Ordering::SeqCst);
    }
    let (own, old) = (&raw const TLS as u64, tls());
    HERE.store(1, Ordering::SeqCst);
    must(
        CloneArgs {
            flags: args.flags | CLONE_SETTLS,
            tls: own,
            ..args
        }
        .does(looks, 0),
    );
    until(|| HERE.load(Ordering::SeqCst) == 0);
    say(
        b"  its thread register is what one asks for ",
        (TLS.load(Ordering::SeqCst) == own).into(),
    );
    say(
        b"    and this one's is still the old one ",
        (tls() == old).into(),
    );
    title(b"CLONE_VM and CLONE_VFORK. A C library begins another program like this");
    extern "C" fn takes_its_time(to: u64) {
        // Whoever doesn't wait for this child sees the old number.
        let millisecond = [0u64, 1_000_000];
        must(call(NANOSLEEP, [millisecond.as_ptr() as u64]));
        changes(to)
    }
    let args = CloneArgs {
        flags: CLONE_VM | CLONE_VFORK,
        ..FORK
    };
    let child = must(args.does(takes_its_time, 3));
    say(
        b"  what the child has written before its parent goes on ",
        CHANGED.load(Ordering::SeqCst).into(),
    );
    ended(child, 0);
}
fn handlers() {
    title(b"CLONE_CLEAR_SIGHAND");
    let what = |signal: u64| {
        let mut now = Action::UNKNOWN;
        must(call(
            RT_SIGACTION,
            [signal, 0, &raw mut now as u64, SET_LEN],
        ));
        now
    };
    Action::heard(0).set(SIGUSR1);
    Action::plain(IGNORE).set(SIGUSR2);
    for (words, flags) in [(&b"  with it"[..], CLONE_CLEAR_SIGHAND), (b"  without", 0)] {
        title(words);
        let child = call(CLONE3, [at(&CloneArgs { flags, ..FORK }), LEN]);
        if child == 0 {
            let [handled, ignored] = [SIGUSR1, SIGUSR2].map(what);
            say(
                b"    a signal with a handler has its default in the child ",
                (handled.handler == DEFAULT).into(),
            );
            say(
                b"      the flags are still there ",
                (handled.flags == Action::heard(0).flags).into(),
            );
            say(
                b"      the mask is still there ",
                (handled.mask != 0).into(),
            );
            say(
                b"    a signal that is ignored is ignored ",
                (ignored.handler == IGNORE).into(),
            );
            exit(0)
        }
        ended(must(child), 0);
        say(
            b"    its parent has its handler still ",
            (what(SIGUSR1).handler == Action::heard(0).handler).into(),
        );
    }
}

fn main(start: Start) {
    match start.part {
        b"" => {
            lengths();
            without_children(mistakes);
            places();
            stacks();
            handlers();
        }
        _ => no_such_part(),
    }
}
