#![no_std]
#![no_main]

//! clone3: clone(2) with its arguments in a structure, which may grow. Real Linux says what the page leaves open.
//!
//! What a flag does is asked in `clone`. Here are the structure, the mistakes that only this call knows, and what only it can do.
//!
//! - `clone3` asks for processes and threads.
//! - `clone3 order` asks which of two mistakes the call finds first, and where some limits are.
//! - `clone3 rights` asks for what only somebody with rights gets.
//! - `clone3 by-clone` asks `clone` instead whether it takes a stack that ends at an odd place.
//! - `clone3 signals` asks what CLONE_CLEAR_SIGHAND makes of a signal that is held back, or that already waits.
//! - `clone3 pidfd` asks for a descriptor that stands for the child: CLONE_PIDFD.
//!
//! A user who has no rights gets EPERM for a new namespace, a cgroup or a number of one's own choice. So only the refusals are asked, and
//! `rights` has that one. In a container of Docker everybody gets ENOSYS for the whole call, because Docker's list of allowed calls says so.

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
/// The child's number, for its parent and for itself.
fn places() {
    title(b"both numbers at once");
    // No child has this one.
    let mut numbers = [NOBODY as u32; 2];
    let [parent_tid, child_tid] = numbers.each_mut().map(|one| &raw mut *one as u64);
    let args = CloneArgs {
        flags: CLONE_PARENT_SETTID | CLONE_CHILD_SETTID,
        parent_tid,
        child_tid,
        ..FORK
    };
    let child = call(CLONE3, [at(&args), LEN]);
    if child == 0 {
        let me = must(call(GETPID, []));
        say(
            b"  the child sees its number for its parent ",
            (number_at(parent_tid) == me).into(),
        );
        say(b"    its own ", (number_at(child_tid) == me).into());
        exit(0)
    }
    ended(must(child), 0);
    say(
        b"  its parent sees its own ",
        (number_at(parent_tid) == child as u64).into(),
    );
    say(
        b"    the child's ",
        (number_at(child_tid) == child as u64).into(),
    );
    no_place_for(&[
        (b"    CLONE_PARENT_SETTID ", CLONE_PARENT_SETTID),
        (b"    CLONE_CHILD_SETTID ", CLONE_CHILD_SETTID),
    ]);
}
/// The kernel has written there, or this program has.
fn number_at(place: u64) -> u64 {
    // SAFETY: each caller gives a number of its own.
    u64::from(unsafe { (place as *const u32).read_volatile() })
}
fn no_place_for(numbers: &[(&[u8], u64)]) {
    title(b"there is no place for it");
    for (words, place) in [(&b"  nowhere"[..], NOWHERE), (b"  in the kernel", KERNELS)] {
        title(words);
        let args = CloneArgs {
            parent_tid: place,
            child_tid: place,
            pidfd: place,
            ..FORK
        };
        for &(words, flags) in numbers {
            say(words, asks(CloneArgs { flags, ..args }));
        }
    }
}
/// `clone` has only one place for the descriptor and the child's number.
fn pidfd() {
    title(b"the descriptor and the child's number for its parent");
    // No child has this one.
    let mut numbers = [NOBODY as u32; 2];
    let [parent_tid, pidfd] = numbers.each_mut().map(|one| &raw mut *one as u64);
    let next = must(call(DUP, [1]));
    must(call(CLOSE, [next]));
    let args = CloneArgs {
        flags: CLONE_PARENT_SETTID | CLONE_PIDFD,
        parent_tid,
        pidfd,
        ..FORK
    };
    let child = call(CLONE3, [at(&args), LEN]);
    if child == 0 {
        say(
            b"  the child sees its number ",
            (number_at(parent_tid) == must(call(GETPID, []))).into(),
        );
        say(b"    the descriptor ", (number_at(pidfd) == next).into());
        exit(0)
    }
    ended(must(child), 0);
    say(
        b"  its parent sees its number ",
        (number_at(parent_tid) == child as u64).into(),
    );
    say(b"    the descriptor ", (number_at(pidfd) == next).into());
    must(call(CLOSE, [next]));
    say(
        b"  one place for both ",
        asks(CloneArgs {
            parent_tid: pidfd,
            ..args
        }),
    );
    say(
        b"    and none is asked for its number ",
        asks(CloneArgs {
            flags: CLONE_PIDFD | CLONE_DETACHED,
            ..args
        }),
    );
    no_place_for(&[(b"    CLONE_PIDFD ", CLONE_PIDFD)]);
}
const NEWTIME: u64 = 0x80;
const NEWNS: u64 = 0x2_0000;
fn takes_the_number(number: u32) -> i64 {
    asks(CloneArgs {
        set_tid: &raw const number as u64,
        set_tid_size: 1,
        ..FORK
    })
}
/// Nothing is wrong with any of these. Whoever has no rights gets EPERM.
fn rights() {
    title(b"`set_tid`");
    say(b"  1, which somebody has ", takes_the_number(1));
    // Two numbers, one for each of two namespaces. No process can have the 0.
    for (words, numbers) in [
        (&b"  1, and then 0 "[..], [1u32, 0]),
        (b"  0, and then 1 ", [0, 1]),
    ] {
        let set_tid = numbers.as_ptr() as u64;
        say(
            words,
            asks(CloneArgs {
                set_tid,
                set_tid_size: 2,
                ..FORK
            }),
        );
    }
    for (words, flags, exit_signal) in [
        (&b"0x80, a new kind of time "[..], NEWTIME, 0),
        (b"  and SIGCHLD at the end ", NEWTIME, SIGCHLD),
        (b"  and CLONE_VM ", NEWTIME | CLONE_VM, SIGCHLD),
        (b"CLONE_NEWNS ", NEWNS, SIGCHLD),
    ] {
        say(
            words,
            asks(CloneArgs {
                flags,
                exit_signal,
                ..FORK
            }),
        );
    }
}
/// Each of these has two things wrong with it, or is just beside a limit.
fn order() {
    title(b"something behind the 88 bytes, and");
    let mut long = Long {
        args: FORK,
        rest: [1; PAGE - LEN as usize + 1],
    };
    let place = &raw const long as u64;
    let mut with = |words: &[u8], args: CloneArgs| {
        long.args = args;
        say(words, clone3(place, PAGE as u64))
    };
    with(b"  nothing else ", FORK);
    with(
        b"  an unknown flag ",
        CloneArgs {
            flags: 1 << 63,
            ..FORK
        },
    );
    with(
        b"  the signal 65 ",
        CloneArgs {
            exit_signal: LAST_SIGNAL + 1,
            ..FORK
        },
    );

    title(
        b"two pages, and nobody may use one of them. Something other than 0 is behind the 88 bytes",
    );
    const MMAP_PRIVATE: u64 = 0x22;
    let pages = must(call(
        MMAP,
        [0, 2 * PAGE as u64, 3, MMAP_PRIVATE, u64::MAX, 0],
    ));
    let next = pages + PAGE as u64;
    let with_8_more = next - LEN - 8;
    for at in [next - 8, next] {
        // SAFETY: both pages are there, they're this program's, and nobody else has them.
        unsafe { (at as *mut u64).write(1) }
    }
    must(call(MPROTECT, [next, PAGE as u64, 0]));
    say(
        b"  the second one, and it's still in the first ",
        clone3(with_8_more, LEN + 16),
    );
    must(call(MPROTECT, [next, PAGE as u64, 3]));
    must(call(MPROTECT, [pages, PAGE as u64, 0]));
    say(
        b"  the first one, with the 88 bytes ",
        clone3(next - LEN, LEN + 8),
    );

    title(b"CLONE_INTO_CGROUP with a descriptor that is closed, and");
    let gone = must(call(DUP, [1]));
    must(call(CLOSE, [gone]));
    let stack = Memory([0; 4096]);
    let into = CloneArgs {
        flags: CLONE_INTO_CGROUP,
        cgroup: gone,
        ..FORK
    };
    for (words, args) in [
        (&b"  nothing else "[..], into),
        (
            b"  the signal 65 ",
            CloneArgs {
                exit_signal: LAST_SIGNAL + 1,
                ..into
            },
        ),
        (
            b"  CLONE_SIGHAND without CLONE_VM ",
            CloneArgs {
                flags: CLONE_INTO_CGROUP | CLONE_SIGHAND,
                ..into
            },
        ),
        (
            b"  a stack without a length ",
            CloneArgs {
                stack: &raw const stack as u64,
                ..into
            },
        ),
        (
            b"  a list for `set_tid` that is nowhere ",
            CloneArgs {
                set_tid: NOWHERE,
                set_tid_size: 1,
                ..into
            },
        ),
        (
            b"  that list, and the descriptor is -1 ",
            CloneArgs {
                set_tid: NOWHERE,
                set_tid_size: 1,
                cgroup: u64::MAX,
                ..into
            },
        ),
        (
            b"  that list, and it is 2^31 ",
            CloneArgs {
                set_tid: NOWHERE,
                set_tid_size: 1,
                cgroup: 1 << 31,
                ..into
            },
        ),
    ] {
        say(words, asks(args));
    }

    title(b"`set_tid`: a list that is nowhere");
    let nowhere = CloneArgs {
        set_tid: NOWHERE,
        ..FORK
    };
    for (words, set_tid_size) in [
        (&b"  1 long "[..], 1),
        (b"  2 ", 2),
        (b"  31 ", 31),
        (b"  32 ", 32),
        (b"  33 ", 33),
        (b"  2^32 + 1 ", HIGH + 1),
    ] {
        say(
            words,
            asks(CloneArgs {
                set_tid_size,
                ..nowhere
            }),
        );
    }
    let nowhere = CloneArgs {
        set_tid_size: 1,
        ..nowhere
    };
    for (words, args) in [
        (
            &b"  1 long, and the signal 65 "[..],
            CloneArgs {
                exit_signal: LAST_SIGNAL + 1,
                ..nowhere
            },
        ),
        (
            b"  1 long, and an unknown flag ",
            CloneArgs {
                flags: 1 << 63,
                ..nowhere
            },
        ),
        (
            b"  1 long, and a stack without a length ",
            CloneArgs {
                stack: &raw const stack as u64,
                ..nowhere
            },
        ),
    ] {
        say(words, asks(args));
    }
    title(b"  a list that is there");
    for (words, number) in [(&b"    0 "[..], 0u32), (b"    -1 ", u32::MAX)] {
        say(words, takes_the_number(number));
    }

    title(b"0x80, which is a part of the signal for `clone`, and a new kind of time here");
    for (words, flags, exit_signal) in [
        (&b"  and SIGCHLD in the flags "[..], NEWTIME | SIGCHLD, 0),
        (b"  and the signal 65 at the end ", NEWTIME, LAST_SIGNAL + 1),
    ] {
        say(
            words,
            asks(CloneArgs {
                flags,
                exit_signal,
                ..FORK
            }),
        );
    }
    title(b"CLONE_NEWNS");
    for (words, flags) in [
        (&b"  and CLONE_FS "[..], NEWNS | CLONE_FS),
        (b"  and a thread ", NEWNS | A_THREAD),
    ] {
        say(
            words,
            asks(CloneArgs {
                flags,
                exit_signal: 0,
                ..FORK
            }),
        );
    }

    odd_stacks(|less, leaves| FORK.does_lower(less, leaves, 0))
}
/// `clone` with the same stack. Its page says for arm64 that it's EINVAL, and also that this was so up to Linux 4.6.
fn by_clone() {
    odd_stacks(|less, leaves| clone_does_lower(SIGCHLD, less, leaves, 0))
}
/// A child whose stack ends so many bytes lower, and what becomes of it.
fn odd_stacks(begins: impl Fn(u64, extern "C" fn(u64)) -> i64) {
    title(b"a stack whose end isn't a multiple of 16");
    extern "C" fn leaves(_: u64) {
        exit(0)
    }
    for (words, less) in [(&b"  it is "[..], 0), (b"  8 bytes less ", 8)] {
        let child = begins(less, leaves);
        if child < 0 {
            say(words, child);
            continue;
        }
        let status = end_of(child as u64);
        say(words, 0);
        say(b"    the child's end ", status.into());
    }
}
/// What the child finds of a signal that its parent holds back.
fn signals() {
    /// Its own, and that of a child of its own.
    const SA_NOCLDWAIT: u64 = 2;
    let handler_of = |signal: u64| {
        let mut now = Action::UNKNOWN;
        must(call(
            RT_SIGACTION,
            [signal, 0, &raw mut now as u64, SET_LEN],
        ));
        now.handler
    };
    for (words, flags) in [
        (&b"CLONE_CLEAR_SIGHAND"[..], CLONE_CLEAR_SIGHAND),
        (b"nothing", 0),
    ] {
        title(words);
        Action::heard(0).set(SIGUSR1);
        Action::plain(IGNORE).set(SIGUSR2);
        block_only(only(SIGUSR1) | only(SIGUSR2));
        send(SIGUSR1);
        send(SIGUSR2);
        say_set(b"  its parent holds back ", blocked());
        say_set(b"    and there wait ", waiting());
        let args = CloneArgs { flags, ..FORK };
        let child = call(CLONE3, [at(&args), LEN]);
        if child == 0 {
            say_set(b"  the child holds back ", blocked());
            say_set(b"    and there wait ", waiting());
            say(
                b"    the one with a handler has its default ",
                (handler_of(SIGUSR1) == DEFAULT).into(),
            );
            say(
                b"    the other one is ignored ",
                (handler_of(SIGUSR2) == IGNORE).into(),
            );
            send(SIGUSR2);
            block_only(only(SIGUSR1));
            title(b"  it sends itself both, and lets them come. It lives after the ignored one");
            send(SIGUSR1);
            block_only(NONE_AT_ALL);
            say(
                b"  and after the other one, of which it has heard ",
                how_many(),
            );
            exit(0)
        }
        say(b"  its end ", end_of(must(child)).into());
        block_only(NONE_AT_ALL);
        say_heard(b"  its parent hears of its own ");
    }
    title(b"its parent doesn't want to wait for children: SA_NOCLDWAIT");
    for (words, flags) in [
        (
            &b"  CLONE_CLEAR_SIGHAND. The child waits for one of its own "[..],
            CLONE_CLEAR_SIGHAND,
        ),
        (b"  nothing, and it does ", 0),
    ] {
        Action::heard(SA_NOCLDWAIT).set(SIGCHLD);
        let args = CloneArgs { flags, ..FORK };
        let child = call(CLONE3, [at(&args), LEN]);
        if child == 0 {
            block_only(only(SIGCHLD));
            let own = fork();
            if own == 0 {
                exit(0)
            }
            // Its end can't cut the wait short, because that is held back.
            say(words, is(call(WAIT4, [own]), own));
            exit(0)
        }
        must(child);
        // There is nothing to wait for here, so the wait only comes back when the child has gone.
        let answer = retried(|| call(WAIT4, [child as u64]));
        say(b"    its parent waits for it ", answer.min(0));
        Action::plain(DEFAULT).set(SIGCHLD);
    }
    title(b"a signal that is ignored, and has flags and a mask");
    let ignored = Action {
        handler: IGNORE,
        ..Action::heard(0)
    };
    for (words, flags) in [
        (&b"  CLONE_CLEAR_SIGHAND"[..], CLONE_CLEAR_SIGHAND),
        (b"  nothing", 0),
    ] {
        title(words);
        ignored.set(SIGUSR2);
        let child = call(CLONE3, [at(&CloneArgs { flags, ..FORK }), LEN]);
        if child == 0 {
            let mut now = Action::UNKNOWN;
            must(call(
                RT_SIGACTION,
                [SIGUSR2, 0, &raw mut now as u64, SET_LEN],
            ));
            say(b"    the child ignores it ", (now.handler == IGNORE).into());
            say(
                b"      its flags are there ",
                (now.flags == ignored.flags).into(),
            );
            say(b"      its mask is there ", (now.mask != 0).into());
            exit(0)
        }
        ended(must(child), 0);
    }
    title(b"CLONE_CLEAR_SIGHAND, CLONE_VM and CLONE_VFORK. A C library begins another program like this");
    static WHAT: AtomicU64 = AtomicU64::new(9);
    extern "C" fn looks(_: u64) {
        let mut now = Action::UNKNOWN;
        must(call(
            RT_SIGACTION,
            [SIGUSR1, 0, &raw mut now as u64, SET_LEN],
        ));
        WHAT.store((now.handler == DEFAULT).into(), Ordering::SeqCst);
    }
    let args = CloneArgs {
        flags: CLONE_CLEAR_SIGHAND | CLONE_VM | CLONE_VFORK,
        ..FORK
    };
    let child = must(args.does(looks, 0));
    say(
        b"  the child has the default ",
        WHAT.load(Ordering::SeqCst) as i64,
    );
    ended(child, 0);
    say(
        b"  its parent has its handler still ",
        (handler_of(SIGUSR1) == Action::heard(0).handler).into(),
    );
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
        b"order" => without_children(order),
        b"rights" => without_children(rights),
        b"by-clone" => by_clone(),
        b"signals" => signals(),
        b"pidfd" => pidfd(),
        _ => no_such_part(),
    }
}
