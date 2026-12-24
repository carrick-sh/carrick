#![no_std]
#![no_main]

//! rt_sigqueueinfo(2) and rt_tgsigqueueinfo(2): a signal that brings something along. The page doesn't say which mistake wins, nor what
//! a process may tell itself. Real Linux has answered that.
//!
//! - `rt_sigqueueinfo` asks about the calls themselves.
//! - `rt_sigqueueinfo queue` asks how signals wait that bring something along: signal(7).
//!
//! EPERM for a process of others depends on who runs this, and EAGAIN on how many signals wait for all the processes of a user.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const RT_TGSIGQUEUEINFO: u64 = if cfg!(target_arch = "x86_64") {
    297
} else {
    240
};
const SI_USER: i32 = 0;
const SI_KERNEL: i32 = 128;
const SI_QUEUE: i32 = -1;
const SI_TIMER: i32 = -2;
const SI_TKILL: i32 = -6;
/// The names of the page, and two numbers without a name there.
const CODES: [(&[u8], i32); 7] = [
    (b"    SI_QUEUE ", SI_QUEUE),
    (b"    SI_TIMER ", SI_TIMER),
    (b"    SI_TKILL ", SI_TKILL),
    (b"    -1000 ", -1000),
    (b"    SI_USER ", SI_USER),
    (b"    1000 ", 1000),
    (b"    SI_KERNEL ", SI_KERNEL),
];

fn to_process(process: u64, signal: u64, info: u64) -> i64 {
    call(RT_SIGQUEUEINFO, [process, signal, info])
}
fn to_thread(process: u64, thread: u64, signal: u64, info: u64) -> i64 {
    call(RT_TGSIGQUEUEINFO, [process, thread, signal, info])
}
fn address(info: &Info) -> u64 {
    &raw const *info as u64
}
/// What somebody says who isn't what they say.
const TOLD: Info = Info {
    signal: 99,
    error: 7,
    code: SI_QUEUE,
    pid: 12345,
    uid: 54321,
    value: 0x0123_4567_89ab_cdef,
    ..Info::EMPTY
};
fn say_told(info: &Info) {
    say(b"      signal ", info.signal.into());
    say(b"      errno ", info.error.into());
    say(b"      code ", info.code.into());
    say(b"      pid ", info.pid.into());
    say(b"      uid ", info.uid.into());
    say(
        b"      the value is right ",
        (info.value == TOLD.value).into(),
    );
}

fn the_calls() {
    let me = must(call(GETPID, []));
    let thread = must(call(GETTID, []));
    Action::heard(0).set(SIGUSR1);
    block_only(NONE_AT_ALL);
    let told = address(&TOLD);
    say(b"to this process ", to_process(me, SIGUSR1, told));
    heard(|info, _| say_told(info));
    say(b"to this thread ", to_thread(me, thread, SIGUSR1, told));
    heard(|info, _| say_told(info));
    // A child that nothing can end before its parent has asked everything.
    let pipe = Pipe::new();
    block_only(EVERY_ONE);
    let child = fork();
    if child == 0 {
        let reader = pipe.reader();
        reader.wait();
        exit(0)
    }
    let writer = pipe.writer();
    block_only(NONE_AT_ALL);
    title(b"which codes may somebody use");
    for (words, to) in [
        (&b"  to this process"[..], me),
        (b"  to a child", child),
        (b"  to nobody", NOBODY),
    ] {
        title(words);
        for (words, code) in CODES {
            let info = Info { code, ..TOLD };
            say(words, to_process(to, SIGUSR1, address(&info)));
            heard(|info, _| say(b"      and it comes with code ", info.code.into()));
        }
    }
    title(b"  to the first thread of that child");
    for (words, code) in CODES {
        let info = Info { code, ..TOLD };
        say(words, to_thread(child, child, SIGUSR1, address(&info)));
    }
    title(b"no signal, and one that there isn't");
    let forbidden = Info {
        code: SI_USER,
        ..TOLD
    };
    for (words, to, info) in [
        (&b"  this process "[..], me, told),
        (b"  a child ", child, told),
        (
            b"  a child, and a code that isn't allowed ",
            child,
            address(&forbidden),
        ),
        (b"  nobody ", NOBODY, told),
        (b"  0 ", 0, told),
        (b"  -1 ", -1i64 as u64, told),
        (b"  a child's group ", child.wrapping_neg(), told),
    ] {
        say(words, to_process(to, 0, info));
        say(b"    65 ", to_process(to, 65, info));
        say(b"    -1 ", to_process(to, -1i64 as u64, info));
    }
    title(b"a thread");
    for (words, process, thread) in [
        (&b"  this process, and nobody "[..], me, NOBODY),
        (b"  this process, and a child ", me, child),
        (b"  a child, and this thread ", child, thread),
        (b"  nobody, and this thread ", NOBODY, thread),
        (b"  0, and this thread ", 0, thread),
        (b"  this process, and 0 ", me, 0),
        (b"  this process, and -1 ", me, -1i64 as u64),
        (b"  -1, and this thread ", -1i64 as u64, thread),
    ] {
        say(words, to_thread(process, thread, 0, told));
        say(b"    65 ", to_thread(process, thread, 65, told));
    }
    title(b"what is told is nowhere");
    for (words, to, signal) in [
        (&b"  this process "[..], me, SIGUSR1),
        (b"  no signal ", me, 0),
        (b"  65 ", me, 65),
        (b"  nobody ", NOBODY, SIGUSR1),
        (b"  0 ", 0, SIGUSR1),
    ] {
        say(words, to_process(to, signal, NOWHERE));
        say(b"    in the kernel ", to_process(to, signal, KERNELS));
        say(b"    to a thread ", to_thread(to, to, signal, NOWHERE));
    }
    say_heard(b"heard since ");
    writer.give(1);
    say(b"the child ends with ", end_of(child).into());
    from_another_thread();
}
/// What a process may tell itself, a second thread of it asks too.
fn from_another_thread() {
    extern "C" fn second(first: u64) {
        let process = must(call(GETPID, []));
        block_only(EVERY_ONE);
        for (words, code) in [(&b"  SI_QUEUE "[..], SI_QUEUE), (b"  SI_USER ", SI_USER)] {
            let info = Info { code, ..TOLD };
            say(words, to_process(process, SIGUSR1, address(&info)));
            say(
                b"    to the first thread ",
                to_thread(process, first, SIGUSR1, address(&info)),
            );
        }
    }
    title(b"a second thread tells its own process");
    block_only(EVERY_ONE);
    Thread::new(second, must(call(GETTID, []))).join();
    block_only(NONE_AT_ALL);
    say(b"  the first one has heard ", how_many());
    heard(|info, _| say(b"    code ", info.code.into()));
}

/// Each real-time signal waits by itself, and a standard one only once.
fn how_they_wait() {
    let me = must(call(GETPID, []));
    let thread = must(call(GETTID, []));
    const FOUR: [u64; 4] = [SIGUSR1, SIGUSR2, 40, 41];
    for signal in FOUR {
        Action::heard(0).set(signal);
    }
    block_only(EVERY_ONE);
    title(b"all are blocked. What comes, in this order");
    for (signal, value) in [
        (41, 1),
        (40, 2),
        (SIGUSR2, 3),
        (41, 4),
        (SIGUSR1, 5),
        (40, 6),
        (SIGUSR2, 7),
        (41, 8),
    ] {
        say(b"  signal ", signal as i64);
        say(b"    with ", value as i64);
        say(b"    ", queue(me, signal, value));
    }
    say_set(b"waiting are ", waiting());
    say_comes(b"  heard ");
    title(b"some for the process, and some for its thread");
    let info = |value: u64| Info {
        code: SI_QUEUE,
        value,
        ..Info::EMPTY
    };
    for (signal, value) in [(40, 1), (SIGUSR1, 2), (41, 3)] {
        must(queue(me, signal, value));
        must(to_thread(me, thread, signal, address(&info(value + 10))));
    }
    say_comes(b"  heard ");
    title(b"kill, and then with a value");
    for signal in [SIGUSR1, 40] {
        must(call(KILL, [me, signal]));
        must(queue(me, signal, 9));
    }
    say_comes(b"  heard ");
    title(b"with a value, and then kill");
    for signal in [SIGUSR1, 40] {
        must(queue(me, signal, 9));
        must(call(KILL, [me, signal]));
    }
    say_comes(b"  heard ");
    title(b"four wait, and somebody ignores the signal");
    for value in 0..4 {
        must(queue(me, 40, value));
    }
    Action::plain(IGNORE).set(40);
    say_set(b"  waiting are ", waiting());
    Action::heard(0).set(40);
    say_comes(b"  heard ");
    title(b"a new process has none of them");
    must(queue(me, 40, 1));
    let child = fork();
    if child == 0 {
        say_set(b"  waiting are ", waiting());
        exit(0)
    }
    ended(child, 0);
    say_comes(b"  its parent has heard ");
    // Others of the same user count too, so only 0 says the same everywhere.
    title(b"no signal may wait with a value: RLIMIT_SIGPENDING is 0");
    limit(RLIMIT_SIGPENDING, 0);
    for signal in [SIGUSR1, 40] {
        say(b"  signal ", signal as i64);
        say(b"    rt_sigqueueinfo ", queue(me, signal, 9));
        say_comes(b"    heard ");
        say(b"    kill ", call(KILL, [me, signal]));
        say_comes(b"    heard ");
    }
}
/// Lets them come, and says what each has brought along.
fn say_comes(words: &[u8]) {
    block_only(NONE_AT_ALL);
    block_only(EVERY_ONE);
    say(words, how_many());
    heard(|info, _| {
        say(b"    signal ", info.signal.into());
        say(b"      code ", info.code.into());
        // Whoever uses `kill` brings nothing along, so there is nothing to ask for.
        if info.code == SI_QUEUE {
            say(b"      with ", info.value as i64);
        }
    });
}

fn main(start: Start) {
    match start.part {
        b"" => the_calls(),
        b"queue" => how_they_wait(),
        _ => no_such_part(),
    }
}
