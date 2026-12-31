#![no_std]
#![no_main]

//! signalfd(2): signals that are read from a descriptor. Real Linux says what the page leaves open: which mistake wins, and whether a
//! signal is still there after a `read` that couldn't tell of it.
//!
//! - `signalfd4` asks about the call itself.
//! - `signalfd4 read` asks what somebody reads there.
//! - `signalfd4 others` asks about threads, children and a new program.
//! - `signalfd4 epoll` asks what epoll sees there.

use core::ffi::CStr;

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const MUNMAP: u64 = number(11, 215);

const F_DUPFD: u64 = 0;
const F_GETFD: u64 = 1;
const F_GETFL: u64 = 3;
/// `struct signalfd_siginfo`, with the names of the page.
#[repr(C)]
#[derive(Clone, Copy)]
struct Told {
    signal: u32,
    error: i32,
    code: i32,
    pid: u32,
    uid: u32,
    fd: i32,
    timer: u32,
    band: u32,
    overrun: u32,
    trap: u32,
    status: i32,
    int: i32,
    pointer: u64,
    user_time: u64,
    system_time: u64,
    address: u64,
    rest: [u64; 6],
}
const LEN: u64 = size_of::<Told>() as u64;
const NEW: u64 = -1i64 as u64;

fn signalfd(descriptor: u64, set: u64, flags: u64) -> i64 {
    call(
        SIGNALFD4,
        [descriptor, &raw const set as u64, SET_LEN, flags],
    )
}
/// One that doesn't wait.
#[track_caller]
fn at_once(set: u64) -> u64 {
    must(signalfd(NEW, set, O_NONBLOCK))
}
fn close(descriptor: u64) {
    must(call(CLOSE, [descriptor]));
}
fn me() -> u64 {
    must(call(GETPID, []))
}
/// The number of the signal that comes from there, or an error.
fn next(descriptor: u64) -> i64 {
    let mut told = [0u32; 32];
    let answer = call(READ, [descriptor, told.as_mut_ptr() as u64, LEN]);
    if answer < 0 {
        answer
    } else if answer != LEN as i64 {
        stop_with(answer)
    } else {
        told[0].into()
    }
}
fn stop_with(answer: i64) -> i64 {
    say(b"a read gives another length: ", answer);
    exit(1)
}

fn the_call() {
    block_only(EVERY_ONE);
    let two = only(SIGUSR1) | only(SIGUSR2);
    title(b"flags");
    for (words, flags) in [
        (&b"  none "[..], 0),
        (b"  SFD_NONBLOCK ", O_NONBLOCK),
        (b"  SFD_CLOEXEC ", O_CLOEXEC),
        (b"  both ", O_NONBLOCK | O_CLOEXEC),
    ] {
        let answer = signalfd(NEW, two, flags);
        say(words, answer.min(0));
        let one = must(answer);
        say(
            b"    it waits ",
            (must(call(FCNTL, [one, F_GETFL])) & O_NONBLOCK == 0).into(),
        );
        say(
            b"    a new program has it ",
            (must(call(FCNTL, [one, F_GETFD])) == 0).into(),
        );
        close(one);
    }
    title(b"each other bit");
    for bit in (0..32).filter(|bit| 1 << bit != O_NONBLOCK && 1 << bit != O_CLOEXEC) {
        say(b"  bit ", bit);
        say(b"    ", signalfd(NEW, two, 1 << bit));
    }
    title(b"which descriptor");
    let good = at_once(two);
    let (reader, writer) = Pipe::ends();
    let gone = must(call(DUP, [good]));
    close(gone);
    for (words, descriptor) in [
        (&b"  its own "[..], good),
        (b"  2^32 more ", HIGH | good),
        (b"  one that is closed ", gone),
        (b"  -2 ", -2i64 as u64),
        (b"  the smallest number ", i32::MIN as u64),
    ] {
        say(words, is(signalfd(descriptor, two, 0), good));
    }
    say(b"  a pipe's ", signalfd(reader.descriptor(), two, 0));
    reader.close();
    writer.close();
    say(
        b"  other flags for one that there is ",
        is(signalfd(good, two, O_CLOEXEC), good),
    );
    say(
        b"    it waits ",
        (must(call(FCNTL, [good, F_GETFL])) & O_NONBLOCK == 0).into(),
    );
    say(
        b"    a new program has it ",
        (must(call(FCNTL, [good, F_GETFD])) == 0).into(),
    );
    title(b"wrong sets, for a new one");
    let set = &raw const two as u64;
    const WRONG: u64 = 1;
    for (words, descriptor, set, len, flags) in [
        (&b"  length 0 "[..], NEW, set, 0, 0),
        (b"  length 4 ", NEW, set, 4, 0),
        (b"  length 16 ", NEW, set, 16, 0),
        (b"  length 2^32 + 8 ", NEW, set, HIGH | 8, 0),
        (b"  nowhere ", NEW, NOWHERE, SET_LEN, 0),
        (b"  no set ", NEW, 0, SET_LEN, 0),
        (b"  in the kernel ", NEW, KERNELS, SET_LEN, 0),
        (b"  nowhere, and length 4 ", NEW, NOWHERE, 4, 0),
        (
            b"  nowhere, and a wrong flag ",
            NEW,
            NOWHERE,
            SET_LEN,
            WRONG,
        ),
        (
            b"  nowhere, and a closed descriptor ",
            gone,
            NOWHERE,
            SET_LEN,
            0,
        ),
        (b"  length 4, and a closed descriptor ", gone, set, 4, 0),
        (
            b"  a wrong flag, and a closed descriptor ",
            gone,
            set,
            SET_LEN,
            WRONG,
        ),
        (b"  a wrong flag, and length 4 ", NEW, set, 4, WRONG),
    ] {
        say(words, call(SIGNALFD4, [descriptor, set, len, flags]));
    }
    title(b"another set for the same descriptor");
    send(SIGUSR1);
    send(40);
    say(
        b"  one that has only 40 ",
        is(signalfd(good, only(40), 0), good),
    );
    say(b"    comes ", next(good));
    say(b"    comes ", next(good));
    say(
        b"  no signal at all ",
        is(signalfd(good, NONE_AT_ALL, 0), good),
    );
    say(b"    comes ", next(good));
    say(b"  one nowhere ", call(SIGNALFD4, [good, NOWHERE, SET_LEN]));
    say(b"    comes ", next(good));
    say(b"  every one ", is(signalfd(good, EVERY_ONE, 0), good));
    say(b"    comes ", next(good));
    title(b"a child may have no more descriptors");
    let child = fork();
    if child == 0 {
        limit(RLIMIT_NOFILE, 0);
        say(b"  a new one ", signalfd(NEW, two, 0));
        say(b"    and a wrong flag ", signalfd(NEW, two, 1));
        say(
            b"  another set for one that there is ",
            is(signalfd(good, two, 0), good),
        );
        exit(0)
    }
    ended(child, 0);
}

fn say_told(told: &Told, sender: u64) {
    say(b"    signal ", told.signal.into());
    say(b"      errno ", told.error.into());
    say(b"      code ", told.code.into());
    say(
        b"      from whom it should be ",
        (u64::from(told.pid) == sender).into(),
    );
    let user = must(call(GETUID, []));
    say(
        b"      from the right user ",
        (u64::from(told.uid) == user).into(),
    );
    say(b"      status ", told.status.into());
    say(b"      int ", told.int.into());
    say(b"      pointer ", told.pointer as i64);
    let others = [
        told.fd as u32,
        told.timer,
        told.band,
        told.overrun,
        told.trap,
    ];
    say(
        b"      the others are 0 ",
        (others == [0; 5] && told.address == 0 && told.rest == [0; 6]).into(),
    );
}
fn reads() {
    // A handler would hear of a signal that comes another way.
    for signal in [SIGUSR1, SIGUSR2, 40, 41] {
        Action::heard(0).set(signal);
    }
    block_only(EVERY_ONE);
    let one = at_once(EVERY_ONE);
    let mut told = [Told::EMPTY; 4];
    let place = told.as_mut_ptr() as u64;
    let read = |len: u64| call(READ, [one, place, len]);
    title(b"nothing has come");
    say(b"  read ", read(LEN));
    say(b"  poll ", poll(one));
    title(b"SIGUSR1 has come");
    send(SIGUSR1);
    say(b"  poll ", poll(one));
    for (words, len) in [(&b"  read 0 bytes "[..], 0), (b"  127 bytes ", LEN - 1)] {
        say(words, read(len));
    }
    say(b"  128 bytes ", read(LEN));
    say_told(&told[0], me());
    say(b"  poll ", poll(one));
    say(b"  once more ", read(LEN));
    say_set(b"  waiting are ", waiting());
    title(b"what a signal brings along");
    must(queue(me(), 40, 0x1234_5678_8765_4321));
    say(b"  read ", read(LEN));
    say_told(&told[0], me());
    title(b"a child ends with 3");
    let child = fork();
    if child == 0 {
        exit(3)
    }
    // SIGCHLD comes together with its end.
    say(b"  its end ", end_of(child).into());
    say(b"  read ", read(LEN));
    say_told(&told[0], child);
    title(b"many at once: 41, 40 twice, 12, 10 twice");
    for (signal, value) in [
        (41, 1),
        (40, 2),
        (40, 3),
        (SIGUSR2, 4),
        (SIGUSR1, 5),
        (SIGUSR1, 6),
    ] {
        must(queue(me(), signal, value));
    }
    for (words, len) in [
        (&b"  room for two, and a bit more "[..], 3 * LEN - 1),
        (b"  room for four ", 4 * LEN),
        (b"  again ", 4 * LEN),
    ] {
        let answer = read(len);
        say(words, answer);
        for one in &told[..answer.max(0) as usize / size_of::<Told>()] {
            say(b"    signal ", one.signal.into());
            say(b"      with ", one.int.into());
        }
    }
    title(b"a place that can't be written");
    for (words, place) in [
        (&b"  nowhere "[..], NOWHERE),
        (b"  in the kernel ", KERNELS),
    ] {
        send(SIGUSR1);
        say(words, call(READ, [one, place, LEN]));
        say(b"    it's still there ", next(one));
    }
    title(b"two have come, and there is only room for one before a page that isn't there");
    let pages = must(call(MMAP, [0, 2 * PAGE as u64, 3, 0x22, u64::MAX, 0]));
    must(call(MUNMAP, [pages + PAGE as u64, PAGE as u64]));
    send(SIGUSR1);
    send(SIGUSR2);
    say(
        b"  read ",
        call(READ, [one, pages + PAGE as u64 - LEN, 2 * LEN]),
    );
    say(b"    comes ", next(one));
    title(b"somebody writes there");
    say(b"  write ", call(WRITE, [one, place, LEN]));
    const WRITEV: u64 = number(20, 66);
    say(b"  writev, bad list ", call(WRITEV, [one, NOWHERE, 1]));
    title(b"another way to take it");
    send(SIGUSR1);
    let set = EVERY_ONE;
    say(
        b"  sigtimedwait ",
        call(RT_SIGTIMEDWAIT, [&raw const set as u64, 0, 0, SET_LEN]),
    );
    say(b"  read ", next(one));
    title(b"a second descriptor");
    let second = at_once(only(SIGUSR1));
    send(SIGUSR1);
    say(b"  read from the first ", next(one));
    say(b"  from the second ", next(second));
    say(b"  poll ", poll(second));
    title(b"a signal that isn't in its set");
    send(SIGUSR2);
    say(b"  read ", next(second));
    say(b"  poll ", poll(second));
    say(b"  somebody else takes it ", next(one));
    title(b"SIGUSR1 isn't blocked, and has a handler");
    block_only(!only(SIGUSR1));
    send(SIGUSR1);
    say_heard(b"  heard ");
    say(b"  read ", next(one));
    block_only(EVERY_ONE);
    title(b"SIGURG is ignored by default");
    Action::plain(DEFAULT).set(SIGURG);
    send(SIGURG);
    say(b"  read ", next(one));
    title(b"SIGKILL and SIGSTOP in its set");
    let both = signalfd(NEW, only(SIGKILL) | only(SIGSTOP), O_NONBLOCK);
    say(b"  ", both.min(0));
    say(b"  read ", next(must(both)));
    it_waits();
}
/// Without SFD_NONBLOCK, a `read` sleeps.
fn it_waits() {
    title(b"a read waits");
    block_only(EVERY_ONE);
    let one = must(signalfd(NEW, only(SIGUSR1) | only(SIGCHLD), 0));
    let parent = me();
    must(call(KILL, [parent, 0]));
    let child = fork();
    if child == 0 {
        // This may be before its parent waits, or after that.
        must(call(KILL, [parent, SIGUSR1]));
        exit(0)
    }
    say(b"  a child sends a signal ", next(one));
    say(b"  and ends ", next(one));
    ended(child, 0);
    title(b"  a handler hears another signal");
    Action {
        handler: nothing as *const () as u64,
        ..Action::heard(0)
    }
    .set(SIGUSR2);
    block_only(!only(SIGUSR2));
    let caller = Caller::new(SIGUSR2);
    let answer = next(one);
    caller.enough();
    say(b"    read ", answer);
}

fn others(path: &CStr) {
    block_only(EVERY_ONE);
    let one = at_once(!only(SIGCHLD));
    title(b"a child has the same descriptor, and reads its own signals");
    send(SIGUSR1);
    let child = fork();
    if child == 0 {
        say(b"  its parent's ", next(one));
        say(b"    poll ", poll(one));
        send(SIGUSR2);
        say(b"  its own ", next(one));
        say(b"  another set ", is(signalfd(one, only(41), 0), one));
        exit(0)
    }
    ended(child, 0);
    title(b"  its parent has the other set now");
    say(b"    read ", next(one));
    must(signalfd(one, !only(SIGCHLD), 0));
    say(b"    with the first one again ", next(one));
    title(b"a second thread");
    extern "C" fn second(one: u64) {
        say(b"  one for the first thread ", next(one));
        say(b"    poll ", poll(one));
        send(41);
        say(b"  one for the process ", next(one));
        must(call(TKILL, [must(call(GETTID, [])), SIGUSR2]));
        say(b"  its own ", next(one));
    }
    let first = must(call(GETTID, []));
    must(call(TKILL, [first, 40]));
    Thread::new(second, one).join();
    say(b"  the first one has its own still ", next(one));
    title(b"a new program");
    // It has to know the number.
    if must(call(FCNTL, [one, F_DUPFD, LATER])) != LATER {
        exit(1)
    }
    send(SIGUSR1);
    again(path, c"after")
}
const LATER: u64 = 100;
/// "epoll_wait(2) returns events only for signals sent to that process", which has added the descriptor.
fn with_epoll() {
    const EPOLL_CREATE1: u64 = if cfg!(target_arch = "x86_64") {
        291
    } else {
        20
    };
    const EPOLL_CTL: u64 = if cfg!(target_arch = "x86_64") {
        233
    } else {
        21
    };
    const EPOLL_PWAIT: u64 = if cfg!(target_arch = "x86_64") {
        281
    } else {
        22
    };
    const EPOLLIN: u32 = 1;
    const ADD: u64 = 1;
    block_only(EVERY_ONE);
    let one = at_once(!only(SIGCHLD));
    let epoll = must(call(EPOLL_CREATE1, []));
    // The events are first on both CPUs, and nobody asks for the rest.
    let event = [EPOLLIN, 0, 0, 0];
    must(call(EPOLL_CTL, [epoll, ADD, one, event.as_ptr() as u64]));
    let wait = || {
        let mut events = [0u32; 4];
        call(EPOLL_PWAIT, [epoll, events.as_mut_ptr() as u64, 1, 0])
    };
    title(b"epoll");
    say(b"  nothing has come ", wait());
    send(SIGUSR1);
    say(b"  one has come ", wait());
    say(b"    read ", next(one));
    say(b"    nothing is left ", wait());
    let child = fork();
    if child == 0 {
        send(SIGUSR1);
        say(b"  a child sends itself one ", wait());
        say(b"    poll ", poll(one));
        say(b"    read ", next(one));
        exit(0)
    }
    ended(child, 0);
    close(epoll);
}

impl Told {
    const EMPTY: Told = Told {
        signal: 0,
        error: 0,
        code: 0,
        pid: 0,
        uid: 0,
        fd: 0,
        timer: 0,
        band: 0,
        overrun: 0,
        trap: 0,
        status: 0,
        int: 0,
        pointer: 0,
        user_time: 0,
        system_time: 0,
        address: 0,
        rest: [0; 6],
    };
}
fn main(start: Start) {
    match start.part {
        b"" => the_call(),
        b"read" => reads(),
        b"others" => others(start.path),
        b"epoll" => with_epoll(),
        b"after" => {
            say(b"  a signal that has waited since before ", next(LATER));
            say(b"  once more ", next(LATER));
        }
        _ => no_such_part(),
    }
}
