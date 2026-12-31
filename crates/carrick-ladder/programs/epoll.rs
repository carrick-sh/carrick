#![no_std]
#![no_main]

//! epoll_create(2), epoll_ctl(2) and epoll_wait(2): many descriptors at once. Real Linux says what the pages leave open: which mistake
//! wins, and what is left after a call that couldn't tell of an event.
//!
//! - `epoll` asks how to make one, and what its list takes.
//! - `epoll within` asks about one set inside another.
//! - `epoll wait` asks what somebody hears, and when.
//! - `epoll signals` asks about `epoll_pwait` and signals.
//! - `epoll nanoseconds` asks what `epoll_pwait2` does otherwise. It takes its time from memory, and that is a `struct timespec`.
//! - `epoll old` asks about the two calls that only x86-64 has: `epoll_create` and `epoll_wait`.
//!
//! ENOSPC depends on the machine, and EPOLLWAKEUP on who runs this.

use core::ffi::CStr;

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

#[track_caller]
fn close(descriptor: u64) {
    must(call(CLOSE, [descriptor]));
}
/// Reads one number, if there is one.
fn read(reader: &Reader) {
    must(reader.read_to(&mut 0));
}

fn a_new_one() {
    title(b"epoll_create1");
    const F_GETFD: u64 = 1;
    for (words, flags) in [(&b"  no flag "[..], 0), (b"  EPOLL_CLOEXEC ", O_CLOEXEC)] {
        let answer = call(EPOLL_CREATE1, [flags]);
        say(words, answer.min(0));
        let one = must(answer);
        say(
            b"    a new program has it ",
            (must(call(FCNTL, [one, F_GETFD])) == 0).into(),
        );
        close(one);
    }
    for bit in (0..32).filter(|bit| 1 << bit != O_CLOEXEC) {
        say(b"  bit ", bit);
        say(b"    ", call(EPOLL_CREATE1, [1 << bit]));
    }
    title(b"a child may have no more descriptors");
    let child = fork();
    if child == 0 {
        limit(RLIMIT_NOFILE, 0);
        say(b"  no flag ", call(EPOLL_CREATE1, []));
        say(b"  a wrong flag ", call(EPOLL_CREATE1, [1]));
        exit(0)
    }
    ended(child, 0);
}
fn the_list(path: &CStr) {
    let epoll = Epoll::new();
    let (reader, writer) = Pipe::ends();
    let one = reader.descriptor();
    title(b"a pipe's reading end");
    for (words, does) in [
        (&b"  EPOLL_CTL_MOD, and it isn't in the list "[..], MOD),
        (b"  EPOLL_CTL_DEL, and it isn't in the list ", DEL),
        (b"  EPOLL_CTL_ADD ", ADD),
        (b"  EPOLL_CTL_ADD again ", ADD),
        (b"  EPOLL_CTL_MOD ", MOD),
        (b"  EPOLL_CTL_DEL ", DEL),
        (b"  EPOLL_CTL_DEL again ", DEL),
        (b"  0 ", 0),
        (b"  4 ", 4),
        (b"  -1 ", -1i64 as u64),
        (b"  2^32 more than EPOLL_CTL_ADD ", HIGH | ADD),
        (b"  2^32 more than EPOLL_CTL_DEL ", HIGH | DEL),
    ] {
        say(words, epoll.control(does, one, EPOLLIN, 1));
    }
    title(b"an event nowhere");
    for (words, does) in [
        (&b"  EPOLL_CTL_ADD "[..], ADD),
        (b"  EPOLL_CTL_MOD ", MOD),
        (b"  EPOLL_CTL_DEL ", DEL),
        (b"  4 ", 4),
    ] {
        for (more, event) in [
            (&b"    nowhere "[..], NOWHERE),
            (b"    no event ", 0),
            (b"    the kernel's ", KERNELS),
        ] {
            if does == DEL {
                epoll.add(one, EPOLLIN, 1);
            }
            title(words);
            say(more, call(EPOLL_CTL, [epoll.0, does, one, event]));
        }
    }
    title(b"wrong descriptors");
    const AT_FDCWD: u64 = -100i64 as u64;
    let file = must(call(OPENAT, [AT_FDCWD, path.as_ptr() as u64, 0]));
    let folder = must(call(OPENAT, [AT_FDCWD, c"/".as_ptr() as u64, 0]));
    // Nobody opens another one before the questions are over, which would get this number.
    let gone = must(call(DUP, [one]));
    close(gone);
    let mine = epoll.0;
    for (words, epoll, descriptor) in [
        (&b"  the epoll itself "[..], mine, mine),
        (b"  one that is closed ", mine, gone),
        (b"  -1 ", mine, -1i64 as u64),
        (b"  a file ", mine, file),
        (b"  a folder ", mine, folder),
        (b"  the epoll is a pipe ", one, writer.descriptor()),
        (b"  the epoll is a pipe, and the pipe itself ", one, one),
        (b"  the epoll is a file ", file, one),
        (b"  the epoll is closed ", gone, one),
        (b"  both are closed ", gone, gone),
        (
            b"  the epoll is a pipe, and the other is closed ",
            one,
            gone,
        ),
        (
            b"  the epoll is a pipe, and the other is a file ",
            one,
            file,
        ),
    ] {
        let event = Event {
            events: EPOLLIN,
            data: 0,
        };
        let at = &raw const event as u64;
        say(words, call(EPOLL_CTL, [epoll, ADD, descriptor, at]));
        say(
            b"    and there is no 4 ",
            call(EPOLL_CTL, [epoll, 4, descriptor, at]),
        );
        say(
            b"    and the event is nowhere ",
            call(EPOLL_CTL, [epoll, ADD, descriptor, NOWHERE]),
        );
    }
    title(b"a second descriptor for the same end");
    let second = must(call(DUP, [one]));
    say(b"  EPOLL_CTL_ADD ", epoll.control(ADD, one, EPOLLIN, 1));
    say(
        b"  EPOLL_CTL_ADD the second ",
        epoll.control(ADD, second, EPOLLIN, 2),
    );
    writer.give(1);
    epoll.say(b"  somebody has written ", 8, AT_ONCE);
    close(second);
    epoll.say(b"  the second is closed ", 8, AT_ONCE);
    say(b"  EPOLL_CTL_DEL for it ", epoll.control(DEL, second, 0, 0));
    reader.close();
    epoll.say(b"  the first is closed too ", 8, AT_ONCE);
}
fn exclusive() {
    let epoll = Epoll::new();
    let (reader, _writer) = Pipe::ends();
    let one = reader.descriptor();
    title(b"EPOLLEXCLUSIVE");
    for (words, events) in [
        (&b"  and EPOLLIN "[..], EPOLLIN),
        (b"  and nothing ", 0),
        (
            b"  and EPOLLIN, EPOLLOUT, EPOLLERR, EPOLLHUP and EPOLLET ",
            EPOLLIN | EPOLLOUT | 8 | 16 | EPOLLET,
        ),
        (b"  and EPOLLPRI ", EPOLLPRI),
        (b"  and EPOLLRDHUP ", EPOLLRDHUP),
        (b"  and EPOLLONESHOT ", EPOLLONESHOT),
    ] {
        let answer = epoll.control(ADD, one, EPOLLEXCLUSIVE | events, 1);
        say(words, answer);
        if answer == 0 {
            epoll.remove(one)
        }
    }
    epoll.add(one, EPOLLEXCLUSIVE | EPOLLIN, 1);
    say(
        b"  EPOLL_CTL_MOD without it ",
        epoll.control(MOD, one, EPOLLIN, 1),
    );
    say(
        b"  EPOLL_CTL_ADD again ",
        epoll.control(ADD, one, EPOLLEXCLUSIVE | EPOLLIN, 1),
    );
    epoll.remove(one);
    epoll.add(one, EPOLLIN, 1);
    say(
        b"  EPOLL_CTL_MOD with it ",
        epoll.control(MOD, one, EPOLLEXCLUSIVE | EPOLLIN, 1),
    );
}
fn exclusive_another() {
    let epoll = Epoll::new();
    let another = Epoll::new();
    say(
        b"  another epoll ",
        epoll.control(ADD, another.0, EPOLLEXCLUSIVE | EPOLLIN, 1),
    );
    say(
        b"    without it ",
        epoll.control(ADD, another.0, EPOLLIN, 1),
    );
}
fn one_in_another() {
    title(b"one epoll in another");
    let (a, b) = (Epoll::new(), Epoll::new());
    let (reader, writer) = Pipe::ends();
    b.add(reader.descriptor(), EPOLLIN, 1);
    say(b"  B in A ", a.control(ADD, b.0, EPOLLIN, 2));
    say(b"  A in B ", b.control(ADD, a.0, EPOLLIN, 3));
    a.say(b"  nothing is there, says A ", 8, AT_ONCE);
    say(b"    poll says of A ", poll(a.0));
    writer.give(1);
    a.say(b"  somebody has written, says A ", 8, AT_ONCE);
    b.say(b"    B ", 8, AT_ONCE);
    say(b"    poll says of A ", poll(a.0));
    title(b"a row of them. Each is put into the next one");
    let row: [Epoll; 8] = core::array::from_fn(|_| Epoll::new());
    for which in 1..row.len() {
        say(b"  into number ", which as i64);
        say(
            b"    ",
            row[which].control(ADD, row[which - 1].0, EPOLLIN, 0),
        );
    }
    say(
        b"  the last one into the first ",
        row[0].control(ADD, row[4].0, EPOLLIN, 0),
    );
}

fn what_one_hears() {
    let epoll = Epoll::new();
    epoll.say(b"its list is empty ", 8, AT_ONCE);
    let begin = time_by(MONOTONIC);
    let answer = epoll.wait_raw([OLD_EVENT; 2].as_mut_ptr() as u64, 2, 20);
    let end = time_by(MONOTONIC);
    say(b"  for 20 milliseconds ", answer);
    say(
        b"    so much time has passed ",
        (end - begin >= 20_000_000).into(),
    );
    let (reader, writer) = Pipe::ends();
    let one = reader.descriptor();
    epoll.add(one, EPOLLIN | EPOLLOUT, u64::MAX - 1);
    title(b"a pipe's reading end, EPOLLIN and EPOLLOUT");
    epoll.say(b"  nothing is in it ", 8, AT_ONCE);
    writer.give(1);
    writer.give(2);
    epoll.say(b"  two numbers ", 8, FOR_EVER);
    epoll.say(b"  once more ", 8, FOR_EVER);
    read(&reader);
    epoll.say(b"  somebody has read one ", 8, FOR_EVER);
    read(&reader);
    epoll.say(b"  somebody has read both ", 8, AT_ONCE);
    title(b"its writing end");
    epoll.add(writer.descriptor(), EPOLLIN | EPOLLOUT, 3);
    epoll.say(b"  EPOLLIN and EPOLLOUT ", 8, AT_ONCE);
    must(epoll.control(MOD, writer.descriptor(), EPOLLIN, 4));
    epoll.say(b"  EPOLLIN ", 8, AT_ONCE);
    must(epoll.control(MOD, writer.descriptor(), 0, 5));
    epoll.say(b"  nothing ", 8, AT_ONCE);
    writer.give(1);
    must(epoll.control(MOD, one, EPOLLOUT, 6));
    epoll.say(
        b"  there is a number, and nobody asks for EPOLLIN ",
        8,
        AT_ONCE,
    );
    must(epoll.control(MOD, one, EPOLLIN, 7));
    epoll.say(b"  now somebody does, and gets other data ", 8, AT_ONCE);
    title(b"the writing end of a pipe that is full");
    must(epoll.control(MOD, writer.descriptor(), EPOLLOUT, 5));
    epoll.say(b"  before that ", 8, AT_ONCE);
    must(call(FCNTL, [writer.descriptor(), F_SETFL, O_NONBLOCK]));
    let numbers = [7u64; 512];
    let mut much = 0;
    loop {
        let more = call(WRITE, [writer.descriptor(), numbers.as_ptr() as u64, 4096]);
        if more <= 0 {
            break;
        }
        much += more as u64 / 8;
    }
    epoll.say(b"  now ", 8, AT_ONCE);
    for _ in 0..much {
        read(&reader);
    }
    epoll.say(b"  somebody has read nearly all ", 8, AT_ONCE);
    title(b"the other end is closed");
    epoll.remove(writer.descriptor());
    writer.close();
    epoll.say(b"  there is a number, and nobody can write ", 8, AT_ONCE);
    read(&reader);
    epoll.say(b"  nobody can write ", 8, AT_ONCE);
    must(epoll.control(MOD, one, 0, 8));
    epoll.say(b"  and nobody asks for anything ", 8, AT_ONCE);
    epoll.remove(one);
    let (reader, writer) = Pipe::ends();
    epoll.add(writer.descriptor(), 0, 9);
    reader.close();
    epoll.say(
        b"  nobody can read, and nobody asks for anything ",
        8,
        AT_ONCE,
    );
    must(epoll.control(MOD, writer.descriptor(), EPOLLOUT, 9));
    epoll.say(b"  EPOLLOUT ", 8, AT_ONCE);
    writer.close();
    epoll.say(b"  the last end is closed ", 8, AT_ONCE);
    sockets(&epoll);
}
fn sockets(epoll: &Epoll) {
    const SOCKETPAIR: u64 = if cfg!(target_arch = "x86_64") {
        53
    } else {
        199
    };
    const SHUTDOWN: u64 = if cfg!(target_arch = "x86_64") {
        48
    } else {
        210
    };
    const AF_UNIX: u64 = 1;
    const SOCK_STREAM: u64 = 1;
    const SHUT_WR: u64 = 1;
    let mut both = [0u32; 2];
    must(call(
        SOCKETPAIR,
        [AF_UNIX, SOCK_STREAM, 0, both.as_mut_ptr() as u64],
    ));
    let [one, other] = both.map(u64::from);
    title(b"a stream socket");
    let every = EPOLLIN | EPOLLOUT | EPOLLPRI | EPOLLRDHUP;
    epoll.add(one, every, 1);
    epoll.say(b"  EPOLLIN, EPOLLOUT, EPOLLPRI and EPOLLRDHUP ", 8, AT_ONCE);
    must(call(SHUTDOWN, [other, SHUT_WR]));
    epoll.say(b"  the other end has shut down writing ", 8, AT_ONCE);
    must(epoll.control(MOD, one, EPOLLIN, 1));
    epoll.say(b"  EPOLLIN alone ", 8, AT_ONCE);
    must(epoll.control(MOD, one, every, 1));
    close(other);
    epoll.say(b"  all four, and the other end is closed ", 8, AT_ONCE);
    must(epoll.control(MOD, one, 0, 1));
    epoll.say(b"  and nobody asks for anything ", 8, AT_ONCE);
    close(one);
}
fn once_only() {
    for (words, how) in [
        (&b"EPOLLET"[..], EPOLLET),
        (b"EPOLLONESHOT", EPOLLONESHOT),
        (b"EPOLLET and EPOLLONESHOT", EPOLLET | EPOLLONESHOT),
    ] {
        let epoll = Epoll::new();
        let (reader, writer) = Pipe::ends();
        let one = reader.descriptor();
        title(words);
        writer.give(1);
        writer.give(2);
        epoll.add(one, EPOLLIN | how, 1);
        epoll.say(b"  somebody has written before ", 8, AT_ONCE);
        epoll.say(b"  once more ", 8, AT_ONCE);
        read(&reader);
        epoll.say(b"  somebody has read a part ", 8, AT_ONCE);
        writer.give(3);
        epoll.say(b"  somebody has written more ", 8, AT_ONCE);
        epoll.say(b"  once more ", 8, AT_ONCE);
        must(epoll.control(MOD, one, EPOLLIN | how, 2));
        epoll.say(b"  after EPOLL_CTL_MOD ", 8, AT_ONCE);
        epoll.say(b"  once more ", 8, AT_ONCE);
        writer.close();
        epoll.say(b"  nobody can write ", 8, AT_ONCE);
        epoll.say(b"  once more ", 8, AT_ONCE);
    }
}
fn how_many_at_once() {
    let epoll = Epoll::new();
    let pipes: [_; 3] = core::array::from_fn(|_| Pipe::ends());
    for ((reader, writer), data) in pipes.iter().zip(1..) {
        epoll.add(reader.descriptor(), EPOLLIN, data);
        writer.give(1);
    }
    title(b"three always have something. All of them have their turn");
    for (words, count, calls) in [
        (
            &b"  room for one, three times: how often was it the first "[..],
            1,
            3,
        ),
        (b"  room for two, three times: the first ", 2, 3),
        (b"  room for three, once: the first ", 3, 1),
    ] {
        let mut often = [0; 3];
        for _ in 0..calls {
            let mut events = [OLD_EVENT; 3];
            let come = must(epoll.wait_raw(events.as_mut_ptr() as u64, count, FOR_EVER));
            for event in &events[..come as usize] {
                often[event.data as usize - 1] += 1;
            }
        }
        say(words, often[0]);
        say(b"    the second ", often[1]);
        say(b"    the third ", often[2]);
    }
}
fn mistakes() {
    let epoll = Epoll::new();
    let (reader, writer) = Pipe::ends();
    let one = reader.descriptor();
    epoll.add(one, EPOLLIN, 1);
    let mut events = [OLD_EVENT; 2];
    let good = events.as_mut_ptr() as u64;
    let wait = |epoll: u64, events: u64, count: u64| call(EPOLL_PWAIT, [epoll, events, count]);
    let gone = must(call(DUP, [one]));
    close(gone);
    let mine = epoll.0;
    let read_only = READ_ONLY.as_ptr() as u64;
    for (words, has) in [
        (&b"nothing is there"[..], false),
        (b"something is there", true),
    ] {
        title(words);
        if has {
            writer.give(1);
        }
        for (words, epoll, events, count) in [
            (&b"  room for 0 "[..], mine, good, 0),
            (b"  for -1 ", mine, good, -1i64 as u64),
            (b"  for 2^31 - 1 ", mine, good, i32::MAX as u64),
            (b"  for 2^32 + 1 ", mine, good, HIGH | 1),
            (b"  for the events nowhere ", mine, NOWHERE, 1),
            (b"  in the kernel ", mine, KERNELS, 1),
            (b"  where one may only read ", mine, read_only, 1),
            (b"  nowhere, and room for 0 ", mine, NOWHERE, 0),
            (b"  a closed descriptor ", gone, good, 1),
            (b"  -1 ", -1i64 as u64, good, 1),
            (b"  a pipe ", one, good, 1),
            // A closed descriptor with a second mistake isn't asked: Linux 7.3 looks at the descriptor first, and 6.12 last.
            (b"  a pipe, and the events in the kernel ", one, KERNELS, 1),
        ] {
            say(words, wait(epoll, events, count));
        }
    }
    say(b"written there ", changed_where_one_may_only_read());
    epoll.say(b"it's still there ", 8, AT_ONCE);
    for (words, how) in [
        (&b"EPOLLET "[..], EPOLLET),
        (b"EPOLLONESHOT ", EPOLLONESHOT),
    ] {
        must(epoll.control(MOD, one, EPOLLIN | how, 1));
        say(words, wait(mine, NOWHERE, 1));
        epoll.say(b"  it's still there ", 8, AT_ONCE);
    }
}
const F_SETFL: u64 = 4;
/// It sleeps until somebody does something.
fn sleeps() {
    let epoll = Epoll::new();
    let (reader, writer) = Pipe::ends();
    let child = fork();
    if child == 0 {
        // This may be before its parent waits, or after that.
        writer.give(1);
        exit(0)
    }
    epoll.add(reader.descriptor(), EPOLLIN, 1);
    epoll.say(b"a child writes: for ever ", 8, FOR_EVER);
    ended(child, 0);
    read(&reader);
    writer.close();
    epoll.say(b"nobody can write any more: for a long time ", 8, 1 << 30);
    epoll.remove(reader.descriptor());
    title(b"its list is empty, and a second thread puts something in it");
    let (reader, writer) = Pipe::ends();
    writer.give(1);
    struct Both(u64, u64);
    let both = Both(epoll.0, reader.descriptor());
    extern "C" fn adds(both: u64) {
        // SAFETY: the first thread has put it there, and leaves it.
        let Both(epoll, one) = unsafe { &*(both as *const Both) };
        Epoll(*epoll).add(*one, EPOLLIN, 2);
    }
    let second = Thread::new(adds, &raw const both as u64);
    epoll.say(b"  for ever ", 8, FOR_EVER);
    second.join();
}

fn signals() {
    block_only(only(SIGUSR1));
    Action::heard(0).set(SIGUSR1);
    let epoll = Epoll::new();
    let mut events = [OLD_EVENT; 2];
    let good = events.as_mut_ptr() as u64;
    let none = NONE_AT_ALL;
    let mask = &raw const none as u64;
    let wait =
        |time: u64, mask: u64, len: u64| call(EPOLL_PWAIT, [epoll.0, good, 2, time, mask, len]);
    let after = || {
        say_heard(b"    heard ");
        say_set(b"    blocked ", blocked());
        say_set(b"    waiting ", waiting());
    };
    title(b"SIGUSR1 is blocked, and has come. Meanwhile, no signal is blocked");
    send(SIGUSR1);
    say(b"  for ever ", wait(FOR_EVER, mask, SET_LEN));
    after();
    send(SIGUSR1);
    say(b"  no time ", wait(AT_ONCE, mask, SET_LEN));
    after();
    send(SIGUSR1);
    title(b"wrong sets");
    for (words, mask, len) in [
        (&b"  no set "[..], 0, SET_LEN),
        (b"  no set, and length 0 ", 0, 0),
        (b"  no set, and length 4 ", 0, 4),
        (b"  length 0 ", mask, 0),
        (b"  length 4 ", mask, 4),
        (b"  length 16 ", mask, 16),
        (b"  length 2^32 + 8 ", mask, HIGH | 8),
        (b"  nowhere ", NOWHERE, SET_LEN),
        (b"  nowhere, and length 4 ", NOWHERE, 4),
    ] {
        say(words, wait(AT_ONCE, mask, len));
    }
    after();
    say(
        b"  a closed epoll, and a set nowhere ",
        call(EPOLL_PWAIT, [-1i64 as u64, good, 1, 0, NOWHERE, SET_LEN]),
    );
    let (reader, writer) = Pipe::ends();
    writer.give(1);
    epoll.add(reader.descriptor(), EPOLLIN, 1);
    title(b"SIGUSR1 has come, and there is an event too");
    say(b"  for ever ", wait(FOR_EVER, mask, SET_LEN));
    after();
    epoll.remove(reader.descriptor());
    block_only(NONE_AT_ALL);
    say_heard(b"  nobody blocks it any more: heard ");
    const SA_RESTART: u64 = 0x1000_0000;
    for (words, flags) in [
        (&b"SIGUSR1 comes again and again"[..], 0),
        (b"with SA_RESTART", SA_RESTART),
    ] {
        Action {
            handler: nothing as *const () as u64,
            ..Action::heard(flags)
        }
        .set(SIGUSR1);
        title(words);
        // The page knows only -1. Linux takes each negative number for that.
        for (more, time) in [
            (&b"  -1 "[..], FOR_EVER),
            (b"  -2 ", -2i64 as u64),
            (b"  -2^31 ", i32::MIN as u64),
            (b"  1,000 seconds ", 1_000_000),
        ] {
            let caller = Caller::new(SIGUSR1);
            let answer = wait(time, 0, SET_LEN);
            caller.enough();
            say(more, answer);
        }
    }
}

const SECOND: i64 = 1_000_000_000;
fn nanoseconds() {
    const EPOLL_PWAIT2: u64 = 441;
    let epoll = Epoll::new();
    let mut events = [OLD_EVENT; 2];
    let good = events.as_mut_ptr() as u64;
    let ask = |events: u64, count: u64, time: u64, mask: u64, len: u64| {
        call(EPOLL_PWAIT2, [epoll.0, events, count, time, mask, len])
    };
    /// No address: it waits for ever.
    const NO_TIME: u64 = 0;
    static AT_ONCE: [i64; 2] = [0; 2];
    let at_once = AT_ONCE.as_ptr() as u64;
    title(b"its list is empty");
    say(b"  no time ", ask(good, 2, at_once, 0, 0));
    for (words, some) in [
        (&b"  a nanosecond "[..], 1),
        (b"  20 milliseconds ", 20_000_000),
        (b"  1.001 seconds ", SECOND + 1_000_000),
    ] {
        let time = [some / SECOND, some % SECOND];
        let begin = time_by(MONOTONIC);
        let answer = ask(good, 2, time.as_ptr() as u64, 0, 0);
        let end = time_by(MONOTONIC);
        say(words, answer);
        say(
            b"    so much time has passed ",
            (end - begin >= some).into(),
        );
    }
    let (reader, writer) = Pipe::ends();
    epoll.add(reader.descriptor(), EPOLLIN, 5);
    let child = fork();
    if child == 0 {
        // This may be before its parent waits, or after that.
        writer.give(1);
        exit(0)
    }
    say(b"a child writes: for ever ", ask(good, 2, NO_TIME, 0, 0));
    say(b"  for ", { events[0].data } as i64);
    say(b"    events ", { events[0].events }.into());
    ended(child, 0);
    title(b"something is there");
    say(b"  no time ", ask(good, 2, at_once, 0, 0));
    title(b"a time that there isn't");
    for (words, time) in [
        (&b"  -1 second "[..], [-1, 0]),
        (b"  the smallest number of seconds ", [i64::MIN, 0]),
        (b"  -1 nanosecond ", [0, -1]),
        (b"  10^9 nanoseconds ", [0, SECOND]),
        (b"  as many as there are, less one ", [i64::MAX, SECOND - 1]),
    ] {
        let time = time.as_ptr() as u64;
        say(words, ask(good, 2, time, 0, 0));
        say(b"    and the events nowhere ", ask(NOWHERE, 2, time, 0, 0));
        say(
            b"    and a set nowhere ",
            ask(good, 2, time, NOWHERE, SET_LEN),
        );
    }
    title(b"a time at a wrong address");
    for (words, time) in [
        (&b"  nowhere "[..], NOWHERE),
        (b"  in the kernel ", KERNELS),
    ] {
        say(words, ask(good, 2, time, 0, 0));
        say(b"    and room for 0 ", ask(good, 0, time, 0, 0));
        say(
            b"    and a set of length 4 ",
            ask(good, 2, time, NOWHERE, 4),
        );
    }
    title(b"other mistakes");
    say(b"  room for 0 ", ask(good, 0, at_once, 0, 0));
    say(b"  the events nowhere ", ask(NOWHERE, 1, at_once, 0, 0));
    say(b"  a set nowhere ", ask(good, 2, at_once, NOWHERE, SET_LEN));
    let none = NONE_AT_ALL;
    let mask = &raw const none as u64;
    say(b"  a set of length 4 ", ask(good, 2, at_once, mask, 4));
    say(b"  no set, and length 4 ", ask(good, 2, at_once, 0, 4));

    read(&reader);
    block_only(only(SIGUSR1));
    Action::heard(0).set(SIGUSR1);
    title(b"SIGUSR1 is blocked, and has come. Meanwhile, no signal is blocked");
    for (words, time) in [(&b"  for ever "[..], NO_TIME), (b"  no time ", at_once)] {
        send(SIGUSR1);
        say(words, ask(good, 2, time, mask, SET_LEN));
        say_heard(b"    heard ");
        say_set(b"    blocked ", blocked());
    }
    block_only(NONE_AT_ALL);
    const SA_RESTART: u64 = 0x1000_0000;
    Action {
        handler: nothing as *const () as u64,
        ..Action::heard(SA_RESTART)
    }
    .set(SIGUSR1);
    title(b"SIGUSR1 comes again and again, with SA_RESTART");
    let mut long = [1_000i64, 5];
    let a_long_time = long.as_mut_ptr() as u64;
    for (words, time) in [
        (&b"  for ever "[..], NO_TIME),
        (b"  1,000 seconds ", a_long_time),
    ] {
        let caller = Caller::new(SIGUSR1);
        let answer = ask(good, 2, time, 0, 0);
        caller.enough();
        say(words, answer);
    }
    let [seconds, nanoseconds] = long;
    say(b"    there are still so many seconds ", seconds);
    say(b"      nanoseconds ", nanoseconds);
}

fn old() {
    only_on_x86();
    const EPOLL_CREATE: u64 = 213;
    const EPOLL_WAIT: u64 = 232;
    title(b"epoll_create");
    for (words, size) in [
        (&b"  1 "[..], 1),
        (b"  0 ", 0),
        (b"  -1 ", -1i64 as u64),
        (b"  2^31 - 1 ", i32::MAX as u64),
        (b"  2^31 ", 1 << 31),
        (b"  2^32 ", HIGH),
        (b"  2^32 + 1 ", HIGH | 1),
    ] {
        say(words, call(EPOLL_CREATE, [size]).min(0));
    }
    title(b"epoll_wait");
    let epoll = Epoll(must(call(EPOLL_CREATE, [1])));
    let (reader, writer) = Pipe::ends();
    epoll.add(reader.descriptor(), EPOLLIN, 5);
    let mut events = [OLD_EVENT; 2];
    let good = events.as_mut_ptr() as u64;
    let wait = |count: u64, time: u64| call(EPOLL_WAIT, [epoll.0, good, count, time]);
    say(b"  nothing is there ", wait(2, AT_ONCE));
    say(b"  for 20 milliseconds ", wait(2, 20));
    writer.give(1);
    say(b"  something is there ", wait(2, FOR_EVER));
    say(b"    for ", { events[0].data } as i64);
    say(b"      events ", { events[0].events }.into());
    say(b"  room for 0 ", wait(0, AT_ONCE));
    say(b"  nowhere ", call(EPOLL_WAIT, [epoll.0, NOWHERE, 1]));
    say(b"  -1 ", call(EPOLL_WAIT, [-1i64 as u64, good, 1]));
    say(
        b"  a pipe ",
        call(EPOLL_WAIT, [reader.descriptor(), good, 1]),
    );
    read(&reader);
    Action {
        handler: nothing as *const () as u64,
        ..Action::heard(0)
    }
    .set(SIGUSR1);
    block_only(NONE_AT_ALL);
    let caller = Caller::new(SIGUSR1);
    let answer = wait(2, FOR_EVER);
    caller.enough();
    say(b"  a handler hears a signal ", answer);
    epoll.close();
}

fn main(start: Start) {
    match start.part {
        b"" => {
            a_new_one();
            the_list(start.path);
            exclusive();
        }
        b"within" => {
            exclusive_another();
            one_in_another();
        }
        b"wait" => {
            what_one_hears();
            once_only();
            how_many_at_once();
            mistakes();
            sleeps();
        }
        b"signals" => signals(),
        b"nanoseconds" => nanoseconds(),
        b"old" => old(),
        _ => no_such_part(),
    }
}
