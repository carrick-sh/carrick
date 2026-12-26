#![no_std]
#![no_main]

//! epoll(7): one set with everything in it that a program can wait for, and several processes that have the same set. Whether a set in a
//! set may be made, and what one hears of a pipe or a socket, is for `epoll`.
//!
//! - `epoll_sets` puts an eventfd, a timer, a signalfd, a process, a pipe and another set into one set.
//! - `epoll_sets others` asks about children that have their parent's set, and about two of them that wait there.
//!
//! The first part needs every kind of descriptor that signals, timers and processes have. So it's for whoever brings the last of them.
//!
//! How late a timer is depends on the machine, so whoever waits for one here waits for ever.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const EVENTFD2: u64 = number(290, 19);
const TIMERFD_CREATE: u64 = number(283, 85);
const TIMERFD_SETTIME: u64 = number(286, 86);
const PIDFD_OPEN: u64 = 434;

/// Reads the 8 bytes that an eventfd or a timer has.
#[track_caller]
fn number_in(descriptor: u64) -> u64 {
    let mut number = 0u64;
    must(call(READ, [descriptor, &raw mut number as u64, 8]));
    number
}
struct Timer(u64);
impl Timer {
    #[track_caller]
    fn new() -> Timer {
        Timer(must(call(TIMERFD_CREATE, [MONOTONIC, O_NONBLOCK])))
    }
    /// It expires at once, because its time has long passed.
    #[track_caller]
    fn in_the_past(&self) {
        const ABSTIME: u64 = 1;
        self.set(ABSTIME, [0, 0, 0, 1]);
    }
    /// It expires after a millisecond, and then after each further one.
    #[track_caller]
    fn every_millisecond(&self) {
        self.set(0, [0, 1_000_000, 0, 1_000_000]);
    }
    #[track_caller]
    fn never(&self) {
        self.set(0, [0; 4]);
    }
    /// Seconds and nanoseconds of the interval, and then of the first time.
    #[track_caller]
    fn set(&self, flags: u64, times: [u64; 4]) {
        must(call(
            TIMERFD_SETTIME,
            [self.0, flags, times.as_ptr() as u64],
        ));
    }
}

const EVENTFD: u64 = 1;
const TIMER: u64 = 2;
const SIGNALS: u64 = 3;
const PIPE: u64 = 4;
const SET: u64 = 5;
const PROCESS: u64 = 6;

/// All of them in one set. Each has something once, and somebody takes it.
fn everything(how: u32) {
    let set = Epoll::new();
    let eventfd = must(call(EVENTFD2, []));
    let timer = Timer::new();
    let usr1 = only(SIGUSR1);
    let signals = must(call(
        SIGNALFD4,
        [u64::MAX, &raw const usr1 as u64, SET_LEN, 0],
    ));
    let (reader, writer) = Pipe::ends();
    let inner = Epoll::new();
    let (inner_reader, inner_writer) = Pipe::ends();
    inner.add(inner_reader.descriptor(), EPOLLIN, 1);
    let last = Pipe::new();
    let child = fork();
    if child == 0 {
        last.reader().take();
        exit(0)
    }
    let process = must(call(PIDFD_OPEN, [child, 0]));
    for (descriptor, data) in [
        (eventfd, EVENTFD),
        (timer.0, TIMER),
        (signals, SIGNALS),
        (reader.descriptor(), PIPE),
        (inner.0, SET),
        (process, PROCESS),
    ] {
        set.add(descriptor, EPOLLIN | how, data);
    }
    set.say(b"  nothing has happened ", 8, AT_ONCE);
    let gives = || {
        let one = 1u64;
        must(call(WRITE, [eventfd, &raw const one as u64, 8]));
    };
    let takes_a_signal = || {
        let mut told = [0u64; 16];
        let len = size_of_val(&told) as u64;
        must(call(READ, [signals, told.as_mut_ptr() as u64, len]));
    };
    let steps: [(&[u8], &dyn Fn(), &dyn Fn()); 5] = [
        (b"  somebody writes to the eventfd ", &gives, &|| {
            number_in(eventfd);
        }),
        (b"  the timer expires ", &|| timer.in_the_past(), &|| {
            number_in(timer.0);
        }),
        (b"  a signal comes ", &|| send(SIGUSR1), &takes_a_signal),
        (
            b"  somebody writes to the pipe ",
            &|| writer.give(1),
            &|| {
                reader.take();
            },
        ),
        (
            b"  to the pipe in the other set ",
            &|| inner_writer.give(1),
            &|| {
                inner_reader.take();
            },
        ),
    ];
    // In the second round, each has something once more.
    for _ in 0..2 {
        for (words, happens, takes) in &steps {
            happens();
            set.say(words, 8, FOR_EVER);
            set.say(b"    once more ", 8, AT_ONCE);
            takes();
            set.say(b"    somebody has taken it ", 8, AT_ONCE);
        }
    }
    last.writer().give(1);
    set.say(b"  the process ends ", 8, FOR_EVER);
    if how & EPOLLET == 0 {
        // With EPOLLET, real Linux tells of it a second time now and then.
        set.say(b"    once more ", 8, AT_ONCE);
    }
    ended(child, 0);
    // What is told of it after that depends on Linux's version.
    set.remove(process);
    // All of them have something, and the set is asked only then.
    gives();
    writer.give(2);
    inner_writer.give(2);
    send(SIGUSR1);
    timer.in_the_past();
    until(|| poll(timer.0) != 0);
    set.say(b"  all five at once ", 8, AT_ONCE);
    set.say(b"    once more ", 8, AT_ONCE);
    number_in(eventfd);
    number_in(timer.0);
    takes_a_signal();
    reader.take();
    inner_reader.take();
    set.say(b"    all is taken ", 8, AT_ONCE);
    for descriptor in [eventfd, timer.0, signals, process] {
        must(call(CLOSE, [descriptor]));
    }
}

/// A timer that expires again and again.
fn an_interval() {
    title(b"a timer that expires every millisecond");
    let set = Epoll::new();
    let timer = Timer::new();
    set.add(timer.0, EPOLLIN, TIMER);
    timer.every_millisecond();
    for _ in 0..3 {
        set.say(b"  for ever ", 8, FOR_EVER);
        say(b"    it has expired ", (number_in(timer.0) > 0).into());
    }
    // If it expires just as this changes, real Linux may tell of it twice (#5121). So it has expired before that.
    until(|| poll(timer.0) != 0);
    must(set.control(MOD, timer.0, EPOLLIN | EPOLLET, TIMER));
    title(b"  EPOLLET");
    set.say(b"  for ever ", 8, FOR_EVER);
    // Real Linux tells of it once, and then no more before somebody reads. The timer goes on all the same.
    set.say(b"  nobody reads, for 20 milliseconds ", 8, 20);
    let far = number_in(timer.0) >= 20;
    say(b"    it has expired 20 times or more ", far.into());
    set.say(b"  somebody has read. For ever ", 8, FOR_EVER);
    timer.never();
    set.say(b"  it never expires any more ", 8, AT_ONCE);
}

/// What is taken again before anybody asks.
fn gone_again() {
    title(b"somebody has written and somebody has read before the set is asked");
    let set = Epoll::new();
    let (reader, writer) = Pipe::ends();
    for (words, how) in [(&b"  EPOLLIN "[..], 0), (b"  EPOLLET ", EPOLLET)] {
        set.add(reader.descriptor(), EPOLLIN | how, PIPE);
        writer.give(1);
        reader.take();
        set.say(words, 8, AT_ONCE);
        writer.give(1);
        reader.take();
        writer.give(1);
        set.say(b"    and written once more ", 8, AT_ONCE);
        reader.take();
        set.remove(reader.descriptor());
    }
}

/// Three sets, one in the other. A second thread writes, while the first one waits at the outermost.
fn from_the_innermost() {
    title(b"a set in a set in a set, and a second thread writes to the innermost one's pipe");
    let sets: [Epoll; 3] = core::array::from_fn(|_| Epoll::new());
    let (reader, writer) = Pipe::ends();
    sets[0].add(reader.descriptor(), EPOLLIN, 1);
    sets[1].add(sets[0].0, EPOLLIN, 2);
    sets[2].add(sets[1].0, EPOLLIN, 3);
    extern "C" fn writes(writer: u64) {
        Writer(writer).give(1);
    }
    let thread = Thread::new(writes, writer.descriptor());
    sets[2].say(b"  the outermost ", 8, FOR_EVER);
    thread.join();
    sets[1].say(b"  the middle one ", 8, AT_ONCE);
    sets[0].say(b"  the innermost ", 8, AT_ONCE);
    reader.take();
    sets[2].say(b"  somebody has read. The outermost ", 8, AT_ONCE);
    let [innermost, middle, outermost] = sets;
    writer.give(1);
    middle.close();
    outermost.say(b"  the middle one is closed. The outermost ", 8, AT_ONCE);
    innermost.say(b"  the innermost ", 8, AT_ONCE);
}

/// "Closing a file descriptor causes it to be removed from all epoll sets only if all file descriptors referring to the same open file
/// description have been closed." A child has some too.
fn closed_descriptors() {
    title(b"a child has a pipe's end, which its parent closes");
    let set = Epoll::new();
    let (reader, writer) = Pipe::ends();
    let last = Pipe::new();
    set.add(reader.descriptor(), EPOLLIN, PIPE);
    writer.give(1);
    let child = fork();
    if child == 0 {
        last.reader().take();
        exit(0)
    }
    let number = reader.descriptor();
    reader.close();
    set.say(b"  its parent's set ", 8, AT_ONCE);
    say(
        b"    nobody can take it out ",
        set.control(DEL, number, 0, 0),
    );
    last.writer().give(1);
    ended(child, 0);
    set.say(b"  the child has gone ", 8, AT_ONCE);
}
/// A child has the same set, and not a copy.
fn a_child_adds() {
    title(b"a child puts something of its own into the set");
    let set = Epoll::new();
    let (told, last) = (Pipe::new(), Pipe::new());
    let child = fork();
    if child == 0 {
        let (reader, writer) = Pipe::ends();
        set.add(reader.descriptor(), EPOLLIN, 9);
        writer.give(1);
        told.writer().give(1);
        last.reader().take();
        exit(0)
    }
    set.say(b"  its parent waits for ever ", 8, FOR_EVER);
    told.reader().take();
    let child_of_its_own = fork();
    if child_of_its_own == 0 {
        set.say(b"  a second child hears of it too ", 8, AT_ONCE);
        exit(0)
    }
    ended(child_of_its_own, 0);
    last.writer().give(1);
    ended(child, 0);
    set.say(b"  the child has gone ", 8, AT_ONCE);
}

/// Something happens so many times.
const ROUNDS: usize = 200;
const THE_END: u64 = 7;
/// Two children wait at the same set, for the same pipe, until somebody writes to a second one. The answer is how often both of them
/// have heard of the first pipe, taken together.
fn two_wait(how: u32, hears: impl Fn(&Epoll, &Reader)) -> usize {
    let set = Epoll::new();
    let (reader, writer) = Pipe::ends();
    let (end, ends) = Pipe::ends();
    set.add(reader.descriptor(), EPOLLIN | how, PIPE);
    set.add(end.descriptor(), EPOLLIN, THE_END);
    let count = Together::new();
    let children = [(); 2].map(|()| {
        let child = fork();
        if child == 0 {
            loop {
                let mut event = OLD_EVENT;
                must(set.wait_raw(&raw mut event as u64, 1, FOR_EVER));
                if event.data == THE_END {
                    exit(0)
                }
                hears(&set, &reader);
                count.add();
            }
        }
        child
    });
    for round in 1..=ROUNDS {
        writer.give(round as i64);
        until(|| count.get() >= round);
    }
    ends.give(1);
    for child in children {
        ended(child, 0);
    }
    count.get()
}
fn two_children() {
    // If nobody can wait, the children end, and their parent would wait for them for ever.
    let mut event = OLD_EVENT;
    must(Epoll::new().wait_raw(&raw mut event as u64, 1, AT_ONCE));
    title(b"two children wait at the same set, and somebody writes 200 times");
    // "just one of the threads (or processes) is awoken"
    let often = two_wait(EPOLLET, |_, _| ());
    say(
        b"  EPOLLET, and nobody reads: they have heard ",
        often as i64,
    );
    let often = two_wait(EPOLLONESHOT, |set, reader| {
        // Nobody else has been told of it, so there is something, and it's this child's.
        reader.take();
        set.control(MOD, reader.descriptor(), EPOLLIN | EPOLLONESHOT, PIPE);
    });
    say(b"  EPOLLONESHOT, and whoever hears it reads ", often as i64);
    title(b"without these, both hear of what is there");
    let set = Epoll::new();
    let (reader, writer) = Pipe::ends();
    set.add(reader.descriptor(), EPOLLIN, PIPE);
    let children = [(); 2].map(|()| {
        let child = fork();
        if child == 0 {
            let mut event = OLD_EVENT;
            exit(must(set.wait_raw(&raw mut event as u64, 1, FOR_EVER)))
        }
        child
    });
    writer.give(1);
    for child in children {
        say(b"  one has heard ", (end_of(child) >> 8).into());
    }
}

fn main(start: Start) {
    match start.part {
        b"" => {
            block_only(only(SIGUSR1));
            title(b"many things in one set");
            everything(0);
            title(b"the same with EPOLLET");
            everything(EPOLLET);
            an_interval();
            gone_again();
            from_the_innermost()
        }
        b"others" => {
            closed_descriptors();
            a_child_adds();
            two_children()
        }
        _ => no_such_part(),
    }
}
