#![no_std]
#![no_main]

//! epoll(7), EPOLLET: a program hears of a change once, and not again while things stay as they are. So an event loop hangs if one edge
//! never comes. The page says what a program should do about it, and little about what makes an edge. Real Linux has answered that for a
//! pipe that was full, for things that nobody has read yet, and for timers and signals that come again.
//!
//! Two edges before anybody asks are told as one. What becomes of an edge that several threads wait for is for `epoll_sets others`.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const F_SETPIPE_SZ: u64 = 1031;
const EVENTFD2: u64 = number(290, 19);
const TIMERFD_CREATE: u64 = number(283, 85);
const TIMERFD_SETTIME: u64 = number(286, 86);
const SOCKETPAIR: u64 = number(53, 199);

/// What is watched, and its set.
struct Watched {
    set: Epoll,
    descriptor: u64,
}
impl Watched {
    #[track_caller]
    fn new(descriptor: u64, events: u32) -> Watched {
        let set = Epoll::new();
        set.add(descriptor, events | EPOLLET, 1);
        Watched { set, descriptor }
    }
    /// What it tells now, or 0.
    #[track_caller]
    fn events(&self, time: u64) -> i64 {
        let mut event = OLD_EVENT;
        match self.set.wait_raw(&raw mut event as u64, 1, time) {
            0 => 0,
            1 => { event.events }.into(),
            answer => stop(b"  epoll_pwait says ", answer),
        }
    }
    /// The edge, and whether it comes once more though nothing has happened.
    #[track_caller]
    fn say(&self, words: &[u8]) {
        self.say_within(words, AT_ONCE)
    }
    #[track_caller]
    fn say_within(&self, words: &[u8], time: u64) {
        say(words, self.events(time));
        let again = self.events(AT_ONCE);
        if again != 0 {
            say(b"    and once more ", again)
        }
    }
    #[track_caller]
    fn end(self) {
        self.set.close();
        must(call(CLOSE, [self.descriptor]));
    }
}

static mut PIECE: Memory<PAGE> = Memory([1; PAGE]);
/// How many bytes it takes until there is no more room, or gives until there are none. The descriptor doesn't wait.
#[track_caller]
fn all(does: u64, descriptor: u64) -> u64 {
    let mut bytes = 0;
    loop {
        match call(does, [descriptor, &raw mut PIECE as u64, PAGE as u64]) {
            -11 => break bytes,
            0 => stop(b"  nothing more comes, and the other end has gone ", 0),
            answer => bytes += must(answer),
        }
    }
}
#[track_caller]
fn gives(descriptor: u64, number: u64) {
    must(call(WRITE, [descriptor, &raw const number as u64, 8]));
}
#[track_caller]
fn takes(descriptor: u64) {
    let mut number = 0u64;
    must(call(READ, [descriptor, &raw mut number as u64, 8]));
}
/// Two descriptors that don't wait: for reading and for writing.
#[track_caller]
fn pipe() -> [u64; 2] {
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64, O_NONBLOCK]));
    ends.map(u64::from)
}

fn room() {
    title(b"a pipe's writing end, EPOLLOUT");
    let [reader, writer] = pipe();
    let is = Watched::new(writer, EPOLLOUT);
    is.say(b"  it's empty ");
    let size = all(WRITE, writer);
    is.say(b"  it's full ");
    must(call(READ, [reader, &raw mut PIECE as u64, PAGE as u64]));
    is.say(b"  somebody has read a page ");
    all(WRITE, writer);
    is.say(b"  it's full again ");
    say(
        b"  somebody has read everything ",
        (all(READ, reader) == size).into(),
    );
    is.say(b"    now ");
    all(WRITE, writer);
    all(READ, reader);
    is.say(b"  it was full, and somebody has read everything ");
    is.end();
    must(call(CLOSE, [reader]));
    new_sizes();

    title(b"a stream's end, EPOLLOUT");
    const AF_UNIX: u64 = 1;
    const SOCK_STREAM: u64 = 1;
    let mut ends = [0u32; 2];
    must(call(
        SOCKETPAIR,
        [AF_UNIX, SOCK_STREAM | O_NONBLOCK, 0, &raw mut ends as u64],
    ));
    let [reader, writer] = ends.map(u64::from);
    let is = Watched::new(writer, EPOLLOUT);
    is.say(b"  it's empty ");
    let size = all(WRITE, writer);
    is.say(b"  it's full ");
    say(
        b"  somebody has read everything ",
        (all(READ, reader) == size).into(),
    );
    is.say(b"    now ");
    is.end();
    must(call(CLOSE, [reader]));

    title(b"an eventfd, EPOLLOUT");
    const MOST: u64 = u64::MAX - 1;
    let eventfd = must(call(EVENTFD2, [0, O_NONBLOCK]));
    let is = Watched::new(eventfd, EPOLLOUT);
    is.say(b"  it's 0 ");
    gives(eventfd, MOST);
    is.say(b"  it has the greatest number ");
    takes(eventfd);
    is.say(b"  somebody has read ");
    is.end();
}

/// fcntl(2) has what `F_SETPIPE_SZ` does to a pipe, and not what whoever watches it hears of that.
fn new_sizes() {
    title(b"a pipe with room, EPOLLOUT, and somebody sets its size");
    let [reader, writer] = pipe();
    let is = Watched::new(writer, EPOLLOUT);
    is.say(b"  it's empty ");
    let set = |words: &[u8], pages: usize| {
        must(call(FCNTL, [writer, F_SETPIPE_SZ, (pages * PAGE) as u64]));
        is.say(words)
    };
    set(b"  room for 32 pages ", 32);
    set(b"  room for 32 pages once more ", 32);
    set(b"  room for 2 pages ", 2);
    must(call(WRITE, [writer, &raw const PIECE as u64, PAGE as u64]));
    is.say(b"  one of them is full ");
    set(b"  room for 1 page, which is full ", 1);
    set(b"  room for 1 page once more ", 1);
    set(b"  room for 2 pages ", 2);
    is.end();
    must(call(CLOSE, [reader]));

    title(b"the same, EPOLLIN");
    let [reader, writer] = pipe();
    let is = Watched::new(reader, EPOLLIN);
    must(call(WRITE, [writer, &raw const PIECE as u64, 1]));
    is.say(b"  somebody has written ");
    must(call(FCNTL, [writer, F_SETPIPE_SZ, 32 * PAGE as u64]));
    is.say(b"  room for 32 pages ");
    is.end();
    must(call(CLOSE, [writer]));
}

/// Something is there still, and more comes.
fn more() {
    title(b"a pipe's reading end, EPOLLIN, and nobody reads");
    let [reader, writer] = pipe();
    let is = Watched::new(reader, EPOLLIN);
    is.say(b"  it's empty ");
    for words in [
        &b"  somebody writes "[..],
        b"  once more ",
        b"  a third time ",
    ] {
        gives(writer, 1);
        is.say(words);
    }
    gives(writer, 1);
    gives(writer, 1);
    is.say(b"  twice before the set is asked ");
    all(READ, reader);
    is.say(b"  somebody has read everything ");
    must(call(CLOSE, [writer]));
    is.say(b"  nobody can write any more ");
    is.end();

    title(b"an eventfd, EPOLLIN, and nobody reads");
    let eventfd = must(call(EVENTFD2, [0, O_NONBLOCK]));
    let is = Watched::new(eventfd, EPOLLIN);
    is.say(b"  it's 0 ");
    for words in [
        &b"  somebody writes "[..],
        b"  once more ",
        b"  a third time ",
    ] {
        gives(eventfd, 1);
        is.say(words);
    }
    takes(eventfd);
    is.say(b"  somebody has read ");
    gives(eventfd, 1);
    is.say(b"  somebody writes ");
    is.end();

    each_call_of_an_eventfd();

    title(b"a timer that nobody reads");
    let timer = must(call(TIMERFD_CREATE, [MONOTONIC, O_NONBLOCK]));
    let is = Watched::new(timer, EPOLLIN);
    is.say(b"  it isn't set ");
    for words in [
        &b"  its time comes "[..],
        b"  it's set again, and its time comes ",
    ] {
        const ABSTIME: u64 = 1;
        // Its time has long passed, so it comes at once.
        let long_ago = [0u64, 0, 0, 1];
        must(call(
            TIMERFD_SETTIME,
            [timer, ABSTIME, long_ago.as_ptr() as u64],
        ));
        is.say_within(words, FOR_EVER);
    }
    is.end();

    title(b"signals that nobody reads");
    let both = only(SIGUSR1) | only(SIGUSR2);
    block_only(both);
    let signals = must(call(
        SIGNALFD4,
        [u64::MAX, &raw const both as u64, SET_LEN, O_NONBLOCK],
    ));
    let is = Watched::new(signals, EPOLLIN);
    is.say(b"  none has come ");
    send(SIGUSR1);
    is.say(b"  SIGUSR1 comes ");
    send(SIGUSR2);
    is.say(b"  SIGUSR2 comes ");
    is.end();
}

/// Which calls are an edge, also if they change nothing that a program could see.
fn each_call_of_an_eventfd() {
    const EFD_SEMAPHORE: u64 = 1;
    for (words, events) in [
        (
            &b"an eventfd that gives one at a time, EPOLLIN"[..],
            EPOLLIN,
        ),
        (b"the same, EPOLLOUT", EPOLLOUT),
    ] {
        title(words);
        let eventfd = must(call(EVENTFD2, [2, O_NONBLOCK | EFD_SEMAPHORE]));
        let is = Watched::new(eventfd, events);
        is.say(b"  it's 2 ");
        gives(eventfd, 0);
        is.say(b"  somebody writes 0 ");
        takes(eventfd);
        is.say(b"  somebody reads, and 1 is left ");
        takes(eventfd);
        is.say(b"  somebody reads, and nothing is left ");
        let mut number = 0u64;
        let read = call(READ, [eventfd, &raw mut number as u64, 8]);
        say(b"  somebody reads once more ", read);
        is.say(b"    and then ");
        gives(eventfd, 0);
        is.say(b"  somebody writes 0, and there is nothing ");
        gives(eventfd, u64::MAX - 1);
        is.say(b"  it has the greatest number ");
        let one = 1u64;
        let write = call(WRITE, [eventfd, &raw const one as u64, 8]);
        say(b"  somebody writes, and it has no room ", write);
        is.say(b"    and then ");
        is.end();
    }
}

/// Each set has its own edges.
fn two_sets() {
    title(b"two sets watch the same pipe");
    let [reader, writer] = pipe();
    let is = [(); 2].map(|()| Watched::new(reader, EPOLLIN));
    gives(writer, 1);
    is[0].say(b"  somebody writes. The first set says ");
    gives(writer, 1);
    is[0].say(b"  once more. The first set says ");
    is[1].say(b"    the second one ");
    title(b"  one set has the reading end twice, by two numbers");
    let second = must(call(DUP, [reader]));
    is[0].set.add(second, EPOLLIN | EPOLLET, 2);
    is[0]
        .set
        .say(b"  as soon as it has the second ", 8, AT_ONCE);
    is[0].set.say(b"    once more ", 8, AT_ONCE);
    gives(writer, 1);
    is[0].set.say(b"  somebody writes ", 8, AT_ONCE);
    is[0].set.say(b"    once more ", 8, AT_ONCE);
}

fn main(start: Start) {
    match start.part {
        b"" => {
            room();
            more();
            two_sets();
        }
        _ => no_such_part(),
    }
}
