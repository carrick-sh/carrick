#![no_std]
#![no_main]

//! write(2) and pipe(7): somebody writes into a pipe that nobody can read any more. EPIPE, and SIGPIPE. Real Linux says what the pages
//! leave open: which mistake wins, and what becomes of a `write` that has written a part already.
//!
//! - `sigpipe` asks processes with one thread.
//! - `sigpipe threads` asks which thread of a process the signal is for.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SIGPIPE: u64 = 13;
const EPIPE: i64 = -32;
const WRITEV: u64 = number(20, 66);
const SA_RESTART: u64 = 0x1000_0000;
const F_SETFL: u64 = 4;

fn write(writer: &Writer, at: u64, len: u64) -> i64 {
    call(WRITE, [writer.descriptor(), at, len])
}
/// Eight bytes of its own.
fn eight(writer: &Writer) -> i64 {
    let some = [7u8; 8];
    write(writer, some.as_ptr() as u64, 8)
}
/// The writing end of a pipe that nobody can read.
fn broken() -> Writer {
    let (reader, writer) = Pipe::ends();
    reader.close();
    writer
}
/// Writes until there is no room, and says how much that was. From then on, a `write` waits.
#[track_caller]
fn fill(writer: &Writer) -> i64 {
    must(call(FCNTL, [writer.descriptor(), F_SETFL, O_NONBLOCK]));
    let page = [0u8; PAGE];
    let mut all = 0;
    loop {
        let some = write(writer, page.as_ptr() as u64, PAGE as u64);
        if some <= 0 {
            break;
        }
        all += some
    }
    must(call(FCNTL, [writer.descriptor(), F_SETFL, 0]));
    all
}

fn what_the_signal_does() {
    let writer = broken();
    title(b"SIGPIPE");
    let child = fork();
    if child == 0 {
        eight(&writer);
        exit(5)
    }
    say(b"  by default, a child ends with ", end_of(child).into());
    Action::plain(IGNORE).set(SIGPIPE);
    say(b"  it's ignored ", eight(&writer));
    say(b"    once more ", eight(&writer));
    Action::plain(DEFAULT).set(SIGPIPE);
    block_only(only(SIGPIPE));
    say(b"  it's blocked ", eight(&writer));
    say_set(b"    waiting ", waiting());
    // That takes it away.
    Action::plain(IGNORE).set(SIGPIPE);
    say_set(b"    ignored now, so waiting ", waiting());
    block_only(NONE_AT_ALL);
    let me = must(call(GETPID, []));
    for (words, flags) in [
        (&b"  a handler "[..], 0),
        (b"  a handler with SA_RESTART ", SA_RESTART),
    ] {
        Action::heard(flags).set(SIGPIPE);
        say(words, eight(&writer));
        say(b"    heard ", how_many());
        heard(|info, _| info.say(me));
    }
}
/// From here on, a handler counts them.
fn which_writes() {
    let writer = broken();
    let page = [0u8; PAGE];
    let good = page.as_ptr() as u64;
    let nonblocking = broken();
    must(call(FCNTL, [nonblocking.descriptor(), F_SETFL, O_NONBLOCK]));
    title(b"nobody can read. What is written, and how many signals come");
    for (words, writer, at, len) in [
        (&b"  nothing "[..], &writer, good, 0),
        (b"  a byte ", &writer, good, 1),
        (b"  a page ", &writer, good, PAGE as u64),
        (b"  8 bytes from nowhere ", &writer, NOWHERE, 8),
        (b"  nothing from nowhere ", &writer, NOWHERE, 0),
        (b"  8 bytes of the kernel ", &writer, KERNELS, 8),
        (b"  with O_NONBLOCK ", &nonblocking, good, 8),
    ] {
        say(words, write(writer, at, len));
        say(b"    signals ", how_many());
        heard(|_, _| ());
    }
    let two = [good, 4, good, 4];
    say(
        b"  writev ",
        call(WRITEV, [writer.descriptor(), two.as_ptr() as u64, 2]),
    );
    say(b"    signals ", how_many());
    heard(|_, _| ());
    title(b"somebody can read still");
    let (reader, writer) = Pipe::ends();
    let second = Reader(must(call(DUP, [reader.descriptor()])));
    reader.close();
    say(b"  a second descriptor of this process ", eight(&writer));
    let pipe = Pipe::new();
    let child = fork();
    if child == 0 {
        pipe.reader().wait();
        exit(0)
    }
    second.close();
    say(b"  a child ", eight(&writer));
    pipe.writer().give(1);
    ended(child, 0);
    say(b"  the child has gone ", eight(&writer));
    say(b"    signals ", how_many());
    heard(|_, _| ());
    title(b"it was full before, and nobody can read any more");
    let (reader, writer) = Pipe::ends();
    fill(&writer);
    must(call(FCNTL, [writer.descriptor(), F_SETFL, O_NONBLOCK]));
    say(b"  with O_NONBLOCK, and somebody can ", eight(&writer));
    reader.close();
    say(b"  nobody can ", eight(&writer));
    say(b"    signals ", how_many());
    heard(|_, _| ());
}
/// A `write` waits for room, and the last one who could read goes.
fn while_one_waits() {
    title(b"a write waits, and the last one who could read goes");
    let room = {
        let (_reader, writer) = Pipe::ends();
        fill(&writer)
    };
    /// More than a pipe has room for. It's all 0.
    static mut MANY: Memory<{ 40 * PAGE }> = Memory([0; 40 * PAGE]);
    let many = &raw const MANY as u64;
    for (words, first, len) in [
        (&b"  the pipe was full before "[..], true, 8),
        (b"  it has written a part ", false, 40 * PAGE as u64),
    ] {
        let (reader, writer) = Pipe::ends();
        if first {
            fill(&writer);
        }
        let child = fork();
        if child == 0 {
            // It has the last reading end. As soon as the pipe is full, it goes. Its parent may wait then, or not yet.
            let full = |writer: u64| {
                const POLLOUT: u64 = 4;
                let mut one = writer | POLLOUT << 32;
                let at_once = [0u64; 2];
                must(call(
                    PPOLL,
                    [&raw mut one as u64, 1, at_once.as_ptr() as u64],
                )) == 0
            };
            until(|| full(writer.descriptor()));
            exit(0)
        }
        reader.close();
        let answer = write(&writer, many, len);
        // What a pipe has room for is for the machine to say.
        let all = answer == room;
        // The child goes once the pipe is full, and it isn't.
        if !all && answer != EPIPE {
            stop(b"  the pipe isn't full: ", answer)
        }
        say(words, if answer > 0 { all.into() } else { answer });
        say(b"    signals ", how_many());
        heard(|_, _| ());
        ended(child, 0);
    }
    title(b"two children wait");
    let (reader, writer) = Pipe::ends();
    fill(&writer);
    let ready = Together::new();
    let children = [(); 2].map(|()| {
        let child = fork();
        if child == 0 {
            Action::plain(IGNORE).set(SIGPIPE);
            must(call(CLOSE, [reader.descriptor()]));
            ready.add();
            exit((-eight(&writer)) as u64)
        }
        child
    });
    // So the parent has the last reading end, and closes it when both are about to write. The answer is the same if one of them isn't
    // asleep yet, but then the question is an easier one. So they get some time.
    until(|| ready.get() == 2);
    let end = time_by(MONOTONIC) + 2_000_000;
    until(|| time_by(MONOTONIC) >= end);
    reader.close();
    for child in children {
        say(b"  a write has the error ", (end_of(child) >> 8).into());
    }
}
/// The signal is for the thread that writes, and not for its process.
fn which_thread() {
    title(b"a second thread writes, and both block SIGPIPE");
    block_only(only(SIGPIPE));
    extern "C" fn second(writer: u64) {
        say(b"  its write ", eight(&Writer(writer)));
        say_set(b"  waiting for it ", waiting());
    }
    Thread::new(second, broken().descriptor()).join();
    say_set(b"  waiting for the first one ", waiting());
    block_only(NONE_AT_ALL);
    say(b"  signals that come to the first one ", how_many());
}

fn main(start: Start) {
    block_only(NONE_AT_ALL);
    match start.part {
        b"" => {
            what_the_signal_does();
            which_writes();
            while_one_waits()
        }
        b"threads" => {
            Action::heard(0).set(SIGPIPE);
            which_thread()
        }
        _ => no_such_part(),
    }
}
