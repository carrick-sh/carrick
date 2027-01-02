#![no_std]
#![no_main]

//! sendfile(2) from a file into a pipe, and splice(2) between a file and a pipe and between two pipes, where tee(2) has to wait too. Without an argument it asks in `/a`, a tree in
//! memory, and `/b` is a second one that gets full. With `root` it asks in a folder of the container's own root.
//!
//! **What the pages don't say:** both calls sleep only as long as nothing at all has moved. From one pipe to another, `splice` waits for the first one
//! before it looks at the second. So it doesn't hear that nobody reads that any more. And `O_NONBLOCK` at one of the two is enough.
//!
//! **Not asked:** whether a pipe shows what is written to the file after its bytes have gone into the pipe. On Linux it does, and the page warns of it.
//!
//! Whoever has to sleep is seen asleep in `/proc` before anything happens to it, and is looked for there again after that. So nobody guesses.

mod shared;
mod shared_copies;
mod shared_files;
mod shared_in_call;
mod shared_proc;
mod shared_signals;
use core::sync::atomic::{AtomicU64, Ordering::SeqCst};
use shared::*;
use shared_copies::*;
use shared_files::*;
use shared_in_call::InCall;
use shared_signals::{
    Action, FCNTL, O_NONBLOCK, SIGUSR1, block_only, heard, how_many, only, send, until,
};

const SIGPIPE: u64 = 13;
/// Its sleep goes on after a handler: signal(7).
const SA_RESTART: u64 = 0x1000_0000;
/// `SPLICE_F_NONBLOCK`, and the three others that there are.
const DOESNT_WAIT: u64 = 2;
const THE_OTHERS: u64 = 1 | 4 | 8;
const TEE: u64 = number(276, 77);
const EVENTFD2: u64 = number(290, 19);
/// What a pipe holds.
const FULL: u64 = 16 * P;
/// What somebody wants who gets less.
const A_LOT: u64 = 100_000;

fn splices(from: u64, to: u64, len: u64) -> i64 {
    splices_if(from, to, len, 0)
}
fn splices_if(from: u64, to: u64, len: u64, flags: u64) -> i64 {
    call(SPLICE, [from, 0, to, 0, len, flags])
}
/// The same with the address of a place for each side, or 0.
fn splices_at(from: (u64, u64), to: (u64, u64), len: u64) -> i64 {
    call(SPLICE, [from.0, from.1, to.0, to.1, len, 0])
}
/// Another thread does it, and it sleeps when this comes back.
#[track_caller]
fn sleeps(from: u64, to: u64) -> InCall {
    InCall::new(SPLICE, [from, 0, to, 0, A_LOT, 0])
}
/// So many bytes are in a pipe: pipe(7).
#[track_caller]
fn inside(pipe: u64) -> i64 {
    const FIONREAD: u64 = 0x541b;
    let mut count = 0i32;
    must(call(IOCTL, [pipe, FIONREAD, &raw mut count as u64]));
    count.into()
}
/// Takes so many bytes out of a pipe, or stops. **It never waits:** if a call before it has gone wrong, nobody would ever come.
#[track_caller]
fn takes(pipe: u64, len: u64) {
    let there = inside(pipe);
    if there < len as i64 {
        stop(b"  there should be more in a pipe than ", there)
    }
    let mut bytes = [0u8; PAGE];
    let to = [pipe, bytes.as_mut_ptr() as u64, len.min(P)];
    whole(call(READ, to), len)
}
#[track_caller]
fn puts(pipe: u64, bytes: &[u8]) {
    let len = bytes.len() as u64;
    whole(call(WRITE, [pipe, bytes.as_ptr() as u64, len]), len)
}
/// A new pipe into which nothing more goes.
#[track_caller]
fn full_pipe() -> [u64; 2] {
    let pipe = pair(0);
    let bytes = memory(FULL);
    whole(call(WRITE, [pipe[1], bytes, FULL]), FULL);
    must(call(MUNMAP, [bytes, FULL]));
    pipe
}
#[track_caller]
fn closes<const N: usize>(all: [u64; N]) {
    for one in all {
        close(one)
    }
}
#[track_caller]
fn never_waits(end: u64) {
    const F_SETFL: u64 = 4;
    must(call(FCNTL, [end, F_SETFL, O_NONBLOCK]));
}
/// How many signals for a pipe without a reader have come since somebody last asked. No other one may.
#[track_caller]
fn say_signals() {
    say(b"    signals ", how_many());
    heard(|info, _| {
        if info.signal != SIGPIPE as i32 {
            stop(b"  another signal has come: ", info.signal.into())
        }
    })
}
/// This process sends itself a signal, and only the thread that sleeps can get it. A handler does nothing but count, and it has run when this comes
/// back.
#[track_caller]
fn disturbs(flags: u64, begins: impl FnOnce() -> InCall) -> InCall {
    Action::heard(flags).set(SIGUSR1);
    let one = begins();
    // That thread has begun without this.
    block_only(only(SIGUSR1));
    send(SIGUSR1);
    until(|| how_many() > 0);
    one
}
/// Nothing else has come.
#[track_caller]
fn is_disturbed() {
    say(b"    the handler has run ", how_many());
    heard(|_, _| ());
    block_only(0)
}

pub fn main(start: Start) {
    let names = Names::of(start);
    Action::heard(0).set(SIGPIPE);
    title(b"sendfile into a pipe:");
    file_into_a_pipe(&names, |from, to, place| {
        (SENDFILE, [to, from, place, A_LOT, 0, 0])
    });
    title(b"splice from a file into a pipe:");
    file_into_a_pipe(&names, |from, to, place| {
        (SPLICE, [from, place, to, 0, A_LOT, 0])
    });
    splice_is_refused(&names);
    pipe_into_a_file(&names);
    if names.are_in_memory() {
        pipe_into_a_full_tree()
    }
    pipe_into_a_pipe();
    a_pipe_ends();
    title(b"splice sleeps for room, and the first pipe ends meanwhile:");
    the_first_ends(sleeps);
    title(b"tee does:");
    the_first_ends(|from, to| InCall::new(TEE, [from, to, A_LOT, 0]));
    nobody_waits()
}

/// `of` gives the call for a file, a pipe and the address of a place or 0. It wants more than a pipe holds.
fn file_into_a_pipe(names: &Names, of: impl Fn(u64, u64, u64) -> (u64, [u64; 6])) {
    let at_once = |from, to, place| {
        let (number, args) = of(from, to, place);
        call(number, args)
    };
    let sleeps = |from, to, place| {
        let (number, args) = of(from, to, place);
        InCall::new(number, args)
    };
    let from = file_of(names.from, MUCH);
    let [out, into] = pair(0);
    say(b"  100000 bytes into an empty one ", at_once(from, into, 0));
    say(b"    the position ", position(from));
    say(b"    in it ", inside(out));
    title(b"  it's full, and somebody sleeps there:");
    let one = sleeps(from, into, 0);
    say(b"    the position ", position(from));
    let mut ten = [0u8; 10];
    let to = ten.as_mut_ptr() as u64;
    say(
        b"    somebody else reads the file ",
        call(READ, [from, to, 10]),
    );
    say(b"    the position ", position(from));
    takes(out, 100);
    say(
        b"    100 bytes are free, and it sleeps on ",
        one.waits().into(),
    );
    takes(out, P - 100);
    say(b"    a page is free ", one.answer());
    say(b"    the position ", position(from));
    say(b"    in it ", inside(out));
    title(b"  a signal comes:");
    let one = disturbs(0, || sleeps(from, into, 0));
    say(b"    it says ", one.answer());
    is_disturbed();
    say(b"    the position ", position(from));
    let one = disturbs(SA_RESTART, || sleeps(from, into, 0));
    say(b"    with SA_RESTART it sleeps on ", one.waits().into());
    is_disturbed();
    takes(out, P);
    say(b"    and a page is free ", one.answer());
    title(b"  with a place of its own:");
    static PLACE: AtomicU64 = AtomicU64::new(0);
    let place = &raw const PLACE as u64;
    goes_to(from, 7);
    PLACE.store(5000, SeqCst);
    let one = sleeps(from, into, place);
    takes(out, P);
    say(b"    it says ", one.answer());
    say(b"    the place ", PLACE.load(SeqCst) as i64);
    say(b"    the position ", position(from));
    let one = sleeps(from, into, place);
    close(out);
    say(b"    the last reader goes ", one.answer());
    say_signals();
    say(b"    the place ", PLACE.load(SeqCst) as i64);
    say(b"  nobody reads ", at_once(from, into, 0));
    say_signals();
    goes_to(from, MUCH);
    say(b"  nobody reads, and the file is at its end ", {
        at_once(from, into, 0)
    });
    say_signals();
    close(into);
    let [out, into] = pair(0);
    say(b"  the file is at its end ", at_once(from, into, 0));
    never_waits(into);
    goes_to(from, 0);
    say(b"  O_NONBLOCK, and there is room ", at_once(from, into, 0));
    say(b"    and then there is none ", at_once(from, into, 0));
    closes([out, into]);
    // All of it has come through a pipe, and is what it was.
    let to = file_of(names.to, 0);
    let [out, into] = pair(0);
    goes_to(from, P + 1);
    must(at_once(from, into, 0));
    let came = splices(out, to, MUCH);
    say(b"  and from the pipe into a file ", came);
    let right = has(to, 0, FULL - P, P + 1);
    say(b"    they are right ", right);
    closes([out, into, to, from])
}

fn splice_is_refused(names: &Names) {
    title(b"splice, and what it can't do:");
    let from = file_of(names.from, 10_000);
    let to = file_of(names.to, 0);
    let opened = |path, flags| must(open(path, flags));
    let only_read = opened(names.to, 0);
    let only_written = opened(names.from, O_WRONLY);
    let appends = opened(names.to, O_WRONLY | O_APPEND);
    let only_named = opened(names.from, O_PATH);
    let folder = opened(names.folder, 0);
    let made_up = opened(c"/proc/self/stat", 0);
    let zero = opened(c"/dev/zero", O_RDWR);
    let null = opened(c"/dev/null", O_RDWR);
    let counter = must(call(EVENTFD2, [0, 0]));
    let [out, into] = pair(0);
    puts(into, b"some bytes, and more than ten");
    for (words, from, to) in [
        (&b"  from a file to a file "[..], from, to),
        (b"  into the same pipe ", out, into),
        (b"  into a file that is open to append ", out, appends),
        (b"  into one that is open to read ", out, only_read),
        (b"  into a folder ", out, folder),
        (b"  into an eventfd ", out, counter),
        (b"  into the end where one reads ", from, out),
        (b"  out of the end where one writes ", into, to),
        (b"  from a file that is open to write ", only_written, into),
        (b"  from one that is open with O_PATH ", only_named, into),
        (b"  from a folder ", folder, into),
        (b"  from what isn't open ", NOBODY, into),
        (b"  into what isn't open ", out, NOBODY),
    ] {
        say(words, splices(from, to, 10));
    }
    let place = 0u64;
    let place = &raw const place as u64;
    let below = -1i64;
    let below = &raw const below as u64;
    for (words, from, to) in [
        (
            &b"  a place for the pipe that it's from "[..],
            (out, place),
            (to, 0),
        ),
        (
            b"  a place for the pipe that it goes to ",
            (from, 0),
            (into, place),
        ),
        (
            b"  a place below 0 in the first file ",
            (from, below),
            (into, 0),
        ),
        (b"  and in the second ", (out, 0), (to, below)),
        (
            b"  a place that nobody can read ",
            (from, NOWHERE),
            (into, 0),
        ),
    ] {
        say(words, splices_at(from, to, 10));
    }
    say(
        b"  a flag that nobody knows ",
        splices_if(from, into, 10, 16),
    );
    say(b"  nothing has gone in or out ", is(inside(out), 29));
    title(b"and what it can:");
    say(b"  0 bytes ", splices(out, to, 0));
    say(b"  0 bytes from a file to a file ", splices(from, to, 0));
    say(b"  from /dev/zero ", splices(zero, into, 10));
    say(b"  from a made-up file ", splices(made_up, into, 10));
    say(b"  into /dev/null ", splices(out, null, 10));
    say(
        b"  the other three flags ",
        splices_if(from, into, 10, THE_OTHERS),
    );
    closes([from, to, only_read, only_written, appends, only_named]);
    closes([folder, made_up, zero, null, counter, out, into])
}

fn pipe_into_a_file(names: &Names) {
    title(b"splice from a pipe into a file:");
    let to = file_of(names.to, 0);
    let [out, into] = pair(0);
    let one = sleeps(out, to);
    title(b"  the pipe is empty, and somebody sleeps there:");
    puts(into, b"hello");
    say(b"    five bytes come ", one.answer());
    say(b"    the position ", position(to));
    say(b"    the last one is ", byte_at(to, 4));
    let one = disturbs(0, || sleeps(out, to));
    say(b"    a signal comes ", one.answer());
    is_disturbed();
    let one = sleeps(out, to);
    close(into);
    say(b"    the last writer goes ", one.answer());
    close(out);
    let [out, into] = pair(0);
    puts(into, b"hello, you");
    let mut place = 100u64;
    let at = &raw mut place as u64;
    say(
        b"  with a place of its own ",
        splices_at((out, 0), (to, at), 4),
    );
    // SAFETY: it's a number of ours, and the kernel has written it meanwhile.
    say(b"    the place ", unsafe {
        (at as *const i64).read_volatile()
    });
    say(b"    the position ", position(to));
    say(b"    the file is as long as ", length(to));
    say(b"    still in the pipe ", inside(out));
    closes([out, into, to])
}

fn pipe_into_a_full_tree() {
    title(b"splice into a tree that has room for one more page:");
    let full = fills_all_but(c"/b/full", 1);
    let to = file_of(c"/b/to", 0);
    let [out, into] = full_pipe();
    // If a write above was refused for another reason, there is more room, and the first call takes all. Then nobody would ever bring the second one any more.
    never_waits(out);
    say(b"  100000 bytes ", splices(out, to, A_LOT));
    say(b"    still in the pipe ", inside(out));
    say(b"  once more ", splices(out, to, A_LOT));
    say(b"    still in the pipe ", inside(out));
    closes([out, into, to, full])
}

fn pipe_into_a_pipe() {
    title(b"splice from a pipe into another one:");
    let [a, into_a] = pair(0);
    let [b, into_b] = pair(0);
    title(b"  both are empty, and somebody sleeps:");
    let one = sleeps(a, into_b);
    puts(into_a, b"hello");
    say(b"    five bytes come ", one.answer());
    say(b"    in the first ", inside(a));
    say(b"    in the second ", inside(b));
    let one = disturbs(0, || sleeps(a, into_b));
    say(b"    a signal comes ", one.answer());
    is_disturbed();
    closes([a, into_a, b, into_b]);
    let [a, into_a] = full_pipe();
    let [b, into_b] = pair(0);
    say(b"  5000 bytes of 65536 ", splices(a, into_b, 5000));
    say(b"    in the first ", inside(a));
    say(b"    in the second ", inside(b));
    say(b"  as many as there are ", splices(a, into_b, A_LOT));
    say(b"    in the first ", inside(a));
    say(b"    in the second ", inside(b));
    closes([a, into_a, b, into_b]);
    title(b"  the second one is full, and somebody sleeps:");
    let [a, into_a] = pair(0);
    let [b, into_b] = full_pipe();
    puts(into_a, b"hello");
    let one = sleeps(a, into_b);
    say(b"    in the first ", inside(a));
    takes(a, 5);
    say(
        b"    a reader takes that, and it sleeps on ",
        one.waits().into(),
    );
    takes(b, P);
    say(b"    there is room, and it sleeps on ", one.waits().into());
    puts(into_a, b"again!");
    say(b"    six bytes come ", one.answer());
    closes([a, into_a, b, into_b]);
    let [a, into_a] = pair(0);
    let [b, into_b] = full_pipe();
    puts(into_a, b"hello");
    let one = sleeps(a, into_b);
    takes(b, 100);
    say(
        b"    100 bytes are free, and it sleeps on ",
        one.waits().into(),
    );
    takes(b, P - 100);
    say(b"    a page is free ", one.answer());
    closes([a, into_a, b, into_b])
}

fn a_pipe_ends() {
    title(b"from a pipe into another one, and one of them ends:");
    let [a, into_a] = pair(0);
    let [b, into_b] = full_pipe();
    puts(into_a, b"hello");
    let one = sleeps(a, into_b);
    close(b);
    say(
        b"  it sleeps for room, and the last reader goes ",
        one.answer(),
    );
    say_signals();
    say(b"    in the first ", inside(a));
    closes([a, into_a, into_b]);
    let [a, into_a] = pair(0);
    let [b, into_b] = pair(0);
    let one = sleeps(a, into_b);
    close(b);
    say(
        b"  it sleeps for bytes, the last reader goes, and it sleeps on ",
        one.waits().into(),
    );
    close(into_a);
    say(b"    the first one ends ", one.answer());
    say_signals();
    closes([a, into_b]);
    let [a, into_a] = pair(0);
    let [b, into_b] = pair(0);
    close(b);
    let one = sleeps(a, into_b);
    title(b"  nobody reads the second one, and somebody sleeps at the first:");
    puts(into_a, b"hello");
    say(b"    five bytes come ", one.answer());
    say_signals();
    say(b"    in the first ", inside(a));
    closes([a, into_a, into_b]);
    let [a, into_a] = pair(0);
    let [b, into_b] = pair(0);
    puts(into_a, b"hello");
    close(into_a);
    say(b"  the first one has ended, with five bytes ", {
        splices(a, into_b, A_LOT)
    });
    say(b"    and then ", splices(a, into_b, A_LOT));
    close(b);
    say(b"    and then nobody reads ", splices(a, into_b, A_LOT));
    say_signals();
    closes([a, into_b])
}

/// It has found bytes, and then somebody else takes them. Whatever it does after that, this ends: nobody reads the second pipe in the end.
fn the_first_ends(begins: impl Fn(u64, u64) -> InCall) {
    let [a, into_a] = pair(0);
    let [b, into_b] = full_pipe();
    puts(into_a, b"hello");
    let one = begins(a, into_b);
    takes(a, 5);
    close(into_a);
    say(
        b"  a reader takes all, the last writer goes, and it sleeps on ",
        one.waits().into(),
    );
    takes(b, P);
    let sleeps_on = one.waits();
    say(b"    there is room, and it sleeps on ", sleeps_on.into());
    say(b"    in the second ", inside(b));
    close(b);
    say(b"    it says ", one.answer());
    say_signals();
    closes([a, into_b])
}

fn nobody_waits() {
    title(b"splice that mustn't wait:");
    let null = must(open(c"/dev/null", O_RDWR));
    let [out, into] = pair(0);
    say(b"  from an empty pipe, with the flag ", {
        splices_if(out, null, 10, DOESNT_WAIT)
    });
    never_waits(out);
    say(b"  the same with O_NONBLOCK ", splices(out, null, 10));
    closes([null, out, into]);
    for (words, is_full) in [
        (&b"  from an empty pipe into an empty one:"[..], false),
        (b"  from one with five bytes into a full one:", true),
    ] {
        title(words);
        for which in 0..3 {
            let [a, into_a] = pair(0);
            let [b, into_b] = if is_full { full_pipe() } else { pair(0) };
            if is_full {
                puts(into_a, b"hello")
            }
            let (words, flags) = match which {
                0 => (&b"    the flag "[..], DOESNT_WAIT),
                1 => {
                    never_waits(a);
                    (&b"    O_NONBLOCK at the first "[..], 0)
                }
                _ => {
                    never_waits(into_b);
                    (&b"    O_NONBLOCK at the second "[..], 0)
                }
            };
            say(words, splices_if(a, into_b, 10, flags));
            closes([a, into_a, b, into_b])
        }
    }
}
