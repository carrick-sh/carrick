#![no_std]
#![no_main]

//! Several threads that change one table of descriptors at the same moment. dup(2) says that `dup3` closes and uses a number again in one
//! step, open(2) that a new number is the lowest that is free, and that O_CLOEXEC is there so that no other thread's `fork` and `execve`
//! hand a file on by accident. Here all of that happens at once, and nobody may ever see something in between.
//!
//! - `descriptors_beside` asks about threads that take numbers, change them and close them.
//! - `descriptors_beside exec` asks what a new program has got.
//! - `descriptors_beside looks` is that new program: it ends with how many descriptors it has beside the first three.
//!
//! A call counts if it has begun while another one had begun and wasn't done, seen from this program. Most of the time both are in the kernel
//! then. No program can know it any better.
//!
//! What a child has of a pipe that another thread is just making is open: it may have one end. So nobody asks for that.

use core::sync::atomic::{AtomicI64, AtomicU64, Ordering};

mod shared;
mod shared_meet;
mod shared_signals;
use shared::*;
use shared_meet::*;
use shared_signals::*;

const DUP3: u64 = number(292, 24);
const IOCTL: u64 = number(16, 29);
const EBADF: i64 = -9;
const F_GETFD: u64 = 1;
const F_DUPFD_CLOEXEC: u64 = 1030;
const O_CLOEXEC: u64 = 0x8_0000;

/// Counts something that shouldn't be.
struct Wrong(AtomicU64);
impl Wrong {
    const NOTHING: Wrong = Wrong(AtomicU64::new(0));
    fn unless(&self, is_right: bool) {
        self.0.fetch_add(u64::from(!is_right), Ordering::SeqCst);
    }
    /// How many there are. The next one begins with none.
    fn say(&self, words: &[u8]) {
        say(words, self.0.swap(0, Ordering::SeqCst) as i64)
    }
}
static STOP: AtomicU64 = AtomicU64::new(0);
fn goes_on() -> bool {
    STOP.load(Ordering::SeqCst) == 0
}
static CALLS: Beside = Beside::new();

/// The number that always has a file, and the next one, which is the lowest that is free.
static NUMBER: AtomicU64 = AtomicU64::new(0);
static NEXT: AtomicU64 = AtomicU64::new(0);
/// Two files for it.
static FILES: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static CHANGES: Wrong = Wrong::NOTHING;
static LOOKS: Wrong = Wrong::NOTHING;
static TAKES: Wrong = Wrong::NOTHING;
extern "C" fn changes(_: u64) {
    let number = NUMBER.load(Ordering::SeqCst);
    while goes_on() {
        for file in &FILES {
            let args = [file.load(Ordering::SeqCst), number, 0];
            CHANGES.unless(CALLS.does(|| call(DUP3, args)) == number as i64)
        }
    }
}
/// The number has a file.
fn is_there() -> bool {
    call(FCNTL, [NUMBER.load(Ordering::SeqCst), F_GETFD]) == 0
}
extern "C" fn looks(_: u64) {
    while goes_on() {
        LOOKS.unless(CALLS.does(is_there))
    }
}
extern "C" fn takes_the_next(_: u64) {
    let next = NEXT.load(Ordering::SeqCst);
    while goes_on() {
        let got = must(CALLS.does(|| call(DUP, [0])));
        TAKES.unless(got == next);
        must(call(CLOSE, [got]));
    }
}
fn another_file_for_a_number() {
    title(b"one thread puts another file to a number with dup3, again and again");
    let (reader, writer) = Pipe::ends();
    FILES[0].store(reader.0, Ordering::SeqCst);
    FILES[1].store(writer.0, Ordering::SeqCst);
    // The lowest that is free. So the one after it would be this, if this ever were free.
    NUMBER.store(must(call(DUP, [0])), Ordering::SeqCst);
    NEXT.store(must(call(DUP, [0])), Ordering::SeqCst);
    must(call(CLOSE, [NEXT.load(Ordering::SeqCst)]));
    let children = Wrong::NOTHING;
    until_met(200, 1, |_| {
        STOP.store(0, Ordering::SeqCst);
        let threads = [changes, looks, takes_the_next].map(|does| Thread::new(does, 0));
        for _ in 0..20 {
            let child = fork();
            if child == 0 {
                exit(is_there().into())
            }
            children.unless(end_of(child) == 1 << 8)
        }
        STOP.store(1, Ordering::SeqCst);
        threads.into_iter().for_each(Thread::join);
        CALLS.met()
    });
    CHANGES.say(b"  so many of its calls had another answer than the number ");
    LOOKS.say(b"  so often another thread found no file there ");
    children.say(b"  so many children found none ");
    TAKES.say(b"  so often a new descriptor had another number than the next one ");
    must(call(CLOSE, [NUMBER.load(Ordering::SeqCst)]));
    reader.close();
    writer.close();
}

/// Whether somebody has this number.
static OWNED: [AtomicU64; 64] = [const { AtomicU64::new(0) }; 64];
static NUMBERS: Wrong = Wrong::NOTHING;
static PIPES: Wrong = Wrong::NOTHING;
static CLOSES: Wrong = Wrong::NOTHING;
fn owned(descriptor: u64) -> &'static AtomicU64 {
    match OWNED.get(descriptor as usize) {
        Some(owned) => owned,
        None => stop(b"  so high a number is a surprise: ", descriptor as i64),
    }
}
/// It makes a pipe, and has one end twice. Nobody else may have one of these numbers, nor hear what it says.
extern "C" fn makes_and_closes(thread: u64) {
    for round in 0..200 {
        let mut ends = [0u32; 2];
        let args = [ends.as_mut_ptr() as u64, 0];
        must(CALLS.does(|| call(PIPE2, args)));
        let [reader, writer] = ends.map(u64::from);
        let twice = must(CALLS.does(|| call(DUP, [writer])));
        let all = [reader, writer, twice];
        for one in all {
            NUMBERS.unless(owned(one).swap(1, Ordering::SeqCst) == 0)
        }
        let words = (thread * 1000 + round) as i64;
        Writer(twice).give(words);
        PIPES.unless(Reader(reader).take() == words);
        for one in all {
            owned(one).store(0, Ordering::SeqCst);
            CLOSES.unless(CALLS.does(|| call(CLOSE, [one])) == 0)
        }
    }
}
fn nobody_has_a_number_twice() {
    title(b"four threads make pipes, and close them again");
    let lowest = must(call(DUP, [0]));
    must(call(CLOSE, [lowest]));
    until_met(200, 1, |_| {
        let threads = [0, 1, 2, 3].map(|thread| Thread::new(makes_and_closes, thread));
        threads.into_iter().for_each(Thread::join);
        CALLS.met()
    });
    NUMBERS.say(b"  so often two had the same number ");
    PIPES.say(b"  so often one heard something else than it had said ");
    CLOSES.say(b"  so many calls of close have failed ");
    let now = must(call(DUP, [0]));
    say(
        b"  then the lowest free number is the same as before ",
        (now == lowest).into(),
    );
    must(call(CLOSE, [now]));
}

/// ioctl(2), FIONREAD: so many bytes are in the pipe.
#[track_caller]
fn in_it(reader: &Reader) -> u64 {
    const FIONREAD: u64 = 0x541b;
    let mut count = 0u32;
    must(call(IOCTL, [reader.0, FIONREAD, &raw mut count as u64]));
    count.into()
}
/// Takes everything until nobody can write any more, and says how much that was.
#[track_caller]
fn all_of_it(reader: &Reader) -> i64 {
    let mut some = [0u8; PAGE];
    let mut count = 0;
    loop {
        match must(call(
            READ,
            [reader.0, some.as_mut_ptr() as u64, PAGE as u64],
        )) {
            0 => return count,
            more => count += more as i64,
        }
    }
}
/// A `write` is about twice as much as a pipe has room for. It has done half its work, and then its number is closed.
fn a_number_in_use_goes() {
    const LEN: u64 = 0x2_0000;
    static WRITER: AtomicU64 = AtomicU64::new(0);
    static FROM: AtomicU64 = AtomicU64::new(0);
    static ANSWER: AtomicI64 = AtomicI64::new(0);
    extern "C" fn writes(_: u64) {
        let args = [&WRITER, &FROM].map(|one| one.load(Ordering::SeqCst));
        ANSWER.store(call(WRITE, [args[0], args[1], LEN]), Ordering::SeqCst)
    }
    title(b"a thread writes 131,072 bytes to a pipe, and half of them are there. Another thread");
    let args = [0, LEN, 3, 0x22, u64::MAX, 0];
    FROM.store(must(call(MMAP, args)), Ordering::SeqCst);
    for (words, has_another) in [
        (&b"  closes the number that it writes to"[..], false),
        (b"  puts another pipe to that number", true),
    ] {
        title(words);
        let (reader, writer) = Pipe::ends();
        let (another, its_writer) = Pipe::ends();
        WRITER.store(writer.0, Ordering::SeqCst);
        let thread = Thread::new(writes, 0);
        until(|| in_it(&reader) == LEN / 2);
        if has_another {
            must(call(DUP3, [its_writer.0, writer.0, 0]));
        } else {
            must(call(CLOSE, [writer.0]));
        }
        // It ends when nobody has the pipe for writing any more. The thread in its call still has it.
        say(
            b"    so many bytes come before the end ",
            all_of_it(&reader),
        );
        thread.join();
        say(b"    the call says ", ANSWER.load(Ordering::SeqCst));
        if has_another {
            writer.close();
        }
        its_writer.close();
        say(b"    so many are in the other pipe ", all_of_it(&another));
        reader.close();
        another.close();
    }
}

/// So many calls the other threads have made for descriptors.
static MADE: AtomicU64 = AtomicU64::new(0);
/// Every way to a descriptor that a new program doesn't get.
extern "C" fn makes_with_cloexec(thread: u64) {
    let place = 40 + thread;
    let made = |answer| {
        MADE.fetch_add(1, Ordering::SeqCst);
        must(answer)
    };
    while goes_on() {
        let mut ends = [0u32; 2];
        made(call(PIPE2, [ends.as_mut_ptr() as u64, O_CLOEXEC]));
        let all = [
            ends[0].into(),
            ends[1].into(),
            made(call(DUP3, [1, place, O_CLOEXEC])),
            made(call(FCNTL, [1, F_DUPFD_CLOEXEC, 50])),
            made(call(OPENAT, [0, c"/".as_ptr() as u64, O_CLOEXEC])),
        ];
        for one in all {
            made(call(CLOSE, [one]));
        }
    }
}
static PATH: AtomicU64 = AtomicU64::new(0);
extern "C" fn becomes_another(_: u64) {
    let path = PATH.load(Ordering::SeqCst);
    let arguments = [path, c"looks".as_ptr() as u64, 0];
    call(EXECVE, [path, arguments.as_ptr() as u64, 0]);
    exit(101)
}
fn what_a_new_program_has(start: &Start) {
    PATH.store(start.path.as_ptr() as u64, Ordering::SeqCst);
    title(b"two threads make descriptors with O_CLOEXEC, and close them. The first one starts a program again and again");
    for (words, flags) in [
        (&b"  so many have got one, with fork "[..], SIGCHLD),
        (
            b"  and with CLONE_VFORK in the same memory ",
            CLONE_VM | CLONE_VFORK | SIGCHLD,
        ),
    ] {
        let programs = Wrong::NOTHING;
        STOP.store(0, Ordering::SeqCst);
        let threads = [0, 1].map(|thread| Thread::new(makes_with_cloexec, thread));
        until_met(100, 20, |_| {
            let before = MADE.load(Ordering::SeqCst);
            let child = must(clone_does(flags, [0; 3], becomes_another, 0));
            let has_met = MADE.load(Ordering::SeqCst) != before;
            let end = end_of(child);
            if end & 0xff != 0 || end >> 8 > 100 {
                stop(b"  it can't start one, or that is lost: ", end.into())
            }
            programs.unless(end == 0);
            has_met.into()
        });
        STOP.store(1, Ordering::SeqCst);
        threads.into_iter().for_each(Thread::join);
        programs.say(words);
    }
}

fn main(start: Start) {
    match start.part {
        b"" => {
            another_file_for_a_number();
            nobody_has_a_number_twice();
            a_number_in_use_goes();
        }
        b"exec" => what_a_new_program_has(&start),
        b"looks" => {
            let others = 3..100;
            exit(
                others
                    .filter(|one| call(FCNTL, [*one, F_GETFD]) != EBADF)
                    .count() as u64,
            )
        }
        _ => no_such_part(),
    }
}
