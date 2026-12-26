#![no_std]
#![no_main]

//! read(2) of standard input, when somebody outside gives it: bytes, their end, a reader that doesn't want to wait, one that is killed
//! while it waits, and processes that share it.
//!
//! **Whoever starts it answers each line `more N`** with the next N letters of `abc…zabc…`. They close it after the line `the end`. So
//! nobody has to guess when bytes come. The letters may come one by one: only a read with room for one, or one of a single letter,
//! says the same each time, and there are no others here.
//!
//! If a file is open as number 3, that is its input. `keeps_input` leaves it there on real Linux.

mod shared;
mod shared_files;
use shared::*;
use shared_files::*;

const DUP3: u64 = number(292, 24);
const FCNTL: u64 = number(72, 25);
const KILL: u64 = number(62, 129);
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const O_NONBLOCK: u64 = 0o4000;
const FIONREAD: u64 = 0x541b;
const SIGKILL: u64 = 9;

fn read(place: &mut [u8], room: usize) -> i64 {
    call(READ, [0, place.as_mut_ptr() as u64, room as u64])
}
/// What a read gives: a letter by its number, or the answer if it isn't 1.
fn letter(room: usize) -> i64 {
    let mut bytes = [0; 64];
    match read(&mut bytes, room) {
        1 => bytes[0].into(),
        other => other,
    }
}

/// What `FIONREAD` answers, and how many bytes are there.
fn count() -> (i64, u32) {
    let mut there = u32::MAX;
    let answer = call(IOCTL, [0, FIONREAD, &raw mut there as u64]);
    (answer, there)
}

/// Lets the others run for a while.
fn give_way() {
    for _ in 0..100 {
        must(call(SCHED_YIELD, []));
    }
}

fn main(_: Start) {
    // Mostly it says that there is no number 3.
    call(DUP3, [3, 0, 0]);

    title(b"what it is");
    say(
        b"  its kind ",
        Stat::opened(0).map_or_else(|error| error, |stat| stat.kind()),
    );
    say(b"  lseek ", call(LSEEK, [0, 0, 1]));
    let (answer, there) = count();
    say(b"  FIONREAD ", answer);
    say(b"    so many ", there.into());

    title(b"more 1");
    say(b"  a letter, with room for more ", letter(64));
    title(b"more 3");
    for _ in 0..3 {
        say(b"  a letter ", letter(1));
    }

    title(b"nothing is there");
    say(b"  a read without room ", letter(0));
    let flags = must(call(FCNTL, [0, F_GETFL]));
    must(call(FCNTL, [0, F_SETFL, flags | O_NONBLOCK]));
    say(b"  one that doesn't want to wait ", letter(64));
    must(call(FCNTL, [0, F_SETFL, flags]));

    title(b"it counts, and reads nothing before all are there");
    for (asks, all) in [(&b"more 1"[..], 1), (b"more 1", 2), (b"more 4", 6)] {
        title(asks);
        while count().1 < all {}
        say(b"  so many ", count().1.into())
    }
    say(b"  a read with room for more ", read(&mut [0; 64], 64));

    title(b"a child reads, and then its parent");
    title(b"more 2");
    let child = fork();
    if child == 0 {
        say(b"  the child ", letter(1));
        exit(0)
    }
    ended(child, 0);
    say(b"  its parent ", letter(1));

    title(b"a child waits, and is killed");
    // It can say that it's about to read, and nobody can ask whether it does. So the parent gives way before the kill, and there are a
    // hundred of them: on Linux 1,000 of 1,000 waited by then, and without giving way 20 to 35 of 1,000.
    let mut killed = 0;
    for _ in 0..100 {
        let ready = Pipe::new();
        let child = fork();
        if child == 0 {
            ready.writer().give(1);
            say(b"  this never comes ", letter(64));
            exit(0)
        }
        let ready = ready.reader();
        ready.take();
        ready.close();
        give_way();
        must(call(KILL, [child, SIGKILL]));
        killed += i64::from(end_of(child) & 0x7f == SIGKILL as u32);
    }
    say(b"  of 100 the signal has ended ", killed);
    title(b"more 1");
    say(b"  the next letter ", letter(64));

    title(b"two children wait, and each gets one of two letters");
    let (ready, found) = (Pipe::new(), Pipe::new());
    let children = [(); 2].map(|()| {
        let child = fork();
        if child == 0 {
            ready.writer().give(1);
            let answer = letter(1);
            found.writer().give(answer);
            exit(0)
        }
        child
    });
    let ready = ready.reader();
    ready.take();
    ready.take();
    // Most likely both wait now.
    give_way();
    title(b"more 2");
    let found = found.reader();
    let (one, two) = (found.take(), found.take());
    say(b"  the first in the alphabet ", one.min(two));
    say(b"  and the other ", one.max(two));
    for child in children {
        ended(child, 0);
    }

    title(b"a lot, however it comes");
    title(b"more 200000");
    let mut bytes = [0; 5000];
    let (mut count, mut wrong) = (0, 0);
    let mut next = 15;
    while count < 200_000 {
        let got = must(read(&mut bytes, 5000));
        for byte in &bytes[..got as usize] {
            wrong += i64::from(*byte != b'a' + next);
            next = (next + 1) % 26;
        }
        if got == 0 {
            break;
        }
        count += got;
    }
    say(b"  bytes ", count as i64);
    say(b"  of them wrong ", wrong);

    title(b"the end");
    say(b"  nobody gives any more ", letter(64));
    say(b"  and it stays so ", letter(64));
    say(b"  without room ", letter(0));
    let child = fork();
    if child == 0 {
        say(b"  a child ", letter(1));
        exit(0)
    }
    ended(child, 0);
}
