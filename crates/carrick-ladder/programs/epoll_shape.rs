#![no_std]
#![no_main]

//! epoll_ctl(2) with a set that goes into another one, where the page says ELOOP for a ring and for a row that is too long. `epoll` has a row that
//! grows at its end. Here two rows are joined, a row is cut, and an ADD has two things wrong at once, so it says which of them comes first.
//!
//! Then what an outer set says once something in the inner one has gone because its last descriptor was closed.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const EVENTFD2: u64 = number(290, 19);
/// Nothing is mapped there.
const NOWHERE: u64 = 8;

/// A row of so many, each in the one before it.
fn row<const N: usize>() -> [Epoll; N] {
    let row = core::array::from_fn(|_| Epoll::new());
    for two in row.windows(2) {
        if let [outer, inner] = two {
            outer.add(inner.0, EPOLLIN, 1)
        }
    }
    row
}
fn puts(words: &[u8], outer: &Epoll, inner: &Epoll) {
    say(words, outer.control(ADD, inner.0, EPOLLIN, 1))
}
#[track_caller]
fn number_there() -> u64 {
    must(call(EVENTFD2, [1, O_NONBLOCK]))
}
/// What it tells now, or 0.
fn says(set: &Epoll, words: &[u8]) {
    let mut event = OLD_EVENT;
    let events = match set.wait_raw(&raw mut event as u64, 1, AT_ONCE) {
        0 => 0,
        1 => { event.events }.into(),
        answer => stop(b"  epoll_pwait says ", answer),
    };
    say(words, events)
}

fn two_rows() {
    title(b"two rows are joined");
    let (upper, lower) = (row::<3>(), row::<3>());
    puts(b"  three and three ", &upper[2], &lower[0]);
    puts(b"  three and the last two ", &upper[2], &lower[1]);
    let (upper, lower) = (row::<1>(), row::<5>());
    puts(b"  one and five ", &upper[0], &lower[0]);
    let (upper, lower) = (row::<5>(), row::<1>());
    puts(b"  five and one ", &upper[4], &lower[0]);
    puts(b"  the fourth of five and one ", &upper[3], &lower[0]);
    let (upper, lower) = (row::<2>(), row::<4>());
    puts(b"  two and four ", &upper[1], &lower[0]);
    must(call(CLOSE, [lower[1].0]));
    puts(b"  the second of the four is closed ", &upper[1], &lower[0])
}
fn rings() {
    title(b"rings");
    let row = row::<3>();
    puts(b"  the first one into the last ", &row[2], &row[0]);
    puts(b"  the first one into the second ", &row[1], &row[0]);
    puts(
        b"  the last one into the first, beside the row ",
        &row[0],
        &row[2],
    );
    must(call(CLOSE, [row[1].0]));
    puts(
        b"  the second one is closed. The first one into the last ",
        &row[2],
        &row[0],
    );
    row[0].remove(row[2].0);
    puts(
        b"  the last one is out of the first. Once more ",
        &row[2],
        &row[0],
    )
}
/// Each of these alone has an error of its own.
fn two_at_once() {
    title(b"two mistakes at once");
    let five = row::<5>();
    let more = Epoll::new();
    puts(b"  into a row of five, and it's there ", &five[3], &five[4]);
    say(
        b"  a ring, and no place for the event ",
        call(EPOLL_CTL, [five[1].0, ADD, five[0].0, NOWHERE]),
    );
    let ring = five[1].control(ADD, five[0].0, EPOLLIN | EPOLLEXCLUSIVE, 1);
    say(b"  a ring, and EPOLLEXCLUSIVE ", ring);
    let long = five[4].control(ADD, more.0, EPOLLIN | EPOLLEXCLUSIVE, 1);
    say(b"  too long, and EPOLLEXCLUSIVE ", long);
    say(
        b"  a ring by EPOLL_CTL_MOD ",
        five[1].control(MOD, five[0].0, EPOLLIN, 1),
    );
    say(
        b"  a ring by EPOLL_CTL_DEL ",
        five[1].control(DEL, five[0].0, EPOLLIN, 1),
    );
    say(
        b"  itself, and no place for the event ",
        call(EPOLL_CTL, [more.0, ADD, more.0, NOWHERE]),
    )
}
/// The inner one has something, and that is closed.
fn closed() {
    for (words, events) in [
        (&b"the inner one's only thing is closed"[..], EPOLLIN),
        (b"the same, and only news", EPOLLIN | EPOLLET),
    ] {
        title(words);
        for is_told in [false, true] {
            let [outer, inner] = row::<2>();
            must(outer.control(MOD, inner.0, events, 1));
            let number = number_there();
            inner.add(number, EPOLLIN, 1);
            if is_told {
                says(&outer, b"  first the outer one says ");
            }
            must(call(CLOSE, [number]));
            says(&outer, b"  it's closed. The outer one ");
            says(&inner, b"    the inner one ");
            says(&outer, b"    the outer one again ");
            let number = number_there();
            inner.add(number, EPOLLIN, 1);
            says(&outer, b"  another one is there. The outer one ");
            must(call(CLOSE, [inner.0]));
            says(&outer, b"  the inner one is closed. The outer one ");
            must(call(CLOSE, [number]));
            outer.close()
        }
    }
}

fn main(start: Start) {
    match start.part {
        b"" => {
            two_rows();
            rings();
            two_at_once();
            closed()
        }
        _ => no_such_part(),
    }
}
