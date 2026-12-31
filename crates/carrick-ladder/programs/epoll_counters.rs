#![no_std]
#![no_main]

//! epoll(7) with an eventfd(2), which can have something to read and room to write at the same time. `epoll_edges` asks about each of the two by
//! itself. Here one entry asks for both, and the page doesn't say what it hears if only one of them is news.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const EVENTFD2: u64 = number(290, 19);
const EFD_SEMAPHORE: u64 = 1;
const MOST: u64 = u64::MAX - 1;
const BOTH: u32 = EPOLLIN | EPOLLOUT;

/// It gives one at a time, and doesn't wait.
#[track_caller]
fn eventfd(first: u64) -> u64 {
    must(call(EVENTFD2, [first, O_NONBLOCK | EFD_SEMAPHORE]))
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
/// What it tells now, or 0.
#[track_caller]
fn says(set: &Epoll, words: &[u8]) {
    let mut event = OLD_EVENT;
    let events = match set.wait_raw(&raw mut event as u64, 1, AT_ONCE) {
        0 => 0,
        1 => { event.events }.into(),
        answer => stop(b"  epoll_pwait says ", answer),
    };
    say(words, events)
}

/// The same steps for each way to ask.
fn both(words: &[u8], events: u32) {
    title(words);
    let set = Epoll::new();
    let number = eventfd(0);
    set.add(number, events, 1);
    says(&set, b"  it's 0 ");
    says(&set, b"    once more ");
    gives(number, 2);
    says(&set, b"  somebody writes 2 ");
    says(&set, b"    once more ");
    gives(number, 0);
    says(&set, b"  somebody writes 0 ");
    takes(number);
    says(&set, b"  somebody reads, and 1 is left ");
    takes(number);
    says(&set, b"  somebody reads, and nothing is left ");
    gives(number, MOST);
    says(&set, b"  it has the greatest number ");
    takes(number);
    says(&set, b"  somebody reads, and much is left ");
    gives(number, 1);
    takes(number);
    says(&set, b"  somebody writes, and then somebody reads ");
    if events & EPOLLEXCLUSIVE == 0 {
        say(b"  EPOLL_CTL_MOD ", set.control(MOD, number, events, 1));
        says(&set, b"    and then ");
        says(&set, b"    once more ");
        say(
            b"  EPOLL_CTL_MOD, for nothing ",
            set.control(MOD, number, 0, 1),
        );
        gives(number, 0);
        takes(number);
        says(&set, b"    and then ")
    }
    must(call(CLOSE, [number]));
    says(&set, b"  it's closed ");
    set.close()
}
/// Other names for bytes and room, and what never comes.
fn other_names() {
    for (words, events) in [
        (&b"EPOLLRDNORM and EPOLLWRNORM"[..], 0x40 | 0x100),
        (
            b"EPOLLPRI, EPOLLRDHUP, EPOLLRDBAND and EPOLLWRBAND",
            0x2 | 0x2000 | 0x80 | 0x200,
        ),
        (b"nothing", 0),
    ] {
        title(words);
        let set = Epoll::new();
        let number = eventfd(1);
        set.add(number, events, 1);
        says(&set, b"  it's 1 ");
        must(call(CLOSE, [number]));
        set.close()
    }
}

fn main(start: Start) {
    match start.part {
        b"" => {
            both(b"both", BOTH);
            both(b"both, and only news", BOTH | EPOLLET);
            both(b"both, and once", BOTH | EPOLLONESHOT);
            both(b"both, and EPOLLEXCLUSIVE", BOTH | EPOLLEXCLUSIVE);
            other_names()
        }
        _ => no_such_part(),
    }
}
