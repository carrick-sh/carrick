#![no_std]
#![no_main]

//! epoll_ctl(2) while another thread waits in `epoll_pwait` for the same set. The page of epoll_wait(2) says that a thread hears of a file
//! that is added meanwhile. Real Linux says the same of one that is changed, armed again or taken out. Pools of threads that share a set
//! live by it.
//!
//! The thread is asleep before anything is changed: `/proc` says so.
//!
//! - `epoll_changes` asks about pipes in one set.
//! - `epoll_changes within` asks about a set or timer inside a set.

use core::ptr::addr_of_mut;

mod shared;
mod shared_in_call;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_in_call::*;
use shared_signals::*;

const EVENTFD2: u64 = number(290, 19);
const TIMERFD_CREATE: u64 = number(283, 85);
const TIMERFD_SETTIME: u64 = number(286, 86);

/// What the call has told each of two threads.
static mut TOLD: [Event; 2] = [OLD_EVENT; 2];
/// A thread waits for one event. It sleeps when this comes back.
struct Waits {
    call: InCall,
    which: usize,
}
impl Waits {
    #[track_caller]
    fn new(set: &Epoll, which: usize) -> Waits {
        let told = addr_of_mut!(TOLD).cast::<Event>();
        let at = told.wrapping_add(which);
        // SAFETY: no thread uses this one now.
        unsafe { at.write(OLD_EVENT) };
        Waits {
            call: InCall::new(EPOLL_PWAIT, [set.0, at as u64, 1, FOR_EVER]),
            which,
        }
    }
    #[track_caller]
    fn say_still(&self, words: &[u8]) {
        say(words, self.call.waits().into());
    }
    /// Its event, as soon as it comes.
    #[track_caller]
    fn event(self) -> Event {
        let answer = self.call.answer();
        if answer != 1 {
            stop(b"  epoll_pwait says ", answer)
        }
        // SAFETY: its thread has gone.
        unsafe { addr_of_mut!(TOLD).cast::<Event>().add(self.which).read() }
    }
    #[track_caller]
    fn say_event(self) {
        let event = self.event();
        say(b"  the thread hears of ", { event.data } as i64);
        say(b"    events ", { event.events }.into());
    }
}

/// A set, and a pipe whose reading end is in it.
struct Pair {
    set: Epoll,
    reader: Reader,
    writer: Writer,
}
impl Pair {
    #[track_caller]
    fn new(events: u32, data: u64) -> Pair {
        let (reader, writer) = Pipe::ends();
        let set = Epoll::new();
        set.add(reader.0, events, data);
        Pair {
            set,
            reader,
            writer,
        }
    }
    #[track_caller]
    fn change(&self, words: &[u8], events: u32, data: u64) {
        say(words, self.set.control(MOD, self.reader.0, events, data));
    }
    #[track_caller]
    fn end(self) {
        self.set.close();
        self.reader.close();
        self.writer.close();
    }
}

fn changed() {
    title(b"there is a number in the pipe, and nobody has asked for EPOLLIN");
    let pair = Pair::new(0, 1);
    pair.writer.give(1);
    let thread = Waits::new(&pair.set, 0);
    pair.change(b"  EPOLL_CTL_MOD to EPOLLIN ", EPOLLIN, 1);
    thread.say_event();
    pair.end();

    title(b"nobody asks for EPOLLIN any more");
    let pair = Pair::new(EPOLLIN, 1);
    let thread = Waits::new(&pair.set, 0);
    pair.change(b"  EPOLL_CTL_MOD to nothing ", 0, 1);
    pair.writer.give(1);
    thread.say_still(b"  somebody writes. The thread waits still ");
    pair.change(b"  EPOLL_CTL_MOD to EPOLLIN ", EPOLLIN, 1);
    thread.say_event();
    pair.end();

    title(b"it gets other data");
    let pair = Pair::new(EPOLLIN, 1);
    let thread = Waits::new(&pair.set, 0);
    pair.change(b"  EPOLL_CTL_MOD ", EPOLLIN, 2);
    thread.say_still(b"  the thread waits still ");
    pair.writer.give(1);
    thread.say_event();
    pair.end();

    title(b"it's taken out");
    let pair = Pair::new(EPOLLIN, 1);
    let thread = Waits::new(&pair.set, 0);
    say(
        b"  EPOLL_CTL_DEL ",
        pair.set.control(DEL, pair.reader.0, 0, 0),
    );
    pair.writer.give(1);
    thread.say_still(b"  somebody writes. The thread waits still ");
    let answer = pair.set.control(ADD, pair.reader.0, EPOLLIN, 3);
    say(b"  EPOLL_CTL_ADD ", answer);
    must(answer);
    thread.say_event();
    pair.end();
}

fn armed_again() {
    for (words, how) in [
        (&b"EPOLLONESHOT"[..], EPOLLONESHOT),
        (b"EPOLLONESHOT and EPOLLET", EPOLLONESHOT | EPOLLET),
    ] {
        title(words);
        let pair = Pair::new(EPOLLIN | how, 1);
        pair.writer.give(1);
        pair.set.say(b"  there is a number ", 8, AT_ONCE);
        let thread = Waits::new(&pair.set, 0);
        pair.writer.give(2);
        thread.say_still(b"  a second one comes. The thread waits still ");
        pair.change(b"  EPOLL_CTL_MOD ", EPOLLIN | how, 2);
        thread.say_event();
        let thread = Waits::new(&pair.set, 0);
        pair.reader.take();
        pair.reader.take();
        pair.change(
            b"  somebody has read both. EPOLL_CTL_MOD ",
            EPOLLIN | how,
            3,
        );
        thread.say_still(b"  the thread waits still ");
        pair.writer.give(3);
        thread.say_event();
        pair.end();
    }
}

/// Which thread hears of which pipe is luck. That each hears of another one isn't.
fn two_threads() {
    title(b"two threads wait, and somebody writes to two pipes. EPOLLONESHOT");
    let pair = Pair::new(EPOLLIN | EPOLLONESHOT, 1);
    let (reader, writer) = Pipe::ends();
    pair.set.add(reader.0, EPOLLIN | EPOLLONESHOT, 2);
    let threads = [0, 1].map(|which| Waits::new(&pair.set, which));
    pair.writer.give(1);
    writer.give(2);
    let mut heard = threads.map(|thread| { thread.event().data } as i64);
    heard.sort_unstable();
    say(b"  one of them hears of ", heard[0]);
    say(b"  the other one of ", heard[1]);
    pair.end();
}

/// Something in the set changes, and nobody calls `epoll_ctl` for the set that the thread waits for.
fn from_within() {
    title(b"a set in the set gets something that is there");
    let outer = Epoll::new();
    let inner = Epoll::new();
    outer.add(inner.0, EPOLLIN, 1);
    let eventfd = must(call(EVENTFD2, [1, 0]));
    let thread = Waits::new(&outer, 0);
    inner.add(eventfd, EPOLLIN, 2);
    thread.say_event();
    inner.remove(eventfd);

    title(b"a timer in the set is set");
    let timer = must(call(TIMERFD_CREATE, [MONOTONIC, 0]));
    outer.add(timer, EPOLLIN, 3);
    let thread = Waits::new(&outer, 0);
    const ABSTIME: u64 = 1;
    let set =
        |times: [u64; 4], flags| must(call(TIMERFD_SETTIME, [timer, flags, times.as_ptr() as u64]));
    set([0, 0, 1000, 0], 0);
    thread.say_still(b"  its time comes in 1,000 seconds. The thread waits still ");
    // Long ago.
    set([0, 0, 0, 1], ABSTIME);
    thread.say_event();
}

fn main(start: Start) {
    match start.part {
        b"" => {
            changed();
            armed_again();
            two_threads();
        }
        b"within" => from_within(),
        _ => no_such_part(),
    }
}
