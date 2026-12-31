#![no_std]
#![no_main]

//! pidfd_open(2) with PIDFD_THREAD: what the descriptor of a thread says once that thread has another number, or its process's number has
//! another thread. The page says nothing of it.

use core::ffi::CStr;

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const PIDFD_SEND_SIGNAL: u64 = 424;
const PIDFD_OPEN: u64 = 434;
const PIDFD_THREAD: u64 = 0o200;
/// The numbers that the next program knows.
const SAYS: u64 = 100;
const HEARS: u64 = 101;

fn later(from: u64, number: u64) {
    const F_DUPFD: u64 = 0;
    if must(call(FCNTL, [from, F_DUPFD, number])) != number {
        exit(1)
    }
}
/// The descriptors of a process with two threads: of the process, of its first thread, and of the second one.
struct Three([(&'static [u8], u64); 3]);
impl Three {
    #[track_caller]
    fn of(process: u64, second: u64) -> Three {
        let open = |who, flags| must(call(PIDFD_OPEN, [who, flags]));
        Three([
            (b"    the process ", open(process, 0)),
            (b"    its first thread ", open(process, PIDFD_THREAD)),
            (b"    the second one ", open(second, PIDFD_THREAD)),
        ])
    }
    fn say(&self) {
        for (words, one) in self.0 {
            say(words, poll(one));
            say(b"      a signal ", call(PIDFD_SEND_SIGNAL, [one, 0, 0, 0]))
        }
    }
    #[track_caller]
    fn close(self) {
        for (_, one) in self.0 {
            must(call(CLOSE, [one]));
        }
    }
}
/// A child whose second thread does this once it's told to. Its first one sleeps on, or ends.
#[track_caller]
fn child(does: extern "C" fn(u64), with: u64, first_stays: bool) -> (u64, u64, Reader, Writer) {
    let (hears, tells) = Pipe::ends();
    let (goes, go) = Pipe::ends();
    let child = fork();
    if child == 0 {
        later(tells.0, SAYS);
        later(goes.0, HEARS);
        tells.close();
        go.close();
        let second = Thread::new(does, with);
        Writer(SAYS).give(second.id as i64);
        if !first_stays {
            call(EXIT, [0]);
        }
        second.join();
        exit(1)
    }
    tells.close();
    goes.close();
    let second = hears.take() as u64;
    (child, second, hears, go)
}
fn another_program(path: &'static CStr) {
    title(b"the second thread calls execve");
    static PATH: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    extern "C" fn execs(_: u64) {
        Reader(HEARS).take();
        let path = PATH.load(core::sync::atomic::Ordering::SeqCst);
        // SAFETY: the path is there as long as the program is.
        again(unsafe { CStr::from_ptr(path as *const _) }, c"after")
    }
    PATH.store(path.as_ptr() as u64, core::sync::atomic::Ordering::SeqCst);
    let (child, second, hears, go) = child(execs, 0, true);
    let three = Three::of(child, second);
    title(b"  before");
    three.say();
    go.give(1);
    hears.take();
    title(b"  the new program runs");
    three.say();
    go.give(1);
    has_ended(child);
    title(b"  it has ended");
    three.say();
    say(b"  its parent waits for it ", (end_of(child) >> 8).into());
    three.say();
    three.close();
}
fn the_first_ends() {
    title(b"the first thread ends, and the second one goes on");
    extern "C" fn ends(_: u64) {
        Reader(HEARS).take();
        exit(4)
    }
    let (child, second, _hears, go) = child(ends, 0, false);
    let three = Three::of(child, second);
    // Its letter is Z by then.
    until(|| match shared_proc::state_of(child, child) {
        Ok(letter) => letter == b'Z',
        Err(why) => stop(b"nobody says how the first thread is: ", why),
    });
    three.say();
    go.give(1);
    has_ended(child);
    title(b"  the second one ends its process");
    three.say();
    say(b"  its parent waits for it ", (end_of(child) >> 8).into());
    three.say();
    three.close();
}
mod shared_proc;
fn main(start: Start) {
    match start.part {
        b"" => {
            another_program(start.path);
            the_first_ends()
        }
        b"after" => {
            Writer(SAYS).give(1);
            Reader(HEARS).take();
            exit(3)
        }
        _ => no_such_part(),
    }
}
