#![no_std]
#![no_main]

//! pidfd_open(2): when `poll` wakes for a process or a thread that ends, and what it says. The page tells of the end, and Linux also tells when
//! nothing is left of it.

mod shared;
mod shared_proc;
mod shared_signals;
mod shared_sleeper;
use shared::*;
use shared_signals::*;
use shared_sleeper::*;

const PIDFD_SEND_SIGNAL: u64 = 424;
const PIDFD_OPEN: u64 = 434;
/// For a thread, whichever it is.
const PIDFD_THREAD: u64 = 0o200;
const POLLHUP: i64 = 16;

fn for_input(one: u64) -> i64 {
    poll_for(one, POLLIN)
}
fn for_nothing(one: u64) -> i64 {
    poll_for(one, 0)
}
/// A child that lives until it gets a number.
#[track_caller]
fn child() -> (u64, Writer) {
    let (ends, go) = Pipe::ends();
    let child = fork();
    if child == 0 {
        ends.take();
        exit(3)
    }
    ends.close();
    (child, go)
}
fn a_process() {
    title(b"two sleep in poll. One asks for POLLIN, and one for nothing");
    let (child, go) = child();
    let one = must(call(PIDFD_OPEN, [child, 0]));
    let tasks = [Task::new(for_input, one), Task::new(for_nothing, one)];
    let [input, nothing] = tasks.each_ref().map(|task| Sleeper::new(task, PPOLL));
    go.give(1);
    say(b"  it has ended. The first one says ", input.ends());
    has_ended(child);
    nothing.sleeps_or_is_done();
    say(b"    the other one sleeps on ", (!nothing.is_done()).into());
    say(b"    poll ", poll(one));
    say(b"  its parent waits for it ", i64::from(end_of(child) >> 8));
    say(b"    the other one says ", nothing.ends());
    say(b"    poll ", poll(one));
    must(call(CLOSE, [one]));
    go.close()
}
fn nobody_waits() {
    title(b"its parent ignores SIGCHLD");
    Action::plain(IGNORE).set(SIGCHLD);
    let (child, go) = child();
    let one = must(call(PIDFD_OPEN, [child, 0]));
    let task = Task::new(for_nothing, one);
    let nothing = Sleeper::new(&task, PPOLL);
    go.give(1);
    say(b"  whoever asks for nothing hears ", nothing.ends());
    say(b"    poll ", poll(one));
    say(b"    a signal ", call(PIDFD_SEND_SIGNAL, [one, 0, 0, 0]));
    must(call(CLOSE, [one]));
    go.close();
    Action::plain(DEFAULT).set(SIGCHLD)
}
fn a_thread() {
    use core::sync::atomic::Ordering::SeqCst;
    extern "C" fn waits(_: u64) {
        until(|| STEP.load(SeqCst) != 0)
    }
    title(b"a thread that isn't the first");
    let thread = Thread::new(waits, 0);
    say(b"  without PIDFD_THREAD ", call(PIDFD_OPEN, [thread.id, 0]));
    let one = must(call(PIDFD_OPEN, [thread.id, PIDFD_THREAD]));
    say(b"  with it, poll ", poll(one));
    let task = Task::new(for_nothing, one);
    let nothing = Sleeper::new(&task, PPOLL);
    STEP.store(1, SeqCst);
    say(b"  it has ended ", nothing.ends() & POLLHUP);
    say(b"    poll ", poll(one));
    say(b"    a signal ", call(PIDFD_SEND_SIGNAL, [one, 0, 0, 0]));
    thread.join();
    must(call(CLOSE, [one]));
}
fn main(_: Start) {
    a_process();
    nobody_waits();
    a_thread()
}
