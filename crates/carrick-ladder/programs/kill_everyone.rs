#![no_std]
#![no_main]

//! kill(2), tkill(2) and pid_namespaces(7): whom a signal reaches that is for everybody, and what process 1 of a container hears. This
//! program has to be process 1.
//!
//! - `kill_everyone` sends signals to -1.
//! - `kill_everyone init` sends signals to process 1.
//! - `kill_everyone threads` sends signals to a thread of another process.

mod shared;
mod shared_signals;
use core::sync::atomic::{AtomicU64, Ordering};
use shared::*;
use shared_signals::*;

const EVERYBODY: u64 = -1i64 as u64;
// SIGURG is what is sent to everybody. It does nothing to whoever has no handler for it.

/// A child with this signal's handler. It ends with how many it has heard once somebody gives it a number.
struct Listener {
    child: u64,
    writer: Writer,
}
impl Listener {
    #[track_caller]
    fn new() -> Listener {
        let (ready, last) = (Pipe::new(), Pipe::new());
        let child = fork();
        if child == 0 {
            // Signals come only when it has blocked them again, or before it has said that it is ready.
            block_only(only(SIGURG));
            Action::heard(0).set(SIGURG);
            let reader = last.reader();
            ready.writer().give(1);
            reader.take();
            block_only(NONE_AT_ALL);
            exit(how_many() as u64)
        }
        ready.reader().take();
        Listener {
            child,
            writer: last.writer(),
        }
    }
    #[track_caller]
    fn has_heard(self) -> i64 {
        self.writer.give(1);
        (end_of(self.child) >> 8).into()
    }
}

fn everybody() {
    title(b"-1, and nobody is there but process 1, which asks");
    say(b"  nothing is sent ", call(KILL, [EVERYBODY, 0]));
    say(b"  SIGURG ", call(KILL, [EVERYBODY, SIGURG]));
    say(b"  a signal that there isn't ", call(KILL, [EVERYBODY, 65]));
    title(b"process 1 asks, and has two children");
    Action::heard(0).set(SIGURG);
    block_only(NONE_AT_ALL);
    let (first, second) = (Listener::new(), Listener::new());
    say(b"  nothing is sent ", call(KILL, [EVERYBODY, 0]));
    say(b"  a signal that there isn't ", call(KILL, [EVERYBODY, 65]));
    say(b"  SIGURG ", call(KILL, [EVERYBODY, SIGURG]));
    say(b"    the first child has heard ", first.has_heard());
    say(b"    the second ", second.has_heard());
    say(b"    process 1 ", how_many());
    title(b"a child asks, and has a brother");
    let brother = Listener::new();
    let child = fork();
    if child == 0 {
        say(b"  SIGURG ", call(KILL, [EVERYBODY, SIGURG]));
        say(b"    it has heard ", how_many());
        exit(0)
    }
    ended(child, 0);
    say(b"    its brother ", brother.has_heard());
    say(b"    process 1 ", how_many());
    title(b"somebody has ended, and nobody has waited for it");
    let child = fork();
    if child == 0 {
        exit(0)
    }
    has_ended_and_stays(child);
    say(b"  SIGURG ", call(KILL, [EVERYBODY, SIGURG]));
    ended(child, 0);
    say(
        b"  somebody has waited for it ",
        call(KILL, [EVERYBODY, SIGURG]),
    );
}
/// waitid(2) with WNOWAIT.
fn has_ended_and_stays(child: u64) {
    const P_PID: u64 = 1;
    const WEXITED: u64 = 4;
    const WNOWAIT: u64 = 1 << 24;
    let mut info = Info::EMPTY;
    let place = &raw mut info as u64;
    must(call(WAITID, [P_PID, child, place, WEXITED | WNOWAIT]));
}

/// A child with two threads. Both block SIGUSR1, and each says what waits for it.
fn anothers_thread() {
    title(b"the second thread of a child");
    let (ready, last) = (Pipe::new(), Pipe::new());
    let child = fork();
    if child == 0 {
        block_only(only(SIGUSR1) | only(SIGUSR2));
        static WRITER: AtomicU64 = AtomicU64::new(0);
        static READER: AtomicU64 = AtomicU64::new(0);
        READER.store(last.reader().0, Ordering::SeqCst);
        WRITER.store(ready.writer().0, Ordering::SeqCst);
        extern "C" fn second(_: u64) {
            let me = must(call(GETTID, []));
            Writer(WRITER.load(Ordering::SeqCst)).give(me as i64);
            Reader(READER.load(Ordering::SeqCst)).take();
            say_set(b"    waiting for the second thread ", waiting());
        }
        Thread::new(second, 0).join();
        say_set(b"    for the first one ", waiting());
        exit(0)
    }
    let thread = ready.reader().take() as u64;
    let tgkill = |process: u64, thread: u64| call(TGKILL, [process, thread, SIGUSR1]);
    say(
        b"  tgkill with its process and its number ",
        tgkill(child, thread),
    );
    say(b"  tkill, SIGUSR2 ", call(TKILL, [thread, SIGUSR2]));
    let me = must(call(GETPID, []));
    say(
        b"  tgkill with this process and its number ",
        tgkill(me, thread),
    );
    say(b"  with its process and this thread ", tgkill(child, me));
    say(
        b"  kill with its number, and nothing is sent ",
        call(KILL, [thread, 0]),
    );
    last.writer().give(1);
    ended(child, 0);
    say(b"  it has gone: tkill ", call(TKILL, [thread, SIGUSR1]));
    say(b"    tgkill ", tgkill(child, thread));
}

/// Whoever listens to this program's calls, as `refuses calls` does, ends here too, and from then on each of them is refused, `write`
/// too. So this comes last, and then the program ends as if all was well: what it says here, somebody else hears.
fn an_end_for_everybody() {
    const ENOSYS: i64 = -38;
    title(b"SIGKILL for everybody");
    let children = [Listener::new(), Listener::new()];
    must(call(KILL, [EVERYBODY, SIGKILL]));
    let ends = children.map(|one| {
        let mut status = 0u32;
        if call(WAIT4, [one.child, &raw mut status as u64]) == ENOSYS {
            exit(0)
        }
        status
    });
    for end in ends {
        say(b"  a child ends with ", end.into());
    }
}

/// "Only signals for which the init process has established a handler can be sent to it by other members of the namespace."
fn init() {
    const SIGQUIT: u64 = 3;
    const SIGTSTP: u64 = 20;
    block_only(NONE_AT_ALL);
    let who: [(&[u8], fn(u64) -> i64); 3] = [
        (b"process 1 sends itself, with kill", |signal| {
            call(KILL, [1, signal])
        }),
        (b"with tgkill", |signal| call(TGKILL, [1, 1, signal])),
        (b"a child sends", |signal| {
            let child = fork();
            if child == 0 {
                exit(call(KILL, [1, signal]).unsigned_abs())
            }
            -i64::from(end_of(child) >> 8)
        }),
    ];
    for (words, sends) in who {
        title(words);
        for (words, signal) in [
            (&b"  SIGTERM "[..], SIGTERM),
            (b"  SIGQUIT ", SIGQUIT),
            (b"  SIGUSR1 ", SIGUSR1),
            (b"  SIGSEGV ", SIGSEGV),
            (b"  SIGSTOP ", SIGSTOP),
            (b"  SIGTSTP ", SIGTSTP),
            (b"  SIGKILL ", SIGKILL),
        ] {
            say(words, sends(signal));
        }
        title(b"  it lives, and goes on");
        block_only(only(SIGTERM));
        say(b"  SIGTERM is blocked ", sends(SIGTERM));
        say_set(b"    waiting ", waiting());
        block_only(NONE_AT_ALL);
        // So that it goes on waiting for the child.
        const SA_RESTART: u64 = 0x1000_0000;
        Action::heard(SA_RESTART).set(SIGTERM);
        say(b"  SIGTERM has a handler ", sends(SIGTERM));
        say_heard(b"    heard ");
        Action::plain(DEFAULT).set(SIGTERM);
    }
}

fn main(start: Start) {
    // Anywhere else, "everybody" would be each process of a user, or of a whole machine.
    if must(call(GETPID, [])) != 1 {
        title(b"this program has to be process 1");
        exit(2)
    }
    match start.part {
        b"" => {
            everybody();
            an_end_for_everybody()
        }
        b"init" => init(),
        b"threads" => anothers_thread(),
        _ => no_such_part(),
    }
}
