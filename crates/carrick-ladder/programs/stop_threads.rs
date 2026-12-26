#![no_std]
#![no_main]

//! A process with several threads is stopped and goes on: signal(7), wait(2). Shells do that with Ctrl-Z, `fg` and `bg`. The pages say that
//! a stop is for the whole process. They don't say what becomes of a sleep whose time is over meanwhile, or who hears of the stop if two
//! threads wait for it. Real Linux has answered that.
//!
//! - `stop_threads` asks what the threads of a stopped process do.
//! - `stop_threads waits` asks who hears of it.

use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering};

mod shared;
mod shared_caught;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_caught::*;
use shared_proc::*;
use shared_signals::*;

const WUNTRACED: u64 = 2;
const WSTOPPED: u64 = 2;
const WEXITED: u64 = 4;
const WCONTINUED: u64 = 8;
const WNOWAIT: u64 = 1 << 24;
const WNOHANG: u64 = 1;
const P_PID: u64 = 1;
const MILLISECOND: i64 = 1_000_000;

/// What a process with four threads and its parent have together.
#[repr(C)]
struct Both {
    /// One thread only counts.
    counts: AtomicU64,
    /// One sleeps. How long, when it began, what its call has said, and when that was.
    long: AtomicI64,
    begins: AtomicI64,
    slept: AtomicI64,
    awake: AtomicI64,
    /// One reads.
    reads: AtomicU64,
    has_read: AtomicI64,
    threads: [AtomicU64; 3],
    /// The first thread goes on with this.
    go: AtomicU32,
}
static BOTH: AtomicU64 = AtomicU64::new(0);
fn both() -> &'static Both {
    // SAFETY: `Process::new` has put a page there that is all 0, and everybody uses it as this.
    unsafe { &*(BOTH.load(Ordering::SeqCst) as *const Both) }
}
struct Process {
    id: u64,
    reader: Reader,
    writer: Writer,
}
/// How a wait for this child says that it has stopped, or goes on.
const HAS_STOPPED: u32 = (SIGSTOP as u32) << 8 | 0x7f;
const GOES_ON: u32 = 0xffff;
impl Process {
    /// All of its threads are at work when this comes back.
    #[track_caller]
    fn new(long: i64) -> Process {
        const READ_WRITE: u64 = 3;
        const SHARED_ANONYMOUS: u64 = 0x21;
        extern "C" fn counts(_: u64) {
            loop {
                both().counts.fetch_add(1, Ordering::SeqCst);
            }
        }
        extern "C" fn sleeps(_: u64) {
            let long = [0, both().long.load(Ordering::SeqCst)];
            both().begins.store(time_by(MONOTONIC), Ordering::SeqCst);
            let answer = call(NANOSLEEP, [long.as_ptr() as u64]);
            both().slept.store(answer, Ordering::SeqCst);
            both().awake.store(time_by(MONOTONIC), Ordering::SeqCst);
        }
        extern "C" fn reads(from: u64) {
            let mut number = 0i64;
            must(call(READ, [from, &raw mut number as u64, 8]));
            both().has_read.store(number, Ordering::SeqCst);
        }
        let args = [0, PAGE as u64, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0];
        BOTH.store(must(call(MMAP, args)), Ordering::SeqCst);
        both().long.store(long, Ordering::SeqCst);
        let (reader, writer) = Pipe::ends();
        let id = fork();
        if id == 0 {
            let threads = [
                Thread::new(counts, 0),
                Thread::new(reads, reader.0),
                Thread::new(sleeps, 0),
            ];
            for (place, thread) in both().threads.iter().zip(threads) {
                place.store(thread.id, Ordering::SeqCst);
            }
            until(|| both().go.load(Ordering::SeqCst) != 0);
            exit(7)
        }
        let its = Process { id, reader, writer };
        until(|| {
            if has_gone(id) {
                stop(b"  the child has gone ", 0)
            }
            both().begins.load(Ordering::SeqCst) != 0
                && both().counts.load(Ordering::SeqCst) != 0
                && both().threads[2].load(Ordering::SeqCst) != 0
                && is_in(id, both().threads[1].load(Ordering::SeqCst), READ)
        });
        its
    }
    /// What a wait for it says that waits for this too.
    #[track_caller]
    fn waits(&self, options: u64) -> u32 {
        let mut status = 0u32;
        must(call(WAIT4, [self.id, &raw mut status as u64, options]));
        status
    }
    #[track_caller]
    fn is_now(&self, options: u64, wanted: u32) {
        if self.waits(options) != wanted {
            stop(b"  the child does something else ", 0)
        }
    }
    #[track_caller]
    fn is(&self, words: &[u8], options: u64, wanted: u32) {
        say(words, (self.waits(options) == wanted).into());
    }
    fn counts_still(&self) -> i64 {
        let before = both().counts.load(Ordering::SeqCst);
        sleep(2 * MILLISECOND);
        (both().counts.load(Ordering::SeqCst) != before).into()
    }
    #[track_caller]
    fn kill(self) {
        must(call(KILL, [self.id, SIGKILL]));
        self.is_now(0, SIGKILL as u32);
        self.reader.close();
        self.writer.close();
    }
    /// It ends as soon as it goes on.
    #[track_caller]
    fn end(self) {
        both().go.store(1, Ordering::SeqCst);
        say(b"  its end ", end_of(self.id).into());
        self.reader.close();
        self.writer.close();
    }
}
/// Whether this thread sleeps in this call. If nobody can say that, this program can't go on.
#[track_caller]
fn is_in(process: u64, thread: u64, wanted: u64) -> bool {
    match sleeps_in(process, thread) {
        Ok(call) => call == Some(wanted),
        Err(why) => stop(b"  nobody says where the thread is: ", why),
    }
}
#[track_caller]
fn sleep(long: i64) {
    let time = [0, long];
    must(call(NANOSLEEP, [time.as_ptr() as u64]));
}

fn threads() {
    for (words, whom) in [
        (&b"the process gets SIGSTOP, and later SIGCONT"[..], None),
        (b"only one of its threads gets them", Some(0)),
    ] {
        title(words);
        let send = |its: &Process, signal: u64| match whom {
            None => must(call(KILL, [its.id, signal])),
            Some(which) => {
                let thread = both().threads[which].load(Ordering::SeqCst);
                must(call(TGKILL, [its.id, thread, signal]))
            }
        };
        let mut long = 20 * MILLISECOND;
        let its = loop {
            let its = Process::new(long);
            send(&its, SIGSTOP);
            its.is_now(WUNTRACED, HAS_STOPPED);
            if time_by(MONOTONIC) < both().begins.load(Ordering::SeqCst) + long {
                break its;
            }
            // This machine is so slow that the sleep may have been over before the stop. The next one is longer.
            its.kill();
            long *= 2;
        };
        say(b"  its parent hears of a stop ", 1);
        say(b"  a thread counts still ", its.counts_still());
        its.writer.give(33);
        // The sleeper's time is over then, whenever it began.
        sleep(long);
        say(
            b"  another one has read a number ",
            (both().has_read.load(Ordering::SeqCst) != 0).into(),
        );
        say(b"    the number is in the pipe still ", poll(its.reader.0));
        say(
            b"  one that sleeps is awake ",
            (both().awake.load(Ordering::SeqCst) != 0).into(),
        );
        send(&its, SIGCONT);
        its.is(b"  its parent hears that it goes on ", WCONTINUED, GOES_ON);
        until(|| {
            both().has_read.load(Ordering::SeqCst) != 0 && both().awake.load(Ordering::SeqCst) != 0
        });
        say(b"  the reader has ", both().has_read.load(Ordering::SeqCst));
        say(
            b"  the sleeper's call says ",
            both().slept.load(Ordering::SeqCst),
        );
        let slept = both().awake.load(Ordering::SeqCst) - both().begins.load(Ordering::SeqCst);
        say(b"    its time was over ", (slept >= long).into());
        // It may take a while on a busy machine, but it does.
        until(|| its.counts_still() != 0);
        say(b"  a thread counts again ", 1);
        its.end();
    }

    title(b"a stopped process is killed");
    let its = Process::new(MILLISECOND);
    must(call(KILL, [its.id, SIGSTOP]));
    its.is(b"  it has stopped ", WUNTRACED, HAS_STOPPED);
    must(call(KILL, [its.id, SIGKILL]));
    its.end();
    title(b"a stopped process gets SIGTERM, and then goes on");
    let its = Process::new(MILLISECOND);
    must(call(KILL, [its.id, SIGSTOP]));
    its.is(b"  it has stopped ", WUNTRACED, HAS_STOPPED);
    must(call(KILL, [its.id, SIGTERM]));
    say(b"  it has ended ", has_gone(its.id).into());
    must(call(KILL, [its.id, SIGCONT]));
    its.end();
}

/// A child that waits for its end. After a stop it reads on, as if nothing had happened.
#[track_caller]
fn child() -> u64 {
    let quiet = Pipe::silent();
    let id = fork();
    if id == 0 {
        quiet.take();
        exit(97)
    }
    quiet.close();
    id
}
fn waits() {
    title(b"waitid, for a child that stops and goes on");
    let id = child();
    let look = |words: &[u8], options: u64| {
        let mut info = Info::EMPTY;
        say(
            words,
            call(WAITID, [P_PID, id, &raw mut info as u64, options]),
        );
        if info.signal != 0 {
            say(b"    it's this child ", (info.pid as u64 == id).into());
            say(b"    the code ", info.code.into());
            // `si_status` is where a sent signal has its value.
            say(b"    the status ", (info.value as u32).into());
        } else {
            say(b"    nothing has happened ", 1)
        }
    };
    look(
        b"  before anything, WNOHANG ",
        WSTOPPED | WCONTINUED | WEXITED | WNOHANG,
    );
    must(call(KILL, [id, SIGSTOP]));
    look(
        b"  it gets SIGSTOP. WSTOPPED and WNOWAIT ",
        WSTOPPED | WNOWAIT,
    );
    look(b"  WSTOPPED ", WSTOPPED);
    look(b"  once more, WNOHANG ", WSTOPPED | WNOHANG);
    must(call(KILL, [id, SIGCONT]));
    look(
        b"  it gets SIGCONT. WCONTINUED and WNOWAIT ",
        WCONTINUED | WNOWAIT,
    );
    look(b"  WCONTINUED ", WCONTINUED);
    look(b"  once more, WNOHANG ", WCONTINUED | WNOHANG);
    must(call(KILL, [id, SIGKILL]));
    look(b"  it gets SIGKILL. WEXITED ", WEXITED);

    title(b"two threads wait for a child that is stopped, and then killed");
    static WHOM: AtomicU64 = AtomicU64::new(0);
    static HEARD: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];
    static THREADS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
    extern "C" fn waits(which: u64) {
        THREADS[which as usize].store(must(call(GETTID, [])), Ordering::SeqCst);
        let mut status = 0u32;
        must(call(
            WAIT4,
            [
                WHOM.load(Ordering::SeqCst),
                &raw mut status as u64,
                WUNTRACED,
            ],
        ));
        HEARD[which as usize].store(status, Ordering::SeqCst);
    }
    let id = child();
    WHOM.store(id, Ordering::SeqCst);
    let both = [0, 1].map(|which| Thread::new(waits, which));
    let me = must(call(GETPID, []));
    until(|| {
        THREADS.iter().all(|thread| {
            let thread = thread.load(Ordering::SeqCst);
            thread != 0 && is_in(me, thread, WAIT4)
        })
    });
    let so_many = |what: u32| {
        HEARD
            .iter()
            .filter(|heard| heard.load(Ordering::SeqCst) == what)
            .count() as i64
    };
    must(call(KILL, [id, SIGSTOP]));
    until(|| so_many(0) < 2);
    say(b"  so many have heard of the stop ", so_many(HAS_STOPPED));
    // The other one sleeps again, or it does so soon.
    must(call(KILL, [id, SIGKILL]));
    both.into_iter().for_each(Thread::join);
    say(b"  after the kill, of the stop ", so_many(HAS_STOPPED));
    say(b"    of the kill ", so_many(SIGKILL as u32));
}

fn main(start: Start) {
    match start.part {
        b"" => threads(),
        b"waits" => waits(),
        _ => no_such_part(),
    }
}
