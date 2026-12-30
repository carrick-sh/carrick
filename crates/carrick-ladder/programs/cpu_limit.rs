#![no_std]
#![no_main]

//! getrlimit(2), RLIMIT_CPU: how many seconds a process may compute. At the soft limit it gets SIGXCPU, and so once a second after that. At
//! the hard one it gets SIGKILL.
//!
//! - `cpu_limit` asks what comes at the two limits.
//! - `cpu_limit keeps` asks what counts after a `fork` and an `execve`, and what a limit does that is over already.
//! - `cpu_limit threads` asks whether threads count together.
//! - `cpu_limit over` asks how a soft limit that is long over catches up.
//! - `cpu_limit first` asks what the soft limit does to process 1 of a container.
//!
//! No limit is less than a second, so the questions of a part run side by side. Every time is said in whole seconds, and rounded: what
//! comes after one second may come after half of one more or less.

use core::ffi::CStr;
use core::sync::atomic::{AtomicUsize, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SIGXCPU: u64 = 24;
const MILLISECONDS: i64 = 1_000;
const NO_LIMIT: u64 = u64::MAX;

const ITIMER_PROF: u64 = 2;
/// `struct itimerval` in microseconds: what a timer begins with again, and how much is left.
type Timer = [[i64; 2]; 2];
/// So many seconds never pass here.
const LONG: i64 = 1_000;
/// How long this process has computed since [`counts`], in milliseconds.
///
/// This asks the timer that counts what the limit counts: getitimer(2). CLOCK_PROCESS_CPUTIME_ID is another matter. Linux counts ticks for
/// the limit, and not for that clock. If the machine is a virtual one, and its host takes a CPU away now and then, the two differ, and by a
/// third is not rare.
fn used() -> i64 {
    const GETITIMER: u64 = number(36, 102);
    let mut timer: Timer = [[0; 2]; 2];
    must(call(GETITIMER, [ITIMER_PROF, timer.as_mut_ptr() as u64]));
    let [_, [seconds, micros]] = timer;
    let time = (LONG - seconds) * MILLISECONDS - micros / 1_000;
    let place = LAST_SEEN.load(Ordering::SeqCst) as *const AtomicUsize;
    // SAFETY: `Child::new` has put it there, and its page never goes away.
    if let Some(place) = unsafe { place.as_ref() } {
        place.store(time as usize, Ordering::SeqCst)
    }
    time
}
/// This process counts from now on, also after an `execve`.
fn counts() {
    const SETITIMER: u64 = number(38, 103);
    let timer: Timer = [[0; 2], [LONG, 0]];
    must(call(SETITIMER, [ITIMER_PROF, timer.as_ptr() as u64, 0]));
}
fn whole_seconds(time: i64) -> i64 {
    (time + MILLISECONDS / 2) / MILLISECONDS
}
/// Where a process leaves what it has seen last on this clock, if anybody wants to know. Its parent reads that when it has ended.
static LAST_SEEN: AtomicUsize = AtomicUsize::new(0);

const RLIMIT_CPU: u64 = 0;
/// The soft limit of this process, and its hard one.
fn limits() -> [u64; 2] {
    let mut both = [0; 2];
    must(call(
        PRLIMIT64,
        [0, RLIMIT_CPU, 0, both.as_mut_ptr() as u64],
    ));
    both
}
/// 0 is this process.
fn may_compute(process: u64, soft: u64, hard: u64) {
    let both = [soft, hard];
    must(call(PRLIMIT64, [process, RLIMIT_CPU, both.as_ptr() as u64]));
}

/// It computes until this process has done so for so long.
fn computes_until(time: i64) {
    while used() < time {
        for number in 0..10_000 {
            core::hint::black_box(number);
        }
    }
}
/// It computes until a limit ends it. If none does, it ends itself in the end.
fn computes() -> ! {
    computes_until(5 * MILLISECONDS);
    exit(1)
}
/// Somebody new, and what it has seen last on its clock.
struct Child(u64, &'static AtomicUsize);
impl Child {
    /// It does this.
    fn new(does: impl FnOnce()) -> Child {
        const READ_WRITE: u64 = 3;
        const SHARED_ANONYMOUS: u64 = 0x21;
        let args = [0, PAGE as u64, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0];
        let at = must(call(MMAP, args));
        // SAFETY: the page is there from now on, it's all 0, and both use it as this number.
        let seen = unsafe { &*(at as *const AtomicUsize) };
        let child = fork();
        if child == 0 {
            LAST_SEEN.store(at as usize, Ordering::SeqCst);
            counts();
            does();
            exit(0)
        }
        Child(child, seen)
    }
    /// Waits for it, and says how it ended, and when.
    fn say_end(self) {
        let Child(number, seen) = self;
        say(b"  it ends with ", end_of(number).into());
        let time = seen.load(Ordering::SeqCst) as i64;
        say(b"    after so many seconds ", whole_seconds(time));
    }
}
/// The handler of SIGXCPU.
extern "C" fn tells(_: i32, info: &Info, _: u64) {
    say(b"  signal ", info.signal.into());
    say(b"    after so many seconds ", whole_seconds(used()));
    say(b"    code ", info.code.into());
    say(b"    from the process ", info.pid.into());
    let [soft, hard] = limits();
    say(b"    now the soft limit is ", soft as i64);
    say(b"    the hard one ", hard as i64);
}
fn hears_it() {
    Action {
        handler: tells as *const () as u64,
        ..Action::heard(0)
    }
    .set(SIGXCPU)
}

fn a_handler(_: &CStr) {
    let child = Child::new(|| {
        hears_it();
        may_compute(0, 1, 3);
        computes()
    });
    // This one waits for longer than that.
    may_compute(0, 1, NO_LIMIT);
    child.say_end();
    title(b"  its parent has a limit of a second too. It has waited, and goes on");
}
fn nothing_set(_: &CStr) {
    let child = Child::new(|| {
        may_compute(0, 1, NO_LIMIT);
        // Most of this time is the kernel's.
        while used() < 5 * MILLISECONDS {}
        exit(1)
    });
    child.say_end()
}
fn ignores_it(_: &CStr) {
    let child = Child::new(|| {
        Action::plain(IGNORE).set(SIGXCPU);
        may_compute(0, 1, 2);
        computes()
    });
    child.say_end()
}
fn both_at_once(_: &CStr) {
    let child = Child::new(|| {
        hears_it();
        may_compute(0, 1, 1);
        computes()
    });
    child.say_end()
}
/// The page says that this counts as one second. On Linux 6.12 and 7.0 it doesn't.
fn no_second_at_all(_: &CStr) {
    let [ready, word] = [Pipe::new(), Pipe::new()];
    let child = Child::new(|| {
        let (ready, word) = (ready.writer(), word.reader());
        hears_it();
        ready.give(0);
        // It computes only once it has the limit. If its parent can't set that, nobody gives it the word, and it stops.
        word.take();
        computes()
    });
    let (ready, word) = (ready.reader(), word.writer());
    // From here on a SIGXCPU meets the handler.
    ready.take();
    may_compute(child.0, 0, 1);
    word.give(0);
    child.say_end()
}

fn over_already(_: &CStr) {
    let child = Child::new(|| {
        computes_until(1_200);
        hears_it();
        may_compute(0, 1, 2);
        computes()
    });
    child.say_end()
}
fn a_child(_: &CStr) {
    let parent = Child::new(|| {
        may_compute(0, 1, NO_LIMIT);
        computes_until(600);
        let child = Child::new(|| {
            say(b"  the soft limit of its child is ", limits()[0] as i64);
            computes()
        });
        child.say_end();
        // Together, that's more than a second.
        computes_until(800);
        title(b"  its parent goes on after that")
    });
    parent.say_end()
}
fn a_new_program(path: &CStr) {
    let child = Child::new(|| {
        hears_it();
        may_compute(0, 1, 2);
        computes_until(600);
        again(path, c"later")
    });
    ended(child.0, 0)
}
/// The new program has another memory, so it can't leave there what it sees. It says itself when the signal comes.
fn later() {
    hears_it();
    computes_until(1_200);
    title(b"  it goes on after that")
}
fn two_threads(_: &CStr) {
    let child = Child::new(|| {
        extern "C" fn too(_: u64) {
            computes()
        }
        may_compute(0, 1, NO_LIMIT);
        let _second = Thread::new(too, 0);
        computes()
    });
    child.say_end()
}

/// It gets a limit of a second after more than two. Linux makes that two seconds, and then three, which are ahead. It takes a few milliseconds for
/// that, so this doesn't ask how often the signal has come.
fn long_over(_: &CStr) {
    extern "C" fn hears(_: i32, info: &Info, _: u64) {
        HEARD.store(info.signal as usize, Ordering::SeqCst)
    }
    static HEARD: AtomicUsize = AtomicUsize::new(0);
    let child = Child::new(|| {
        Action {
            handler: hears as *const () as u64,
            ..Action::heard(0)
        }
        .set(SIGXCPU);
        computes_until(2_200);
        may_compute(0, 1, NO_LIMIT);
        for (time, words) in [
            (2_600, b"  before the third second is over, it is "),
            (3_400, b"  and after that                       "),
        ] {
            computes_until(time);
            say(
                b"  it has heard the signal ",
                HEARD.swap(0, Ordering::SeqCst) as i64,
            );
            say(words, limits()[0] as i64)
        }
    });
    child.say_end()
}
/// A signal without a handler does nothing to process 1. The hard limit ends it, and then nobody is left here who could say so. Whoever asks
/// takes such an end for want of memory, so this one stops before that.
fn first() {
    const GETPID: u64 = number(39, 172);
    if must(call(GETPID, [])) != 1 {
        title(b"this has to be process 1");
        exit(1)
    }
    counts();
    may_compute(0, 1, NO_LIMIT);
    computes_until(1_500);
    let [soft, _] = limits();
    title(b"process 1 has a limit of a second, and goes on after that");
    say(b"  the soft limit is now ", soft as i64)
}

/// Everybody writes to a pipe of its own, and this one copies them one after the other.
fn side_by_side<const N: usize>(path: &CStr, questions: [(&[u8], fn(&CStr)); N]) {
    const DUP3: u64 = number(292, 24);
    const STDOUT: u64 = 1;
    no_core_dumps();
    let all = questions.map(|(words, question)| {
        let (reader, writer) = Pipe::ends();
        let child = fork();
        if child == 0 {
            must(call(DUP3, [writer.descriptor(), STDOUT]));
            writer.close();
            question(path);
            exit(0)
        }
        writer.close();
        (words, reader, child)
    });
    for (words, reader, child) in all {
        title(words);
        let mut text = [0u8; 256];
        loop {
            let args = [reader.descriptor(), text.as_mut_ptr() as u64, 256];
            let len = must(call(READ, args));
            if len == 0 {
                break;
            }
            must(call(WRITE, [STDOUT, text.as_ptr() as u64, len]));
        }
        ended(child, 0);
        reader.close()
    }
}
fn main(start: Start) {
    let path = start.path;
    match start.part {
        b"" => side_by_side(
            path,
            [
                (b"1 second and 3, and a handler", a_handler),
                (b"1 second and no hard limit, and no handler", nothing_set),
                (b"1 second and 2, and SIGXCPU is ignored", ignores_it),
                (b"1 second and 1, and a handler", both_at_once),
                (
                    b"0 seconds and 1, and a handler. Its parent sets them",
                    no_second_at_all,
                ),
            ],
        ),
        b"keeps" => side_by_side(
            path,
            [
                (b"1 second and 2, after more than the first", over_already),
                (b"1 second, and a child after more than half of it", a_child),
                (
                    b"1 second and 2, and another program after more than half of the first",
                    a_new_program,
                ),
            ],
        ),
        b"later" => later(),
        b"threads" => side_by_side(path, [(b"1 second for two threads", two_threads)]),
        b"over" => side_by_side(path, [(b"1 second, after more than two", long_over)]),
        b"first" => first(),
        _ => no_such_part(),
    }
}
