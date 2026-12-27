#![no_std]
#![no_main]

//! set_tid_address(2) and clone(2), CLONE_CHILD_CLEARTID: a thread has a place for its number. When it ends, the kernel writes a 0 there
//! and wakes one who sleeps at it. pthread_join(3) is made of that. Real Linux says what the pages leave open: who is woken, what comes
//! of a place where nobody can write, and what an `execve` does to it.
//!
//! - `set_tid_address` asks about the call, and about threads that end one by one.
//! - `set_tid_address processes` asks what is there when a whole process ends or runs another program.
//! - `set_tid_address unwritable` asks who is woken where the 0 can't go.
//!
//! **The page says that the 0 only comes if others have the same memory still.** So of a process that ends with all its threads, the
//! last one has none, and which one is last is luck. So here somebody else has the memory too, or nobody asks.

use core::{
    ffi::CStr,
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const WAIT: u64 = 0;
const WAKE: u64 = 1;
const REQUEUE: u64 = 3;
const PRIVATE: u64 = 128;
const ALL: u64 = i32::MAX as u64;

/// A place for a number, and the four bytes behind it.
#[repr(C, align(8))]
struct Place([AtomicU32; 2]);
/// What is there before.
const BEFORE: u32 = 7;
impl Place {
    const fn new() -> Place {
        Place([const { AtomicU32::new(BEFORE) }; 2])
    }
    fn at(&self) -> u64 {
        &raw const self.0[0] as u64
    }
    fn get(&self) -> i64 {
        self.0[0].load(Ordering::SeqCst).into()
    }
    fn behind(&self) -> i64 {
        self.0[1].load(Ordering::SeqCst).into()
    }
    fn begins(&self) {
        for half in &self.0 {
            half.store(BEFORE, Ordering::SeqCst)
        }
    }
}
/// Who sleeps at a place, and has come back.
static BACK: AtomicU32 = AtomicU32::new(0);
struct Sleeper<'a>(&'a Place, u64);
impl Sleeper<'_> {
    /// It sleeps when this comes back.
    #[track_caller]
    fn begin(&self, already: u64) -> Thread {
        extern "C" fn sleeps(this: u64) {
            // SAFETY: whoever has made it waits for this thread before it goes.
            let Sleeper(place, private) = unsafe { &*(this as *const Sleeper) };
            let answer = call(FUTEX, [place.at(), WAIT | private, BEFORE.into()]);
            if answer != 0 {
                stop(b"  nobody has woken a sleeper: ", answer)
            }
            BACK.fetch_add(1, Ordering::SeqCst);
        }
        let thread = Thread::new(sleeps, &raw const *self as u64);
        until(|| asleep(self.0, self.1) == already + 1);
        thread
    }
}
/// How many sleep there: FUTEX_REQUEUE says how many it has moved, and from here to here is no move.
#[track_caller]
fn asleep(place: &Place, private: u64) -> u64 {
    must(call(
        FUTEX,
        [place.at(), REQUEUE | private, 0, ALL, place.at()],
    ))
}
/// What the call has answered in another thread.
static TOLD: AtomicU64 = AtomicU64::new(0);
/// It says that its place is there, and ends.
extern "C" fn moves_its_place(to: u64) {
    TOLD.store(call(SET_TID_ADDRESS, [to]) as u64, Ordering::SeqCst);
}
fn the_call() {
    let me = must(call(GETTID, []));
    title(b"what the call says");
    static OWN: Place = Place::new();
    for (words, place) in [
        (
            &b"  a place, and the answer is this thread's number "[..],
            OWN.at(),
        ),
        (b"  none ", 0),
        (b"  nowhere ", NOWHERE),
        (b"  in the kernel ", KERNELS),
        (b"  an odd address ", OWN.at() + 1),
    ] {
        say(words, is(call(SET_TID_ADDRESS, [place]), me));
    }
    say(b"  nothing has come there ", OWN.get());
    must(call(SET_TID_ADDRESS, [0]));
}
fn threads() {
    static PLACE: Place = Place::new();
    title(b"a thread ends");
    let begin = |place: u64| {
        let id = must(clone_does(A_THREAD, [0; 3], moves_its_place, place));
        has_left(id);
        say(
            b"    the call has said its number ",
            is(TOLD.load(Ordering::SeqCst) as i64, id),
        );
        id
    };
    begin(PLACE.at());
    say(b"  what is there ", PLACE.get());
    say(b"    and behind it ", PLACE.behind());
    PLACE.begins();
    begin(0);
    say(b"  it has said that it has none ", PLACE.get());
    begin(NOWHERE);
    say(b"  nowhere, and the others go on ", PLACE.get());
    begin(KERNELS);
    say(b"  in the kernel, and the others go on ", PLACE.get());
    begin(&raw const READ_ONLY as u64);
    say(
        b"  where one may only read: so much has changed ",
        changed_where_one_may_only_read(),
    );
    static ODD: Place = Place::new();
    begin(ODD.at() + 2);
    say(b"  at an address that is no multiple of 4 ", ODD.get());
    say(b"    and behind it ", ODD.behind());

    title(b"it had one from `clone`, and takes another one");
    static FIRST: Place = Place::new();
    PLACE.begins();
    let flags = A_THREAD | CLONE_CHILD_CLEARTID;
    let id = must(clone_does(
        flags,
        [0, FIRST.at(), 0],
        moves_its_place,
        PLACE.at(),
    ));
    has_left(id);
    say(b"  what is in the first one ", FIRST.get());
    say(b"  in the other one ", PLACE.get());
}

fn sleepers() {
    static PLACE: Place = Place::new();
    for (words, private, says) in [
        (
            &b"three sleep at its place"[..],
            0,
            &b"  so many are woken "[..],
        ),
        (
            b"three sleep there with FUTEX_PRIVATE_FLAG",
            PRIVATE,
            b"  so many are woken ",
        ),
    ] {
        title(words);
        PLACE.begins();
        BACK.store(0, Ordering::SeqCst);
        let sleeper = Sleeper(&PLACE, private);
        let threads = [0, 1, 2].map(|already| sleeper.begin(already));
        has_left(must(clone_does(
            A_THREAD,
            [0; 3],
            moves_its_place,
            PLACE.at(),
        )));
        // Whoever is woken doesn't sleep there any more, also if it hasn't had a turn yet.
        say(says, 3 - asleep(&PLACE, private) as i64);
        say(b"  what is there ", PLACE.get());
        must(call(FUTEX, [PLACE.at(), WAKE | private, ALL]));
        threads.into_iter().for_each(Thread::join);
        say(b"  all are back ", BACK.load(Ordering::SeqCst).into());
    }
}

/// Its number stays, because nobody may write there any more. Are those who sleep there woken all the same?
fn unwritable() {
    const SHARED: u64 = 0x21;
    const PRIVATE_MEMORY: u64 = 0x22;
    const READ: u64 = 1;
    const READ_AND_WRITE: u64 = 3;
    for (words, memory, rights) in [
        (
            &b"two sleep in a shared page, and a thread ends when one may only read there"[..],
            SHARED,
            READ,
        ),
        (b"the same in private memory", PRIVATE_MEMORY, READ),
        (b"in a shared page, and nobody may use it", SHARED, 0),
        (
            b"in private memory, and nobody may use it",
            PRIVATE_MEMORY,
            0,
        ),
    ] {
        title(words);
        let page = must(call(
            MMAP,
            [0, PAGE as u64, READ_AND_WRITE, memory, u64::MAX, 0],
        ));
        // SAFETY: the page is there from now on, and stays. Everybody uses it as this.
        let place = unsafe { &*(page as *const Place) };
        place.begins();
        BACK.store(0, Ordering::SeqCst);
        let sleeper = Sleeper(place, 0);
        let threads = [0, 1].map(|already| sleeper.begin(already));
        let may = |rights| must(call(MPROTECT, [page, PAGE as u64, rights]));
        may(rights);
        has_left(must(clone_does(
            A_THREAD,
            [0; 3],
            moves_its_place,
            place.at(),
        )));
        may(READ_AND_WRITE);
        say(b"  so many are woken ", 2 - asleep(place, 0) as i64);
        say(b"  what is there ", place.get());
        must(call(FUTEX, [place.at(), WAKE, ALL]));
        threads.into_iter().for_each(Thread::join);
        say(b"  all are back ", BACK.load(Ordering::SeqCst).into());
    }
}

/// What both this program and its children see.
#[derive(Clone, Copy)]
struct Shared(&'static [Place; 4]);
impl Shared {
    #[track_caller]
    fn new() -> Shared {
        let args = [0, PAGE as u64, 3, 0x21, u64::MAX, 0];
        let page = must(call(MMAP, args));
        // SAFETY: the page is there from now on, and everybody uses it as this.
        let shared = Shared(unsafe { &*(page as *const [Place; 4]) });
        shared.0.iter().for_each(Place::begins);
        shared
    }
    fn say(self, words: &[u8], which: usize) {
        say(words, self.0[which].get());
    }
}
fn sleep() -> ! {
    let word = AtomicU32::new(0);
    loop {
        must(call(FUTEX, [&raw const word as u64]));
    }
}
extern "C" fn sleeps(_: u64) {
    sleep()
}
static PATH: AtomicU64 = AtomicU64::new(0);
extern "C" fn another_program(_: u64) {
    // SAFETY: `main` has put it there, and it stays.
    let path = unsafe { *(PATH.load(Ordering::SeqCst) as *const &CStr) };
    again(path, c"after")
}
fn processes() {
    title(b"a process with one thread has a place in a page that others have too, and ends");
    let shared = Shared::new();
    let child = fork();
    if child == 0 {
        must(call(SET_TID_ADDRESS, [shared.0[0].at()]));
        exit(0)
    }
    ended(child, 0);
    shared.say(b"  what is there ", 0);

    title(b"a thread ends, and a child has a copy of the page with its place");
    static PLACE: Place = Place::new();
    let (told, tell) = Pipe::ends();
    let child = fork();
    if child == 0 {
        tell.close();
        told.take();
        say(b"  the child has there ", PLACE.get());
        exit(0)
    }
    has_left(must(clone_does(
        A_THREAD,
        [0; 3],
        moves_its_place,
        PLACE.at(),
    )));
    say(b"  its parent has there ", PLACE.get());
    tell.give(0);
    ended(child, 0);

    // One of its threads is the last, but its parent has the same memory all the time.
    title(b"a child in its parent's memory has three threads. What is at the place of each when all have gone");
    static KEPT: [Place; 3] = [const { Place::new() }; 3];
    static TELL: AtomicU64 = AtomicU64::new(0);
    extern "C" fn has_two_more(how: u64) {
        for place in &KEPT[1..] {
            must(clone_does(
                A_THREAD | CLONE_CHILD_CLEARTID,
                [0, place.at(), 0],
                sleeps,
                0,
            ));
        }
        must(call(SET_TID_ADDRESS, [KEPT[0].at()]));
        if how == 0 {
            exit(0)
        }
        Writer(TELL.load(Ordering::SeqCst)).give(0);
        sleep()
    }
    for (words, how) in [
        (&b"  it ends with `exit_group`"[..], 0),
        (b"  its parent kills it", 1),
    ] {
        title(words);
        KEPT.iter().for_each(Place::begins);
        // The child has a copy of both ends. If it ends before it has said so, nobody is left who could, and its parent hears that.
        let (told, tell) = Pipe::ends();
        TELL.store(tell.0, Ordering::SeqCst);
        let child = must(clone_does(CLONE_VM | SIGCHLD, [0; 3], has_two_more, how));
        tell.close();
        if how == 1 {
            told.take();
            must(call(KILL, [child, SIGKILL]));
        }
        told.close();
        let end = end_of(child);
        say(b"    its end ", end.into());
        // 0, or SIGKILL. One that has got no thread has ended otherwise.
        if u64::from(end) != how * SIGKILL {
            stop(b"  that is another end than it should have: ", end.into())
        }
        for place in &KEPT {
            say(b"    there ", place.get());
        }
    }

    title(b"a process with three threads runs another program");
    for (words, by_another) in [
        (&b"  the first thread does"[..], false),
        (b"  another one does", true),
    ] {
        title(words);
        let shared = Shared::new();
        let child = fork();
        if child == 0 {
            let flags = A_THREAD | CLONE_CHILD_CLEARTID;
            must(clone_does(flags, [0, shared.0[1].at(), 0], sleeps, 0));
            must(call(SET_TID_ADDRESS, [shared.0[0].at()]));
            let place = shared.0[2].at();
            if by_another {
                must(clone_does(flags, [0, place, 0], another_program, 0));
                sleep()
            }
            must(clone_does(flags, [0, place, 0], sleeps, 0));
            another_program(0)
        }
        ended(child, 0);
        shared.say(b"    at the first one's place ", 0);
        shared.say(b"    at that of one that sleeps ", 1);
        shared.say(
            if by_another {
                b"    at that of the one that runs the program "
            } else {
                b"    at that of another one that sleeps "
            },
            2,
        );
    }
}

fn main(start: Start) {
    PATH.store(&raw const start.path as u64, Ordering::SeqCst);
    match start.part {
        b"" => {
            the_call();
            threads();
            sleepers();
        }
        b"processes" => processes(),
        b"unwritable" => unwritable(),
        b"after" => {}
        _ => no_such_part(),
    }
}
