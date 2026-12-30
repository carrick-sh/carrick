#![no_std]
#![no_main]

//! sigtimedwait(2) beside other threads, beside a stop, and with a signal that isn't blocked. The page says that a program has to block
//! what it waits for, and that only one of several threads gets a signal. It doesn't say which one, nor what becomes of the others.
//!
//! - `waits_for_signals` asks what a signal does that somebody waits for.
//! - `waits_for_signals two` asks who gets a signal if two threads wait.
//! - `waits_for_signals rows` asks what becomes of a signal for the process that one of its threads waits for, blocks, or neither.
//! - `waits_for_signals last` asks who gets a signal if one of two waiting threads has got the process's last one.
//! - `waits_for_signals stops` asks what becomes of the wait if its process stops.

use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering::SeqCst};

mod shared;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_proc::*;
use shared_signals::*;

const SIGQUIT: u64 = 3;
const SIGTSTP: u64 = 20;
const REAL_TIME: u64 = 40;

/// Until one of these comes, however long that takes, or until something else ends the call. Without it, this program can't go on:
/// somebody waits until this thread sleeps in it.
#[track_caller]
fn wait(set: u64) -> i64 {
    let got = call(RT_SIGTIMEDWAIT, [&raw const set as u64, 0, 0, SET_LEN]);
    if got < 0 && got != EINTR {
        stop(b"  it can't wait for a signal: ", got)
    }
    got
}
/// Whether this thread sleeps in the call. If it has gone, it never will.
#[track_caller]
fn sleeps_in_it(process: u64, thread: u64) -> bool {
    match sleeps_in(process, thread) {
        Ok(which) => which == Some(RT_SIGTIMEDWAIT),
        Err(why) => stop(b"  somebody who should wait has gone: ", why),
    }
}
/// A child has ended with this, and nobody has lost it. It ends by itself with 0, or by a signal that it got.
#[track_caller]
fn is_no_loss(status: u32) {
    let by = u64::from(status & 0x7f);
    if status != 0 && (by == 0 || by == SIGKILL) {
        stop(b"  a child has ended with the status ", status.into())
    }
}
/// One that waits already, if there is one.
fn take(set: u64) -> i64 {
    let at_once = [0i64; 2];
    let args = [&raw const set as u64, 0, at_once.as_ptr() as u64, SET_LEN];
    call(RT_SIGTIMEDWAIT, args)
}
/// Until this child sleeps in the call.
#[track_caller]
fn until_it_waits(child: u64) {
    until(|| sleeps_in_it(child, child))
}

/// A child waits for a signal, and gets it. Then the last signal of all comes, which it blocks and waits for too. So if the first one
/// does nothing, the call says the second.
fn what_it_does() {
    for (words, blocks) in [(&b"it's blocked"[..], true), (b"it isn't blocked", false)] {
        title(words);
        for (words, signal, handler) in [
            (&b"  SIGTERM, which ends a process: "[..], SIGTERM, DEFAULT),
            (b"  40, which does too: ", REAL_TIME, DEFAULT),
            (b"  SIGQUIT, which leaves a core: ", SIGQUIT, DEFAULT),
            (b"  SIGTSTP, which stops it: ", SIGTSTP, DEFAULT),
            (b"  SIGCONT: ", SIGCONT, DEFAULT),
            (b"  SIGURG, which does nothing: ", SIGURG, DEFAULT),
            (b"  SIGTERM, which is ignored: ", SIGTERM, IGNORE),
        ] {
            let child = fork();
            if child == 0 {
                Action::plain(handler).set(signal);
                let last = only(LAST_SIGNAL);
                block_only(if blocks { last | only(signal) } else { last });
                say(words, wait(last | only(signal)));
                exit(0)
            }
            until_it_waits(child);
            must(call(KILL, [child, signal]));
            must(call(KILL, [child, LAST_SIGNAL]));
            let status = end_of(child);
            is_no_loss(status);
            if status != 0 {
                say(words, status.into());
                title(b"    is how its process has ended");
            }
        }
    }
}

/// What each of two threads waits for, and what it has got.
static SETS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static GOT: [AtomicI64; 2] = [const { AtomicI64::new(0) }; 2];
/// The second one begins to wait only then.
static MAY_WAIT: AtomicBool = AtomicBool::new(false);
extern "C" fn waits(which: u64) {
    let which = which as usize;
    until(|| MAY_WAIT.load(SeqCst) || which == 1);
    // When one of them gets a signal, Linux may wake the other one too, with EINTR, and no handler has run: every time on 7.0, and now and
    // then on 6.12.
    let got = retried(|| wait(SETS[which].load(SeqCst)));
    GOT[which].store(got, SeqCst)
}
/// Two threads that wait, and in which order they have begun to: the older one, and then the other.
struct Both {
    threads: [Thread; 2],
}
impl Both {
    fn new(sets: [u64; 2], older_first: bool) -> Both {
        let me = must(call(GETPID, []));
        for (place, set) in SETS.iter().zip(sets) {
            place.store(set, SeqCst)
        }
        for place in &GOT {
            place.store(0, SeqCst)
        }
        MAY_WAIT.store(older_first, SeqCst);
        let sleeps = |thread: &Thread| until(|| sleeps_in_it(me, thread.id));
        let older = Thread::new(waits, 0);
        if older_first {
            sleeps(&older)
        }
        let other = Thread::new(waits, 1);
        sleeps(&other);
        MAY_WAIT.store(true, SeqCst);
        sleeps(&older);
        let threads = [older, other];
        Both { threads }
    }
    /// Once one of them has got something.
    fn say_who_has_it(&self) {
        let got = || GOT.each_ref().map(|got| got.load(SeqCst));
        until(|| got() != [0; 2]);
        let [older, other] = got();
        say(b"  the older one has it ", (older != 0).into());
        say(b"  the other one has it ", (other != 0).into());
    }
    fn say_both(self) {
        self.threads.into_iter().for_each(Thread::join);
        let [older, other] = GOT.each_ref().map(|got| got.load(SeqCst));
        say(b"  the older one has got ", older);
        say(b"  the other one has got ", other);
    }
}
/// Two threads wait. The first thread blocks everything, and sends.
///
/// **If two signals come at once, the record shows only how that ends.** Whether the older thread was told of both and passes one on, or
/// Linux gives the second one straight to the other thread, is luck, and no program can force it. The model `signals` makes that meeting.
fn two() {
    block_only(EVERY_ONE);
    let usr1 = only(SIGUSR1);
    for (words, older_first) in [
        (
            &b"both wait for SIGUSR1, the older one first. It comes"[..],
            true,
        ),
        (b"the older one is the last to wait. SIGUSR1 comes", false),
    ] {
        title(words);
        let both = Both::new([usr1; 2], older_first);
        send(SIGUSR1);
        both.say_who_has_it();
        title(b" it comes once more");
        send(SIGUSR1);
        both.say_both()
    }
    title(b"the older one waits for SIGUSR1 and SIGUSR2, the other one for SIGUSR2. Both come");
    let both = Both::new([usr1 | only(SIGUSR2), only(SIGUSR2)], true);
    send(SIGUSR1);
    send(SIGUSR2);
    both.say_both();
    title(b"the same with SIGUSR1 and SIGCHLD, which does nothing by default");
    let both = Both::new([usr1 | only(SIGCHLD), only(SIGCHLD)], true);
    send(SIGUSR1);
    send(SIGCHLD);
    both.say_both();
    title(b"both wait for 40, and it comes twice");
    let both = Both::new([only(REAL_TIME); 2], true);
    // Not `kill`: without memory that says nothing, and the second one is lost. Then somebody would wait for ever.
    for _ in 0..2 {
        must(queue(must(call(GETPID, [])), REAL_TIME, 0));
    }
    both.say_both();
    say_set(b"waiting are ", waiting());
    a_handler_beside_it()
}
/// A child waits for SIGUSR2, and lets SIGUSR1 through, which has a handler. SIGUSR2 comes first, so it's the answer.
fn a_handler_beside_it() {
    title(b"one waits for SIGUSR2, and SIGUSR1 has a handler. Both come");
    let child = fork();
    if child == 0 {
        Action::heard(0).set(SIGUSR1);
        block_only(!only(SIGUSR1));
        say(b"  the call says ", wait(only(SIGUSR2)));
        until(|| how_many() != 0);
        say_heard(b"  a handler has heard ");
        exit(0)
    }
    until_it_waits(child);
    must(call(KILL, [child, SIGUSR2]));
    must(call(KILL, [child, SIGUSR1]));
    ended(child, 0)
}

/// Whether the thread of [`rows`] lets the signal through, and whether it waits for it.
static LETS_THROUGH: AtomicBool = AtomicBool::new(false);
static WAITS: AtomicBool = AtomicBool::new(false);
/// It sleeps until it gets SIGUSR2, which nobody else wants, and keeps the last other signal that a call has told it.
extern "C" fn has_a_row(signal: u64) {
    let its = only(signal);
    block_only(if LETS_THROUGH.load(SeqCst) {
        !its
    } else {
        EVERY_ONE
    });
    let set = only(SIGUSR2) | if WAITS.load(SeqCst) { its } else { 0 };
    loop {
        let got = retried(|| wait(set));
        if got == SIGUSR2 as i64 {
            break;
        }
        GOT[1].store(got, SeqCst)
    }
}
/// A thread for each row: it lets a signal through or blocks it, and waits for it or not. The first thread blocks everything, and
/// sends. The signal comes to this thread alone, or beside an older one that waits for it and for SIGUSR1. That one gets SIGUSR1 and is
/// gone, and then it says what has become of the signal. Each row is a process of its own, because some signals end it.
///
/// Here too the record shows only the end, and not whether the older thread has passed the signal on: see [`two`].
fn rows() {
    for (words, signal, action) in [
        (
            &b"SIGCHLD, which does nothing"[..],
            SIGCHLD,
            Action::plain(DEFAULT),
        ),
        (b"SIGTERM, ignored", SIGTERM, Action::plain(IGNORE)),
        (b"SIGTERM, with a handler", SIGTERM, Action::heard(0)),
        (
            b"SIGTERM, which ends a process",
            SIGTERM,
            Action::plain(DEFAULT),
        ),
    ] {
        for older in [false, true] {
            title(words);
            title(if older {
                b" an older thread waits for it too, and gets SIGUSR1"
            } else {
                b" nobody else wants it"
            });
            for (words, lets_through, waits) in [
                (&b"  the thread blocks it"[..], false, false),
                (b"  the thread blocks it and waits for it", false, true),
                (b"  the thread lets it through", true, false),
                (b"  the thread lets it through and waits for it", true, true),
            ] {
                let ends = action == Action::plain(DEFAULT) && signal == SIGTERM;
                if older && ends && lets_through && waits {
                    // Mostly its process ends, and now and then the call gets the signal: once in 300 runs.
                    continue;
                }
                title(words);
                let child = fork();
                if child == 0 {
                    action.set(signal);
                    LETS_THROUGH.store(lets_through, SeqCst);
                    WAITS.store(waits, SeqCst);
                    a_row(signal, older);
                    exit(0)
                }
                let status = end_of(child);
                is_no_loss(status);
                if status != 0 {
                    say(b"    its process has ended with ", status.into())
                }
            }
        }
    }
}
fn a_row(signal: u64, older: bool) {
    block_only(EVERY_ONE);
    let me = must(call(GETPID, []));
    let sleeps = |thread: &Thread| until(|| sleeps_in_it(me, thread.id));
    SETS[0].store(only(SIGUSR1) | only(signal), SeqCst);
    MAY_WAIT.store(true, SeqCst);
    let older = older.then(|| Thread::new(waits, 0));
    older.iter().for_each(sleeps);
    let its = Thread::new(has_a_row, signal);
    sleeps(&its);
    if older.is_some() {
        send(SIGUSR1)
    }
    send(signal);
    let is_beside_one = older.is_some();
    older.into_iter().for_each(Thread::join);
    // Whoever blocks a signal and doesn't wait for it leaves it alone. In all other rows somebody takes it, or it's gone.
    if LETS_THROUGH.load(SeqCst) || WAITS.load(SeqCst) {
        until(|| waiting() & only(signal) == 0)
    }
    must(call(TGKILL, [me, its.id, SIGUSR2]));
    its.join();
    // Only now. If the signal ends this process, nothing is said, however fast that goes.
    if is_beside_one {
        say(b"    the older one has got ", GOT[0].load(SeqCst))
    }
    say(b"    its call says ", GOT[1].load(SeqCst));
    say(b"    a handler has heard so many ", how_many());
    say(
        b"    it still waits ",
        (waiting() & only(signal) != 0).into(),
    )
}

/// A child waits. It stops, maybe gets a signal then, and goes on.
fn stops() {
    for (words, wants, sends, hears) in [
        (
            &b"it waits for SIGUSR1, and nothing comes"[..],
            SIGUSR1,
            0,
            false,
        ),
        (
            b"SIGUSR1 comes while it has stopped",
            SIGUSR1,
            SIGUSR1,
            false,
        ),
        (b"it waits for SIGCONT, and blocks it", SIGCONT, 0, false),
        (b"it waits for SIGCONT, and has a handler", SIGCONT, 0, true),
    ] {
        title(words);
        let child = fork();
        if child == 0 {
            block_only(if hears { !only(wants) } else { EVERY_ONE });
            if hears {
                Action::heard(0).set(wants)
            }
            say(b"  the call says ", wait(only(wants)));
            say_heard(b"  a handler has heard ");
            say(b"  one more call, which doesn't wait ", take(only(wants)));
            exit(0)
        }
        until_it_waits(child);
        const WUNTRACED: u64 = 2;
        must(call(KILL, [child, SIGSTOP]));
        let mut status = 0u32;
        must(call(WAIT4, [child, &raw mut status as u64, WUNTRACED]));
        say(b"  it has stopped ", (status == 0x137f).into());
        if sends != 0 {
            must(call(KILL, [child, sends]));
        }
        must(call(KILL, [child, SIGCONT]));
        ended(child, 0)
    }
}

/// Which of two threads may make its next call, how many signals each of them has got, and which one is the last.
static MAY_CALL: [AtomicBool; 2] = [const { AtomicBool::new(false) }; 2];
static HAS_GOT: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
/// It gets SIGUSR1 as often as it may call for it, and goes with SIGUSR2.
extern "C" fn gets_many(which: u64) {
    let which = which as usize;
    loop {
        until(|| MAY_CALL[which].swap(false, SeqCst));
        if retried(|| wait(only(SIGUSR1) | only(SIGUSR2))) == SIGUSR2 as i64 {
            break;
        }
        HAS_GOT[which].fetch_add(1, SeqCst);
    }
}
/// signal(7) says that the kernel chooses any thread, and sigtimedwait(2) that nobody knows which one. Real Linux begins with the thread
/// that got the last signal of the process.
fn last() {
    block_only(EVERY_ONE);
    let me = must(call(GETPID, []));
    let threads = [0, 1].map(|which| Thread::new(gets_many, which));
    let calls = |which: usize| {
        MAY_CALL[which].store(true, SeqCst);
        until(|| !MAY_CALL[which].load(SeqCst) && sleeps_in_it(me, threads[which].id))
    };
    let count = || HAS_GOT.each_ref().map(|has| has.load(SeqCst));
    // Who has got the one that is sent now.
    let gets = || {
        let before = count();
        send(SIGUSR1);
        until_some(|| {
            let now = count();
            (now != before).then(|| u64::from(now[1] != before[1]))
        })
    };
    for (words, which) in [
        (&b"the older one waits alone, and gets one"[..], 0),
        (b"the other one waits alone, and gets one", 1),
        (b"the older one again", 0),
        (b"the other one again", 1),
    ] {
        title(words);
        calls(which);
        must(gets().cast_signed());
        [0, 1].into_iter().for_each(&calls);
        say(b"  both wait. The next one goes to ", gets().cast_signed());
        // Whoever is left there gets one too, and then nobody waits.
        gets();
    }
    for thread in &threads {
        must(call(TGKILL, [me, thread.id, SIGUSR2]));
    }
    MAY_CALL.each_ref().map(|may| may.store(true, SeqCst));
    threads.map(Thread::join);
}

fn main(start: Start) {
    // Whoever can't look there would wait for ever until somebody sleeps.
    let me = must(call(GETPID, []));
    if let Err(why) = state_of(me, me) {
        stop(b"  it can't see what a thread does: ", why)
    }
    match start.part {
        b"" => what_it_does(),
        b"two" => two(),
        b"last" => last(),
        b"rows" => rows(),
        b"stops" => stops(),
        _ => no_such_part(),
    }
}
