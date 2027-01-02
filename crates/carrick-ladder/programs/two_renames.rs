#![no_std]
#![no_main]

//! Two threads rename a file of their own to one name with `RENAME_NOREPLACE`, and whoever has won gives the name back, again and again
//! (#5819, step 6.5). Only one may have the name at a time. Whoever hears `EEXIST` must have met the other one's file, and no file's contents
//! may be lost.
//!
//! Nothing lines them up, and each goes on as fast as it can. So they also meet where both share one real CPU: one of them loses it in the
//! middle of a call, and then the other one calls too. With a line before each call they nearly never met there.
//!
//! Asks in `/a` (a tmpfs) or with `root` in `/two_renames_dir` on the container's own root.

use core::{
    ffi::CStr,
    sync::atomic::{AtomicU64, Ordering},
};

mod shared;
mod shared_cpus;
mod shared_files;
mod shared_meet;
mod shared_signals;
use shared::*;
use shared_cpus::*;
use shared_files::*;
use shared_meet::*;
use shared_signals::*;

const MKDIRAT: u64 = number(258, 34);
const UNLINKAT: u64 = number(263, 35);
const RENAMEAT2: u64 = number(316, 276);
const NOREPLACE: u64 = 1;
const EEXIST: i64 = -17;
const THREADS: usize = 2;
/// How many overlapping `renameat2` calls to that name are required before stopping.
const OFTEN: u64 = 50;
/// So often a thread tries in a round, if they haven't met often enough before.
const TRIES: usize = 4000;
const TARGET: &CStr = c"target";

static CALLS: Beside = Beside::new();
static MAY_BEGIN: AtomicU64 = AtomicU64::new(0);
/// How many have the name. Whoever gives it back has gone from here before.
static HAVE_IT: AtomicU64 = AtomicU64::new(0);
static NOBODY: AtomicU64 = AtomicU64::new(0);
static BOTH: AtomicU64 = AtomicU64::new(0);
static LOST: AtomicU64 = AtomicU64::new(0);

/// What a thread tells the other one.
struct Side {
    source: &'static CStr,
    tag: u8,
    /// One more when it begins to try, and one more when it knows the answer. So it's odd in between.
    tries: AtomicU64,
    /// So often it has won. It says so before it says that it knows the answer.
    wins: AtomicU64,
    /// Whether its file may be at the name, from a win until it has given the name back.
    has_it: AtomicU64,
}
impl Side {
    const fn new(source: &'static CStr, tag: u8) -> Side {
        let [tries, wins, has_it] = [const { AtomicU64::new(0) }; 3];
        Side {
            source,
            tag,
            tries,
            wins,
            has_it,
        }
    }
}
static SIDES: [Side; THREADS] = [Side::new(c"a", b'0'), Side::new(c"b", b'1')];

fn get(number: &AtomicU64) -> u64 {
    number.load(Ordering::SeqCst)
}
fn add(number: &AtomicU64) -> u64 {
    number.fetch_add(1, Ordering::SeqCst)
}
fn at(path: &CStr) -> u64 {
    path.as_ptr() as u64
}
fn make_file(path: &CStr, tag: u8) {
    let fd = must(call(
        OPENAT,
        [AT_FDCWD, at(path), O_CREAT | O_EXCL | O_RDWR, 0o644],
    ));
    let buf = [tag];
    must(call(WRITE, [fd, buf.as_ptr() as u64, 1]));
    must(call(CLOSE, [fd]));
}
fn read_byte(path: &CStr) -> Option<u8> {
    let fd = call(OPENAT, [AT_FDCWD, at(path), 0, 0]);
    if fd < 0 {
        return None;
    }
    let mut buf = [0u8; 1];
    let n = call(READ, [fd as u64, buf.as_mut_ptr() as u64, 1]);
    must(call(CLOSE, [fd as u64]));
    (n == 1).then_some(buf[0])
}
fn renames(from: &CStr, to: &CStr) -> i64 {
    call(RENAMEAT2, [AT_FDCWD, at(from), AT_FDCWD, at(to), NOREPLACE])
}

extern "C" fn races(thread: u64) {
    let thread = thread as usize;
    let (me, other) = (&SIDES[thread], &SIDES[1 - thread]);
    takes_cpu(thread);
    until(|| get(&MAY_BEGIN) == 1);
    for _ in 0..TRIES {
        if CALLS.has_met(OFTEN) || !tries(me, other) {
            return;
        }
    }
}
/// Says whether all is well.
fn tries(me: &Side, other: &Side) -> bool {
    // In this order: it says that it has the name before it counts that.
    let wins = get(&other.wins);
    let had_it = get(&other.has_it) == 1;
    add(&me.tries);
    let answer = CALLS.does(|| renames(me.source, TARGET));
    if answer == 0 {
        let both = add(&HAVE_IT) != 0;
        me.has_it.store(1, Ordering::SeqCst);
        add(&me.wins);
        add(&me.tries);
        let mine = read_byte(TARGET) == Some(me.tag);
        HAVE_IT.fetch_sub(1, Ordering::SeqCst);
        let back = renames(TARGET, me.source) == 0;
        me.has_it.store(0, Ordering::SeqCst);
        return !counts(both, &BOTH) && !counts(!mine || !back, &LOST);
    }
    add(&me.tries);
    if answer != EEXIST {
        stop(b"  unexpected renameat2 answer ", answer);
    }
    // The other one may have won, and not know it yet.
    let now = get(&other.tries);
    until(|| now % 2 == 0 || get(&other.tries) != now);
    !counts(!had_it && get(&other.wins) == wins, &NOBODY)
}
fn counts(wrong: bool, how_often: &AtomicU64) -> bool {
    if wrong {
        add(how_often);
    }
    wrong
}

pub fn main(start: Start) {
    let base = match start.part {
        b"" => c"/a",
        b"root" => {
            must(call(MKDIRAT, [AT_FDCWD, at(c"/two_renames_dir"), 0o755]));
            c"/two_renames_dir"
        }
        _ => no_such_part(),
    };
    must(call(CHDIR, [at(base)]));
    title(b"two threads rename with RENAME_NOREPLACE to one name:");
    until_met(OFTEN, 1, |_| {
        MAY_BEGIN.store(0, Ordering::SeqCst);
        for side in &SIDES {
            make_file(side.source, side.tag)
        }
        let threads = [0, 1].map(|which| Thread::new(races, which));
        MAY_BEGIN.store(1, Ordering::SeqCst);
        threads.into_iter().for_each(Thread::join);
        for side in &SIDES {
            counts(read_byte(side.source) != Some(side.tag), &LOST);
        }
        // Each has put its file back, so nobody has the name that both wanted.
        for side in &SIDES {
            must(call(UNLINKAT, [AT_FDCWD, at(side.source), 0]));
        }
        let met = CALLS.met();
        // One mistake is enough to say so.
        let all_is_well = [&NOBODY, &BOTH, &LOST].iter().all(|wrong| get(wrong) == 0);
        if all_is_well { met } else { OFTEN }
    });
    let count = |c: &AtomicU64| c.load(Ordering::SeqCst) as i64;
    say(b"  so often nobody won ", count(&NOBODY));
    say(b"  so often both won ", count(&BOTH));
    say(b"  so often a file was lost ", count(&LOST));
}
