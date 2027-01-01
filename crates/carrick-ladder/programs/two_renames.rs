#![no_std]
#![no_main]

//! Two threads rename two distinct files to the same name with `RENAME_NOREPLACE`, waiting at a
//! line before each round so they meet every time (#5819, step 6.5). In every round exactly one
//! must win (`0`), the other must hear `EEXIST`, and neither file's contents may be lost.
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
/// How many overlapping `renameat2` calls are required before stopping.
const OFTEN: u64 = 50;
const ASKS: usize = 50;

static CALLS: Beside = Beside::new();
static ROUND: AtomicU64 = AtomicU64::new(0);
static MAY_BEGIN: AtomicU64 = AtomicU64::new(0);
static NOBODY: AtomicU64 = AtomicU64::new(0);
static BOTH: AtomicU64 = AtomicU64::new(0);
static LOST: AtomicU64 = AtomicU64::new(0);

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
fn unlink_if(path: &CStr) {
    let _ = call(UNLINKAT, [AT_FDCWD, at(path), 0]);
}
fn begins(thread: u64) -> usize {
    takes_cpu(thread as usize);
    until(|| MAY_BEGIN.load(Ordering::SeqCst) == 1);
    ROUND.load(Ordering::SeqCst) as usize
}

extern "C" fn races(thread: u64) {
    static LINE_UP: Meet = Meet::new(THREADS);
    static WON: AtomicU64 = AtomicU64::new(0);
    static WINNER: AtomicU64 = AtomicU64::new(0);
    let src = if thread == 0 { c"a" } else { c"b" };
    let tag = if thread == 0 { b'0' } else { b'1' };
    let before = begins(thread) * 3 * ASKS;
    for line in (before..before + 3 * ASKS).step_by(3) {
        make_file(src, tag);
        LINE_UP.at(line);
        let ans = CALLS.does(|| {
            call(
                RENAMEAT2,
                [AT_FDCWD, at(src), AT_FDCWD, at(c"target"), NOREPLACE],
            )
        });
        if ans == 0 {
            WON.fetch_add(1, Ordering::SeqCst);
            WINNER.store(thread, Ordering::SeqCst);
        } else if ans != EEXIST {
            stop(b"  unexpected renameat2 answer ", ans);
        }
        LINE_UP.at(line + 1);
        if thread == 0 {
            match WON.swap(0, Ordering::SeqCst) {
                0 => {
                    NOBODY.fetch_add(1, Ordering::SeqCst);
                }
                1 => {
                    let w = WINNER.load(Ordering::SeqCst);
                    let (w_tag, l_src, l_tag) = if w == 0 {
                        (b'0', c"b", b'1')
                    } else {
                        (b'1', c"a", b'0')
                    };
                    if read_byte(c"target") != Some(w_tag) || read_byte(l_src) != Some(l_tag) {
                        LOST.fetch_add(1, Ordering::SeqCst);
                    }
                }
                _ => {
                    BOTH.fetch_add(1, Ordering::SeqCst);
                }
            }
            unlink_if(c"target");
            unlink_if(c"a");
            unlink_if(c"b");
        }
        LINE_UP.at(line + 2);
    }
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
    until_met(OFTEN, 1, |round| {
        ROUND.store(round, Ordering::SeqCst);
        MAY_BEGIN.store(0, Ordering::SeqCst);
        let threads =
            core::array::from_fn::<_, THREADS, _>(|which| Thread::new(races, which as u64));
        MAY_BEGIN.store(1, Ordering::SeqCst);
        threads.into_iter().for_each(Thread::join);
        CALLS.met()
    });
    let count = |c: &AtomicU64| c.load(Ordering::SeqCst) as i64;
    say(b"  so often nobody won ", count(&NOBODY));
    say(b"  so often both won ", count(&BOTH));
    say(b"  so often a file was lost ", count(&LOST));
}
