#![no_std]
#![no_main]

//! Two programs in one memory, at the same time and with nothing between them. That comes of a `vfork` in a `vfork` whose middle one is
//! killed: the first one goes on, and the last one is still there. Each does one thing again and again, and each pair of things meets.
//!
//! What they find in their memory is their own affair, so nobody asks. But both end as they should, on real Linux too: with 0, or by
//! SIGSEGV if the other one has taken a page away that it writes to. And the kernel goes on.

use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const BRK: u64 = number(12, 214);
const RLIMIT_CORE: u64 = 4;
const LIKE_VFORK: u64 = CLONE_VM | CLONE_VFORK | SIGCHLD;
const NONE: u64 = 0;
const READS: u64 = 1;
const WRITES: u64 = 3;
const PRIVATE_FIXED_ANONYMOUS: u64 = 0x32;
/// Where they meet, and for so many pages.
const HERE: u64 = 0x5000_0000;
const PAGES: u64 = 4;
const SO_LONG: u64 = PAGES * PAGE as u64;
const ROUNDS: u64 = 40;

#[derive(Clone, Copy, PartialEq)]
enum Does {
    Touches,
    HasBytesPut,
    MapsOver,
    Unmaps,
    Protects,
    MovesItsHeap,
    Forks,
    Lends,
}
use Does::*;
const ALL: [(&[u8], Does); 8] = [
    (b"writes there", Touches),
    (b"has the kernel write there", HasBytesPut),
    (b"maps new pages over them", MapsOver),
    (b"unmaps them, and maps new ones", Unmaps),
    (b"changes their rights", Protects),
    (b"moves its heap", MovesItsHeap),
    (b"forks", Forks),
    (b"lends the memory to one more", Lends),
];
fn maps() {
    let args = [HERE, SO_LONG, WRITES, PRIVATE_FIXED_ANONYMOUS, u64::MAX, 0];
    must(call(MMAP, args));
}
fn allows(rights: u64) {
    // If the other one has just unmapped them, that is ENOMEM.
    call(MPROTECT, [HERE, SO_LONG, rights]);
}
fn touches(round: u64) {
    for page in 0..PAGES {
        // SAFETY: nothing of this program is there but what everybody writes.
        unsafe { ((HERE + page * PAGE as u64) as *mut u64).write_volatile(round) }
    }
}
/// It may be killed by that, and nobody asks.
extern "C" fn touches_once(_: u64) {
    touches(0)
}
/// Each of the calls works as long as nobody else is in the memory. Later nobody asks, so whoever doesn't know one of them stops here.
fn each_works() {
    maps();
    for rights in [NONE, READS, WRITES] {
        must(call(MPROTECT, [HERE, SO_LONG, rights]));
    }
    let bytes = must(call(GETRANDOM, [HERE, SO_LONG, 0]));
    if bytes != SO_LONG {
        stop(b"  so many random bytes ", bytes as i64)
    }
    let end = must(call(BRK, [0]));
    let longer = end + 3 * PAGE as u64;
    let is_now = must(call(BRK, [longer]));
    if is_now != longer {
        stop(b"  the heap hasn't grown but ends at ", is_now as i64)
    }
    must(call(BRK, [end]));
    must(call(MUNMAP, [HERE, SO_LONG]));
}
impl Does {
    fn once(self, round: u64) {
        match self {
            Touches => touches(round),
            HasBytesPut => {
                // EFAULT if there is no page, and fewer bytes if there is only one behind some.
                call(GETRANDOM, [HERE, SO_LONG, 0]);
            }
            MapsOver => maps(),
            Unmaps => {
                must(call(MUNMAP, [HERE, SO_LONG]));
                maps()
            }
            Protects => [NONE, READS, WRITES].into_iter().for_each(allows),
            MovesItsHeap => {
                let end = call(BRK, [0]) as u64;
                call(BRK, [end + 3 * PAGE as u64]);
                call(BRK, [end]);
            }
            Forks if round % 8 == 0 => {
                let child = fork();
                if child == 0 {
                    touches(round);
                    exit(0)
                }
                is_well(end_of(child))
            }
            Lends if round % 8 == 0 => {
                let child = must(clone_does(LIKE_VFORK, [0; 3], touches_once, 0));
                is_well(end_of(child))
            }
            Forks | Lends => {}
        }
    }
    fn goes_on(self) {
        (0..ROUNDS).for_each(|round| self.once(round))
    }
}
/// It has ended by itself, or its page was gone. Nothing else may have happened to it.
#[track_caller]
fn is_well(status: u32) {
    let how = status & 0x7f;
    if status != 0 && how != SIGSEGV as u32 {
        stop(b"  somebody has ended with the status ", status.into())
    }
}

/// What the last one does, and their pipes. All three have this memory.
static LAST: AtomicU64 = AtomicU64::new(0);
static ITS_NUMBER: AtomicU64 = AtomicU64::new(0);
static IS_THERE: AtomicU64 = AtomicU64::new(0);
static MAY_BEGIN: AtomicU64 = AtomicU64::new(0);
static LETS_BEGIN: AtomicU64 = AtomicU64::new(0);
extern "C" fn last(_: u64) {
    Writer(IS_THERE.load(SeqCst)).give(1);
    Reader(MAY_BEGIN.load(SeqCst)).take();
    let (_, does) = ALL[LAST.load(SeqCst) as usize];
    does.goes_on()
}
extern "C" fn middle(_: u64) {
    Writer(ITS_NUMBER.load(SeqCst)).give(call(GETPID, []));
    must(clone_does(LIKE_VFORK, [0; 3], last, 0));
}
/// The one that lends its memory first. The program itself kills the middle one.
fn first(does: Does) -> ! {
    maps();
    let middle = must(clone_does(LIKE_VFORK, [0; 3], middle, 0));
    // Somebody has killed the middle one, or this one would still sleep. Only now may the last one begin: if it ended first, the
    // middle one would go on.
    Writer(LETS_BEGIN.load(SeqCst)).give(1);
    does.goes_on();
    let status = end_of(middle);
    if status != SIGKILL as u32 {
        stop(b"  the middle one has ended otherwise ", status.into())
    }
    exit(0)
}
fn meet(one: Does, other: usize) {
    let [number, there, begins] = [Pipe::ends(), Pipe::ends(), Pipe::ends()];
    LAST.store(other as u64, SeqCst);
    ITS_NUMBER.store(number.1.descriptor(), SeqCst);
    IS_THERE.store(there.1.descriptor(), SeqCst);
    MAY_BEGIN.store(begins.0.descriptor(), SeqCst);
    LETS_BEGIN.store(begins.1.descriptor(), SeqCst);
    let child = fork();
    if child == 0 {
        first(one)
    }
    // Once nobody can write there, the last one has ended too.
    number.1.close();
    there.1.close();
    let middle = number.0.take() as u64;
    there.0.take();
    must(call(KILL, [middle, SIGKILL]));
    is_well(end_of(child));
    there.0.wait();
    number.0.close();
    there.0.close();
    begins.0.close();
    begins.1.close()
}

fn main(_: Start) {
    limit(RLIMIT_CORE, 0);
    each_works();
    for (words, one) in ALL {
        title(words);
        for (other, (words, _)) in ALL.iter().enumerate() {
            meet(one, other);
            let mut line = [0u8; 64];
            line[..9].copy_from_slice(b"  beside ");
            line[9..][..words.len()].copy_from_slice(words);
            title(&line[..9 + words.len()])
        }
    }
}
