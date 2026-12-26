#![no_std]
#![no_main]

//! read(2) of a file that is longer than most: more than a megabyte at once, and by two processes that share its position. fork(2) says
//! that they do. POSIX says that no two of them get the same bytes, and the page of read(2) tells how Linux once broke that.
//!
//! - `one_position` reads all of it at once.
//! - `one_position together` has two processes, and `one_position threads` two threads.
//!
//! The file is this program itself. It has [`FILLED`] in it, so that it's long enough.

use core::{
    ffi::CStr,
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

/// Longer than a megabyte, and it's in the file, because it isn't 0. Each byte is its place modulo 251, as in the ladder's inputs. That is
/// a prime, so a piece that is lost or moved shows.
static FILLED: Memory<LONG> = Memory(filled());
const LONG: usize = 0x12_0000;
const fn filled() -> [u8; LONG] {
    let mut bytes = [0; LONG];
    let mut place = 0;
    while place < LONG {
        bytes[place] = (place % 251) as u8;
        place += 1;
    }
    bytes
}
const LSEEK: u64 = number(8, 62);
const READV: u64 = number(19, 65);
const PREAD64: u64 = number(17, 67);
const FROM_THE_END: u64 = 2;
const FROM_HERE: u64 = 1;
/// Room for the whole file, and a page more.
const ROOM: usize = LONG + 0x4_0000;
static mut WHOLE: Memory<ROOM> = Memory([0; ROOM]);
static mut AGAIN: Memory<ROOM> = Memory([0; ROOM]);

/// The file, open once more: with a position of its own.
struct File(u64);
impl File {
    #[track_caller]
    fn open(path: &CStr) -> File {
        File(must(call(OPENAT, [0, path.as_ptr() as u64, 0])))
    }
    fn read(&self, to: *mut u8, len: usize) -> i64 {
        call(READ, [self.0, to as u64, len as u64])
    }
    #[track_caller]
    fn position(&self) -> i64 {
        must(call(LSEEK, [self.0, 0, FROM_HERE])) as i64
    }
    #[track_caller]
    fn goes_to(&self, place: usize) {
        must(call(LSEEK, [self.0, place as u64, 0]));
    }
}

fn at_once(path: &CStr) {
    let file = File::open(path);
    let size = must(call(LSEEK, [file.0, 0, FROM_THE_END])) as usize;
    if size > ROOM - PAGE {
        stop(b"  the file is too long for this program ", size as i64)
    }
    file.goes_to(0);
    let whole = (&raw mut WHOLE).cast::<u8>();
    let again = (&raw mut AGAIN).cast::<u8>();
    // SAFETY: nobody else looks at them, and `size` is less than there is room for.
    let same = |size: usize| unsafe {
        core::slice::from_raw_parts(whole, size) == core::slice::from_raw_parts(again, size)
    };
    title(b"a file of more than a megabyte. Everything is read a page at a time");
    let mut place = 0;
    while place < size {
        let page = whole.wrapping_add(place) as u64;
        place += must(call(PREAD64, [file.0, page, PAGE as u64, place as u64])) as usize;
    }
    say(b"  and the position is still ", file.position());
    title(b"one read, and there is more room than bytes");
    say(
        b"  it has read everything ",
        is(file.read(again, ROOM), size as u64),
    );
    say(b"    it's the same ", same(size).into());
    say(
        b"  the position is behind that ",
        (file.position() == size as i64).into(),
    );
    say(b"  once more ", file.read(again, ROOM));

    title(b"readv, into two pieces of more than half a megabyte");
    const HALF: usize = 0x9_0000;
    // SAFETY: nobody else looks at it.
    unsafe { again.write_bytes(0, ROOM) };
    file.goes_to(0);
    let pieces = [
        again as u64,
        HALF as u64,
        again as u64 + HALF as u64,
        HALF as u64,
    ];
    say(
        b"  it has read both ",
        is(
            call(READV, [file.0, pieces.as_ptr() as u64, 2]),
            2 * HALF as u64,
        ),
    );
    say(b"    they are the same ", same(2 * HALF).into());

    title(b"behind a megabyte of room there is a page where nobody may write");
    const MEGABYTE: usize = 1 << 20;
    let start = (again as usize).next_multiple_of(PAGE);
    must(call(MPROTECT, [(start + MEGABYTE) as u64, PAGE as u64, 1]));
    file.goes_to(0);
    say(
        b"  it has read a megabyte ",
        is(
            file.read(start as *mut u8, MEGABYTE + PAGE),
            MEGABYTE as u64,
        ),
    );
    say(
        b"  the position is there ",
        is(file.position(), MEGABYTE as u64),
    );
    say(
        b"  from there on, only into that page ",
        file.read((start + MEGABYTE) as *mut u8, PAGE),
    );
    say(
        b"  the position is there still ",
        is(file.position(), MEGABYTE as u64),
    );
}

/// What two readers have found together, and the line where they begin. It's in a page that a child shares.
#[repr(C)]
struct Found {
    bytes: AtomicUsize,
    /// The sum of all bytes. If one of them is lost, doubled or changed, it's another one.
    sum: AtomicUsize,
    ready: AtomicUsize,
}
static FOUND: AtomicU64 = AtomicU64::new(0);
fn found() -> &'static Found {
    // SAFETY: `together` has put a page there that is all 0, and everybody uses it as this.
    unsafe { &*(FOUND.load(Ordering::SeqCst) as *const Found) }
}
/// Reads small pieces until there are no more.
extern "C" fn read_all(file: u64) {
    let file = File(file);
    let mut piece = [0u8; 1000];
    let mut met = false;
    loop {
        let len = must(file.read(piece.as_mut_ptr(), piece.len())) as usize;
        if len == 0 {
            break;
        }
        found().bytes.fetch_add(len, Ordering::SeqCst);
        found().sum.fetch_add(sum(&piece[..len]), Ordering::SeqCst);
        // Both have a piece before one goes on.
        if !met {
            met = true;
            found().ready.fetch_add(1, Ordering::SeqCst);
            until(|| found().ready.load(Ordering::SeqCst) >= 2);
        }
    }
}
fn sum(bytes: &[u8]) -> usize {
    bytes.iter().map(|byte| usize::from(*byte)).sum()
}
fn together(path: &CStr, words: &[u8], threads: bool) {
    const READ_WRITE: u64 = 3;
    const SHARED_ANONYMOUS: u64 = 0x21;
    let args = [0, PAGE as u64, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0];
    FOUND.store(must(call(MMAP, args)), Ordering::SeqCst);
    let file = File::open(path);
    let whole = (&raw mut WHOLE).cast::<u8>();
    let size = must(file.read(whole, ROOM)) as usize;
    // SAFETY: nobody writes there any more.
    let wanted = sum(unsafe { core::slice::from_raw_parts(whole, size) });
    title(words);
    const ROUNDS: usize = 5;
    let mut fine = 0;
    for _ in 0..ROUNDS {
        file.goes_to(0);
        let Found { bytes, sum, ready } = found();
        for place in [bytes, sum, ready] {
            place.store(0, Ordering::SeqCst);
        }
        if threads {
            let other = Thread::new(read_all, file.0);
            read_all(file.0);
            other.join();
        } else {
            let child = fork();
            if child == 0 {
                read_all(file.0);
                exit(0)
            }
            read_all(file.0);
            ended(child, 0);
        }
        fine +=
            i64::from(bytes.load(Ordering::SeqCst) == size && sum.load(Ordering::SeqCst) == wanted);
    }
    say(b"  so often each byte was read once ", fine);
    say(
        b"  the position is at the end ",
        is(file.position(), size as u64),
    );
}

fn main(start: Start) {
    match start.part {
        b"" => {
            // It has to be in the file.
            core::hint::black_box(&FILLED);
            at_once(start.path)
        }
        b"together" => together(
            start.path,
            b"two processes read small pieces from one position",
            false,
        ),
        b"threads" => together(
            start.path,
            b"two threads read small pieces from one position",
            true,
        ),
        _ => no_such_part(),
    }
}
