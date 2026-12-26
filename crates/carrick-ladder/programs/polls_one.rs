#![no_std]
#![no_main]

//! poll(2) without a time limit, for one end of a pipe: what ends the wait, and what it finds then.
//!
//! - `polls_one` asks `ppoll`, which both CPUs have.
//! - `polls_one old` asks `poll`, which only x86-64 has.
//!
//! One process polls, and another one does something about it, before that or in the middle of it. Nobody here can say which, and the
//! answer has to be the same. `tests/fake_linux/polls.rs` in `carrick-ladder` has each order.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const IN: u16 = 1;
const OUT: u16 = 4;
const RDNORM: u16 = 0x40;
const WRNORM: u16 = 0x100;

/// `struct pollfd`.
#[repr(C)]
#[derive(Clone, Copy)]
struct Entry {
    descriptor: i32,
    asked: u16,
    found: u16,
}
/// Which call is asked.
#[derive(Clone, Copy)]
enum Which {
    New,
    Old,
}
impl Which {
    fn waits_for(self, list: *const Entry) -> i64 {
        const POLL: u64 = 7;
        const FOR_EVER: u64 = -1i64 as u64;
        match self {
            Which::New => call(PPOLL, [list as u64, 1, 0]),
            Which::Old => call(POLL, [list as u64, 1, FOR_EVER]),
        }
    }
    /// What the call has answered, and what it has found.
    fn asks(self, descriptor: u64, asked: u16) -> (i64, u16) {
        /// What nobody would find.
        const UNKNOWN: u16 = 0xa5a5;
        let mut one = Entry {
            descriptor: descriptor as i32,
            asked,
            found: UNKNOWN,
        };
        let answer = self.waits_for(&raw mut one);
        // SAFETY: it's this function's own, and the kernel is done with it.
        (answer, unsafe { (&raw const one).read_volatile() }.found)
    }
    fn says(self, words: &[u8], descriptor: u64, asked: u16) {
        let (answer, found) = self.asks(descriptor, asked);
        say(words, answer);
        say(b"    found ", found.into());
    }
}
#[track_caller]
fn child(does: impl FnOnce()) -> u64 {
    let child = fork();
    if child == 0 {
        does();
        exit(0)
    }
    child
}
/// As much as a pipe takes, and all in whole pages.
const ROOM: usize = 16 * PAGE;
static mut BYTES: Memory<ROOM> = Memory([b'x'; ROOM]);
#[track_caller]
fn fill(writer: &Writer) {
    let bytes = &raw const BYTES as u64;
    if must(call(WRITE, [writer.0, bytes, ROOM as u64])) != ROOM as u64 {
        stop(b"  a pipe has less room than it says: ", 0)
    }
}
#[track_caller]
fn read(reader: &Reader, len: usize) {
    must(call(READ, [reader.0, &raw mut BYTES as u64, len as u64]));
}

fn a_reader(which: Which) {
    title(b"nothing is in a pipe");
    let (reader, writer) = Pipe::ends();
    for (words, asked) in [
        (&b"  a number comes "[..], IN),
        (b"  it asks for POLLRDNORM too ", IN | RDNORM),
    ] {
        let child = child(|| writer.give(1));
        which.says(words, reader.0, asked);
        ended(child, 0);
        reader.take();
    }
    const F_SETFL: u64 = 4;
    must(call(FCNTL, [reader.0, F_SETFL, O_NONBLOCK]));
    let one = child(|| writer.give(1));
    which.says(b"  its reads don't wait ", reader.0, IN);
    ended(one, 0);
    writer.close();
    reader.close();

    title(b"the last one who could write goes");
    for (words, asked, says_something) in [
        (&b"  without a word "[..], IN, false),
        (b"  the same, and nobody asks for anything ", 0, false),
        (b"  with a number for which nobody asks ", 0, true),
    ] {
        let ends = Pipe::new();
        let child = child(|| {
            let writer = ends.writer();
            if says_something {
                writer.give(1)
            }
        });
        let reader = ends.reader();
        which.says(words, reader.0, asked);
        ended(child, 0);
        reader.close()
    }
}
fn a_writer(which: Which) {
    title(b"a pipe has no room");
    for (words, asked, len) in [
        (&b"  somebody reads all of it "[..], OUT, ROOM),
        (b"  it asks for POLLWRNORM too ", OUT | WRNORM, ROOM),
        (b"  somebody reads a page ", OUT, PAGE),
    ] {
        let (reader, writer) = Pipe::ends();
        fill(&writer);
        let child = child(|| read(&reader, len));
        which.says(words, writer.0, asked);
        ended(child, 0);
        writer.close();
        reader.close()
    }
    title(b"the last one who could read goes");
    for (words, asked) in [
        (&b"  it asks for room "[..], OUT),
        (b"  it asks for nothing ", 0),
    ] {
        let (reader, writer) = Pipe::ends();
        fill(&writer);
        // The child has it too, until it ends.
        let child = child(|| ());
        reader.close();
        which.says(words, writer.0, asked);
        ended(child, 0);
        writer.close()
    }
}

/// One process polls, and another one has the same open file. That one closes its own descriptor first, which changes nothing, and then
/// does what the first one waits for. Neither of them is the other's parent.
fn beside_a_sibling(which: Which) {
    title(b"two children have the same open file. One of them polls, and the other one closes it");
    let (reader, writer) = Pipe::ends();
    let polls = child(|| which.says(b"  and gives a number ", reader.0, IN));
    let closes = child(|| {
        must(call(CLOSE, [reader.0]));
        writer.give(1)
    });
    ended(closes, 0);
    ended(polls, 0);
    reader.take();
    fill(&writer);
    let polls = child(|| which.says(b"  and reads a page ", writer.0, OUT));
    let closes = child(|| {
        must(call(CLOSE, [writer.0]));
        read(&reader, PAGE)
    });
    ended(closes, 0);
    ended(polls, 0);
    writer.close();
    reader.close();
    title(b"two children poll, and one number comes");
    let (reader, writer) = Pipe::ends();
    let both = [(); 2].map(|()| {
        child(|| {
            let (answer, found) = which.asks(reader.0, IN);
            exit(must(answer) << 4 | u64::from(found))
        })
    });
    writer.give(1);
    for child in both {
        say(b"  one has found ", (end_of(child) >> 8).into())
    }
    writer.close();
    reader.close()
}
/// The answer comes when the wait is over, and so does a mistake that nobody could see before.
fn where_nobody_may_write(which: Which) {
    const ONLY_READ: u64 = 1;
    const READ_WRITE: u64 = 3;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    title(b"the list is where the program may only read");
    let (reader, writer) = Pipe::ends();
    let page = PAGE as u64;
    let at = must(call(
        MMAP,
        [0, page, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0],
    ));
    let list = at as *mut Entry;
    // SAFETY: the page is new, and nobody else knows it.
    unsafe {
        list.write_volatile(Entry {
            descriptor: reader.0 as i32,
            asked: IN,
            found: 0,
        })
    }
    must(call(MPROTECT, [at, page, ONLY_READ]));
    let child = child(|| writer.give(1));
    say(b"  a number comes ", which.waits_for(list));
    ended(child, 0);
    writer.close();
    reader.close()
}
fn ends_by_a_signal(which: Which) {
    title(b"a child polls, and its parent sends it a signal");
    let (reader, writer) = Pipe::ends();
    let polls = |signals: &[u64]| {
        let child = child(|| {
            let (answer, found) = which.asks(reader.0, IN);
            exit(must(answer) << 4 | u64::from(found))
        });
        for signal in signals {
            must(call(KILL, [child, *signal]));
        }
        child
    };
    for (words, signal) in [
        (&b"  SIGTERM: its status is "[..], SIGTERM),
        (b"  SIGKILL: its status is ", SIGKILL),
    ] {
        say(words, end_of(polls(&[signal])).into())
    }
    let child = polls(&[SIGURG, SIGCONT]);
    writer.give(1);
    say(
        b"  SIGURG and SIGCONT, and then a number: it has found ",
        (end_of(child) >> 8).into(),
    );
    writer.close();
    reader.close()
}

fn main(start: Start) {
    let which = match start.part {
        b"" => Which::New,
        b"old" => {
            only_on_x86();
            Which::Old
        }
        _ => no_such_part(),
    };
    a_reader(which);
    a_writer(which);
    beside_a_sibling(which);
    where_nobody_may_write(which);
    ends_by_a_signal(which)
}
