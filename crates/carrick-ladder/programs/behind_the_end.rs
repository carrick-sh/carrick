#![no_std]
#![no_main]

//! mmap(2) of more than a file has. The page says that the rest of its last page is 0, and that SIGBUS comes for a page behind that. Real
//! Linux says what the signal tells, and what a call hears that is given such an address.
//!
//! - `behind_the_end` asks what is there, what the calls say, and how a program ends that has no handler.
//! - `behind_the_end handlers` asks what a handler hears.
//!
//! The file is this program itself. Nobody writes to it here.

use core::ffi::CStr;

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SIGBUS: u64 = 7;
const LSEEK: u64 = number(8, 62);
const NOTHING: u64 = 0;
const MAY_READ: u64 = 1;
const MAY_BOTH: u64 = 3;
const SHARED: u64 = 1;
const MAP_PRIVATE: u64 = 2;

/// Three pages of the file: its last one, and two behind that.
struct Last {
    at: u64,
    /// How many bytes of the first page are the file's.
    filled: usize,
}
impl Last {
    #[track_caller]
    fn map(path: &CStr, may: u64, how: u64) -> Last {
        let file = must(call(OPENAT, [0, path.as_ptr() as u64, 0]));
        let size = must(call(LSEEK, [file, 0, 2])) as usize;
        let filled = size % PAGE;
        if filled == 0 {
            stop(
                b"  the file ends with a page, so this program can't ask ",
                0,
            )
        }
        let from = (size - filled) as u64;
        let at = must(call(MMAP, [0, 3 * PAGE as u64, may, how, file, from]));
        // The pages stay when nobody has the file open any more.
        must(call(CLOSE, [file]));
        Last { at, filled }
    }
    fn behind(&self) -> u64 {
        self.at + PAGE as u64
    }
}
/// The address that a handler has to hear of.
static WANTED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
extern "C" fn tells(signal: i32, info: &Info, _: u64) {
    say(b"    signal ", signal.into());
    say(b"      code ", info.code.into());
    // Where `kill` has the sender, a signal like this one has the address.
    let at = u64::from(info.pid as u32) | u64::from(info.uid) << 32;
    let wanted = WANTED.load(core::sync::atomic::Ordering::SeqCst);
    say(b"      it tells the address ", (at == wanted).into());
    exit(3)
}
/// A child touches this address. With handlers it tells what it hears. Without them its parent tells how it ends.
#[track_caller]
fn touch(words: &[u8], at: u64, writes: bool, handlers: bool) {
    title(words);
    let child = fork();
    if child == 0 {
        WANTED.store(at, core::sync::atomic::Ordering::SeqCst);
        if handlers {
            for signal in [SIGBUS, SIGSEGV] {
                Action {
                    handler: tells as *const () as u64,
                    ..Action::heard(0)
                }
                .set(signal);
            }
        }
        let at = at as *mut u8;
        // SAFETY: either there is such a page, or a signal ends this child.
        unsafe {
            if writes {
                at.write_volatile(1)
            } else {
                at.read_volatile();
            }
        }
        title(b"    nothing happens");
        exit(3)
    }
    if handlers {
        ended(child, 3)
    } else {
        say(b"    its end ", end_of(child).into())
    }
}

fn asks(path: &CStr, handlers: bool) {
    no_core_dumps();
    for (words, may, how) in [
        (
            &b"a file's last page and two more, MAP_PRIVATE"[..],
            MAY_BOTH,
            MAP_PRIVATE,
        ),
        (b"MAP_SHARED, and only for reading", MAY_READ, SHARED),
    ] {
        title(words);
        let last = Last::map(path, may, how);
        if !handlers {
            what_is_there(&last)
        }
        touch(
            b"  somebody reads the first byte behind that page",
            last.behind(),
            false,
            handlers,
        );
        touch(
            b"  the last one of all",
            last.behind() + 2 * PAGE as u64 - 1,
            false,
            handlers,
        );
        if may == MAY_BOTH {
            touch(
                b"  somebody writes there",
                last.behind() + 8,
                true,
                handlers,
            );
        }
        let len = 2 * PAGE as u64;
        must(call(MPROTECT, [last.behind(), len, NOTHING]));
        touch(
            b"  nobody may use these pages now, and somebody reads",
            last.behind(),
            false,
            handlers,
        );
    }
}
/// The rest of the file's last page, and what the calls say about the page behind it.
fn what_is_there(last: &Last) {
    // SAFETY: the file has a part of this page, so all of it is there.
    let page = unsafe { core::slice::from_raw_parts(last.at as *const u8, PAGE) };
    let rest = &page[last.filled..];
    say(
        b"  behind the file's end its last page is 0 ",
        rest.iter().all(|byte| *byte == 0).into(),
    );
    let (reader, writer) = Pipe::ends();
    say(
        b"  write, from there ",
        call(WRITE, [writer.0, last.behind(), 8]),
    );
    let answer = call(WRITE, [writer.0, last.at + PAGE as u64 - 8, 16]);
    say(b"  write, from 8 bytes before that page's end ", answer);
    say(b"    so many bytes are in the pipe ", in_it(reader.0));
    writer.give(1);
    say(
        b"  read, to there ",
        call(READ, [reader.0, last.behind(), 8]),
    );
    reader.close();
    writer.close();
}

fn main(start: Start) {
    match start.part {
        b"" => asks(start.path, false),
        b"handlers" => asks(start.path, true),
        _ => no_such_part(),
    }
}
/// ioctl(2), FIONREAD.
#[track_caller]
fn in_it(reader: u64) -> i64 {
    const IOCTL: u64 = number(16, 29);
    let mut count = 0u32;
    must(call(IOCTL, [reader, 0x541b, &raw mut count as u64]));
    count.into()
}
