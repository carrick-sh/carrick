#![no_std]
#![no_main]

//! A call waits, and another thread changes the memory that it is about: that goes, or a new page comes to its place. read(2), write(2)
//! and wait(2) say EFAULT for an address that is wrong, but not when that is looked at, nor what becomes of the bytes.
//!
//! - `memory_of_a_call` asks about a `write` that has done half its work. The bytes in the pipe say that it's in the middle.
//! - `memory_of_a_call read` asks about calls that wait to give something: `read` and `wait4`. /proc says that they wait.

use core::sync::atomic::{AtomicI64, AtomicU64, Ordering};

mod shared;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_proc::*;
use shared_signals::*;

const MADVISE: u64 = number(28, 233);
const MREMAP: u64 = number(25, 216);
const LEN: u64 = PAGE as u64;
const NOTHING: u64 = 0;
const READ_ONLY: u64 = 1;
const READ_WRITE: u64 = 3;
const PRIVATE_ANONYMOUS: u64 = 0x22;
const FIXED: u64 = 0x10;

#[track_caller]
fn pages(at: u64, len: u64, letter: u8) -> u64 {
    let kind = PRIVATE_ANONYMOUS | if at == 0 { 0 } else { FIXED };
    let at = must(call(MMAP, [at, len, READ_WRITE, kind, u64::MAX, 0]));
    // SAFETY: the memory is new, and nobody else writes to it.
    unsafe { (at as *mut u8).write_bytes(letter, len as usize) };
    at
}
/// What happens to so many bytes at an address. The answer is where they are now.
type Event = fn(u64, u64) -> u64;
const EVENTS: [(&[u8], Event); 7] = [
    (b"nothing happens", |at, _| at),
    (b"munmap", |at, len| {
        must(call(MUNMAP, [at, len]));
        0
    }),
    (b"mprotect, and nobody may use it", |at, len| {
        must(call(MPROTECT, [at, len, NOTHING]));
        at
    }),
    (b"mprotect, and one may only read it", |at, len| {
        must(call(MPROTECT, [at, len, READ_ONLY]));
        at
    }),
    (b"mremap moves it", |at, len| {
        const MAYMOVE: u64 = 1;
        const FIXED_TOO: u64 = 2;
        let to = pages(0, len, b'x');
        must(call(MREMAP, [at, len, len, MAYMOVE | FIXED_TOO, to]))
    }),
    (b"a new page comes there", |at, len| pages(at, len, b'b')),
    (b"MADV_DONTNEED", |at, len| {
        const DONTNEED: u64 = 4;
        must(call(MADVISE, [at, len, DONTNEED]));
        at
    }),
];

/// What a thread calls, and what it has heard.
static CALL: [AtomicU64; 5] = [const { AtomicU64::new(0) }; 5];
static ANSWER: AtomicI64 = AtomicI64::new(STILL);
/// No call answers this. It's in the place of the answer until that has come.
const STILL: i64 = i64::MAX;
fn answer() -> Option<i64> {
    let answer = ANSWER.load(Ordering::SeqCst);
    (answer != STILL).then_some(answer)
}
/// A thread makes this call: its number, and four arguments.
#[track_caller]
fn a_thread_calls(what: [u64; 5]) -> Thread {
    extern "C" fn calls(_: u64) {
        let [does, args @ ..] = CALL.each_ref().map(|one| one.load(Ordering::SeqCst));
        ANSWER.store(call(does, args), Ordering::SeqCst)
    }
    ANSWER.store(STILL, Ordering::SeqCst);
    for (place, what) in CALL.iter().zip(what) {
        place.store(what, Ordering::SeqCst)
    }
    Thread::new(calls, 0)
}
/// ioctl(2), FIONREAD: so many bytes are in the pipe.
#[track_caller]
fn in_it(reader: &Reader) -> u64 {
    const IOCTL: u64 = number(16, 29);
    const FIONREAD: u64 = 0x541b;
    let mut count = 0u32;
    must(call(IOCTL, [reader.0, FIONREAD, &raw mut count as u64]));
    count.into()
}

/// 32 pages go into a pipe that has room for 16.
fn half_written() {
    const HALF: u64 = 16 * LEN;
    title(b"a `write` of 131,072 letters a has done half its work. Then something happens to the rest");
    for (words, event) in EVENTS {
        title(words);
        let (reader, writer) = Pipe::ends();
        let from = pages(0, 2 * HALF, b'a');
        let thread = a_thread_calls([WRITE, writer.0, from, 2 * HALF, 0]);
        until(|| in_it(&reader) == HALF);
        event(from + HALF, HALF);
        let mut have_come = [0i64; 4];
        let mut some = [0u8; PAGE];
        loop {
            // First this, and then what is there. So nothing comes any more if both say so.
            let has_answered = answer().is_some();
            if in_it(&reader) > 0 {
                let len = must(call(READ, [reader.0, some.as_mut_ptr() as u64, LEN]));
                for letter in &some[..len as usize] {
                    let which = match letter {
                        b'a' => 0,
                        b'b' => 1,
                        0 => 2,
                        _ => 3,
                    };
                    have_come[which] += 1;
                }
            } else if has_answered {
                break;
            }
            must(call(SCHED_YIELD, []));
        }
        thread.join();
        say(b"  the call says ", ANSWER.load(Ordering::SeqCst));
        for (words, count) in [
            &b"    letters a have come "[..],
            b"    letters b ",
            b"    zeros ",
            b"    others ",
        ]
        .into_iter()
        .zip(have_come)
        {
            if count != 0 {
                say(words, count)
            }
        }
        reader.close();
        writer.close();
    }
}

/// The thread is in this call, and sleeps.
#[track_caller]
fn sleeps(thread: &Thread, does: u64) {
    let me = must(call(GETPID, []));
    until(|| match sleeps_in(me, thread.id) {
        Ok(one) => one == Some(does),
        Err(why) => stop(b"  nobody says where the thread is: ", why),
    })
}
/// What is there, if there is a page. One may read it after this.
#[track_caller]
fn look<T>(page: u64, at: u64) -> Option<T> {
    if page == 0 {
        return None;
    }
    must(call(MPROTECT, [page, LEN, READ_WRITE]));
    // SAFETY: the page is there, and nobody uses it any more.
    Some(unsafe { ((page + at) as *const T).read_volatile() })
}
fn say_there(is_there: Option<bool>) {
    match is_there {
        Some(is_there) => say(b"    it's in the page ", is_there.into()),
        None => title(b"    there is no page any more"),
    }
}
/// Where in the page a call puts something.
const AT: u64 = 128;
fn waiting() {
    title(b"a `read` waits for eight bytes. Something happens to its page, and then they come");
    for (words, event) in EVENTS {
        title(words);
        let (reader, writer) = Pipe::ends();
        let page = pages(0, LEN, b'a');
        let thread = a_thread_calls([READ, reader.0, page + AT, 8, 0]);
        sleeps(&thread, READ);
        let is_now = event(page, LEN);
        const NUMBER: i64 = 0x1234_5678_9abc;
        writer.give(NUMBER);
        thread.join();
        say(b"  the call says ", ANSWER.load(Ordering::SeqCst));
        say(
            b"    so many bytes are still in the pipe ",
            in_it(&reader) as i64,
        );
        say_there(look::<i64>(is_now, AT).map(|there| there == NUMBER));
        reader.close();
        writer.close();
    }
    title(b"a `wait4` waits. Something happens to the page for the status, and then the child ends with 5");
    for (words, event) in EVENTS {
        title(words);
        let may_end = Pipe::new();
        let child = fork();
        if child == 0 {
            may_end.reader().take();
            exit(5)
        }
        let page = pages(0, LEN, b'a');
        let thread = a_thread_calls([WAIT4, child, page + AT, 0, 0]);
        sleeps(&thread, WAIT4);
        let is_now = event(page, LEN);
        let writer = may_end.writer();
        writer.give(1);
        thread.join();
        writer.close();
        let answer = ANSWER.load(Ordering::SeqCst);
        if answer < 0 {
            say(b"  the call says ", answer)
        } else {
            say(b"  the call has the child ", is(answer, child))
        }
        let once_more = call(WAIT4, [child, 0, 0]);
        if once_more < 0 {
            say(b"    another one says ", once_more)
        } else {
            say(b"    another one has the child ", is(once_more, child))
        }
        say_there(look::<u32>(is_now, AT).map(|there| there == 5 << 8));
    }
}

fn main(start: Start) {
    match start.part {
        b"" => half_written(),
        b"read" => waiting(),
        _ => no_such_part(),
    }
}
