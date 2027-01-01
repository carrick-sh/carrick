#![no_std]
#![no_main]

//! A container's limit on threads and processes, as with `docker run --pids-limit`: fork(2) and clone(2) say EAGAIN, and no page says who counts.
//! `task_limit LIMIT` is told how many its container may have, and asks:
//!
//! - whether a process that has ended counts until somebody waits for it,
//! - whether a thread that has ended counts while its process goes on, and what if it was the first one,
//! - what a process counts for once its second thread has called `execve`.
//!
//! **It counts for itself.** If ten more fit than the limit says, nobody limits it, and it ends with that word. Without an argument, or with one
//! above 100, it ends before it makes anybody. All whom it has made wait at a pipe whose other end only it has. So they go when it does, however
//! that is.

use core::sync::atomic::{AtomicU32, Ordering::SeqCst};

mod shared;
mod shared_files;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_proc::state_of;
use shared_signals::*;

const EAGAIN: i64 = -11;
const EINTR: i64 = -4;
const WAKE: u64 = 1;
/// So few that no machine minds, and so many that each part has room.
const LIMITS: core::ops::RangeInclusive<usize> = 10..=100;
/// So many more than the limit says, and then there is none.
const TOO_MANY: usize = 10;
const MOST: usize = *LIMITS.end() + TOO_MANY;

fn says(words: &[u8], is_so: bool) {
    let mut line = [0u8; 120];
    let end = words.len();
    line[..end].copy_from_slice(words);
    let word: &[u8] = if is_so { b": yes" } else { b": no" };
    line[end..][..word.len()].copy_from_slice(word);
    title(&line[..end + word.len()])
}
/// Whether there was room for one more. Any other answer than EAGAIN is none that this program can go on with.
#[track_caller]
fn fits(answer: i64) -> Option<u64> {
    if answer == EAGAIN {
        return None;
    }
    Some(must(answer))
}

/// Where all wait. Nobody ever writes there, so a `read` comes back when this program has gone, or lets them go by its signal.
#[derive(Clone, Copy)]
struct Line {
    wait: u64,
    /// Only the first process keeps it.
    hold: u64,
}
impl Line {
    fn new() -> Line {
        let mut ends = [0u32; 2];
        must(call(PIPE2, [ends.as_mut_ptr() as u64]));
        let [wait, hold] = ends.map(u64::from);
        Line { wait, hold }
    }
    /// For a child, for all its time.
    fn waits(self) -> ! {
        must(call(CLOSE, [self.hold]));
        waits_at(self.wait)
    }
}
fn waits_at(line: u64) -> ! {
    let mut byte = 0u8;
    while call(READ, [line, &raw mut byte as u64, 1]) == EINTR {}
    exit(0)
}

/// The children of this process that are there.
struct Children {
    all: [u64; MOST],
    len: usize,
    line: Line,
    limit: usize,
}
impl Children {
    /// Whether there was room for one more.
    #[track_caller]
    fn one_more(&mut self) -> bool {
        self.does(|line| line.waits())
    }
    #[track_caller]
    fn does(&mut self, does: impl FnOnce(Line)) -> bool {
        // It counts for itself, and doesn't wait for a no that may never come.
        if self.len >= self.limit + TOO_MANY {
            title(b"no limit here");
            exit(1)
        }
        let answer = call(CLONE, [SIGCHLD]);
        if answer == 0 {
            does(self.line);
            exit(0)
        }
        let Some(child) = fits(answer) else {
            return false;
        };
        self.all[self.len] = child;
        self.len += 1;
        true
    }
    /// So many more fit.
    #[track_caller]
    fn fills(&mut self) -> usize {
        let before = self.len;
        while self.one_more() {}
        self.len - before
    }
    /// The last one ends. It stays there until somebody waits for it.
    #[track_caller]
    fn last_ends(&mut self) -> u64 {
        const P_PID: u64 = 1;
        const WEXITED: u64 = 4;
        const WNOWAIT: u64 = 1 << 24;
        if self.len == 0 {
            stop(b"  nobody is there who could end: ", 0)
        }
        self.len -= 1;
        let last = self.all[self.len];
        must(call(KILL, [last, SIGKILL]));
        let mut info = Info::EMPTY;
        let info = &raw mut info as u64;
        must(call(WAITID, [P_PID, last, info, WEXITED | WNOWAIT, 0]));
        last
    }
    /// All end, and nobody is left of them.
    #[track_caller]
    fn end(&mut self) {
        while self.len > 0 {
            let last = self.last_ends();
            end_of(last);
        }
    }
}

fn processes(children: &mut Children) {
    title(b"one of them has ended, and nobody has waited for it:");
    let last = children.last_ends();
    says(b"  there is room for a new one", children.one_more());
    end_of(last);
    title(b"now somebody has:");
    says(b"  there is room for a new one", children.one_more());
    says(b"  and for a second one", children.one_more());
    children.end()
}

/// Where each thread waits until it may end.
static MAY_END: [AtomicU32; MOST] = [const { AtomicU32::new(0) }; MOST];
extern "C" fn thread(which: u64) {
    let word = &MAY_END[which as usize];
    while word.load(SeqCst) == 0 {
        let answer = call(FUTEX, [&raw const *word as u64, 0, 0, 0]);
        if ![0, EAGAIN, EINTR].contains(&answer) {
            stop(b"  a thread can't wait: ", answer)
        }
    }
}
fn a_thread(which: usize) -> Option<u64> {
    fits(clone_does(A_THREAD, [0; 3], thread, which as u64))
}
/// It ends, and its number is out of `/proc`. Somebody who waits by clone(2)'s number may hear of it a moment earlier.
#[track_caller]
fn thread_ends(which: usize, number: u64) {
    MAY_END[which].store(1, SeqCst);
    let word = &raw const MAY_END[which] as u64;
    must(call(FUTEX, [word, WAKE, 1]));
    let me = must(call(GETPID, []));
    until(|| is_gone(me, number))
}
#[track_caller]
fn is_gone(process: u64, thread: u64) -> bool {
    const ENOENT: i64 = -2;
    const ESRCH: i64 = -3;
    match state_of(process, thread) {
        Ok(_) => false,
        Err(ENOENT | ESRCH) => true,
        Err(why) => stop(b"  nobody says whether a thread is there: ", why),
    }
}
fn threads(limit: usize, room: usize) {
    title(b"threads of one process:");
    let mut numbers = [0u64; MOST];
    let mut len = 0;
    while let Some(number) = a_thread(len) {
        numbers[len] = number;
        len += 1;
        if len >= limit + TOO_MANY {
            title(b"no limit here");
            exit(1)
        }
    }
    says(b"  as many as processes", len == room);
    thread_ends(len - 1, numbers[len - 1]);
    title(b"one of them has ended:");
    let new = a_thread(len);
    says(b"  there is room for a new one", new.is_some());
    says(b"  and for a second one", a_thread(len + 1).is_some());
    for (which, number) in numbers[..len - 1].iter().enumerate() {
        thread_ends(which, *number)
    }
    if let Some(new) = new {
        thread_ends(len, new)
    }
}

fn a_first_thread_ends(children: &mut Children, room: usize) {
    extern "C" fn stays(line: u64) {
        waits_at(line)
    }
    title(b"a process whose first thread has ended, and whose second one goes on:");
    let is_there = children.does(|line| {
        must(call(CLOSE, [line.hold]));
        must(clone_does(A_THREAD, [0; 3], stays, line.wait));
        leave(0)
    });
    if !is_there {
        stop(b"  there is no room for it: ", 0)
    }
    let its = children.all[children.len - 1];
    until(|| match state_of(its, its) {
        Ok(state) => state == b'Z',
        Err(why) => stop(b"  nobody says what a child does: ", why),
    });
    let others = children.fills();
    says(b"  it counts as one", others + 1 == room);
    says(b"  it counts as two", others + 2 == room);
    children.end()
}

/// The child has a second thread, which becomes a new program. That says so, and waits at the same line.
fn a_second_thread_calls_execve(children: &mut Children, room: usize, path: u64) {
    extern "C" fn becomes(args: u64) {
        // SAFETY: the first thread stays until this one has its program, and so does what this leads to.
        let [path, line, says] = unsafe { *(args as *const [u64; 3]) };
        let mut digits = [[0u8; 4]; 2];
        for (digits, number) in digits.iter_mut().zip([line, says]) {
            if number > 99 {
                stop(b"  a descriptor is too large: ", number as i64)
            }
            digits[0] = b'0' + (number / 10) as u8;
            digits[1] = b'0' + (number % 10) as u8
        }
        let [line, says] = digits.each_ref().map(|digits| digits.as_ptr() as u64);
        let args = [path, c"waits".as_ptr() as u64, line, says, 0];
        let none = [0u64];
        let answer = call(EXECVE, [path, args.as_ptr() as u64, none.as_ptr() as u64]);
        stop(b"  it can't become a new program: ", answer)
    }
    title(b"a process whose second thread has called execve:");
    let says_so = Pipe::new();
    let mut ends = Some(says_so);
    let is_there = children.does(|line| {
        must(call(CLOSE, [line.hold]));
        let Some(pipe) = ends.take() else { exit(1) };
        let args = [path, line.wait, pipe.writer().0];
        must(clone_does(
            A_THREAD,
            [0; 3],
            becomes,
            &raw const args as u64,
        ));
        // The new program ends this thread.
        waits_at(line.wait)
    });
    if !is_there {
        stop(b"  there is no room for it: ", 0)
    }
    let hears = says_so.reader();
    hears.take();
    hears.close();
    let others = children.fills();
    says(
        b"  as many fit beside it as beside any other",
        others + 1 == room,
    );
    children.end()
}

/// What the program with this name is given by [`a_second_thread_calls_execve`].
fn is_new(mut numbers: impl Iterator<Item = usize>) -> ! {
    let (Some(line), Some(says)) = (numbers.next(), numbers.next()) else {
        no_such_part()
    };
    let says = Writer(says as u64);
    says.give(1);
    says.close();
    waits_at(line as u64)
}

pub fn main(start: Start) {
    let number = |text: &core::ffi::CStr| {
        let digits = text.to_bytes();
        if digits.is_empty() || digits.len() > 3 || !digits.iter().all(u8::is_ascii_digit) {
            no_such_part()
        }
        let digits = digits.iter().map(|digit| usize::from(digit - b'0'));
        digits.fold(0, |all, digit| all * 10 + digit)
    };
    let mut arguments = start.arguments().skip(1);
    let Some(first) = arguments.next() else {
        no_such_part()
    };
    if first == c"waits" {
        is_new(arguments.map(number))
    }
    let limit = number(first);
    if !LIMITS.contains(&limit) || arguments.next().is_some() {
        no_such_part()
    }
    let mut children = Children {
        all: [0; MOST],
        len: 0,
        line: Line::new(),
        limit,
    };
    title(b"processes that wait for something, beside this one:");
    let room = children.fills();
    // Whoever has started it counts too, if that one is in the container.
    let others = 1 + usize::from(must(call(GETPPID, [])) != 0);
    says(b"  as many as the limit says", room + others == limit);
    processes(&mut children);
    threads(limit, room);
    a_first_thread_ends(&mut children, room);
    a_second_thread_calls_execve(&mut children, room, start.path.as_ptr() as u64)
}
