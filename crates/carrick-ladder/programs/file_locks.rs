#![no_std]
#![no_main]

//! flock(2): who has the lock, who waits for it, and with what it ends. It asks in `/a`, a tree in memory, or with `root` in the container's own root.
//! With `others` it asks what else has a lock: a device, a file of `/proc`, a pipe.
//!
//! **What the page doesn't say:** whether a shared one goes past somebody who waits to be alone, and what becomes of somebody who waits if their
//! descriptor is closed, or if a child lets go of the lock.
//!
//! `/proc` says that a thread sleeps in its call, before and after. So nobody guesses.

mod shared;
mod shared_files;
mod shared_in_call;
mod shared_proc;
mod shared_signals;
use core::ffi::CStr;
use shared::*;
use shared_files::*;
use shared_in_call::InCall;
use shared_signals::*;

const FLOCK: u64 = number(73, 32);
const MKDIRAT: u64 = number(258, 34);
const SHARED: u64 = 1;
const ALONE: u64 = 2;
const AT_ONCE_OR_NOT: u64 = 4;
const LETS_GO: u64 = 8;
const SA_RESTART: u64 = 0x1000_0000;

/// An open file. Each has a lock of its own.
#[derive(Clone, Copy)]
struct Open(u64);
impl Open {
    fn of(path: &CStr, how: u64) -> Open {
        Open(must(open(path, how)))
    }
    fn new() -> Open {
        Open::of(c"file", O_RDWR)
    }
    fn flock(self, how: u64) -> i64 {
        call(FLOCK, [self.0, how])
    }
    /// 0 if it got the lock, or why not.
    fn tries(self, how: u64) -> i64 {
        self.flock(how | AT_ONCE_OR_NOT)
    }
    #[track_caller]
    fn has(self, how: u64) {
        must(self.tries(how));
    }
    fn lets_go(self) {
        must(self.flock(LETS_GO));
    }
    #[track_caller]
    fn waits(self, how: u64) -> InCall {
        InCall::new(FLOCK, [self.0, how])
    }
    fn close(self) {
        must(call(CLOSE, [self.0]));
    }
}
fn words() {
    title(b"what it takes:");
    let it = Open::new();
    for (words, how) in [
        (&b"  alone "[..], ALONE),
        (b"  once more ", ALONE),
        (b"  nothing ", 0),
        (b"  shared and alone ", SHARED | ALONE),
        (b"  only at once or not ", AT_ONCE_OR_NOT),
        (b"  lets go, at once or not ", LETS_GO | AT_ONCE_OR_NOT),
        (b"  lets go of nothing ", LETS_GO),
        (b"  lets go, and shared ", LETS_GO | SHARED),
    ] {
        say(words, it.flock(how))
    }
    it.close();
    title(b"two mistakes at once:");
    let path = Open::of(c"file", O_PATH);
    say(b"  not open, and no such word ", it.flock(0));
    say(b"  only its path, and no such word ", path.flock(0));
    path.close();
    each_has_one(&[
        (b"  a file that is only read ", c"file", 0),
        (b"  one that is only written ", c"file", O_WRONLY),
        (b"  only its path ", c"file", O_PATH),
        (b"  a folder ", c".", O_DIRECTORY),
    ])
}
fn others() {
    each_has_one(&[
        (b"  /dev/null ", c"/dev/null", O_RDWR),
        (b"  a file under /proc ", c"/proc/self/stat", 0),
    ]);
    let pipe = Open(Pipe::new().reader().0);
    say(b"  a pipe ", pipe.tries(ALONE));
    pipe.close()
}
/// What it says of each, and the path, and how it's opened.
fn each_has_one(all: &[(&[u8], &CStr, u64)]) {
    title(b"what has a lock:");
    for &(words, path, how) in all {
        let it = Open::of(path, how);
        say(words, it.tries(ALONE));
        it.close()
    }
}
fn who_goes_first() {
    title(b"one has it shared, and a second one waits to be alone:");
    let [one, two, three] = [(); 3].map(|()| Open::new());
    one.has(SHARED);
    let alone = two.waits(ALONE);
    say(b"  a third one, shared ", three.tries(SHARED));
    one.lets_go();
    say(
        b"  the first one lets go, and the second waits on ",
        alone.waits().into(),
    );
    three.lets_go();
    say(b"  the third one lets go ", alone.answer());
    say(b"  now a shared one ", one.tries(SHARED));
    two.lets_go();

    title(b"from one kind to the other:");
    one.has(SHARED);
    two.has(SHARED);
    say(b"  to be alone beside a shared one ", one.tries(ALONE));
    two.lets_go();
    say(
        b"  has it kept the old one? a third one, alone ",
        three.tries(ALONE),
    );
    three.lets_go();
    one.lets_go();
    one.has(ALONE);
    let shared = two.waits(SHARED);
    say(b"  from alone to shared ", one.tries(SHARED));
    say(b"  and somebody who waited for that ", shared.answer());
    for it in [one, two, three] {
        it.close()
    }
}
fn with_what_it_ends() {
    title(b"who has a lock:");
    let [one, two] = [(); 2].map(|()| Open::new());
    one.has(ALONE);
    let again = Open(must(call(DUP, [one.0])));
    say(
        b"  another number of the same open file ",
        again.tries(ALONE),
    );
    one.close();
    say(
        b"  the first number is closed: another one ",
        two.tries(ALONE),
    );
    again.close();
    say(b"  the second one too ", two.tries(ALONE));
    two.lets_go();

    title(b"a child:");
    let one = Open::new();
    one.has(ALONE);
    let child = fork();
    if child == 0 {
        // It has the same open file. Its own end takes nothing away.
        exit(0)
    }
    ended(child, 0);
    say(b"  it ends, and the lock is still there ", two.tries(ALONE));
    let waiting = two.waits(ALONE);
    let child = fork();
    if child == 0 {
        one.lets_go();
        exit(0)
    }
    ended(child, 0);
    say(
        b"  it lets go, and a thread of its parent waited ",
        waiting.answer(),
    );
    two.lets_go();

    title(b"the number of somebody who waits is closed:");
    one.has(ALONE);
    let waiting = two.waits(ALONE);
    two.close();
    say(b"  it waits on ", waiting.waits().into());
    one.lets_go();
    say(b"  then it says ", waiting.answer());
    let three = Open::new();
    // The call was the last one that had that open file.
    say(b"  and a third one gets the lock ", three.flock(ALONE));
    three.lets_go();

    title(b"two threads with one open file:");
    one.has(ALONE);
    let [first, second] = [(); 2].map(|()| three.waits(ALONE));
    one.lets_go();
    say(b"  one ", first.answer());
    say(b"  the other ", second.answer());
    three.lets_go();

    title(b"a signal comes to somebody who waits:");
    one.has(ALONE);
    let waiting = three.waits(ALONE);
    waiting.gets(SIGUSR1);
    say(b"  ", waiting.answer());
    let counts = Counts::new();
    counts.action(SA_RESTART).set(SIGUSR2);
    let waiting = three.waits(ALONE);
    waiting.gets(SIGUSR2);
    until(|| counts.so_far() == 1);
    say(b"  with SA_RESTART it waits on ", waiting.waits().into());
    one.close();
    say(
        b"  and gets the lock as the other number is closed ",
        waiting.answer(),
    );
    three.close()
}

pub fn main(start: Start) {
    let folder = match start.part {
        b"" => c"/a",
        b"others" => return others(),
        b"root" => {
            let path = c"/locks".as_ptr() as u64;
            must(call(MKDIRAT, [AT_FDCWD, path, 0o755]));
            c"/locks"
        }
        _ => no_such_part(),
    };
    must(call(CHDIR, [folder.as_ptr() as u64]));
    // So a call that it interrupts says EINTR.
    Action::heard(0).set(SIGUSR1);
    let path = c"file".as_ptr() as u64;
    let made = must(call(OPENAT, [AT_FDCWD, path, O_CREAT | O_RDWR, 0o644]));
    must(call(CLOSE, [made]));
    words();
    who_goes_first();
    with_what_it_ends()
}
