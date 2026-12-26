#![no_std]
#![no_main]

//! getcwd(2) and chdir(2): the folder where a path begins that doesn't begin with `/`. execve(2) doesn't say that a new program has it too,
//! and scripts begin in the wrong folder if it doesn't.
//!
//! - `working_folder` asks about processes and new programs.
//! - `working_folder threads` asks about threads, which have it together: clone(2), CLONE_FS.
//! - `working_folder fchdir` goes there by a descriptor.

use core::ffi::CStr;

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const GETCWD: u64 = number(79, 17);
const FCHDIR: u64 = number(81, 50);
const HERE: u64 = -100i64 as u64;

/// Which of the folders that this program knows it is in: 1 is `/`, 2 is `/dev`, and 3 is `/proc`.
#[track_caller]
fn folder() -> i64 {
    let mut path = [OLD; 64];
    let len = must(call(GETCWD, [path.as_mut_ptr() as u64, 64])) as usize;
    let known = [&b"/\0"[..], b"/dev\0", b"/proc\0"];
    known
        .iter()
        .position(|one| *one == &path[..len])
        .map_or(-1, |place| place as i64 + 1)
}
fn goes_to(path: &CStr) -> i64 {
    call(CHDIR, [path.as_ptr() as u64])
}
/// Whether a path that begins here leads to a file.
fn finds(path: &CStr) -> i64 {
    let file = call(OPENAT, [HERE, path.as_ptr() as u64, 0]);
    if file < 0 {
        return file;
    }
    must(call(CLOSE, [file as u64]));
    0
}

fn asks() {
    title(b"the folder: 1 is /, 2 is /dev, and 3 is /proc");
    must(goes_to(c"/"));
    say(b"  / is ", folder());
    say(b"  chdir /dev ", goes_to(c"/dev"));
    say(b"    now it's ", folder());
    say(b"    null is there ", finds(c"null"));
    say(b"    ../dev/./null too ", finds(c"../dev/./null"));
    say(b"    dev/null isn't ", finds(c"dev/null"));
    say(b"  chdir .. ", goes_to(c".."));
    say(b"    now it's ", folder());
    say(b"    dev/null is there ", finds(c"dev/null"));
    say(b"  chdir .. once more ", goes_to(c".."));
    say(b"    now it's ", folder());
    say(b"  chdir proc ", goes_to(c"proc"));
    say(b"    now it's ", folder());

    title(b"calls that go wrong");
    say(b"  there is no such folder ", goes_to(c"/absent"));
    say(b"  it's a file ", goes_to(c"/dev/null"));
    say(b"  no name ", goes_to(c""));
    say(b"  nowhere ", call(CHDIR, [NOWHERE]));
    say(b"  it's still ", folder());

    title(b"getcwd");
    let mut path = [OLD; 64];
    let at = path.as_mut_ptr() as u64;
    say(
        b"  into 6 bytes, for /proc and its zero ",
        call(GETCWD, [at, 6]),
    );
    say(
        b"    behind them nothing has changed ",
        (changed(&path[6..]) == 0).into(),
    );
    path = [OLD; 64];
    say(b"  into 5 ", call(GETCWD, [at, 5]));
    say(b"    so many bytes have changed ", changed(&path));
    say(b"  into none ", call(GETCWD, [at, 0]));
    say(b"  nowhere ", call(GETCWD, [NOWHERE, 64]));
}

fn by_descriptor() {
    #[track_caller]
    fn open(path: &CStr) -> u64 {
        must(call(OPENAT, [HERE, path.as_ptr() as u64, 0]))
    }
    title(b"the folder: 1 is /, 2 is /dev, and 3 is /proc");
    must(goes_to(c"/"));
    let dev = open(c"dev");
    say(b"  fchdir to /dev ", call(FCHDIR, [dev]));
    say(b"    now it's ", folder());
    say(b"    null is there ", finds(c"null"));
    must(call(CLOSE, [dev]));
    say(b"  its descriptor is closed. It's still ", folder());
    say(b"  fchdir to a file ", call(FCHDIR, [open(c"null")]));
    say(b"  to nothing that is open ", call(FCHDIR, [99]));
    say(b"  it's still ", folder());
}

fn a_child_goes() {
    title(b"a child goes to /dev");
    must(goes_to(c"/"));
    let child = fork();
    if child == 0 {
        say(b"  it begins in ", folder());
        must(goes_to(c"/dev"));
        exit(0)
    }
    ended(child, 0);
    say(b"  its parent is in ", folder());
}

/// A program runs this one again, by a path that begins in its folder.
fn runs_another(path: &'static CStr) {
    title(b"it goes to / and runs itself by its name alone");
    must(goes_to(c"/"));
    // SAFETY: it begins with `/`, so there is one more behind that, or the zero.
    let name = unsafe { CStr::from_ptr(path.as_ptr().add(1)) };
    let child = fork();
    if child == 0 {
        again(name, c"after")
    }
    ended(child, 0);
    title(b"it goes to /dev and runs itself");
    must(goes_to(c"/dev"));
    let child = fork();
    if child == 0 {
        say(b"  by its name alone ", execve(name));
        again(path, c"after")
    }
    ended(child, 0);
}
fn threads(path: &'static CStr) {
    extern "C" fn goes(_: u64) {
        must(goes_to(c"/dev"));
    }
    title(b"a thread goes to /dev");
    must(goes_to(c"/"));
    Thread::new(goes, 0).join();
    say(b"  the first thread is in ", folder());

    title(b"it runs another program there");
    static PATH: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    extern "C" fn runs(_: u64) {
        // SAFETY: the first thread has put it there, and it stays.
        let path =
            unsafe { CStr::from_ptr(PATH.load(core::sync::atomic::Ordering::SeqCst) as *const _) };
        again(path, c"after")
    }
    PATH.store(path.as_ptr() as u64, core::sync::atomic::Ordering::SeqCst);
    let child = fork();
    if child == 0 {
        let word = core::sync::atomic::AtomicU32::new(0);
        Thread::new(runs, 0);
        loop {
            // It sleeps until the new program ends it.
            must(call(FUTEX, [&raw const word as u64]));
        }
    }
    ended(child, 0);
}
fn execve(path: &CStr) -> i64 {
    let nothing = [0u64];
    call(EXECVE, [path.as_ptr() as u64, nothing.as_ptr() as u64])
}
fn after() {
    say(b"  the new program is in ", folder());
    // Only `/` has it. `null` alone wouldn't tell: one of our own programs has that name, and all of them are in `/`.
    say(b"    dev/null is there ", finds(c"dev/null"));
}

fn main(start: Start) {
    match start.part {
        b"" => {
            asks();
            a_child_goes();
            runs_another(start.path);
        }
        b"threads" => threads(start.path),
        b"fchdir" => by_descriptor(),
        b"after" => after(),
        _ => no_such_part(),
    }
}
