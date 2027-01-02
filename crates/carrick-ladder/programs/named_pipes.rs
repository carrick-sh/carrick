#![no_std]
#![no_main]

//! A pipe with a name: fifo(7), and open(2) for one. It asks in `/a`, a tree in memory, or with `root` in the container's own root.
//!
//! **What the pages don't say:** which number an `open` has that waits, what `poll` says before the other side has come and after it has come back, and
//! whether an end that has come and gone meanwhile counts.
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

const MKDIRAT: u64 = number(258, 34);
const MKNODAT: u64 = number(259, 33);
const UNLINKAT: u64 = number(263, 35);
const RENAMEAT2: u64 = number(316, 276);
const LINKAT: u64 = number(265, 37);
const A_PIPE: u64 = 0o010644;
const O_RDONLY: u64 = 0;

fn at(path: &CStr) -> u64 {
    path.as_ptr() as u64
}
fn makes_a_pipe(name: &CStr) {
    must(call(MKNODAT, [AT_FDCWD, at(name), A_PIPE, 0]));
}
fn unlinks(name: &CStr) {
    must(call(UNLINKAT, [AT_FDCWD, at(name), 0]));
}
/// A thread that waits in `open`.
#[track_caller]
fn waits_to(name: &'static CStr, how: u64) -> InCall {
    InCall::new(OPENAT, [AT_FDCWD, at(name), how])
}
#[track_caller]
fn opened(name: &CStr, how: u64) -> u64 {
    must(open(name, how))
}
/// A writer that waits for nobody: a new one hears ENXIO if nobody reads.
fn a_writer(words: &[u8]) {
    say(words, opens(open(c"pipe", O_WRONLY | O_NONBLOCK)))
}
fn closes(file: u64) {
    must(call(CLOSE, [file]));
}
fn reads(file: u64) -> i64 {
    let mut to = [0u8; 16];
    call(READ, [file, to.as_mut_ptr() as u64, 16])
}
fn writes(file: u64, bytes: &[u8]) -> i64 {
    call(WRITE, [file, bytes.as_ptr() as u64, bytes.len() as u64])
}
/// All that `poll` says at once: 1 is IN, 4 OUT, 8 ERR, 16 HUP.
fn signs(file: u64) -> i64 {
    let mut one = file & 0xffff_ffff | 5 << 32;
    let at_once = [0u64; 2];
    let args = [&raw mut one as u64, 1, at_once.as_ptr() as u64];
    must(call(PPOLL, args));
    (one >> 48) as i64
}

fn two_come() {
    title(b"one opens it to read, and waits:");
    makes_a_pipe(c"pipe");
    let one = waits_to(c"pipe", O_RDONLY);
    // `/proc` was open beside it, so it may have the first free number or the second one. Two that come now are behind it, if it has one.
    let behind = [(); 2].map(|()| must(call(DUP, [1])));
    let writer = opened(c"pipe", O_WRONLY);
    let reader = must(one.answer());
    say(
        b"  it had its number as it slept ",
        (reader < behind[1]).into(),
    );
    behind.map(closes);
    say(b"  poll: the reader ", signs(reader));
    say(b"  the writer ", signs(writer));
    must(writes(writer, b"abc"));
    closes(writer);
    title(b"the writer goes, and has left bytes:");
    say(b"  poll ", signs(reader));
    say(b"  read ", reads(reader));
    say(b"  poll ", signs(reader));
    say(b"  read ", reads(reader));
    title(b"another writer comes:");
    let writer = opened(c"pipe", O_WRONLY);
    say(b"  poll ", signs(reader));
    static TO: Memory<16> = Memory([0; 16]);
    let one = InCall::new(READ, [reader, &raw const TO as u64, 16]);
    closes(writer);
    say(b"  somebody sleeps in read, and it goes: ", one.answer());
    closes(reader);

    title(b"one opens it to write, and waits:");
    let one = waits_to(c"pipe", O_WRONLY);
    let reader = opened(c"pipe", O_RDONLY | O_NONBLOCK);
    let writer = must(one.answer());
    say(b"  poll: the writer ", signs(writer));
    closes(writer);
    closes(reader);
    unlinks(c"pipe")
}
fn nobody_waits() {
    makes_a_pipe(c"pipe");
    title(b"with O_NONBLOCK:");
    a_writer(b"  to write, and nobody reads ");
    let reader = opened(c"pipe", O_RDONLY | O_NONBLOCK);
    title(b"  to read, and nobody writes");
    say(b"  poll ", signs(reader));
    say(b"  read ", reads(reader));
    let writer = opened(c"pipe", O_WRONLY | O_NONBLOCK);
    title(b"  a writer comes");
    say(b"  poll ", signs(reader));
    say(b"  read ", reads(reader));
    closes(writer);
    title(b"  and goes");
    say(b"  poll ", signs(reader));
    say(b"  read ", reads(reader));
    title(b"the reader goes, and bytes are left:");
    let writer = opened(c"pipe", O_WRONLY);
    must(writes(writer, b"left"));
    closes(reader);
    say(b"  poll ", signs(writer));
    say(b"  write ", writes(writer, b"x"));
    title(b"  a reader comes back");
    let reader = opened(c"pipe", O_RDONLY | O_NONBLOCK);
    say(b"  poll ", signs(writer));
    say(b"  read ", reads(reader));
    closes(reader);
    closes(writer);
    title(b"both ends with one open:");
    let both = opened(c"pipe", O_RDWR);
    must(writes(both, b"old"));
    say(b"  poll ", signs(both));
    closes(both);
    let reader = opened(c"pipe", O_RDONLY | O_NONBLOCK);
    say(b"  after the last end, read ", reads(reader));
    closes(reader);
    let path = opened(c"pipe", O_PATH);
    a_writer(b"  somebody has only its path, and a writer ");
    closes(path);
    say(
        b"  O_TRUNC ",
        opens(open(c"pipe", O_RDONLY | O_NONBLOCK | O_TRUNC)),
    );
    say(
        b"  O_CREAT and O_EXCL ",
        opens(open(c"pipe", O_RDWR | O_CREAT | O_EXCL)),
    );
    unlinks(c"pipe")
}
fn others_come() {
    makes_a_pipe(c"pipe");
    title(b"somebody waits to read, and meanwhile:");
    let one = waits_to(c"pipe", O_RDONLY);
    closes(opened(c"pipe", O_WRONLY | O_NONBLOCK));
    let reader = one.answer();
    say(b"  a writer comes and goes: ", opens_and_reads(reader));
    let one = waits_to(c"pipe", O_RDONLY);
    let both = opened(c"pipe", O_RDWR);
    say(b"  somebody has both ends: ", opens(one.answer()));
    closes(both);
    let one = waits_to(c"pipe", O_RDONLY);
    let other = opened(c"pipe", O_RDONLY | O_NONBLOCK);
    say(b"  another reader, and it waits on ", one.waits().into());
    closes(other);
    must(call(
        LINKAT,
        [AT_FDCWD, at(c"pipe"), AT_FDCWD, at(c"second"), 0],
    ));
    unlinks(c"pipe");
    must(call(
        RENAMEAT2,
        [AT_FDCWD, at(c"second"), AT_FDCWD, at(c"third"), 0],
    ));
    // If nobody comes, the other one waits for ever.
    let writer = opened(c"third", O_WRONLY | O_NONBLOCK);
    say(b"  a writer comes by another name ", opens(writer as i64));
    say(b"  it's done ", opens(one.answer()));

    title(b"its last name goes, and a new pipe gets that name:");
    let one = waits_to(c"third", O_RDONLY);
    unlinks(c"third");
    makes_a_pipe(c"third");
    let another = opened(c"third", O_RDONLY | O_NONBLOCK);
    let writer = opened(c"third", O_WRONLY | O_NONBLOCK);
    say(b"  two meet there, and it waits on ", one.waits().into());
    closes(another);
    closes(writer);
    one.gets(SIGUSR1);
    say(b"  a signal comes ", one.answer());
    unlinks(c"third")
}
/// 0 if it came back with a number, and a read there finds the end.
fn opens_and_reads(answer: i64) -> i64 {
    if answer < 0 {
        return answer;
    }
    let end = reads(answer as u64);
    closes(answer as u64);
    end
}
fn signals() {
    makes_a_pipe(c"pipe");
    title(b"a signal comes to somebody who waits:");
    let one = waits_to(c"pipe", O_RDONLY);
    one.gets(SIGUSR1);
    say(b"  ", one.answer());
    a_writer(b"  it isn't there any more: a writer ");
    let counts = Counts::new();
    counts.action(SA_RESTART).set(SIGUSR2);
    let one = waits_to(c"pipe", O_RDONLY);
    one.gets(SIGUSR2);
    until(|| counts.so_far() == 1);
    say(b"  with SA_RESTART it waits on ", one.waits().into());
    let writer = opened(c"pipe", O_WRONLY);
    say(b"  and then a writer comes ", opens(one.answer()));
    closes(writer);
    unlinks(c"pipe")
}
const SA_RESTART: u64 = 0x1000_0000;
const SIGPIPE: u64 = 13;

pub fn main(start: Start) {
    let folder = match start.part {
        b"" => c"/a",
        b"root" => {
            must(call(MKDIRAT, [AT_FDCWD, at(c"/pipes"), 0o755]));
            c"/pipes"
        }
        _ => no_such_part(),
    };
    must(call(CHDIR, [at(folder)]));
    Action::plain(IGNORE).set(SIGPIPE);
    // So a call that it interrupts says EINTR.
    Action::heard(0).set(SIGUSR1);
    two_come();
    nobody_waits();
    others_come();
    signals()
}
