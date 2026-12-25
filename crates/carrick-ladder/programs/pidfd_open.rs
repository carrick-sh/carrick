#![no_std]
#![no_main]

//! pidfd_open(2) and pidfd_send_signal(2): a descriptor that stands for a process, whoever gets its number later. Real Linux says what
//! the pages leave open: which mistake wins, and what holds between a process's end and the wait for it.
//!
//! - `pidfd_open` asks about the call, and waits with the descriptor.
//! - `pidfd_open signals` sends signals to it.
//!
//! `clone` can give such a descriptor too. That is for the programs about `clone`. The pages also name descriptors of `/proc/<pid>`,
//! which this program doesn't ask about.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const PIDFD_SEND_SIGNAL: u64 = 424;
const PIDFD_OPEN: u64 = 434;

const F_GETFD: u64 = 1;
const F_GETFL: u64 = 3;

fn open(process: u64, flags: u64) -> i64 {
    call(PIDFD_OPEN, [process, flags])
}
#[track_caller]
fn descriptor_of(process: u64) -> u64 {
    must(open(process, 0))
}
#[track_caller]
fn close(descriptor: u64) {
    must(call(CLOSE, [descriptor]));
}
fn me() -> u64 {
    must(call(GETPID, []))
}
/// waitid(2) with such a descriptor, for a process that has ended.
fn wait_by(descriptor: u64, options: u64) -> (i64, Info) {
    const P_PIDFD: u64 = 3;
    const WEXITED: u64 = 4;
    let mut info = Info::EMPTY;
    let place = &raw mut info as u64;
    let answer = call(WAITID, [P_PIDFD, descriptor, place, options | WEXITED]);
    (answer, info)
}
/// A child that lives until somebody ends it.
#[track_caller]
fn lasting_child() -> u64 {
    let (silent, writer) = Pipe::ends();
    // The child may end before it reads. So this process does it first, or nobody would notice that there is no `read`.
    writer.give(1);
    silent.take();
    let child = fork();
    if child == 0 {
        // Nothing ever comes. A signal ends it, or a handler's.
        silent.wait();
        exit(0)
    }
    silent.close();
    child
}
/// This child has ended with 3, and nobody has waited for it yet.
#[track_caller]
fn dead_child() -> u64 {
    let child = fork();
    if child == 0 {
        exit(3)
    }
    const P_PID: u64 = 1;
    const WEXITED: u64 = 4;
    const WNOWAIT: u64 = 1 << 24;
    let mut info = Info::EMPTY;
    let place = &raw mut info as u64;
    must(call(WAITID, [P_PID, child, place, WEXITED | WNOWAIT]));
    child
}
#[track_caller]
fn kill_and_wait(child: u64) {
    must(call(KILL, [child, SIGKILL]));
    end_of(child);
}

fn the_call() {
    title(b"this process");
    for (words, flags) in [(&b"  no flags "[..], 0), (b"  PIDFD_NONBLOCK ", O_NONBLOCK)] {
        let answer = open(me(), flags);
        say(words, answer.min(0));
        let one = must(answer);
        let has = must(call(FCNTL, [one, F_GETFL]));
        say(b"    it waits ", (has & O_NONBLOCK == 0).into());
        let on_exec = must(call(FCNTL, [one, F_GETFD]));
        say(b"    a new program has it ", (on_exec == 0).into());
        say(b"    poll ", poll(one));
        let mut some = 0u64;
        let place = &raw mut some as u64;
        say(b"    read ", call(READ, [one, place, 8]));
        say(b"    write ", call(WRITE, [one, place, 8]));
        close(one);
    }
    title(b"flags that nobody knows");
    // Bit 7 is PIDFD_THREAD.
    for bit in (0..32).filter(|bit| 1 << bit != O_NONBLOCK && *bit != 7) {
        say(b"  bit ", bit);
        say(b"    ", open(me(), 1 << bit));
    }
    title(b"which process");
    let gone = lasting_child();
    kill_and_wait(gone);
    for (words, process) in [
        (&b"  0 "[..], 0),
        (b"  -1 ", -1i64 as u64),
        (b"  the smallest number ", i32::MIN as u64),
        (b"  nobody's number ", NOBODY),
        (b"  one that has gone ", gone),
    ] {
        say(words, open(process, 0));
        say(b"    and a wrong flag ", open(process, 1));
    }
    let answer = open(HIGH | me(), 0);
    say(b"  2^32 more ", answer.min(0));
    let child = fork();
    if child == 0 {
        title(b"  a child may have no more descriptors");
        let parent = must(call(GETPPID, []));
        limit(RLIMIT_NOFILE, 0);
        say(b"    its parent ", open(parent, 0));
        say(b"    nobody ", open(NOBODY, 0));
        exit(0)
    }
    ended(child, 0);
}
/// What somebody hears of a child by its descriptor.
fn children() {
    const WNOHANG: u64 = 1;
    const WNOWAIT: u64 = 1 << 24;
    title(b"a child that lives");
    let child = lasting_child();
    let one = descriptor_of(child);
    say(b"  poll ", poll(one));
    let (answer, info) = wait_by(one, WNOHANG);
    say(b"  waitid with WNOHANG ", answer);
    say(b"    its signal ", info.signal.into());
    let never = must(open(child, O_NONBLOCK));
    say(b"  waitid with PIDFD_NONBLOCK ", wait_by(never, 0).0);
    say(b"    and WNOHANG ", wait_by(never, WNOHANG).0);
    let other = fork();
    if other == 0 {
        say(b"  its brother waits for it ", wait_by(one, 0).0);
        say(b"    poll ", poll(one));
        exit(0)
    }
    ended(other, 0);
    title(b"somebody ends it, and poll waits for that");
    let ends_it = fork();
    if ends_it == 0 {
        // It may be before its parent waits, or after that.
        must(call(KILL, [child, SIGKILL]));
        exit(0)
    }
    const POLLIN: u64 = 1;
    let mut entry = one | POLLIN << 32;
    say(b"  poll ", call(PPOLL, [&raw mut entry as u64, 1, 0]));
    say(b"    one can read ", (entry >> 48 & POLLIN) as i64);
    ended(ends_it, 0);
    let (answer, info) = wait_by(one, WNOWAIT);
    say(b"  waitid with WNOWAIT ", answer);
    info.say(child);
    say(b"  poll ", poll(one));
    let (answer, info) = wait_by(never, 0);
    say(b"  waitid with PIDFD_NONBLOCK ", answer);
    info.say(child);
    title(b"nobody has to wait for it any more");
    say(b"  waitid ", wait_by(one, 0).0);
    say(b"  one can read ", poll(one) & 1);
    title(b"a new one for a child that has ended");
    let child = dead_child();
    let answer = open(child, 0);
    say(b"  pidfd_open ", answer.min(0));
    let one = must(answer);
    say(b"    poll ", poll(one));
    say(b"    its end ", (end_of(child) >> 8).into());
    title(b"waitid waits");
    let pipe = Pipe::new();
    let child = fork();
    if child == 0 {
        pipe.reader().take();
        exit(5)
    }
    let one = descriptor_of(child);
    pipe.writer().give(1);
    let (answer, info) = wait_by(one, 0);
    say(b"  ", answer);
    info.say(child);
    title(b"waitid with other descriptors");
    say(b"  this process's own ", wait_by(descriptor_of(me()), 0).0);
    say(b"  a pipe's ", wait_by(Pipe::silent().descriptor(), 0).0);
}

fn send_by(descriptor: u64, signal: u64, info: u64, flags: u64) -> i64 {
    call(PIDFD_SEND_SIGNAL, [descriptor, signal, info, flags])
}
fn signals() {
    no_core_dumps();
    block_only(NONE_AT_ALL);
    Action::heard(0).set(SIGUSR1);
    let mine = descriptor_of(me());
    title(b"to this process");
    say(b"  SIGUSR1 ", send_by(mine, SIGUSR1, 0, 0));
    say(b"    heard ", how_many());
    heard(|info, _| info.say(me()));
    say(b"  0 ", send_by(mine, 0, 0, 0));
    say(b"    heard ", how_many());
    for (words, signal) in [
        (&b"  65 "[..], 65),
        (b"  -1 ", -1i64 as u64),
        (b"  2^32 + 10 ", HIGH | SIGUSR1),
    ] {
        say(words, send_by(mine, signal, 0, 0));
    }
    say_heard(b"    heard ");
    title(b"flags");
    for bit in 3..32 {
        say(b"  bit ", bit);
        say(b"    ", send_by(mine, SIGUSR1, 0, 1 << bit));
    }
    say(b"    heard ", how_many());
    title(b"with something to tell");
    const SI_QUEUE: i32 = -1;
    let info = Info {
        signal: SIGUSR1 as i32,
        code: SI_QUEUE,
        pid: me() as i32,
        uid: must(call(GETUID, [])) as u32,
        value: 0x1234_5678_8765_4321,
        ..Info::EMPTY
    };
    let with = |info: &Info| send_by(mine, SIGUSR1, &raw const *info as u64, 0);
    say(b"  a value ", with(&info));
    heard(|info, _| {
        info.say(me());
        say(b"      its value ", info.value as i64);
    });
    say(
        b"  another signal in it ",
        with(&Info {
            signal: SIGUSR2 as i32,
            ..info
        }),
    );
    // Only this process may tell itself that the kernel has sent it.
    for (words, code) in [
        (&b"  its code is 0, as from kill "[..], 0),
        (b"  its code is 128, as from the kernel ", 0x80),
    ] {
        say(words, with(&Info { code, ..info }));
    }
    say_heard(b"    heard ");
    for (words, place) in [
        (&b"  from nowhere "[..], NOWHERE),
        (b"  from the kernel ", KERNELS),
    ] {
        say(words, send_by(mine, SIGUSR1, place, 0));
        say(b"    and signal 65 ", send_by(mine, 65, place, 0));
        say(b"    and a wrong flag ", send_by(mine, SIGUSR1, place, 8));
    }
    title(b"descriptors");
    let (reader, _writer) = Pipe::ends();
    let gone = must(call(DUP, [mine]));
    close(gone);
    for (words, one) in [
        (&b"  a pipe's "[..], reader.descriptor()),
        (b"  a closed one ", gone),
        (b"  -1 ", -1i64 as u64),
    ] {
        say(words, send_by(one, 0, 0, 0));
        say(b"    signal 65 ", send_by(one, 65, 0, 0));
        say(b"    a wrong flag ", send_by(one, 0, 0, 8));
    }
    to_others();
}
fn to_others() {
    title(b"to a child");
    let child = lasting_child();
    let one = descriptor_of(child);
    say(b"  0 ", send_by(one, 0, 0, 0));
    let info = Info {
        signal: SIGTERM as i32,
        ..Info::EMPTY
    };
    // As from kill, and as from the kernel. Only a process itself may say that.
    for (words, code) in [
        (&b"  as if from kill "[..], 0),
        (b"  as if from the kernel ", 0x80),
    ] {
        let info = Info { code, ..info };
        say(words, send_by(one, SIGTERM, &raw const info as u64, 0));
    }
    say_must(b"  SIGTERM ", send_by(one, SIGTERM, 0, 0));
    say(b"    its end ", end_of(child).into());
    say(b"  it has gone: 0 ", send_by(one, 0, 0, 0));
    say(b"    SIGTERM ", send_by(one, SIGTERM, 0, 0));
    say(b"    signal 65 ", send_by(one, 65, 0, 0));
    let child = dead_child();
    let one = descriptor_of(child);
    title(b"to one that has ended, and nobody has waited for it");
    say(b"  0 ", send_by(one, 0, 0, 0));
    say(b"  SIGTERM ", send_by(one, SIGTERM, 0, 0));
    say(b"    its end ", (end_of(child) >> 8).into());
    title(b"a child has the descriptor of its parent");
    let mine = descriptor_of(me());
    // It isn't to end the wait for the child.
    block_only(only(SIGUSR1));
    let child = fork();
    if child == 0 {
        say(b"  SIGUSR1 ", send_by(mine, SIGUSR1, 0, 0));
        say_set(b"    waiting for the child ", waiting());
        exit(0)
    }
    ended(child, 0);
    say_set(b"    for its parent ", waiting());
    block_only(NONE_AT_ALL);
    heard(|info, _| {
        say(b"  its parent hears signal ", info.signal.into());
        say(b"    from the child ", (info.pid as u64 == child).into());
    });
}

fn main(start: Start) {
    match start.part {
        b"" => {
            the_call();
            children()
        }
        b"signals" => signals(),
        _ => no_such_part(),
    }
}
