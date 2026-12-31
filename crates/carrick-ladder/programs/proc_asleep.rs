#![no_std]
#![no_main]

//! How a thread sleeps, as others see it: proc_pid_stat(5), proc_pid_status(5). `S` is a sleep that a signal can end, and `D` one that no signal
//! ends that a program could hear. A parent that waits for its `vfork` is a `D`: vfork(2), "NOTES".
//!
//! - A child that shares its parent's memory looks at that parent, and then sends it a signal that has a handler. Only once the child has
//!   ended does the parent go on, and hears of the signal.
//! - A parent looks at a child that sleeps in `read`, in `futex` and in `rt_sigsuspend`. Then it stops the child, and looks again: `T`.

mod shared;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_proc::*;
use shared_signals::*;

/// It holds nothing back.
static NOBODY: u64 = 0;
const RT_SIGSUSPEND: u64 = number(130, 133);
const WUNTRACED: u64 = 2;

/// `/proc/<process>/status`, with a 0 behind it.
fn path_of(process: u64) -> [u8; 40] {
    let mut path = [0u8; 40];
    let mut at = 0;
    let mut puts = |byte: u8| {
        path[at] = byte;
        at += 1
    };
    b"/proc/".iter().for_each(|byte| puts(*byte));
    let mut unit = 1;
    while process / unit >= 10 {
        unit *= 10
    }
    while unit != 0 {
        puts(b'0' + (process / unit % 10) as u8);
        unit /= 10
    }
    b"/status".iter().for_each(|byte| puts(*byte));
    path
}
/// Whether its status has this line.
fn status_says(process: u64, words: &[u8]) -> i64 {
    let path = path_of(process);
    let file = must(call(OPENAT, [0, path.as_ptr() as u64, 0]));
    let mut text = [0u8; 256];
    let into = [file, text.as_mut_ptr() as u64, text.len() as u64];
    let len = must(call(READ, into)) as usize;
    must(call(CLOSE, [file]));
    text[..len]
        .windows(words.len())
        .any(|at| at == words)
        .into()
}
fn letter_of(process: u64) -> u8 {
    must(state_of(process, process).map_or_else(|error| error, i64::from)) as u8
}
/// Until its parent has heard that it stands.
fn stops(child: u64) {
    must(call(KILL, [child, SIGSTOP]));
    let mut status = 0u32;
    must(call(WAIT4, [child, &raw mut status as u64, WUNTRACED]));
    if status != (SIGSTOP as u32) << 8 | 0x7f {
        stop(b"  it hasn't stopped, but ", status.into())
    }
}
/// `parent` waits for its child, which does this. It may still be on its way to that.
fn say_parent(parent: u64) {
    until(|| letter_of(parent) != b'R');
    say(b"    stat says D ", (letter_of(parent) == b'D').into());
    let status = status_says(parent, b"\nState:\tD (disk sleep)\n");
    say(b"    status says D (disk sleep) ", status)
}
extern "C" fn looks(parent: u64) {
    title(b"  its child looks");
    say_parent(parent);
    must(call(KILL, [parent, SIGUSR1]));
    title(b"  it has a signal with a handler");
    say_parent(parent);
    say(b"    so many has it heard ", how_many());
    exit(0)
}
fn main(_: Start) {
    title(b"a parent waits for its vfork");
    Action::heard(0).set(SIGUSR1);
    let me = must(call(GETPID, []));
    let flags = CLONE_VM | CLONE_VFORK | SIGCHLD;
    let child = must(clone_does(flags, [0; 3], looks, me));
    say(b"  so many has it heard ", how_many());
    ended(child, 0);

    title(b"a child sleeps in a call that a signal ends");
    let (reader, _writer) = Pipe::ends();
    let sleeps: [(&[u8], u64, &dyn Fn()); 3] = [
        (b"  read", READ, &|| {
            reader.read_to(&mut 0);
        }),
        (b"  futex", FUTEX, &|| {
            let zero = 0u32;
            call(FUTEX, [&raw const zero as u64, 0, 0, 0]);
        }),
        (b"  rt_sigsuspend", RT_SIGSUSPEND, &|| {
            call(RT_SIGSUSPEND, [&raw const NOBODY as u64, SET_LEN]);
        }),
    ];
    for (words, number, sleep) in sleeps {
        title(words);
        let child = fork();
        if child == 0 {
            sleep();
            exit(1)
        }
        until(|| {
            // Without the call it has ended.
            if letter_of(child) == b'Z' {
                stop(b"  the child doesn't sleep", 0)
            }
            let call = sleeps_in(child, child);
            if let Err(why) = call {
                stop(b"  nobody can say where it sleeps", why)
            }
            // On its way there it may wait for a page, and that is a D.
            call == Ok(Some(number)) && letter_of(child) == b'S'
        });
        say(b"    stat says S ", (letter_of(child) == b'S').into());
        let status = status_says(child, b"\nState:\tS (sleeping)\n");
        say(b"    status says S (sleeping) ", status);
        stops(child);
        // Its parent has heard of the stop, so there is nothing to wait for.
        say(
            b"    stopped: stat says T ",
            (letter_of(child) == b'T').into(),
        );
        let status = status_says(child, b"\nState:\tT (stopped)\n");
        say(b"    status says T (stopped) ", status);
        must(call(KILL, [child, SIGKILL]));
        end_of(child);
    }
}
