#![no_std]
#![no_main]

//! prctl(2): what a process has said about itself, and which of it a child has too, and the next program. The man pages say that for
//! some of it only. `prctl.rs` asks what each operation answers, and never starts another program.
//!
//! What a process has at its start is whoever started it to blame for. This asks for it all the same: it's what a container gives a
//! program, and so what an image is made for.

mod shared;
use shared::*;

const EXECVE: u64 = number(59, 221);
const SET_PDEATHSIG: u64 = 1;
const GET_PDEATHSIG: u64 = 2;
const GET_KEEPCAPS: u64 = 7;
const SET_KEEPCAPS: u64 = 8;
const CAPBSET_READ: u64 = 23;
const GET_SECUREBITS: u64 = 27;
const SET_TIMERSLACK: u64 = 29;
const GET_TIMERSLACK: u64 = 30;
const MCE_KILL: u64 = 33;
const MCE_KILL_GET: u64 = 34;
const SET_CHILD_SUBREAPER: u64 = 36;
const GET_CHILD_SUBREAPER: u64 = 37;
const SET_THP_DISABLE: u64 = 41;
const GET_THP_DISABLE: u64 = 42;
const CAP_AMBIENT: u64 = 47;

/// What isn't given is 0.
fn prctl<const N: usize>(args: [u64; N]) -> i64 {
    call(PRCTL, args)
}
/// Some operations write what they have to say into an `int`.
fn written(operation: u64) -> i64 {
    let mut place = -1i32;
    must(prctl([operation, &raw mut place as u64]));
    place.into()
}
#[track_caller]
fn in_a_child(what: impl FnOnce()) {
    let child = fork();
    if child == 0 {
        what();
        exit(0)
    }
    ended(child, 0);
}
fn all_of_it() {
    say(b"  the signal at its parent's end ", written(GET_PDEATHSIG));
    say(
        b"  whether orphans come to it ",
        written(GET_CHILD_SUBREAPER),
    );
    say(b"  whether it keeps its rights ", prctl([GET_KEEPCAPS]));
    say(b"    its securebits ", prctl([GET_SECUREBITS]));
    say(b"  how late its timers may be ", prctl([GET_TIMERSLACK]));
    say(b"  when it hears of broken memory ", prctl([MCE_KILL_GET]));
    say(
        b"  whether it wants no huge pages ",
        prctl([GET_THP_DISABLE]),
    );
}
/// The way back is to what the thread began with, and not to what the first one had.
fn goes_back() {
    must(prctl([SET_TIMERSLACK, 0]));
    say(b"  how late, after a 0 ", prctl([GET_TIMERSLACK]));
}
/// Each of the 41 that the ambient set and the bounding set may have.
fn capabilities() {
    let which = |ask: &dyn Fn(u64) -> i64| {
        let each = (0..=40).map(|cap| ask(cap) << cap);
        each.sum::<i64>()
    };
    title(b"capabilities, a bit for each");
    say(
        b"  that it may ever have ",
        which(&|cap| prctl([CAPBSET_READ, cap])),
    );
    say(
        b"  the ambient ones ",
        which(&|cap| prctl([CAP_AMBIENT, 1, cap])),
    );
    say(b"  one becomes ambient ", prctl([CAP_AMBIENT, 2, 0]));
    say(
        b"    and one that it may never have ",
        prctl([CAP_AMBIENT, 2, 2]),
    );
    say(
        b"    none has come ",
        which(&|cap| prctl([CAP_AMBIENT, 1, cap])),
    );
}
/// This program begins again, and says what it has then.
fn a_new_program(start: &Start) {
    title(b"the next program");
    let path = start.path.as_ptr() as u64;
    let args = [path, c"again".as_ptr() as u64, 0];
    must(call(EXECVE, [path, args.as_ptr() as u64]));
}

fn main(start: Start) {
    match start.part {
        b"" => {
            title(b"at the start");
            all_of_it();
            goes_back();
            capabilities();
            for (operation, value) in [
                (SET_PDEATHSIG, 15),
                (SET_CHILD_SUBREAPER, 1),
                (SET_KEEPCAPS, 1),
                (SET_TIMERSLACK, 12_345),
                (SET_THP_DISABLE, 1),
            ] {
                must(prctl([operation, value]));
            }
            must(prctl([MCE_KILL, 1, 1]));
            title(b"it has said something else about each");
            all_of_it();
            in_a_child(|| {
                title(b"its child");
                all_of_it();
                must(prctl([SET_TIMERSLACK, 678]));
                must(prctl([SET_PDEATHSIG, 1]));
                must(prctl([SET_CHILD_SUBREAPER, 1]));
                a_new_program(&start)
            });
            title(b"itself, after all that");
            all_of_it();
            goes_back();
        }
        b"again" => {
            all_of_it();
            goes_back();
            capabilities();
        }
        _ => no_such_part(),
    }
}
