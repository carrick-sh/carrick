#![no_std]
#![no_main]

//! PR_SET_NO_NEW_PRIVS(2const) and PR_GET_NO_NEW_PRIVS(2const): from then on no `execve` gives the process more rights than it has. It
//! can't take that back, and fork(2) and execve(2) pass it on.
//!
//! Whoever starts this may have said so already, as `refuses.rs` does. So it never says what it has at its start, only whether that is
//! still so.

mod shared;
use shared::*;

const EXECVE: u64 = number(59, 221);
const SET: u64 = 38;
const GET: u64 = 39;

/// What isn't given is 0.
fn prctl<const N: usize>(args: [u64; N]) -> i64 {
    call(PRCTL, args)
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
/// None of these is good, so nothing changes.
fn mistakes() {
    title(b"to ask, with something in an argument that has to be 0");
    for (words, args) in [
        (&b"  the first "[..], [GET, 1, 0, 0, 0]),
        (b"  the first, above its low half ", [GET, HIGH, 0, 0, 0]),
        (b"  the second ", [GET, 0, 1, 0, 0]),
        (b"  the third ", [GET, 0, 0, 1, 0]),
        (b"  the fourth ", [GET, 0, 0, 0, 1]),
        (b"  the fourth, above its low half ", [GET, 0, 0, 0, HIGH]),
    ] {
        say(words, prctl(args));
    }
    let same = prctl([GET, 0, 0, 0, 0, 1]) == prctl([GET]);
    say(b"  nobody looks at the last register ", same.into());
    title(b"to set, and it's wrong");
    for (words, args) in [
        (&b"  0 "[..], [SET, 0, 0, 0, 0]),
        (b"  2 ", [SET, 2, 0, 0, 0]),
        (b"  the largest number ", [SET, u64::MAX, 0, 0, 0]),
        (
            b"  1, and more above its low half ",
            [SET, HIGH | 1, 0, 0, 0],
        ),
        (b"  1, and something in the second ", [SET, 1, 1, 0, 0]),
        (b"  in the third ", [SET, 1, 0, 1, 0]),
        (b"  in the fourth ", [SET, 1, 0, 0, 1]),
        (b"  above its low half ", [SET, 1, 0, 0, HIGH]),
        (b"  2, and something in all others ", [SET, 2, 1, 1, 1]),
    ] {
        say(words, prctl(args));
    }
}
fn for_ever() {
    title(b"no new rights");
    say(b"  1 ", prctl([SET, 1]));
    say(b"    now ", prctl([GET]));
    say(b"  1 again ", prctl([SET, 1]));
    say(b"  0 ", prctl([SET, 0]));
    say(b"    now ", prctl([GET]));
    say(
        b"  only the low half of the operation counts ",
        prctl([HIGH | SET, 1]),
    );
    say(b"    now ", prctl([HIGH | GET]));
    say(
        b"  1, and something in the last register ",
        prctl([SET, 1, 0, 0, 0, 1]),
    );
}
/// This program begins again, and says what it has then.
fn a_new_program(start: &Start) {
    title(b"a new program");
    let path = start.path.as_ptr() as u64;
    let args = [path, c"again".as_ptr() as u64, 0];
    must(call(EXECVE, [path, args.as_ptr() as u64]));
}

fn main(start: Start) {
    match start.part {
        b"" => {
            let before = prctl([GET]);
            mistakes();
            let as_before = || (prctl([GET]) == before).into();
            say(b"  as it was before ", as_before());
            in_a_child(|| {
                for_ever();
                title(b"a child of this one");
                in_a_child(|| say(b"  has ", prctl([GET])));
                a_new_program(&start)
            });
            title(b"its parent");
            say(b"  has what it had before ", as_before());
        }
        b"again" => {
            say(b"  has ", prctl([GET]));
            say(b"  0 ", prctl([SET, 0]));
            in_a_child(|| say(b"  its child has ", prctl([GET])));
        }
        _ => no_such_part(),
    }
}
