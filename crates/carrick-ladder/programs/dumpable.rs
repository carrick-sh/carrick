#![no_std]
#![no_main]

//! Whether a process may leave a core file: PR_SET_DUMPABLE(2const), PR_GET_DUMPABLE(2const), and execve(2) for what a new program
//! has. `prctl.rs` asks for all the other operations.

mod shared;
use shared::*;

const KILL: u64 = number(62, 129);
const EXECVE: u64 = number(59, 221);
const GET_DUMPABLE: u64 = 3;
const SET_DUMPABLE: u64 = 4;
const SIGQUIT: u64 = 3;

/// What isn't given is 0.
fn prctl<const N: usize>(args: [u64; N]) -> i64 {
    call(PRCTL, args)
}
fn values() {
    title(b"whether there may be a core file");
    say(b"  at the start ", prctl([GET_DUMPABLE]));
    for (words, value) in [
        (&b"  0 "[..], 0),
        (b"  2 ", 2),
        (b"    and 1 ", 1),
        (b"  2 ", 2),
        (b"  3 ", 3),
        (b"  the largest number ", u64::MAX),
        (b"  0 in the low half, and more above it ", HIGH),
        (b"  1 in the low half, and more above it ", HIGH | 1),
    ] {
        say(words, prctl([SET_DUMPABLE, value]));
        say(b"    now ", prctl([GET_DUMPABLE]));
    }
}
fn arguments() {
    title(b"something in an argument that nobody needs");
    say(b"  to ask ", prctl([GET_DUMPABLE, 5, 6, 7, 8]));
    say(b"  to set 0 ", prctl([SET_DUMPABLE, 0, 6, 7, 8]));
    say(b"    now ", prctl([GET_DUMPABLE]));
    say(
        b"  only the low half of the operation counts ",
        prctl([HIGH | SET_DUMPABLE, 1]),
    );
    say(b"    now ", prctl([HIGH | GET_DUMPABLE]));
}
/// fork(2) doesn't name it among what a child has of its own.
fn a_child() {
    title(b"a child");
    must(prctl([SET_DUMPABLE, 0]));
    let child = fork();
    if child == 0 {
        say(b"  has what its parent has ", prctl([GET_DUMPABLE]));
        must(prctl([SET_DUMPABLE, 1]));
        say(b"  and changes only its own ", prctl([GET_DUMPABLE]));
        exit(0)
    }
    ended(child, 0);
    say(b"  its parent's ", prctl([GET_DUMPABLE]));
    must(prctl([SET_DUMPABLE, 1]));
}
/// A signal that may leave a core file, for a process that has no limit on one: core(5). The bit in its status would say that there
/// is one. What happens to a process that may leave one depends on the machine, so nobody asks that here.
fn no_core() {
    const RLIMIT_CORE: u64 = 4;
    const WITH_A_CORE: u32 = 0x80;
    title(b"a child that may not, and without a limit");
    let child = fork();
    if child == 0 {
        let no_limit = [u64::MAX; 2];
        must(call(PRLIMIT64, [0, RLIMIT_CORE, no_limit.as_ptr() as u64]));
        must(prctl([SET_DUMPABLE, 0]));
        must(call(KILL, [call(GETPID, []) as u64, SIGQUIT]));
        exit(1)
    }
    let status = end_of(child);
    say(b"  is ended by signal ", (status & 0x7f).into());
    say(
        b"  and has left a core file ",
        (status & WITH_A_CORE).into(),
    );
}
/// This program begins again, and says what it has then.
fn a_new_program(start: &Start) {
    title(b"a new program of a process that may not");
    let child = fork();
    if child == 0 {
        must(prctl([SET_DUMPABLE, 0]));
        let path = start.path.as_ptr() as u64;
        let args = [path, c"again".as_ptr() as u64, 0];
        must(call(EXECVE, [path, args.as_ptr() as u64]));
        exit(1)
    }
    ended(child, 0);
}

fn main(start: Start) {
    match start.part {
        b"" => {
            values();
            arguments();
            a_child();
            no_core();
            a_new_program(&start);
        }
        b"again" => say(b"  may again ", prctl([GET_DUMPABLE])),
        _ => no_such_part(),
    }
}
