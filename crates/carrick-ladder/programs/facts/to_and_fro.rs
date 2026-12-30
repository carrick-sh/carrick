use crate::facts::*;

// SLICE5.md ("Exact counts" and "Timed"): the timed row (`crates/carrick-ladder/src/times.rs`)
// and exact call/fault/copy counts (`crates/carrick-ladder/tests/counts.rs`) for `to_and_fro`
// will be wired in a follow-up change once measured.
pub const PROGRAM: Program = Program::manual(
    "to_and_fro",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it stops with 1 if a setup or signal call fails without memory, and else finishes with 0",
        ),
        may_never_end: Some("both processes wait in rt_sigsuspend for each other's SIGUSR1"),
        may_miss: &[SCHED_YIELD],
        ..Facts::of(Case::plain("to_and_fro"))
    }],
);
