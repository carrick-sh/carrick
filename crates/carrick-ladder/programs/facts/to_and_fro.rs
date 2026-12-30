use crate::facts::*;

// Timed row in `TIMED` (`src/programs.rs`) and exact counts in `tests/children.rs` (`to_and_fro_exact_counts`).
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
