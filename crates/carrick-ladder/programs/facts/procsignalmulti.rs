use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5",
    "procsignalmulti",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its pipes, its thread or memory it panics or aborts, and else it says what it saw",
        ),
        may_miss: &[FUTEX, SCHED_YIELD],
        unheard: Some(NotYetHeard {
            until: Slice(5),
            why: SIGNALS,
        }),
        ..Facts::of(Case::plain("procsignalmulti"))
    }],
);
