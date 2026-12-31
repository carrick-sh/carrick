use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-procs",
    "windowcoherence",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        stumbles: Stumbles::AtNight(
            "one run takes up to 4 seconds: 100 threads wait for a turn behind four that never sleep",
        ),
        after: After::ends(
            &[exits(0), exits(1), exits(101), ABORTS],
            "without its child, threads or memory it exits 1, panics or aborts, and else it prints what happened",
        ),
        may_miss: &[FUTEX, GETTID],
        ..Facts::of(Case::plain("windowcoherence"))
    }],
);
