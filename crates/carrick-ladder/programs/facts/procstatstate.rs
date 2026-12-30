use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-procs",
    "procstatstate",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child or memory it panics or aborts, and else it prints what happened",
        ),
        may_never_end: Some(
            "if the child loses its memory before sleeping, the parent polls /proc/<pid>/stat for ever",
        ),
        may_miss: &[FSTAT, CLOCK_NANOSLEEP],
        ..Facts::of(Case::plain("procstatstate"))
    }],
);
