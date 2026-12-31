use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-procs",
    "childsubreaper",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child or memory it panics or aborts, and else it prints what happened",
        ),
        may_never_end: Some(
            "if a child loses its memory while writing to its pipe, its parent waits for ever",
        ),
        ..Facts::of(Case::plain("childsubreaper"))
    }],
);
