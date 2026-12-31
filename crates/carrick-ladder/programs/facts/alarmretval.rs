use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-timers",
    "alarmretval",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without memory it panics or aborts, and else it prints what happened",
        ),
        ..Facts::of(Case::plain("alarmretval"))
    }],
);
