use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-fds",
    "signalfdread",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without memory it panics or aborts, and else it prints signalfd read results",
        ),
        may_miss: &[SIGNALFD4],
        ..Facts::of(Case::plain("signalfdread"))
    }],
);
