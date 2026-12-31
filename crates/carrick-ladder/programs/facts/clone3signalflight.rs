use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-fds",
    "clone3signalflight",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without memory it panics or aborts, and else it prints clone3 exit-signal and pidfd results",
        ),
        ..Facts::of(Case::plain("clone3signalflight"))
    }],
);
