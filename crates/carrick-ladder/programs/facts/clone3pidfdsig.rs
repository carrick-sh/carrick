use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-fds",
    "clone3pidfdsig",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without memory it panics or aborts, and else it prints clone3 pidfd_send_signal results",
        ),
        may_never_end: Some(
            "its child waits for a signal with a code, and without memory it comes without one",
        ),
        ..Facts::of(Case::plain("clone3pidfdsig"))
    }],
);
