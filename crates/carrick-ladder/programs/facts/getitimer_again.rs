use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "getitimer_again",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "its child is there to be killed, and nobody needs it for longer than until its first alarm",
        ),
        may_never_end: Some("it waits until its child has heard an alarm"),
        ..Facts::of(Case::plain("getitimer_again"))
    }],
);
