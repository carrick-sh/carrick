use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "tcp_time_limits",
    &[Facts {
        due: Due::AlreadyIn(Slice(8)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        stumbles: Stumbles::AtNight("it waits for its limits, so one run takes up to 4 seconds"),
        ..Facts::of(Case::plain("tcp_time_limits"))
    }],
);
