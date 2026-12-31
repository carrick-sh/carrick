use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "timerfd_create",
    &[
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("timerfd_create"))
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how its child has ended, and goes on",
            ),
            may_never_end: Some(
                "it reads a timer that comes in 1,000 seconds, until a child sets it",
            ),
            ..Facts::of(Case {
                name: "timerfd_create-expires",
                args: &["expires"],
                ..Case::plain("timerfd_create")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(5),
                until: Until::AProgramNeedsIt,
                why: "a timer can't wait for a time of day yet: nobody would tell it that the clock was set (#5692)",
            },
            ..Facts::of(Case {
                name: "timerfd_create-wall",
                args: &["wall"],
                ..Case::plain("timerfd_create")
            })
        },
    ],
);
