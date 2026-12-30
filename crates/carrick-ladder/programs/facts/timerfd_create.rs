use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "timerfd_create",
    &[
        Facts::of(Case::plain("timerfd_create")),
        Facts::of(Case {
            name: "timerfd_create-expires",
            args: &["expires"],
            ..Case::plain("timerfd_create")
        }),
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
