use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "timerfd_create",
    &[
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case::plain("timerfd_create"))
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "timerfd_create-expires",
                args: &["expires"],
                ..Case::plain("timerfd_create")
            })
        },
    ],
);
