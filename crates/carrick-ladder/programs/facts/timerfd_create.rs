use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "timerfd_create",
    &[
        Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("timerfd_create"))
        },
        Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            may_never_end: Some("it waits for what a lost child would have done"),
            ..Facts::of(Case {
                name: "timerfd_create-expires",
                args: &["expires"],
                ..Case::plain("timerfd_create")
            })
        },
    ],
);
