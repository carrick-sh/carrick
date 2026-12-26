use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "one_position",
    &[
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("one_position"))
        },
        Facts {
            may_never_end: Some("it waits until its child has read a piece too"),
            ..Facts::of(Case {
                name: "one_position-together",
                args: &["together"],
                ..Case::plain("one_position")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "one_position-threads",
                args: &["threads"],
                ..Case::plain("one_position")
            })
        },
    ],
);
