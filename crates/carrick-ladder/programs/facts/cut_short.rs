use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "cut_short",
    &[
        Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("cut_short"))
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "cut_short-part",
                args: &["part"],
                ..Case::plain("cut_short")
            })
        },
    ],
);
