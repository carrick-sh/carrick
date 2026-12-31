use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "cut_short",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case::plain("cut_short"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            may_never_end: Some("it waits until a child has filled the pipe again"),
            ..Facts::of(Case {
                name: "cut_short-part",
                args: &["part"],
                ..Case::plain("cut_short")
            })
        },
    ],
);
