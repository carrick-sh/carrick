use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "exit_group",
    &[
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case::plain("exit_group"))
        },
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case {
                name: "exit_group-together",
                args: &["together"],
                ..Case::plain("exit_group")
            })
        },
    ],
);
