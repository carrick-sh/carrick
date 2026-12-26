use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "kill_everyone",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case::plain("kill_everyone"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "kill_everyone-init",
                args: &["init"],
                ..Case::plain("kill_everyone")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "kill_everyone-threads",
                args: &["threads"],
                ..Case::plain("kill_everyone")
            })
        },
    ],
);
