use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "working_folder",
    &[
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            asks_at_its_start: Some("which folder it is in"),
            ..Facts::of(Case::plain("working_folder"))
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "working_folder-fchdir",
                args: &["fchdir"],
                ..Case::plain("working_folder")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "working_folder-threads",
                args: &["threads"],
                ..Case::plain("working_folder")
            })
        },
    ],
);
