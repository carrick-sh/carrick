use crate::facts::*;

const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says what a call has answered, and goes on",
);
pub const PROGRAM: Program = Program::manual(
    "list_and_change",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            after: AFTER,

            ..Facts::of(Case::plain("list_and_change"))
        },
        Facts {
            due: Due::With(Slice(6)),
            after: AFTER,
            container: Some(Container::WithARootToWrite(
                "it asks the same of a folder on its root",
            )),
            ..Facts::of(Case {
                name: "list_and_change-root",
                args: &["root"],
                ..Case::plain("list_and_change")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            after: AFTER,

            ..Facts::of(Case {
                name: "list_and_change-what",
                args: &["what"],
                ..Case::plain("list_and_change")
            })
        },
    ],
);
