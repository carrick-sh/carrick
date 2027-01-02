use crate::facts::*;

const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says what each call has answered, and goes on",
);
pub const PROGRAM: Program = Program::manual(
    "unix_rights_many",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            after: AFTER,
            may_never_end: Some("it waits in `read` for a message that it couldn't send"),
            ..Facts::of(Case::plain("unix_rights_many"))
        },
        // It becomes another user, and there is none in carrick yet.
        Facts {
            due: Due::With(Slice(7)),
            after: AFTER,
            ..Facts::of(Case {
                name: "unix_rights_many-one-by-one",
                args: &["one-by-one"],
                ..Case::plain("unix_rights_many")
            })
        },
    ],
);
