use crate::facts::*;

const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says what a call has answered, and goes on",
);
pub const PROGRAM: Program = Program::manual(
    "two_names",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            after: AFTER,
            ..Facts::of(Case::plain("two_names"))
        },
        Facts {
            due: Due::Later {
                slice: Slice(6),
                until: Until::AProgramNeedsIt,
                why: "it asks for `RENAME_EXCHANGE`, and no program that we know needs that so far (#5826)",
            },
            after: AFTER,
            ..Facts::of(Case {
                name: "two_names-exchange",
                args: &["exchange"],
                ..Case::plain("two_names")
            })
        },
    ],
);
