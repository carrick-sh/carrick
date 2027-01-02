use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "populate",
    &[
        asks(Case::plain("populate")),
        asks(Case {
            name: "populate-advice",
            args: &["advice"],
            ..Case::plain("populate")
        }),
        Facts {
            // Nobody may write to a file through a shared mapping yet.
            due: Due::With(Slice(6)),
            ..asks(Case {
                name: "populate-shared",
                args: &["shared"],
                ..Case::plain("populate")
            })
        },
        asks(Case {
            name: "populate-wiped",
            args: &["wiped"],
            ..Case::plain("populate")
        }),
    ],
);
const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says what each call has answered, and goes on. Without a child, a file or a mapping it gives up",
);
const fn asks(case: Case) -> Facts {
    Facts {
        due: Due::AlreadyIn(Slice(6)),
        after: AFTER,
        ..Facts::of(case)
    }
}
