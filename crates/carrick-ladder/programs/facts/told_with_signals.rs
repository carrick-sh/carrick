use crate::facts::*;

const TOLD: Facts = Facts {
    due: Due::With(Slice(5)),
    after: After::ends(
        &[exits(0), exits(1)],
        "it says what each call has answered and what has come, and goes on",
    ),
    ..Facts::of(Case::plain("told_with_signals"))
};

pub const PROGRAM: Program = Program::manual(
    "told_with_signals",
    &[
        TOLD,
        Facts {
            case: Case {
                name: "told_with_signals-codes",
                args: &["codes"],
                ..TOLD.case
            },
            due: Due::AlreadyIn(Slice(5)),
            ..TOLD
        },
        Facts {
            case: Case {
                name: "told_with_signals-full",
                args: &["full"],
                ..TOLD.case
            },
            due: Due::AlreadyIn(Slice(5)),
            ..TOLD
        },
    ],
);
