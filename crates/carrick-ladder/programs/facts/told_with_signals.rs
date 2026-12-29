use crate::facts::*;

const TOLD: Facts = Facts {
    due: Due::With(Slice(5)),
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
            ..TOLD
        },
        Facts {
            case: Case {
                name: "told_with_signals-full",
                args: &["full"],
                ..TOLD.case
            },
            ..TOLD
        },
    ],
);
