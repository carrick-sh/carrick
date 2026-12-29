use crate::facts::*;

const WAITS: Facts = Facts {
    due: Due::With(Slice(5)),
    ..Facts::of(Case::plain("waits_for_signals"))
};

pub const PROGRAM: Program = Program::manual(
    "waits_for_signals",
    &[
        WAITS,
        Facts {
            case: Case {
                name: "waits_for_signals-two",
                args: &["two"],
                ..WAITS.case
            },
            ..WAITS
        },
        Facts {
            case: Case {
                name: "waits_for_signals-stops",
                args: &["stops"],
                ..WAITS.case
            },
            ..WAITS
        },
    ],
);
