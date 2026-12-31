use crate::facts::*;

const EACH_CHILD: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says how each child has ended, and goes on",
);

pub const PROGRAM: Program = Program::manual(
    "faults",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            otherwise_on_arm64: Some("the context has the CPU's own words for a fault"),
            after: EACH_CHILD,
            ..Facts::of(Case::plain("faults"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            otherwise_on_arm64: Some("each CPU has its own instructions"),
            after: EACH_CHILD,
            ..Facts::of(Case {
                name: "faults-instructions",
                args: &["instructions"],
                ..Case::plain("faults")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: EACH_CHILD,
            ..Facts::of(Case {
                name: "faults-order",
                args: &["order"],
                ..Case::plain("faults")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: EACH_CHILD,
            ..Facts::of(Case {
                name: "faults-at-once",
                args: &["at-once"],
                ..Case::plain("faults")
            })
        },
    ],
);
