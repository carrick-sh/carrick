use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "set_tid_address",
    &[
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case::plain("set_tid_address"))
        },
        Facts {
            due: Due::With(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            may_never_end: Some("somebody waits for a child whose thread has never begun"),
            ..Facts::of(Case {
                name: "set_tid_address-processes",
                args: &["processes"],
                ..Case::plain("set_tid_address")
            })
        },
    ],
);
