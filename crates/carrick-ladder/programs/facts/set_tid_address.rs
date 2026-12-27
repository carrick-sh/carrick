use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "set_tid_address",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case::plain("set_tid_address"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "set_tid_address-processes",
                args: &["processes"],
                ..Case::plain("set_tid_address")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "set_tid_address-unwritable",
                args: &["unwritable"],
                ..Case::plain("set_tid_address")
            })
        },
    ],
);
