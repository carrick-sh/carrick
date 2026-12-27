use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "clone3",
    &[
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case::plain("clone3"))
        },
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case {
                name: "clone3-order",
                args: &["order"],
                ..Case::plain("clone3")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(4),
                until: Until::Slice(5),
                why: "it asks for `CLONE_PIDFD`, which comes with `pidfd_open`, `waitid` and `pidfd_send_signal`",
            },
            ..Facts::of(Case {
                name: "clone3-pidfd",
                args: &["pidfd"],
                ..Case::plain("clone3")
            })
        },
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case {
                name: "clone3-signals",
                args: &["signals"],
                ..Case::plain("clone3")
            })
        },
    ],
);
