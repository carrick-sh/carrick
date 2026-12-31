use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "signalfd_epolls",
    &[
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case::plain("signalfd_epolls"))
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "signalfd_epolls-callers",
                args: &["callers"],
                ..Case::plain("signalfd_epolls")
            })
        },
    ],
);
