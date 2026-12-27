use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "touches_beside",
    &[
        Facts::of(Case {
            args: &["2 16 1 threads in-order"],
            ..Case::plain("touches_beside")
        }),
        Facts::of(Case {
            name: "touches_beside-apart",
            args: &["2 16 1 threads apart"],
            ..Case::plain("touches_beside")
        }),
        Facts::of(Case {
            name: "touches_beside-processes",
            args: &["2 16 4 processes in-order"],
            ..Case::plain("touches_beside")
        }),
        Facts::of(Case {
            name: "touches_beside-processes-apart",
            args: &["2 16 4 processes apart"],
            ..Case::plain("touches_beside")
        }),
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "touches_beside-threads",
                args: &["2 16 4 threads in-order"],
                ..Case::plain("touches_beside")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "touches_beside-threads-apart",
                args: &["2 16 4 threads apart"],
                ..Case::plain("touches_beside")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "touches_beside-threads-between",
                args: &["2 16 4 threads between"],
                ..Case::plain("touches_beside")
            })
        },
    ],
);
