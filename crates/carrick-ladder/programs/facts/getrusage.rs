use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "getrusage",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case::plain("getrusage"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "getrusage-children",
                args: &["children"],
                ..Case::plain("getrusage")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "getrusage-exec",
                args: &["exec"],
                ..Case::plain("getrusage")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "getrusage-threads",
                args: &["threads"],
                ..Case::plain("getrusage")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "getrusage-times",
                args: &["times"],
                ..Case::plain("getrusage")
            })
        },
    ],
);
