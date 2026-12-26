use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "getrusage",
    &[
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case::plain("getrusage"))
        },
        Facts {
            due: Due::With(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "nobody waits for the grandchild, and whoever hasn't worked has less",
            ),
            ..Facts::of(Case {
                name: "getrusage-children",
                args: &["children"],
                ..Case::plain("getrusage")
            })
        },
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case {
                name: "getrusage-exec",
                args: &["exec"],
                ..Case::plain("getrusage")
            })
        },
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case {
                name: "getrusage-threads",
                args: &["threads"],
                ..Case::plain("getrusage")
            })
        },
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case {
                name: "getrusage-times",
                args: &["times"],
                ..Case::plain("getrusage")
            })
        },
    ],
);
