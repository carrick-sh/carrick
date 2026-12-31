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
            after: After::ends(
                &[exits(0), exits(1)],
                "nobody can ask how a child ended that is ignored, or that process 1 got from its parent",
            ),
            container: Some(Container::Otherwise(
                "orphans come to it only if it is process 1",
            )),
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
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "getrusage-times",
                args: &["times"],
                ..Case::plain("getrusage")
            })
        },
    ],
);
