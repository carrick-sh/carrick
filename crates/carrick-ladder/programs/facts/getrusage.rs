use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "getrusage",
    // Each of them asks what children have used, and that comes in slice 5 (owner, 2026-12-27). `usages` asks about the process and the thread.
    &[
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case::plain("getrusage"))
        },
        Facts {
            due: Due::With(Slice(5)),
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
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "getrusage-exec",
                args: &["exec"],
                ..Case::plain("getrusage")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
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
