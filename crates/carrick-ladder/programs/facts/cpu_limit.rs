use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "cpu_limit",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case::plain("cpu_limit"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "cpu_limit-keeps",
                args: &["keeps"],
                ..Case::plain("cpu_limit")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "cpu_limit-threads",
                args: &["threads"],
                ..Case::plain("cpu_limit")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "cpu_limit-over",
                args: &["over"],
                ..Case::plain("cpu_limit")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            container: Some(Container::Otherwise("it has to be process 1, and says so")),
            ..Facts::of(Case {
                name: "cpu_limit-first",
                args: &["first"],
                ..Case::plain("cpu_limit")
            })
        },
    ],
);
