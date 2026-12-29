use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "stop_short",
    &[
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case::plain("stop_short"))
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "stop_short-ppoll",
                args: &["ppoll"],
                ..Case::plain("stop_short")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            container: Some(Container::Otherwise("it has to be process 1, and says so")),
            ..Facts::of(Case {
                name: "stop_short-tie",
                args: &["tie"],
                ..Case::plain("stop_short")
            })
        },
    ],
);
