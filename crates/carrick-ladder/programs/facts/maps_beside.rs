use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "maps_beside",
    &[
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case::plain("maps_beside"))
        },
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case {
                name: "maps_beside-one",
                args: &["one"],
                ..Case::plain("maps_beside")
            })
        },
    ],
);
