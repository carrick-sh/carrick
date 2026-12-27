use crate::facts::*;

// It counts a call that has begun while another one had begun and wasn't done. That is near each other, and no more.
// Each of its threads has a CPU of its own, if there are enough. With only one CPU nothing can meet: then it asks once, says the same and
// ends the same.
pub const PROGRAM: Program = Program::manual(
    "maps_beside",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case::plain("maps_beside"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "a refused `write` counts as a page that nobody may read",
            ),
            ..Facts::of(Case {
                name: "maps_beside-one",
                args: &["one"],
                ..Case::plain("maps_beside")
            })
        },
    ],
);
