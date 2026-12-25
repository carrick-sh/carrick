use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "lists",
    &[Facts {
        due: Due::AlreadyIn(Slice(3)),
        image: Image::Yardstick,
        ..Facts::of(Case {
            name: "lists-ours",
            args: &["ours"],
            ..Case::plain("lists")
        })
    }],
);
