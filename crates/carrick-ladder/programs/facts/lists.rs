use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "lists",
    &[Facts {
        due: Due::AlreadyIn(Slice(3)),
        ..Facts::of(Case {
            files: Files::Of(Image::Yardstick),
            name: "lists-ours",
            args: &["ours"],
            ..Case::plain("lists")
        })
    }],
);
