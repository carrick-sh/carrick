use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice3",
    "selfhostnameresolve",
    &[Facts {
        container: Some(Container::Otherwise("it looks up the name of its machine")),
        ..Facts::of(Case {
            files: Files::Of(Image::Small),
            ..Case::plain("selfhostnameresolve")
        })
    }],
);
