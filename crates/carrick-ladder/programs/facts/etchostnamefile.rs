use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice3",
    "etchostnamefile",
    &[Facts {
        may_miss: &[FSTAT],
        container: Some(Container::Otherwise("it asks for the name of its machine")),
        ..Facts::of(Case {
            files: Files::Of(Image::Small),
            ..Case::plain("etchostnamefile")
        })
    }],
);
