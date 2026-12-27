use crate::facts::*;

// Its signals are slice 4's. But whoever gets letters needs `keeps_input` beside it on Linux, and only slice 3 has an image with that.
pub const PROGRAM: Program = Program::manual(
    "signals_beside_input",
    &[Facts {
        due: Due::AlreadyIn(Slice(3)),
        ..Facts::of(Case {
            files: Files::Of(Image::Yardstick),
            input: Input::Letters,
            ..Case::plain("signals_beside_input")
        })
    }],
);
