use crate::facts::*;

pub const PROGRAM: Program = Program::of_slice_1(
    "lines",
    &[Facts {
        stumbles: Stumbles::Nowhere(
            "each of its 4 million lines is a trip to the host, and all are alike",
        ),
        makes_millions: Some("one loop writes 4 million lines"),
        ..Facts::of(Case::plain("lines"))
    }],
);
