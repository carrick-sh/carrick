use crate::facts::*;

pub const PROGRAM: Program = Program::of_slice_1(
    "limits",
    &[Facts {
        stumbles: Stumbles::Nowhere("its record is of another CPU"),
        ..Facts::of(Case::plain("limits"))
    }],
);
