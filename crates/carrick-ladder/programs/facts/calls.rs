use crate::facts::*;

pub const PROGRAM: Program = Program::of_slice_1(
    "calls",
    &[Facts {
        stumbles: Stumbles::Nowhere(
            "it makes 25 million calls that Linux doesn't have, and none of them wants anything. The rest is `hello`",
        ),
        needs_nothing: Some("Linux doesn't have the calls that it makes either"),
        makes_millions: Some("one loop makes 25 million of them"),
        ..Facts::of(Case::plain("calls"))
    }],
);
