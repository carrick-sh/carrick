use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "getrandom",
    &[Facts {
        too_slow_on_soft_arm64: Some("it fills 32 MiB"),
        stumbles: Stumbles::AtNight(
            "it fills 32 MiB, and that was a quarter of the time of all programs",
        ),
        ..Facts::of(Case::plain("getrandom"))
    }],
);
