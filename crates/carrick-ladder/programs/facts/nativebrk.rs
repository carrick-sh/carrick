use crate::facts::*;

pub const PROGRAM: Program = Program {
    only_on_arm64: Some("it runs arm64's BRK instruction"),
    ..Program::old(
        "std-slice5-faults",
        "nativebrk",
        &[Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(101), ABORTS],
                "without memory it panics or aborts, and else it says whether the BRK handler ran",
            ),
            ..Facts::of(Case::plain("nativebrk"))
        }],
    )
};
