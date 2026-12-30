use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-signals",
    "sigunblockpending",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[
                exits(0),
                exits(70),
                exits(71),
                exits(72),
                exits(73),
                exits(74),
                exits(101),
                ABORTS,
            ],
            "without its pipe or signal setup it exits 70..74, panics or aborts, and else it prints what happened",
        ),
        ..Facts::of(Case::plain("sigunblockpending"))
    }],
);
