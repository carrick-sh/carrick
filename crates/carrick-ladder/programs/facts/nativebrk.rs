use crate::facts::*;

const BRK: Miss = Miss {
    name: "brk",
    call: both(12, 214),
    why: "brk: the source names the arm64 BRK instruction in asm!, not the brk syscall; only the C library's heap calls brk and falls back to mmap",
};

pub const PROGRAM: Program = Program {
    only_on_arm64: Some("it runs arm64's BRK instruction"),
    ..Program::old(
        "std-slice5-faults",
        "nativebrk",
        &[Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(101), ABORTS],
                "without memory it panics or aborts, and else it says whether the BRK handler ran",
            ),
            may_miss: &[BRK],
            ..Facts::of(Case::plain("nativebrk"))
        }],
    )
};
