use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "records_at_the_end",
    &[Facts {
        due: Due::Later {
            slice: Slice(4),
            until: Until::AProgramNeedsIt,
            why: "a `Place` whose end is behind the user half is refused as a whole (`args.rs`). So on x86-64 `gettimeofday` (8 to 15 bytes) and `waitid` (4 to 27) write nothing, and `waitid` (28 to 127) says EFAULT instead of 0, though the child is gone. On arm64 only `gettimeofday` differs (#5040)",
        },
        otherwise_on_arm64: Some(
            "`waitid` writes nothing there if its record goes past the end, and says EFAULT. On x86-64 it writes the numbers that fit",
        ),
        after: After::ends(
            &[exits(0), exits(1)],
            "it looks for the last page that it may have, and ENOMEM only says that this isn't it",
        ),
        ..Facts::of(Case::plain("records_at_the_end"))
    }],
);
