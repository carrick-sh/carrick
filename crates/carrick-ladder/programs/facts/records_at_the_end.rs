use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "records_at_the_end",
    &[Facts {
        due: Due::Later {
            slice: Slice(4),
            until: Until::AProgramNeedsIt,
            why: "carrick refuses any `Place` whose end is behind the user half as a whole (`args.rs`), so `gettimeofday` (8 to 15) and `waitid` (4 to 27) answer EFAULT and write nothing, and `waitid` (28 to 127) answers EFAULT instead of 0 while still reaping the child (#5040)",
        },
        ..Facts::of(Case::plain("records_at_the_end"))
    }],
);
