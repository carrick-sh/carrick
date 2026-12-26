use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "ppoll_time",
    &[Facts {
        due: Due::Later {
            slice: Slice(5),
            until: Until::AProgramNeedsIt,
            why: "reads `/proc/self/smaps` to observe copy-on-write page dirtying after `ppoll`, and `/proc` comes later",
        },
        ..Facts::of(Case::plain("ppoll_time"))
    }],
);
