use crate::facts::*;

const CLOSE: Miss = Miss {
    name: "close",
    call: both(3, 57),
    why: "close: only closes its sync pipe and `/proc/<pid>/stat` handles",
};
const MUNMAP: Miss = Miss {
    name: "munmap",
    call: both(11, 215),
    why: "munmap: only unmaps its shared page right before exiting",
};

pub const PROGRAM: Program = Program::old(
    "std-slice5-more",
    "futexforkrequeue",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1), exits(101), ABORTS],
            "without its children or memory it cleans up and exits 1, panics, or aborts, and else it prints what happened",
        ),
        may_never_end: Some("waits for all 6 children to enter futex sleep and wake"),
        may_miss: &[SCHED_YIELD, FSTAT, CLOSE, MUNMAP],
        ..Facts::of(Case::plain("futexforkrequeue"))
    }],
);
