use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "proc_walk",
    &[Facts {
        due: Due::Later {
            slice: Slice(5),
            until: Until::Slice(5),
            why: "asks real Linux what the unified file layer (#5439) must do before piece 1 is built",
        },
        container: Some(Container::Otherwise(
            "opening /proc/self/stat with O_WRONLY returns EROFS in a read-only container, and succeeds with write returning EINVAL outside one",
        )),
        may_miss: &[SCHED_YIELD],
        ..Facts::of(Case::plain("proc_walk"))
    }],
);
