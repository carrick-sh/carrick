use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "proc_walk",
    &[Facts {
        container: Some(Container::Otherwise(
            "it opens /proc/self/stat for writing. Docker's /proc allows that (write returns EINVAL), and the one that `on-linux` mounts is for reading only: EROFS",
        )),
        may_miss: &[SCHED_YIELD],
        ..Facts::of(Case::plain("proc_walk"))
    }],
);
