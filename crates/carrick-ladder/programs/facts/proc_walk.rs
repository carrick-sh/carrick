use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "proc_walk",
    &[Facts {
        container: Some(Container::Otherwise(
            "it opens /proc/self/stat for writing. Docker's /proc allows that (write returns EINVAL), and the one that `on-linux` mounts is for reading only: EROFS",
        )),
        after: After::ends(
            &[exits(0), exits(1), exits(99)],
            "it prints what each /proc call answers and goes on, exits with 1 on must(), or panics (99) on unwrap()",
        ),
        may_never_end: Some("it waits for a child or sibling thread to reach its state in /proc"),
        may_miss: &[SCHED_YIELD],
        ..Facts::of(Case::plain("proc_walk"))
    }],
);
