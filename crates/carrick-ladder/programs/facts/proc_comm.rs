use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "proc_comm",
    &[Facts {
        container: Some(Container::Otherwise(
            "it opens /proc/self/comm and /proc/<pid>/comm for writing. Docker's /proc allows that, and the one that `on-linux` mounts is for reading only: EROFS",
        )),
        after: After::ends(
            &[exits(0), exits(1)],
            "it prints what each /proc/<pid>/comm call answered, and goes on",
        ),
        may_never_end: Some(
            "it polls /proc/<pid>/syscall and /proc/<pid>/stat until a sibling or child reaches its state",
        ),
        may_miss: &[SCHED_YIELD],
        ..Facts::of(Case::plain("proc_comm"))
    }],
);
