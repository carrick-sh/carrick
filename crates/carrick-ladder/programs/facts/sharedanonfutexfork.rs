use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "sharedanonfutexfork",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        may_miss: &[SCHED_YIELD],
        after: After::ends(
            &[exits(0), exits(101), faults(11)],
            "it goes on if poll says ENOMEM, panics if fork says ENOMEM, and faults if mmap says ENOMEM",
        ),
        may_never_end: Some("the parent waits for its forked child to wake the shared futex"),
        ..Facts::of(Case::plain("sharedanonfutexfork"))
    }],
);
