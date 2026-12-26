use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "epoll_changes",
    &[Facts {
        due: Due::With(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        may_never_end: Some("a thread waits for what `epoll_ctl` changes in its set"),
        ..Facts::of(Case::plain("epoll_changes"))
    }],
);
