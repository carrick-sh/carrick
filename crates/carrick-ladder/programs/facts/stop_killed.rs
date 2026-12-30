use crate::facts::*;

const NANOSLEEP: Miss = Miss {
    name: "nanosleep",
    call: both(35, 101),
    why: "nanosleep: a child sleeps until somebody kills it, and without it asks again and again",
};
const RESTART: Miss = Miss {
    name: "restart_syscall",
    call: both(219, 128),
    why: "restart_syscall: the same sleep, behind a stop",
};

pub const PROGRAM: Program = Program::ours(
    "stop_killed",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        may_miss: &[NANOSLEEP, RESTART],
        after: After::ends(
            &[exits(0), exits(1)],
            "a child is about to be killed, and nobody asks whether something else has done that before",
        ),
        ..Facts::of(Case::plain("stop_killed"))
    }],
);
