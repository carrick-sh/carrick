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
const CLOSE: Miss = Miss {
    name: "close",
    call: both(3, 57),
    why: "close: this case only closes what it has read from in `/proc`",
};
const ONLY_PROCESS_1: Option<&str> = Some("only process 1 inherits orphans");

pub const PROGRAM: Program = Program::ours(
    "stop_heir",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            may_miss: &[NANOSLEEP, RESTART],
            otherwise_in_a_child: ONLY_PROCESS_1,
            after: After::ends(
                &[exits(0), exits(1)],
                "it kills each child in the end, and nobody asks whether something else has done that before",
            ),
            ..Facts::of(Case::plain("stop_heir"))
        },
        Facts {
            // Different on purpose: docs/linux.md. `an_heir_finds_that_an_orphan_has_stopped` holds what happens here.
            due: Due::Later {
                slice: Slice(5),
                until: Until::AProgramNeedsIt,
                why: "a sleeper wakes here if it gets an orphan that has stopped or gone on. No wait sleeps beside what it waits for",
            },
            may_miss: &[NANOSLEEP, RESTART, CLOSE],
            otherwise_in_a_child: ONLY_PROCESS_1,
            ..Facts::of(Case {
                name: "stop_heir-sleeps",
                args: &["sleeps"],
                ..Case::plain("stop_heir")
            })
        },
    ],
);
