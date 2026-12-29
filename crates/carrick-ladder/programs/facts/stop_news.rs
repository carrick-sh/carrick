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
    "stop_news",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            may_miss: &[NANOSLEEP, RESTART],
            after: After::ends(
                &[exits(0), exits(1)],
                "a child that has gone on is about to be killed, and nobody asks whether something else has done that before",
            ),
            ..Facts::of(Case::plain("stop_news"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            may_miss: &[NANOSLEEP, RESTART],
            otherwise_in_a_child: Some("only process 1 inherits orphans"),
            ..Facts::of(Case {
                name: "stop_news-orphans",
                args: &["orphans"],
                ..Case::plain("stop_news")
            })
        },
    ],
);
