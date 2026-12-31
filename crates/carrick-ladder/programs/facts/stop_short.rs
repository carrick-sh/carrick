use crate::facts::*;

const NANOSLEEP: Miss = Miss {
    name: "nanosleep",
    call: both(35, 101),
    why: "nanosleep: a thread that has nothing more to do sleeps until its process is killed, and without it asks again and again",
};
const CLOSE: Miss = Miss {
    name: "close",
    call: both(3, 57),
    why: "close: this case only closes what it has read from in `/proc`",
};

pub const PROGRAM: Program = Program::ours(
    "stop_short",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            may_miss: &[NANOSLEEP],
            ..Facts::of(Case::plain("stop_short"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and ends",
            ),
            may_miss: &[CLOSE],
            ..Facts::of(Case {
                name: "stop_short-ppoll",
                args: &["ppoll"],
                ..Case::plain("stop_short")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and ends",
            ),
            otherwise_on_arm64: Some("it has no `select`, only `pselect6`"),
            may_miss: &[CLOSE],
            ..Facts::of(Case {
                name: "stop_short-select",
                args: &["select"],
                ..Case::plain("stop_short")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            container: Some(Container::Otherwise("it has to be process 1, and says so")),
            after: After::ends(
                &[exits(0), exits(1)],
                "whoever hears an error says so and ends, and process 1 says how the member has ended",
            ),
            may_never_end: Some(
                "process 1 waits for a word from the member, or from whoever leads the session. If somebody between them is killed, no word comes",
            ),
            ..Facts::of(Case {
                name: "stop_short-tie",
                args: &["tie"],
                ..Case::plain("stop_short")
            })
        },
    ],
);
