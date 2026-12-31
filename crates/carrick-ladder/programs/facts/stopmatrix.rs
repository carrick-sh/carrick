use crate::facts::*;

const EPOLL_CREATE1: Miss = Miss {
    name: "epoll_create1",
    call: Number {
        x86_64: Some(291),
        aarch64: None,
    },
    why: "epoll_create1: the C library then takes the older `epoll_create`, which arm64 doesn't have",
};
const FCNTL: Miss = Miss {
    name: "fcntl",
    call: both(72, 25),
    why: "fcntl: only `stopmatrix-waits` calls fcntl(F_GETPIPE_SZ); `clocks` and `edges` only get the C library's `open` CLOEXEC call",
};

pub const PROGRAM: Program = Program::ours_with_a_library(
    "std-slice5",
    "stopmatrix",
    &[
        Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(101), ABORTS],
                "without its children or memory it panics or aborts, and else it prints the matrix",
            ),
            may_miss: &[FSTAT, PIPE2, EPOLL_CREATE1, SCHED_YIELD],
            ..Facts::of(Case {
                name: "stopmatrix-waits",
                args: &["waits"],
                ..Case::plain("stopmatrix")
            })
        },
        Facts {
            // It says what Linux says. But it takes a wait for a page or for memory for its child's sleep: both are an `S` here, and Linux says `D`.
            due: Due::With(Slice(5)),
            stumbles: Stumbles::AtNight(
                "one run takes about five seconds, because it looks at clocks",
            ),
            after: After::ends(
                &[exits(0), exits(101), ABORTS],
                "without its children or memory it panics or aborts, and else it prints the clock matrix",
            ),
            otherwise_on_arm64: Some(
                "the C library's `poll` is the call `ppoll` there, and that one goes on after a stop",
            ),
            may_miss: &[FSTAT, PIPE2, SCHED_YIELD, FCNTL],
            ..Facts::of(Case {
                name: "stopmatrix-clocks",
                args: &["clocks"],
                ..Case::plain("stopmatrix")
            })
        },
        Facts {
            // It says what Linux says. But it takes a wait for a page or for memory for its child's sleep: both are an `S` here, and Linux says `D`.
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(101), ABORTS],
                "without its children or memory it panics or aborts, and else it prints the edge cases",
            ),
            may_miss: &[FSTAT, PIPE2, SCHED_YIELD, FCNTL],
            ..Facts::of(Case {
                name: "stopmatrix-edges",
                args: &["edges"],
                ..Case::plain("stopmatrix")
            })
        },
    ],
);
