use crate::facts::*;

const EPOLL_CREATE1: Miss = Miss {
    name: "epoll_create1",
    call: Number {
        x86_64: Some(291),
        aarch64: None,
    },
    why: "epoll_create1: the C library then takes the older `epoll_create`, which arm64 doesn't have",
};

pub const PROGRAM: Program = Program::ours_with_a_library(
    "std-slice5",
    "stopmatrix",
    &[
        Facts {
            due: Due::With(Slice(5)),
            may_miss: &[FSTAT, PRLIMIT64, PIPE2, EPOLL_CREATE1, SCHED_YIELD],
            ..Facts::of(Case {
                name: "stopmatrix-waits",
                args: &["waits"],
                ..Case::plain("stopmatrix")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            otherwise_on_arm64: Some(
                "the C library's `poll` is the call `ppoll` there, and that one goes on after a stop",
            ),
            may_miss: &[FSTAT, PRLIMIT64, PIPE2, SCHED_YIELD],
            ..Facts::of(Case {
                name: "stopmatrix-clocks",
                args: &["clocks"],
                ..Case::plain("stopmatrix")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            may_miss: &[FSTAT, PRLIMIT64, PIPE2, SCHED_YIELD],
            ..Facts::of(Case {
                name: "stopmatrix-edges",
                args: &["edges"],
                ..Case::plain("stopmatrix")
            })
        },
    ],
);
