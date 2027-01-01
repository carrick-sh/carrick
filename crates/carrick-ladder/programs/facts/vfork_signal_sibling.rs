use crate::facts::*;

const LAST_WAIT: Miss = Miss {
    name: "futex",
    call: both(202, 98),
    why: "futex: the other thread may have ended before anybody waits for that",
};
const CLOSE: Miss = Miss {
    name: "close",
    call: both(3, 57),
    why: "close: it only closes what it has read from in `/proc`",
};
/// The thread may have run the handler before anybody looks into `/proc`. Then nobody asks what came of the look.
const NOBODY_LOOKS: &[Miss] = &[
    LAST_WAIT,
    CLOSE,
    Miss {
        name: "openat",
        call: both(257, 56),
        why: "openat: the handler may have run before the first look into `/proc`",
    },
    Miss {
        name: "read",
        call: both(0, 63),
        why: "read: the handler may have run before the first look into `/proc`",
    },
];
const SIBLING: Facts = Facts {
    due: Due::AlreadyIn(Slice(5)),
    after: After::ends(
        &[exits(0), exits(1)],
        "it stops with 1 if `clone` or a look into `/proc` has no memory",
    ),
    may_miss: &[LAST_WAIT, CLOSE],
    ..Facts::of(Case::plain("vfork_signal_sibling"))
};

pub const PROGRAM: Program = Program::manual(
    "vfork_signal_sibling",
    &[
        SIBLING,
        Facts {
            case: Case {
                name: "vfork_signal_sibling-late",
                args: &["late"],
                ..SIBLING.case
            },
            due: Due::Later {
                slice: Slice(5),
                until: Until::AProgramNeedsIt,
                why: "a thread that begins its sleep after the signal takes it on carrick, on purpose. On Linux it sleeps on",
            },
            ..SIBLING
        },
        Facts {
            case: Case {
                name: "vfork_signal_sibling-late-changes",
                args: &["late-changes"],
                ..SIBLING.case
            },
            may_miss: NOBODY_LOOKS,
            ..SIBLING
        },
        Facts {
            case: Case {
                name: "vfork_signal_sibling-late-opens",
                args: &["late-opens"],
                ..SIBLING.case
            },
            may_miss: NOBODY_LOOKS,
            ..SIBLING
        },
    ],
);
