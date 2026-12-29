use crate::facts::*;

const WAITS: Facts = Facts {
    due: Due::With(Slice(5)),
    after: After::ends(
        &[exits(0), exits(1)],
        "it says what has become of its child, and goes on",
    ),
    unheard: Some(NotYetHeard {
        until: Slice(5),
        why: SIGNALS,
    }),
    ..Facts::of(Case::plain("waits_at_the_door"))
};

pub const PROGRAM: Program = Program::manual(
    "waits_at_the_door",
    &[
        WAITS,
        Facts {
            case: Case {
                name: "waits_at_the_door-woken",
                args: &["woken"],
                ..WAITS.case
            },
            due: Due::Later {
                slice: Slice(5),
                until: Until::AProgramNeedsIt,
                why: "Linux wakes the second one with EINTR though nothing has cut its call short, and carrick lets it sleep, on purpose",
            },
            ..WAITS
        },
        Facts {
            case: Case {
                name: "waits_at_the_door-polls",
                args: &["polls"],
                ..WAITS.case
            },
            due: Due::AlreadyIn(Slice(5)),
            ..WAITS
        },
    ],
);
