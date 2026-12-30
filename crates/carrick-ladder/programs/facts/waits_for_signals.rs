use crate::facts::*;

/// A child gets its signal as soon as it sleeps in the call. Whoever listens keeps it asleep a moment before that.
const WAITS: Facts = Facts {
    due: Due::AlreadyIn(Slice(5)),
    unheard: Some(NotYetHeard {
        until: Slice(5),
        why: SIGNALS,
    }),
    after: After::ends(
        &[exits(0), exits(1)],
        "a signal comes without memory too, and it says by which one each child has ended",
    ),
    may_never_end: Some("it waits until a child sleeps in the call"),
    ..Facts::of(Case::plain("waits_for_signals"))
};

pub const PROGRAM: Program = Program::manual(
    "waits_for_signals",
    &[
        WAITS,
        Facts {
            case: Case {
                name: "waits_for_signals-two",
                args: &["two"],
                ..WAITS.case
            },
            ..WAITS
        },
        Facts {
            case: Case {
                name: "waits_for_signals-rows",
                args: &["rows"],
                ..WAITS.case
            },
            may_never_end: None,
            ..WAITS
        },
        Facts {
            case: Case {
                name: "waits_for_signals-last",
                args: &["last"],
                ..WAITS.case
            },
            due: Due::Later {
                slice: Slice(5),
                until: Until::AProgramNeedsIt,
                why: "carrick begins with the thread that was made first, on purpose, and Linux with the one that got the last signal",
            },
            ..WAITS
        },
        Facts {
            case: Case {
                name: "waits_for_signals-stops",
                args: &["stops"],
                ..WAITS.case
            },
            // Nobody has written stops yet.
            due: Due::With(Slice(5)),
            ..WAITS
        },
    ],
);
