use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "getitimer",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it prints what `setitimer` says, also that there is no memory, and goes on",
            ),
            ..Facts::of(Case::plain("getitimer"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            otherwise_on_arm64: Some("it asks for calls that only x86-64 has"),
            ..Facts::of(Case {
                name: "getitimer-alarm",
                args: &["alarm"],
                ..Case::plain("getitimer")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "its last child is there to be ended by an alarm, and it only says how that one has ended",
            ),
            ..Facts::of(Case {
                name: "getitimer-ends",
                args: &["ends"],
                ..Case::plain("getitimer")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "getitimer-exec",
                args: &["exec"],
                ..Case::plain("getitimer")
            })
        },
        // Margin: sets a 1 ms ITIMER_REAL and sleeps 50 ms (50x margin). On a very slow machine
        // where the 1 ms timer has not fired within 50 ms, the blocked case could miss its first
        // signal; for the ignored case a slow machine can only miss a late wrong signal, never
        // invent one.
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "getitimer-late",
                args: &["late"],
                ..Case::plain("getitimer")
            })
        },
    ],
);
