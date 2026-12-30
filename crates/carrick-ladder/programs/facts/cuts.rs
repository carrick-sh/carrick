use crate::facts::*;

/// Their children count for them, send them signals, or end in front of them.
const ENDS: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says what each child has seen, and goes on without one",
);
const WAITS: Option<&str> = Some("it waits for the signals that its child sends");
const FIRST: &str = "it says that it has to be process 1, and does nothing else";
const fn part(name: &'static str, args: &'static [&'static str]) -> Facts {
    Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: ENDS,
        may_never_end: WAITS,
        ..Facts::of(Case {
            name,
            args,
            ..Case::plain("cuts")
        })
    }
}
/// The same, and a child sends one signal after the other meanwhile.
const fn under_signals(name: &'static str, args: &'static [&'static str]) -> Facts {
    Facts {
        unheard: Some(NotYetHeard {
            until: Slice(5),
            why: SIGNALS,
        }),
        ..part(name, args)
    }
}
pub const PROGRAM: Program = Program::manual(
    "cuts",
    &[
        under_signals("cuts", &[]),
        Facts {
            otherwise_on_arm64: Some("only x86-64 has `pause` and `poll`"),
            ..under_signals("cuts-pause", &["pause"])
        },
        under_signals("cuts-never", &["never"]),
        part("cuts-masks", &["masks"]),
        part("cuts-news", &["news"]),
        Facts {
            otherwise_in_a_child: Some(FIRST),
            ..part("cuts-orphans", &["orphans"])
        },
        // Only SIGCHLD says which child it's about so far.
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            otherwise_in_a_child: Some(FIRST),
            ..part("cuts-last-signal", &["last-signal"])
        },
    ],
);
