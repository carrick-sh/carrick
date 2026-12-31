use crate::facts::*;

/// `against-docker` judges it with the limit of all others, twice Docker's time: [`crate::programs::TIMED`].
pub const PROGRAM: Program = Program::manual(
    "events",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            may_never_end: Some("each process waits for the other one's signal"),
            ..Facts::of(Case {
                name: "events-signals",
                args: &["20 signals"],
                ..Case::plain("events")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "events-set",
                args: &["20 set"],
                ..Case::plain("events")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "events-timer",
                args: &["20 timer"],
                ..Case::plain("events")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "events-cpu-time",
                args: &["5 cpu-time"],
                ..Case::plain("events")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "events-beside-work",
                args: &["20 beside-work"],
                ..Case::plain("events")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "events-beside-looks",
                args: &["20 beside-looks"],
                ..Case::plain("events")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "events-long-beside-looks",
                args: &["20 long-beside-looks"],
                ..Case::plain("events")
            })
        },
    ],
);
