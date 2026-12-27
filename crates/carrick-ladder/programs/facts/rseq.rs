use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "rseq",
    &[
        Facts {
            due: Due::With(Slice(4)),
            cpus: Cpus::Two("it goes from one to the other"),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what the call has said, and goes on",
            ),
            ..Facts::of(Case::plain("rseq"))
        },
        Facts {
            due: Due::With(Slice(4)),
            cpus: Cpus::Two("somebody moves it from one to the other"),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "rseq-sequence",
                args: &["sequence"],
                ..Case::plain("rseq")
            })
        },
        Facts {
            due: Due::With(Slice(4)),
            cpus: Cpus::Two("it goes from one to the other"),
            ..Facts::of(Case {
                name: "rseq-vfork",
                args: &["vfork"],
                ..Case::plain("rseq")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(4),
                until: Until::AProgramNeedsIt,
                why: "carrick has no child in the memory of a parent that doesn't wait for it",
            },
            cpus: Cpus::Two("it goes from one to the other"),
            ..Facts::of(Case {
                name: "rseq-vm",
                args: &["vm"],
                ..Case::plain("rseq")
            })
        },
        Facts {
            due: Due::With(Slice(4)),
            cpus: Cpus::Two("somebody on another one sends a signal"),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "rseq-wrong",
                args: &["wrong"],
                ..Case::plain("rseq")
            })
        },
        Facts {
            due: Due::With(Slice(4)),
            cpus: Cpus::Two("somebody on another one sends a signal"),
            unheard: Some(NotYetHeard {
                until: Slice(4),
                why: "whoever listens to its calls takes its CPU away in each of them",
            }),
            ..Facts::of(Case {
                name: "rseq-gone",
                args: &["gone"],
                ..Case::plain("rseq")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(4),
                until: Until::AProgramNeedsIt,
                why: "carrick writes the numbers only when the thread has gone to another CPU",
            },
            cpus: Cpus::Two("somebody writes the number of another one"),
            unheard: Some(NotYetHeard {
                until: Slice(4),
                why: "whoever listens to its calls takes its CPU away in each of them",
            }),
            ..Facts::of(Case {
                name: "rseq-again",
                args: &["again"],
                ..Case::plain("rseq")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "rseq-signal",
                args: &["signal"],
                ..Case::plain("rseq")
            })
        },
    ],
);
