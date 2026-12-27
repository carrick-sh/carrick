use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "rseq",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            cpus: Cpus::Two("it goes from one to the other"),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what the call has said, and goes on",
            ),
            ..Facts::of(Case::plain("rseq"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            cpus: Cpus::Two("its children go from one to the other"),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            stumbles: Stumbles::AtNight(
                "a child for each of its questions: all of its places took 9 minutes, 6 of them without memory",
            ),
            ..Facts::of(Case {
                name: "rseq-sequence",
                args: &["sequence"],
                ..Case::plain("rseq")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(4),
                until: Until::Slice(5),
                why: "it chooses the CPUs of another thread, which slice 5 brings",
            },
            cpus: Cpus::Two("somebody moves it from one to the other"),
            ..Facts::of(Case {
                name: "rseq-moved",
                args: &["moved"],
                ..Case::plain("rseq")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            cpus: Cpus::Two("it goes from one to the other"),
            ..Facts::of(Case {
                name: "rseq-vfork",
                args: &["vfork"],
                ..Case::plain("rseq")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            cpus: Cpus::Two("it goes from one to the other"),
            ..Facts::of(Case {
                name: "rseq-vm",
                args: &["vm"],
                ..Case::plain("rseq")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            cpus: Cpus::Two("its parent waits on the other one"),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            otherwise_on_arm64: Some(
                "no instruction is at an odd address there, so that is SIGBUS",
            ),
            stumbles: Stumbles::AtNight(
                "a child for each of its questions: all of its places took 12 minutes, 7 of them without memory",
            ),
            ..Facts::of(Case {
                name: "rseq-wrong",
                args: &["wrong"],
                ..Case::plain("rseq")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(4),
                until: Until::AProgramNeedsIt,
                why: "carrick writes the numbers only after a move, a broken sequence ends the program at once, and nobody has written `userfaultfd`",
            },
            cpus: Cpus::Two("somebody writes the number of another one"),
            unheard: Some(NotYetHeard {
                until: Slice(4),
                why: "whoever listens to its calls takes its CPU away in each of them",
            }),
            otherwise_on_arm64: Some(
                "no instruction is at an odd address there, so that is SIGBUS",
            ),
            ..Facts::of(Case {
                name: "rseq-otherwise",
                args: &["otherwise"],
                ..Case::plain("rseq")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "rseq-signal",
                args: &["signal"],
                ..Case::plain("rseq")
            })
        },
    ],
);
