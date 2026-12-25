use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "another",
    &[Facts {
        does_without: Some(Without {
            place: Lacks::As(Form::First),
            calls: 60,
            why: "it opens `/proc` to see whether another process sleeps. Slice 3 writes `openat`, and takes this off. In a child it says that it has to be process 1, and ends",
        }),
        cpus: Cpus::One(
            "it looks in `/proc` whether another process sleeps, and carrick has none yet. With one CPU that one does as soon as this one runs, and with two only nearly always",
        ),
        otherwise_in_a_child: Some("it says that it has to be process 1, and does nothing else"),
        after: After::ends(
            &[exits(0), exits(1), exits(2)],
            "its children say how each of their steps has gone, and 2 is for one that should have gone well",
        ),
        may_never_end: Some(
            "it waits for a word from each child, and has the pipe's other end itself",
        ),
        may_miss: &[OPENAT],
        ..Facts::of(Case {
            brings: &["another"],
            ..Case::plain("another")
        })
    }],
);
