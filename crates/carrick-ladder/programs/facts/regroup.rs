use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "regroup",
    &[
        Facts {
            does_without: Some(Without {
                place: Lacks::As(Form::First),
                calls: 52,
                why: "it opens `/proc` to see whether another process sleeps. Slice 3 writes `openat`, and takes this off. In a child it says that it has to be process 1, and ends",
            }),
            cpus: Cpus::One(
                "it looks in `/proc` whether another process sleeps, and carrick has none yet. With one CPU that one does as soon as this one runs, and with two only nearly always",
            ),
            otherwise_in_a_child: Some(
                "it says that it has to be process 1, and does nothing else",
            ),
            after: After::ends(
                &[exits(0), exits(1)],
                "whoever has lost a child or a call here may be a child itself, and then process 1 only counts or says so",
            ),
            may_never_end: Some("it waits until its child has a child of its own"),
            may_miss: &[OPENAT],
            ..Facts::of(Case::plain("regroup"))
        },
        Facts {
            does_without: Some(Without {
                place: Lacks::As(Form::First),
                calls: 24,
                why: "it opens `/proc` to see whether another process sleeps. Slice 3 writes `openat`, and takes this off. In a child it says that it has to be process 1, and ends",
            }),
            cpus: Cpus::One(
                "it looks in `/proc` whether another process sleeps, and carrick has none yet. With one CPU that one does as soon as this one runs, and with two only nearly always",
            ),
            otherwise_in_a_child: Some(
                "it says that it has to be process 1, and does nothing else",
            ),
            after: After::ends(
                &[exits(0), exits(1)],
                "whoever has lost a child or a call here may be a child itself, and then process 1 only counts or says so",
            ),
            may_never_end: Some("it waits until its child has a child of its own"),
            may_miss: &[OPENAT],
            ..Facts::of(Case {
                name: "regroup-ignored",
                args: &["ignored"],
                ..Case::plain("regroup")
            })
        },
    ],
);
