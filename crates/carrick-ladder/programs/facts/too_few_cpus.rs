use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "too_few_cpus",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            stumbles: Stumbles::AtNight(
                "one run takes up to 10 seconds, because each of its threads has to wait for a CPU",
            ),
            ..Facts::of(Case::plain("too_few_cpus"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            stumbles: Stumbles::AtNight(
                "one run takes up to 12 seconds, because all of its threads share one CPU",
            ),
            ..Facts::of(Case {
                name: "too_few_cpus-one",
                args: &["one"],
                ..Case::plain("too_few_cpus")
            })
        },
    ],
);
