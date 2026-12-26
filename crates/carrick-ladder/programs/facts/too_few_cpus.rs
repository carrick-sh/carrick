use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "too_few_cpus",
    &[
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case::plain("too_few_cpus"))
        },
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case {
                name: "too_few_cpus-one",
                args: &["one"],
                ..Case::plain("too_few_cpus")
            })
        },
    ],
);
