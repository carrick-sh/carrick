use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "clones",
    &[Facts {
        lacks: Some(Missing {
            place: Lacks::Everywhere,
            why: "it calls `clone` with flags that a fork doesn't use, and those come in slice 4",
        }),
        otherwise_in_a_child: Some("process 1 can't have a sibling"),
        container: Some(Container::Never("it asks for new namespaces")),
        ..Facts::of(Case::plain("clones"))
    }],
);
