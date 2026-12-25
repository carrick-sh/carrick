use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "groups",
    &[Facts {
        otherwise_in_a_child: Some("it says that it has to be process 1, and does nothing else"),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("groups"))
    }],
);
