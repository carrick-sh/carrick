use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "kill_everyone",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            container: Some(Container::Never("it sends signals to everybody")),
            ..Facts::of(Case::plain("kill_everyone"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each child has answered by its end, and goes on",
            ),
            container: Some(Container::Never("it sends signals to number 1")),
            ..Facts::of(Case {
                name: "kill_everyone-init",
                args: &["init"],
                ..Case::plain("kill_everyone")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            container: Some(Container::Never("it sends signals to everybody")),
            ..Facts::of(Case {
                name: "kill_everyone-threads",
                args: &["threads"],
                ..Case::plain("kill_everyone")
            })
        },
    ],
);
