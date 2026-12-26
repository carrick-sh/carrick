use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "clone",
    &[
        Facts {
            due: Due::With(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("clone"))
        },
        Facts {
            due: Due::With(Slice(4)),
            otherwise_on_arm64: Some("the CPUs differ"),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "clone-old",
                args: &["old"],
                ..Case::plain("clone")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            otherwise_on_arm64: Some("the CPUs differ"),
            ..Facts::of(Case {
                name: "clone-old-signals",
                args: &["old-signals"],
                ..Case::plain("clone")
            })
        },
        Facts {
            due: Due::With(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "clone-parent",
                args: &["parent"],
                ..Case::plain("clone")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "clone-pidfd",
                args: &["pidfd"],
                ..Case::plain("clone")
            })
        },
        Facts {
            due: Due::With(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "clone-shares",
                args: &["shares"],
                ..Case::plain("clone")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "clone-signals",
                args: &["signals"],
                ..Case::plain("clone")
            })
        },
        Facts {
            due: Due::With(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a call has answered, or how a child has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "clone-threads",
                args: &["threads"],
                ..Case::plain("clone")
            })
        },
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case {
                name: "clone-vfork",
                args: &["vfork"],
                ..Case::plain("clone")
            })
        },
    ],
);
