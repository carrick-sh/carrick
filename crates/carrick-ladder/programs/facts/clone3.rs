use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "clone3",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("clone3"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            otherwise_on_arm64: Some(
                "a stack may end anywhere, and there a child can't use one whose end isn't a multiple of 16",
            ),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "clone3-by-clone",
                args: &["by-clone"],
                ..Case::plain("clone3")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            otherwise_on_arm64: Some(
                "a stack may end anywhere, and there a child can't use one whose end isn't a multiple of 16",
            ),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "clone3-order",
                args: &["order"],
                ..Case::plain("clone3")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(4),
                until: Until::Slice(5),
                why: "nobody has any rights here, and no namespace is made. All of these are ENOSYS until then, and counted",
            },
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            container: Some(Container::Never("it asks for new namespaces")),
            ..Facts::of(Case {
                name: "clone3-rights",
                args: &["rights"],
                ..Case::plain("clone3")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(4),
                until: Until::Slice(5),
                why: "it asks for `CLONE_PIDFD`, which comes with `pidfd_open`, `waitid` and `pidfd_send_signal`",
            },
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "clone3-pidfd",
                args: &["pidfd"],
                ..Case::plain("clone3")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered and how each child has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "clone3-signals",
                args: &["signals"],
                ..Case::plain("clone3")
            })
        },
    ],
);
