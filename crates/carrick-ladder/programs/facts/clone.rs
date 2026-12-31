use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "clone",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("clone"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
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
            due: Due::AlreadyIn(Slice(5)),
            otherwise_on_arm64: Some("the CPUs differ"),
            ..Facts::of(Case {
                name: "clone-old-signals",
                args: &["old-signals"],
                ..Case::plain("clone")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "clone-clears",
                args: &["clears"],
                ..Case::plain("clone")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "clone-folder",
                args: &["folder"],
                ..Case::plain("clone")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what `fcntl` has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "clone-lends",
                args: &["lends"],
                ..Case::plain("clone")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(4),
                until: Until::AProgramNeedsIt,
                why: "it asks for `CLONE_PARENT` (#5694), and no C library starts a program with that",
            },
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
            due: Due::AlreadyIn(Slice(5)),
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
            due: Due::Later {
                slice: Slice(4),
                until: Until::AProgramNeedsIt,
                why: "it asks for `CLONE_FILES` and `CLONE_SIGHAND` for a process (#5694), and no C library starts a program with those",
            },
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what `fcntl` has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "clone-shares",
                args: &["shares"],
                ..Case::plain("clone")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(5),
                until: Until::AProgramNeedsIt,
                why: "it asks for `CLONE_PARENT` (#5694), and no C library starts a program with that",
            },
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
            due: Due::AlreadyIn(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "clone-stack",
                args: &["stack"],
                ..Case::plain("clone")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            otherwise_on_arm64: Some(
                "a thread pointer may be any number there, and on x86-64 it has to be an address that a program can have",
            ),
            ..Facts::of(Case {
                name: "clone-threads",
                args: &["threads"],
                ..Case::plain("clone")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "clone-vfork",
                args: &["vfork"],
                ..Case::plain("clone")
            })
        },
    ],
);
