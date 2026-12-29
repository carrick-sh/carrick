use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "proc_exe",
    &[
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it prints what each /proc/<pid>/exe call answered, and goes on",
            ),
            ..Facts::of(Case::plain("proc_exe"))
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it copies, renames, and unlinks its own binary to check /proc/self/exe",
            ),
            container: Some(Container::Never(
                "it mounts a tmpfs in a new namespace to copy, rename, and unlink its binary",
            )),
            due: Due::Later {
                slice: Slice(5),
                until: Until::ItsCalls,
                why: "copies, renames, and unlinks its own binary via unshare, mount, renameat2, and unlinkat; writable filesystems come after slice 5",
            },
            ..Facts::of(Case {
                name: "proc_exe-renamed",
                args: &["renamed"],
                ..Case::plain("proc_exe")
            })
        },
    ],
);
