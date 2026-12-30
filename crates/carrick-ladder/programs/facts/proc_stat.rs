use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "proc_stat",
    &[
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each /proc/<pid>/stat call has answered, and goes on",
            ),
            may_never_end: Some("it loops on /proc/<pid>/stat until a child reaches its state"),
            may_miss: &[SCHED_YIELD],
            ..Facts::of(Case::plain("proc_stat"))
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each /proc/<pid>/task call has answered, and goes on",
            ),
            may_never_end: Some(
                "it loops on /proc/<pid>/stat until a child or sibling reaches its state",
            ),
            may_miss: &[SCHED_YIELD],
            ..Facts::of(Case {
                name: "proc_stat-threads",
                args: &["threads"],
                ..Case::plain("proc_stat")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            container: Some(Container::Otherwise(
                "on-linux mounts /proc with MS_RDONLY, so opening /proc/self/stat O_WRONLY/O_RDWR answers EROFS without a container",
            )),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each write and writev to /proc/self/stat answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "proc_stat-writev",
                args: &["writev"],
                ..Case::plain("proc_stat")
            })
        },
    ],
);
