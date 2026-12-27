use crate::facts::*;

const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says how its children have ended, and goes on. Without a pipe or a child it gives up",
);
// Either thread may end the process, and on several CPUs which one was first is luck. So such a pair says the same if there is never a new
// program. On one CPU the `execve` begins first, and each wait in it lets the other thread go on. There
// `another_thread_ends_an_exec_at_its_waits` has seen the process end in the middle of its `execve` at every wait but the last one.
const MAY_NEVER_BEGIN: &[Miss] = &[EXECVE, READ, SCHED_YIELD];
/// Who kills needs two calls for it, and may be gone before the first of them.
const MAY_NEVER_BEGIN_OR_KILL: &[Miss] = &[
    EXECVE,
    READ,
    SCHED_YIELD,
    Miss {
        name: "getpid",
        call: both(39, 172),
        why: "getpid: the `execve` has ended the thread that wants to kill, and a new program is one of the two right ends",
    },
    Miss {
        name: "kill",
        call: both(62, 129),
        why: "kill: the `execve` has ended the thread that wants to kill, and a new program is one of the two right ends",
    },
];
const EXECVE: Miss = Miss {
    name: "execve",
    call: both(59, 221),
    why: "execve: the other thread has ended the process before that fails, or says so, and that is one of the two right ends",
};
const READ: Miss = Miss {
    name: "read",
    call: both(0, 63),
    why: "read: it asks how many new programs have begun, and none is right if the other thread was first",
};
pub const PROGRAM: Program = Program::manual(
    "execve_threads",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: AFTER,
            ..Facts::of(Case::plain("execve_threads"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: AFTER,
            ..Facts::of(Case {
                name: "execve_threads-fails",
                args: &["fails"],
                ..Case::plain("execve_threads")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: AFTER,
            stumbles: OF_THREADS,
            ..Facts::of(Case {
                name: "execve_threads-takes-turns",
                args: &["takes-turns"],
                ..Case::plain("execve_threads")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: AFTER,
            stumbles: OF_THREADS,
            ..Facts::of(Case {
                name: "execve_threads-fails-in-turns",
                args: &["fails-in-turns"],
                ..Case::plain("execve_threads")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: AFTER,
            ..Facts::of(Case {
                name: "execve_threads-together",
                args: &["together"],
                ..Case::plain("execve_threads")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: AFTER,
            may_miss: &[SCHED_YIELD],
            stumbles: OF_THREADS,
            ..Facts::of(Case {
                name: "execve_threads-pair-execs",
                args: &["pair-execs"],
                ..Case::plain("execve_threads")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: AFTER,
            may_miss: &[SCHED_YIELD],
            stumbles: OF_THREADS,
            ..Facts::of(Case {
                name: "execve_threads-pair-ends",
                args: &["pair-ends"],
                ..Case::plain("execve_threads")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: AFTER,
            may_miss: &[SCHED_YIELD],
            stumbles: OF_THREADS,
            ..Facts::of(Case {
                name: "execve_threads-pair-threads",
                args: &["pair-threads"],
                ..Case::plain("execve_threads")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: AFTER,
            may_miss: MAY_NEVER_BEGIN,
            stumbles: OF_THREADS,
            ..Facts::of(Case {
                name: "execve_threads-pair-ends-all",
                args: &["pair-ends-all"],
                ..Case::plain("execve_threads")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: AFTER,
            may_miss: MAY_NEVER_BEGIN_OR_KILL,
            stumbles: OF_THREADS,
            ..Facts::of(Case {
                name: "execve_threads-pair-kills",
                args: &["pair-kills"],
                ..Case::plain("execve_threads")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: AFTER,
            may_miss: &[SCHED_YIELD],
            stumbles: OF_THREADS,
            ..Facts::of(Case {
                name: "execve_threads-pair-processes",
                args: &["pair-processes"],
                ..Case::plain("execve_threads")
            })
        },
    ],
);
