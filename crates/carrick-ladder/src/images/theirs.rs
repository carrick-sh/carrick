//! The programs of Debian and Alpine that we run, each in its own image, and what we expect of it. We have no source of them, so they have no
//! file in `programs/facts`, and all of them are here.
use super::Official::{self, Alpine, Debian};
use crate::facts::*;

pub const ALL: &[Facts] = &[
    // The first program of a distribution that runs, and the first with somebody else's loader.
    Facts {
        stumbles: Stumbles::Everywhere(
            "it is a whole start of a program with somebody else's loader",
        ),
        after: After::ends(&[exits(0), exits(127)], LOADER),
        ..as_on_linux(Debian, somebodys("debian-true", "bin/true"))
    },
    as_on_linux(
        Debian,
        theirs("debian-echo", "bin/echo", &["hello", "there"]),
    ),
    as_on_linux(Debian, theirs("debian-seq", "usr/bin/seq", &["3"])),
    as_on_linux(
        Debian,
        theirs("debian-cat", "bin/cat", &["/etc/debian_version"]),
    ),
    as_on_linux(
        Debian,
        theirs("debian-head", "usr/bin/head", &["-n", "2", "/etc/passwd"]),
    ),
    as_on_linux(
        Debian,
        theirs("debian-wc", "usr/bin/wc", &["-l", "/etc/passwd"]),
    ),
    // Its name and the machine's. The rest of `uname -a` says which Linux it is.
    as_on_linux(Debian, theirs("debian-uname", "bin/uname", &["-sn"])),
    // Not `env`: that ends with 125 if it can't write, and so does Docker.
    as_on_linux(Debian, theirs("debian-printenv", "usr/bin/printenv", &[])),
    Facts {
        otherwise_on_arm64: Some("`/usr/lib64` is only there on x86-64"),
        ..as_on_linux(Debian, theirs("debian-ls", "bin/ls", &["/usr"]))
    },
    as_on_linux(
        Debian,
        theirs("debian-sort", "usr/bin/sort", &["-r", "/etc/shells"]),
    ),
    as_on_linux(
        Debian,
        theirs("debian-uniq", "usr/bin/uniq", &["-c", "/etc/shells"]),
    ),
    as_on_linux(
        Debian,
        theirs(
            "debian-sed",
            "usr/bin/sed",
            &["-n", "s/root/nobody/p", "/etc/passwd"],
        ),
    ),
    as_on_linux(
        Debian,
        theirs("debian-grep", "usr/bin/grep", &["root", "/etc/passwd"]),
    ),
    as_on_linux(Debian, theirs("debian-id", "usr/bin/id", &[])),
    // glibc's `popen`, so its `posix_spawn` with `clone3`: a child in its parent's memory. The shells here use `vfork` or `fork`.
    as_on_linux(
        Debian,
        theirs(
            "debian-sed_starts",
            "usr/bin/sed",
            &["1e echo from a child", "/etc/debian_version"],
        ),
    ),
    // A script of Debian's own.
    as_on_linux(
        Debian,
        theirs("debian-which", "usr/bin/which.debianutils", &["ls"]),
    ),
    as_on_linux(
        Debian,
        theirs(
            "debian-perl",
            "usr/bin/perl",
            &["-e", "print 6 * 7, \"\\n\""],
        ),
    ),
    // It wants to know what time it is before it looks for anything, and ends itself if nobody says so. On x86-64 it asks `time`, because
    // carrick has no vDSO.
    as_on_linux(
        Debian,
        theirs(
            "debian-find",
            "usr/bin/find",
            &["/etc", "-maxdepth", "1", "-name", "passwd"],
        ),
    ),
    // It goes back to where it was with `fchdir` before it starts somebody. Without that it prints a mistake and finds nothing.
    as_on_linux(
        Debian,
        theirs(
            "debian-find_exec",
            "usr/bin/find",
            &[
                "/usr/share/doc/base-files",
                "-name",
                "copyright",
                "-exec",
                "wc",
                "-l",
                "{}",
                ";",
            ],
        ),
    ),
    // Two shells that start nobody else.
    as_on_linux(
        Debian,
        shell("debian-sh", &["-c", "echo from dash; exit 3"]),
    ),
    as_on_linux(
        Debian,
        theirs("debian-bash", "bin/bash", &["-c", "echo $((6 * 7))"]),
    ),
    Facts {
        after: EACH_BY_ITSELF,
        ..as_on_linux(Debian, shell("debian-one_by_one", ONE_BY_ONE))
    },
    Facts {
        after: PIPELINE,
        ..as_on_linux(Debian, shell("debian-demonstration", DEMONSTRATION))
    },
    Facts {
        after: EACH_BY_ITSELF,
        ..as_on_linux(Debian, shell("debian-lines", LINES))
    },
    as_on_linux(Debian, shell("debian-waits_behind", WAITS_BEHIND)),
    as_on_linux(Debian, shell("debian-waits_for_it", WAITS_FOR_IT)),
    as_on_linux(Debian, shell("debian-traps", TRAPS)),
    lists_all(Debian, "debian-lists"),
    Facts {
        after: After::ends(&[exits(0), exits(127)], LOADER),
        needs_nothing_on_arm64: Some(
            "it's `/bin/true`, which only has to end. On x86-64 its C library can't begin without `arch_prctl`. On arm64 a program sets its thread register itself",
        ),
        ..as_on_linux(Alpine, somebodys("alpine-true", "bin/true"))
    },
    Facts {
        after: EACH_BY_ITSELF,
        ..as_on_linux(Alpine, shell("alpine-one_by_one", ONE_BY_ONE))
    },
    Facts {
        after: PIPELINE,
        ..as_on_linux(Alpine, shell("alpine-demonstration", DEMONSTRATION))
    },
    Facts {
        after: EACH_BY_ITSELF,
        ..as_on_linux(Alpine, shell("alpine-lines", LINES))
    },
    as_on_linux(Alpine, shell("alpine-waits_behind", WAITS_BEHIND)),
    as_on_linux(Alpine, shell("alpine-waits_for_it", WAITS_FOR_IT)),
    as_on_linux(Alpine, shell("alpine-traps", TRAPS)),
    // musl's `system` and `popen`, in both directions, so its `posix_spawn` with `clone`. Not `cat`: that asks for `sendfile` first.
    as_on_linux(
        Alpine,
        theirs(
            "alpine-awk_starts",
            "usr/bin/awk",
            &[
                "BEGIN { print system(\"exit 3\"); \"echo from a child\" | getline x; print x; print \"to a child\" | \"head -1\" }",
            ],
        ),
    ),
    lists_all(Alpine, "alpine-lists"),
];
const _: () = assert!(
    check::have_reasons(ALL),
    "src/images/theirs.rs has a fact with an empty reason"
);

const LOADER: &str = "a loader looks for a library elsewhere, or gives up with 127. `strace` has refused one call after another on real Linux";
/// How a shell says what has become of three programs that write to each other.
const PIPELINE: Option<After> = After::ends(
    &[
        exits(0),
        exits(1),
        exits(2),
        exits(126),
        exits(127),
        exits(137),
    ],
    "the shell says 2 if it can't fork or has no pipe, 126 if it can't start `head`, 137 if `head` got no page and was ended, and otherwise what `head` said. `strace` has refused one call after another on real Linux",
);
/// The shell ends well, whatever has become of a program before the last line. But it may end itself first.
const EACH_BY_ITSELF: Option<After> = After::ends(
    &[exits(0), exits(1), exits(2), exits(127)],
    "the shell says 1 if it has no memory itself, or can't keep its output for later, as `>` needs it. It says 2 if it can't fork, and 127 if its loader finds no library. Else it ends well: what has become of `expr` stands in what the last line prints. `strace` has refused one call after another on real Linux",
);
/// What slice 3 has to show at its end.
const DEMONSTRATION: &[&str; 2] = &["-c", "seq 1000 | sort -rn | head -3"];
/// One program after another, and the shell goes on when each has ended. Both shells ask for `vfork` for that, and for `fork` in a
/// pipeline.
const ONE_BY_ONE: &[&str; 2] = &["-c", "expr 6 \\* 7; expr 1 - 1 > /dev/null; echo $?"];
/// What a script does all the time, and no line of it needs a handler: what a program prints becomes words, a loop with a pipeline in
/// it, how a pipeline and a shell in a shell end, `read`, another folder, a file as input, a sum of all that went through two pipes, a
/// mistake that a program reports, and something to do at the end.
///
/// The sum is there because the demonstration prints three lines of a thousand, so it can't notice a wrong digit in the others. The
/// mistake is there because nothing else in these images writes to standard error.
const LINES: &[&str; 2] = &[
    "-c",
    "echo $(seq 3)
for i in 1 2 3; do seq $i | tail -1; done
(exit 3); echo $?
false | true; echo $?
true | false; echo $?
while read word; do echo \"<$word>\"; done <<END
one
two
END
cd /etc && head -1 passwd
head -1 < /etc/passwd
seq 1000 | sort -n | cksum
ls /none; echo $?
trap 'echo the end' EXIT
(exit 3)",
];
/// These need a handler for a signal.
const WAITS_BEHIND: &[&str; 2] = &["-c", "seq 3 & wait"];
const WAITS_FOR_IT: &[&str; 2] = &["-c", "false & wait $!; echo $?"];
const TRAPS: &[&str; 2] = &["-c", "trap 'echo hi' INT; kill -INT $$"];
/// What Docker gives to a container's first program.
const FROM_DOCKER: &[&str] = &[
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "HOSTNAME=carrick",
    "HOME=/root",
];

const fn somebodys(name: &'static str, path: &'static str) -> Case {
    Case {
        name,
        is_ours: false,
        ..Case::plain(path)
    }
}
/// A program of the image, with these arguments.
const fn theirs(name: &'static str, path: &'static str, args: &'static [&'static str]) -> Case {
    Case {
        args,
        env: FROM_DOCKER,
        ..somebodys(name, path)
    }
}
/// A line for an image's own shell.
const fn shell(name: &'static str, line: &'static [&'static str; 2]) -> Case {
    theirs(name, "bin/sh", line)
}

/// Carrick runs it as Linux does.
const fn as_on_linux(image: Official, case: Case) -> Facts {
    Facts {
        due: Due::AlreadyIn(Slice(3)),
        ..Facts::of(Case {
            files: Files::Of(Image::Official(image)),
            ..case
        })
    }
}
/// Our own program, which lists all that is in the image.
const fn lists_all(image: Official, name: &'static str) -> Facts {
    Facts {
        otherwise_on_arm64: Some("an image has other files for each CPU"),
        ..as_on_linux(
            image,
            Case {
                name,
                ..Case::plain("lists")
            },
        )
    }
}
