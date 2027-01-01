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
    writes_in(Debian, Slice(6), shell("debian-writes", DEBIAN_WRITES)),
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
    writes_in(Alpine, Slice(6), shell("alpine-writes", ALPINE_WRITES)),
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
/// The shell session of slice 6 (6.9, #5819) for Debian: creates, changes, renames, links, packs, and deletes files both in `/root/work`
/// and in the image's own folders.
const DEBIAN_WRITES: &[&str; 2] = &[
    "-c",
    r#"set -eu
export LC_ALL=C TZ=UTC
umask 022
cd /root
mkdir -p work/src work/out && cd work
cat > src/list.txt <<EOF
pear 3
apple 10
fig 7
apple 2
EOF
i=0; while [ $i -lt 5000 ]; do echo "line $i of a longer file"; i=$((i+1)); done > src/long.txt
echo one > a; echo two >> a; cat a a > b; wc -c b
cat < b | tr a-z A-Z | tee c | head -n 2
( echo err >&2; echo out ) > both 2>&1; cat both
set -C; (echo no > a) 2>/dev/null || echo "noclobber holds"; set +C
sort -k1,1 -k2,2n src/list.txt > out/sorted; cat out/sorted
sort -S 32k -T . -r src/long.txt | head -n 2 || true
sort -u -o src/list.txt src/list.txt; cut -d' ' -f1 src/list.txt | uniq -c
cp a d; cp -p a e; cp -r src copy; cp -a copy copy2; mv d f; mv copy2 out/; ls -R | head -40
ln a hard; ln -s a soft; ln -sf b soft; readlink soft; stat -c '%h %s %a %F' a soft; test a -ef hard && echo same
chmod 640 a; chmod u+x,g-r a; stat -c %a a; chown 1:2 b; stat -c '%u:%g' b; touch -d '2020-01-02 03:04:05' b; stat -c %y b; touch -r b c; stat -c %Y c
sed -i 's/two/zwei/' a; cat a hard; sed -n '$p' src/long.txt
dd if=/dev/zero of=zeros bs=4096 count=8 2>/dev/null; dd if=src/long.txt of=zeros bs=1 count=5 conv=notrunc 2>/dev/null; od -c zeros | head -n 2
truncate -s 100000 sparse; stat -c %s sparse; truncate -s 10 sparse; wc -c < sparse; split -l 2000 src/long.txt out/part.; ls out
find . -type f -name '*.txt' | sort; find . -newer b -type f -size +1 | sort | head; find out -name 'part.*' -exec rm {} +; find . -type l -delete; find . -empty | sort
install -m 755 -D a out/bin/tool; stat -c %a out/bin/tool; mktemp -d ./tmp.XXXXXX > name; rmdir "$(cat name)"; comm -12 a hard; join src/list.txt src/list.txt | head -n 2; paste a b | head -n 2; tail -c 5 a; cmp a b || true; diff a b || true
tar -cf out/src.tar src copy; tar -tf out/src.tar | sort; mkdir un; tar -xpf out/src.tar -C un; diff -r src un/src && echo "the same again"
tar -czf out/src.tgz src; tar -xzf out/src.tgz -O src/list.txt; gzip -k a; gunzip -c a.gz; grep -rl apple . | sort; grep -c line src/long.txt; xargs -n 2 echo < src/list.txt; awk '{s+=$2} END {print s}' src/list.txt
md5sum src/long.txt; sha256sum src/list.txt > sums; sha256sum -c sums; du -s --apparent-size -b src; df -P . > /dev/null; sync
: The image\'s own files
cp /etc/passwd /root/p; echo 'me:x:1000:1000::/home/me:/bin/sh' >> /etc/passwd; tail -n 1 /etc/passwd; mv /etc/debian_version /etc/old_version; ls /etc/debian_version 2>&1 || true; rm /etc/issue; ls /etc | grep -c issue; mv /etc/skel /etc/skel2; ls -A /etc/skel2; rm -r /etc/skel2; mkdir /etc/skel; ls -A /etc/skel; chmod 700 /usr/bin/tac; stat -c %a /usr/bin/tac; rm -rf /usr/share/doc; test -e /usr/share/doc || echo gone; ln /etc/group /etc/group2; stat -c %h /etc/group; cat /etc/hostname | wc -l
cp /bin/echo /root/work/e2; ./e2 a copied program; printf '#!/bin/sh\necho "a script, $1"\n' > s; chmod +x s; ./s here
cd /root; rm -r work; ls -A /root | sort; trap 'echo bye' EXIT; kill -0 $$; sleep 0.01 & wait; pwd; cat /proc/self/mounts | grep -c ' / '"#,
];
/// The shell session of slice 6 (6.9, #5819) for Alpine's BusyBox.
const ALPINE_WRITES: &[&str; 2] = &[
    "-c",
    r#"set -eu
mkdir -p /tmp/w && cd /tmp/w
cat > l <<EOF
b 2
a 1
EOF
sort l > s; cat s; cat l s | uniq -c | tee u | wc -l; echo x >> l; sed -i s/x/y/ l; tail -n 1 l
cp l m; mv m n; ln n o; ln -s n p; ls -l | awk '{print $1,$2,$NF}'; find . -type f | sort; tar cf t.tar l s; tar tf t.tar; mkdir u2; tar xf t.tar -C u2; cmp l u2/l && echo same; gzip l; zcat l.gz; rm -r u2; vi -c q! /dev/null </dev/null >/dev/null 2>&1 || true
rm /etc/motd 2>/dev/null || true; echo me >> /etc/group; tail -n1 /etc/group; mv /etc/passwd /etc/p2; wc -l < /etc/p2; cd /; rm -rf /tmp/w; ls /tmp; (sleep 0; echo sub) & wait; echo "$((1+2))""#,
];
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
/// Recorded-only for a slice that hasn't finished yet, with a writable root.
const fn writes_in(image: Official, slice: Slice, case: Case) -> Facts {
    Facts {
        due: Due::With(slice),
        container: Some(Container::WithARootToWrite(
            "changes, renames and deletes files in the image's root",
        )),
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
