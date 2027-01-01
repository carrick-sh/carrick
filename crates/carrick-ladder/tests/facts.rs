//! What we know of each program and each call is in a file of its own: `src/facts.rs`. The compiler looks at each of them. Here is
//! what it can't see.
use carrick_ladder::{
    early::{Image, SLICES, is_run},
    facts::{
        self, Call, Case, Due, Facts, NotYetHeard, Program, Slice, Until, Works, check,
        gather::{self, Kind},
    },
    folder::Folder,
    images::theirs,
    programs,
};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn ladder() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}
/// The names of all files with this ending there.
fn files(folder: &Path, ending: &str) -> BTreeSet<String> {
    let all = fs::read_dir(folder).expect("a folder of ours");
    let all = all.map(|file| file.expect("a file").file_name().into_string());
    let all = all.map(|name| name.expect("text"));
    all.filter_map(|name| Some(name.strip_suffix(ending)?.to_owned()))
        .collect()
}
fn names<'a>(all: impl Iterator<Item = &'a str>) -> BTreeSet<String> {
    all.map(str::to_owned).collect()
}

/// Nobody lists them, so nobody else would miss one. And `cargo fmt` doesn't know them.
#[test]
fn every_file_is_found_and_formatted() {
    let found = names(facts::programs().map(|program| program.spec.name));
    let (programs, calls) = (ladder().join("programs/facts"), ladder().join("calls"));
    assert_eq!(
        files(&programs, ".rs"),
        found,
        "the files, and what we know"
    );
    let found = facts::calls().count();
    let there = files(&calls, ".rs");
    assert_eq!(there.len(), found, "a call is left out of {there:?}");

    let mut rustfmt = Command::new("rustfmt");
    rustfmt.args(["--edition", "2024", "--check"]);
    for folder in [programs, calls] {
        rustfmt.args(
            files(&folder, ".rs")
                .iter()
                .map(|name| folder.join(format!("{name}.rs"))),
        );
    }
    let said = rustfmt.output().expect("rustfmt");
    let text = String::from_utf8_lossy(&said.stdout);
    assert!(said.status.success(), "rustfmt wants\n{text}");
}

/// The other way round. One that nobody describes would never run, and nobody would notice.
#[test]
fn every_program_has_a_file_or_a_name() {
    let known = programs::all().chain(carrick_ladder::early::all());
    let known = names(known.map(|spec| spec.name));
    for arch in programs::TargetArch::ALL {
        let ending = format!(".{}", arch.name());
        let there = files(&ladder().join("programs"), &ending);
        let nobodys: Vec<_> = there.difference(&known).collect();
        assert_eq!(nobodys, [""; 0], "write their programs/facts/NAME.rs");
    }
}

/// Every packed `std*.tar.xz` archive has its own note in `programs/std/notes/<archive>.md`,
/// and no stray or empty note lives there.
#[test]
fn every_std_archive_has_its_note() {
    let archives: BTreeSet<String> = facts::programs()
        .filter_map(|program| match program.spec.kind {
            programs::ProgramKind::Std(programs::Archive(name)) => Some(name.to_owned()),
            programs::ProgramKind::Linux
            | programs::ProgramKind::Toy
            | programs::ProgramKind::ToyWithAClock
            | programs::ProgramKind::Front => None,
        })
        .collect();
    let notes_dir = ladder().join("programs/std/notes");
    let all_entries: Vec<String> = fs::read_dir(&notes_dir)
        .expect("programs/std/notes")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .into_string()
                .expect("utf8")
        })
        .collect();
    for entry in &all_entries {
        assert!(
            entry.ends_with(".md"),
            "unexpected file in programs/std/notes: {entry}"
        );
    }
    let notes = files(&notes_dir, ".md");
    assert_eq!(
        notes, archives,
        "programs/std/notes/*.md must match the Std archives in programs/facts/"
    );
    for name in &archives {
        let path = notes_dir.join(format!("{name}.md"));
        let text = fs::read_to_string(&path).expect("note file");
        assert!(!text.trim().is_empty(), "{} is empty", path.display());
    }
}

/// These programs read `/proc/PID/syscall` by themselves.
const ASK_BY_THEMSELVES: [(&str, &str); 4] = [
    ("shared_proc", "it's the one that all others ask"),
    ("proc_syscall", "it is about that file"),
    ("another", "it also wants to see the letter `S`"),
    ("regroup", "it also wants to see the letter `S`"),
];
/// Whether a program's text has the file's name in it, and not only in a comment.
///
/// Bare: a program's text.
fn asks_for_the_call(text: &str) -> bool {
    let code = text
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"));
    code.into_iter().any(|line| line.contains("/syscall"))
}
/// The file names the call of a thread that has only lost its CPU at the call's beginning, too. Whoever goes on then is too early.
/// `sleeps_in` in `shared_proc.rs` knows that, so everybody asks there.
#[test]
fn nobody_asks_by_hand_where_a_thread_sleeps() {
    let programs = ladder().join("programs");
    let text = |name: &String| fs::read_to_string(programs.join(format!("{name}.rs")));
    let mut found = files(&programs, ".rs");
    found.retain(|name| asks_for_the_call(&text(name).expect("a program")));
    let known = names(ASK_BY_THEMSELVES.iter().map(|(name, _)| *name));
    assert_eq!(found, known, "ask `sleeps_in` in programs/shared_proc.rs");
    assert!(asks_for_the_call(
        "    let file = open(c\"/proc/7/syscall\");"
    ));
    assert!(!asks_for_the_call("    /// `/proc/7/syscall` says it."));
}

/// The cases that nobody runs, and whose record nobody misses.
fn on_no_list<'a>(all: impl Iterator<Item = &'a Facts>) -> Vec<&'a str> {
    let mut listed: Vec<Case> = Vec::new();
    for arch in programs::TargetArch::ALL {
        listed.extend(programs::recorded(arch));
        // `limits` too: its record depends on the CPU, so x86-64 has none.
        listed.extend(programs::asked_of_linux(arch));
        listed.extend(SLICES.iter().flat_map(|early| early.cases(arch)));
    }
    // To be listed there isn't enough for one that has to stay as it is.
    let nobody_holds_it = |facts: &Facts| matches!(facts.due, Due::AlreadyIn(_)) && !is_run(facts);
    let lonely = all.filter(|facts| !listed.contains(&facts.case) || nobody_holds_it(facts));
    lonely.map(|facts| facts.case.name).collect()
}
/// Each list takes some of the cases, by what their facts say. One that no list takes would look done, and never run.
#[test]
fn every_case_is_on_a_list() {
    assert_eq!(
        on_no_list(facts::cases()),
        [""; 0],
        "nobody runs these. A slice with its first cases goes into `early::SLICES`, and a program of slice 1 has only its plain case"
    );
    let new = |name, program| Case {
        name,
        args: &["new"],
        ..Case::plain(program)
    };
    let no_such_slice = Facts {
        due: Due::With(Slice(6)),
        ..Facts::of(new("epoll-new", "epoll"))
    };
    let second_of_slice_1 = Facts::of(new("hello-new", "hello"));
    let known = Facts::of(Case::plain("hello"));
    assert_eq!(
        on_no_list([&no_such_slice, &known, &second_of_slice_1].into_iter()),
        ["epoll-new", "hello-new"]
    );
    // Slice 4 has a list, and it isn't done.
    let of_slice_4 = facts::cases().find(|facts| facts.due.slice() == Some(Slice(4)));
    let runs_already = Facts {
        due: Due::AlreadyIn(Slice(4)),
        ..*of_slice_4.expect("slice 4 has cases")
    };
    assert_eq!(
        on_no_list([&runs_already].into_iter()),
        [""; 0],
        "nobody runs these: a case that runs already, of a slice that isn't done"
    );
}

/// The compiler holds each file to that. The programs of an official image have none, and are all in one list. Records and lists know a case
/// only by its name.
#[test]
fn a_case_of_an_official_image_is_named_after_it() {
    let mut names = BTreeSet::new();
    for facts in theirs::ALL {
        let Image::Official(image) = facts.case.files.image() else {
            panic!("{} is in no official image", facts.case.name)
        };
        let its = format!("{image:?}-").to_lowercase();
        let name = facts.case.name;
        assert!(name.starts_with(&its), "{name} runs in {image:?}");
        assert!(names.insert(name), "{name} is there twice")
    }
    let ours = facts::programs().find(|program| ["debian", "alpine"].contains(&program.spec.name));
    assert!(ours.is_none(), "its cases would have the same names")
}

/// It's fine to have none if somebody else runs it.
#[test]
fn a_program_without_a_case_is_brought_by_another() {
    let brought: BTreeSet<_> = facts::cases().flat_map(|facts| facts.case.brings).collect();
    let nobodys = facts::programs().filter(|program| program.cases.is_empty());
    let nobodys = nobodys.map(|program| program.spec.name);
    let nobodys: Vec<_> = nobodys.filter(|name| !brought.contains(name)).collect();
    assert_eq!(nobodys, [""; 0], "nobody runs them");
}

/// A ladder with one good program and one good call.
fn small() -> Folder {
    let folder = Folder::new("facts").expect("a folder");
    write(&folder, "programs/hello.rs", "");
    write(&folder, "programs/std/src/bin/bigread.rs", "");
    write(&folder, "programs/facts/hello.rs", PROGRAM);
    write(&folder, "calls/rt_sigaction.rs", CALL);
    folder
}
const PROGRAM: &str = "pub const PROGRAM: Program =\n    of_hello;\n";
const CALL: &str = "pub const CALL: Works = Works::wants_none(Call::RtSigaction);\n";
fn write(folder: &Path, name: &str, text: &str) -> PathBuf {
    let file = folder.join(name);
    fs::create_dir_all(file.parent().expect("a folder")).expect("our own folder");
    fs::write(&file, text).expect("our own file");
    file
}
fn both(folder: &Path) -> Result<Vec<String>, String> {
    let all = Kind::ALL.map(|kind| gather::gather(folder, kind).map_err(|why| why.to_string()));
    all.into_iter().collect()
}

/// Each with a sentence that says which file, and what to do about it.
#[test]
fn a_wrong_file_stops_the_build() {
    let folder = small();
    let good = both(&folder).expect("nothing is wrong yet");
    assert!(good[0].contains("programs/facts/hello.rs"), "{}", good[0]);
    assert!(good[1].contains("calls/rt_sigaction.rs"), "{}", good[1]);

    for (file, text, says) in [
        (
            "programs/facts/hello.rs.orig",
            PROGRAM,
            "programs/facts/hello.rs.orig isn't the name of a program or a call, and `.rs`",
        ),
        (
            "programs/facts/big-read.rs",
            PROGRAM,
            "programs/facts/big-read.rs isn't the name of a program or a call, and `.rs`",
        ),
        (
            "programs/facts/bigread.rs",
            "// nothing yet\n",
            "programs/facts/bigread.rs needs one `pub const PROGRAM: Program =…`, and has 0",
        ),
        (
            "programs/facts/bigread.rs",
            &format!("{PROGRAM}{PROGRAM}"),
            "programs/facts/bigread.rs needs one `pub const PROGRAM: Program =…`, and has 2",
        ),
        (
            "programs/facts/gone.rs",
            PROGRAM,
            "programs/facts/gone.rs is about a program that isn't there: neither programs/gone.rs nor \
             programs/std/src/bin/gone.rs",
        ),
        (
            "calls/kill.rs",
            PROGRAM,
            "calls/kill.rs needs one `pub const CALL: Works =…`, and has 0",
        ),
    ] {
        let wrong = write(&folder, file, text);
        let said = both(&folder).expect_err(&format!("{file} stops the build"));
        assert_eq!(said, says);
        fs::remove_file(wrong).expect("our own file");
    }
    // An editor has this beside a file that is open. It's no mistake.
    write(&folder, "calls/.kill.rs.swp", "");
    let still = both(&folder).expect("nothing is wrong any more");
    assert!(still == good, "{still:?}");
}

/// What the compiler then asks, in the file that the build script writes: nobody has to remember that.
#[test]
fn the_compiler_looks_at_every_file() {
    let [programs, calls]: [String; 2] = both(&small()).expect("two").try_into().expect("two");
    for asks in ["is_about", "has_its_cases", "says_why"] {
        let asks = format!("const _: () = assert!(check::{asks}(&of_hello::PROGRAM");
        assert!(programs.contains(&asks), "nobody asks: {asks}");
    }
    for asks in [
        "check::call_says_why(&of_rt_sigaction::CALL)",
        "matches!(&of_rt_sigaction::CALL.call, crate::facts::Call::RtSigaction)",
    ] {
        let asks = format!("const _: () = assert!({asks}, ");
        assert!(calls.contains(&asks), "nobody asks: {asks}");
    }
}

/// The questions themselves. The compiler asks them of every file, so none of ours can show that they notice anything.
#[test]
fn a_file_says_why_and_is_about_its_program() {
    const PLAIN: Facts = Facts::of(Case::plain("kill"));
    let program = |cases: &'static [Facts]| Program::ours("kill", cases);
    let good = program(&[
        PLAIN,
        Facts {
            case: Case {
                name: "kill-self",
                ..PLAIN.case
            },
            may_never_end: Some("it waits"),
            ..PLAIN
        },
    ]);
    assert!(check::is_about(&good, "kill") && check::says_why(&good));
    assert!(check::has_its_cases(&good));
    assert!(!check::is_about(&good, "kills") && !check::is_about(&good, "kil"));

    let named = |name: &'static str| Case { name, ..PLAIN.case };
    for cases in [
        [PLAIN.case, PLAIN.case],
        [PLAIN.case, Case::plain("kills")],
        [PLAIN.case, named("kills-all")],
        [PLAIN.case, named("kill-")],
        [PLAIN.case, named("signals")],
        [
            PLAIN.case,
            Case {
                name: "kill-all",
                ..Case::plain("kills")
            },
        ],
    ] {
        let wrong = program(cases.map(Facts::of).to_vec().leak());
        assert!(!check::has_its_cases(&wrong), "{cases:?}");
    }

    let nothing = Some("");
    for facts in [
        Facts {
            due: Due::Later {
                slice: Slice(4),
                until: Until::ItsCalls,
                why: "",
            },
            ..PLAIN
        },
        Facts {
            lacks: Some(facts::Missing {
                place: facts::Lacks::Everywhere,
                why: "",
            }),
            ..PLAIN
        },
        Facts {
            does_without: Some(facts::Without {
                place: facts::Lacks::Everywhere,
                calls: 1,
                why: "",
            }),
            ..PLAIN
        },
        Facts {
            cpus: facts::Cpus::One(""),
            ..PLAIN
        },
        Facts {
            cpus: facts::Cpus::Two(""),
            ..PLAIN
        },
        Facts {
            otherwise_in_a_child: nothing,
            ..PLAIN
        },
        Facts {
            asks_at_its_start: nothing,
            ..PLAIN
        },
        Facts {
            container: Some(facts::Container::Never("")),
            ..PLAIN
        },
        Facts {
            container: Some(facts::Container::Otherwise("")),
            ..PLAIN
        },
        Facts {
            container: Some(facts::Container::WithARootToWrite("")),
            ..PLAIN
        },
        Facts {
            container: Some(facts::Container::WithMounts(
                const { &[facts::Mounted::new("/a", facts::Mib(1))] },
                "",
            )),
            ..PLAIN
        },
        Facts {
            container: Some(facts::Container::WithAtMost(
                const { facts::Tasks::new(20) },
                "",
            )),
            ..PLAIN
        },
        // None at all, and more than one case may have.
        Facts {
            container: Some(facts::Container::WithMounts(&[], "a reason")),
            ..PLAIN
        },
        Facts {
            container: Some(facts::Container::WithMounts(
                const {
                    &[
                        facts::Mounted::new("/a", facts::Mib(200)),
                        facts::Mounted::new("/b", facts::Mib(56)),
                    ]
                },
                "a reason",
            )),
            ..PLAIN
        },
        Facts {
            otherwise_on_arm64: nothing,
            ..PLAIN
        },
        Facts {
            otherwise_on_linux: const {
                &[facts::OlderLinux {
                    version: facts::OlderLinuxVersion::new(6, 12),
                    archs: &[facts::TargetArch::X86_64],
                    why: "",
                }]
            },
            ..PLAIN
        },
        Facts {
            otherwise_on_linux: const {
                &[facts::OlderLinux {
                    version: facts::OlderLinuxVersion::new(6, 12),
                    archs: &[],
                    why: "differs",
                }]
            },
            ..PLAIN
        },
        Facts {
            otherwise_on_linux: const {
                &[
                    facts::OlderLinux {
                        version: facts::OlderLinuxVersion::new(6, 12),
                        archs: &[facts::TargetArch::X86_64],
                        why: "first",
                    },
                    facts::OlderLinux {
                        version: facts::OlderLinuxVersion::new(6, 12),
                        archs: &[facts::TargetArch::X86_64],
                        why: "duplicate",
                    },
                ]
            },
            ..PLAIN
        },
        Facts {
            too_slow_on_soft_arm64: nothing,
            ..PLAIN
        },
        Facts {
            stumbles: facts::Stumbles::Everywhere(""),
            ..PLAIN
        },
        Facts {
            stumbles: facts::Stumbles::EachPlaceToo(""),
            ..PLAIN
        },
        Facts {
            stumbles: facts::Stumbles::AtNight(""),
            ..PLAIN
        },
        Facts {
            stumbles: facts::Stumbles::InParts(""),
            ..PLAIN
        },
        Facts {
            stumbles: facts::Stumbles::Nowhere(""),
            ..PLAIN
        },
        Facts {
            after: facts::After::ends(&[], ""),
            ..PLAIN
        },
        Facts {
            may_never_end: nothing,
            ..PLAIN
        },
        Facts {
            unheard: Some(NotYetHeard {
                until: Slice(5),
                why: "",
            }),
            ..PLAIN
        },
        Facts {
            needs_nothing: nothing,
            ..PLAIN
        },
        Facts {
            needs_nothing_on_arm64: nothing,
            ..PLAIN
        },
        Facts {
            makes_millions: nothing,
            ..PLAIN
        },
        Facts {
            may_miss: &[facts::Miss {
                why: "",
                ..facts::GETTID
            }],
            ..PLAIN
        },
    ] {
        let wrong = program(vec![PLAIN, facts].leak());
        assert!(!check::says_why(&wrong), "{facts:?} is without a reason");
    }
    let only = Program {
        only_on_arm64: nothing,
        ..good
    };
    assert!(!check::says_why(&only), "{only:?} is without a reason");
    let works = Works {
        why: "",
        ..Works::wants_none(Call::Kill)
    };
    assert!(!check::call_says_why(&works));
}
