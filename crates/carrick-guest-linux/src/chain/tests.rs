//! Scripts, interpreters and the first program of a container, on the fake CPU. `tests/stack.rs` in `carrick-linux-abi` asks
//! real Linux the same.
extern crate std;

use crate::calls::{
    CODE, DATA, PAGE, Texts, answers_of, boot_on, call, ends_with, far, file, file_as, maps, names,
    no, runs_in, segment,
};
use crate::load::tests::refused;
use carrick_arch::UserVa;
use carrick_elf::{FileKind, Segment, SegmentKind};
use carrick_ladder::{
    alone::alone,
    fake_cpu::{Host, Step},
    hosted::{
        File, LinuxLaunch, code, damaged, launch_in, launch_linux_in, linux_files, linux_first,
        stop,
    },
};
use carrick_linux::{About, Contents, Gid, Mode, Packer, TreePath, Uid, WallTime};
use carrick_linux_abi::{
    AuxKey, Errno, Features, First, LINUX, MountList, RootIs, Signal, ThreadName, x86_64::*,
};
use carrick_wire::{Cursor, End, How, News, StartError, bytes_of};
use std::{
    collections::BTreeMap,
    ffi::{CStr, CString},
    format,
    string::String,
    vec,
    vec::Vec,
};

const R: u32 = 4;
const RX: u32 = 5;
const RW: u32 = 6;
/// Where the last page of every first stack is.
const LAST_PAGE: u64 = UserVa::END - PAGE as u64;
/// Where a program that wants an interpreter has its own head.
const HEAD: u32 = 0x3f_0000;

/// Shows the last page of its stack, after these.
fn shows(steps: &[Step]) -> Vec<u8> {
    code(
        &[
            steps,
            &[
                far(SYS_WRITE, 1, LAST_PAGE, [PAGE as u32, 0]),
                call(SYS_EXIT_GROUP, [0]),
            ],
        ]
        .concat(),
    )
}
/// An interpreter: its own head, and a page of code. `at` is where its file says that it goes.
fn interpreter(kind: FileKind, at: u32, align: usize, code: &[u8]) -> Vec<u8> {
    starts_at(PAGE as u32, kind, at, align, code)
}
/// The same, and its first step is this far behind its beginning.
fn starts_at(entry: u32, kind: FileKind, at: u32, align: usize, code: &[u8]) -> Vec<u8> {
    let aligned = |segment| Segment {
        align: align as u64,
        ..segment
    };
    let parts = [
        aligned(segment(at, R, 0, PAGE, PAGE)),
        aligned(segment(at + PAGE as u32, RX, PAGE, code.len(), PAGE)),
    ];
    file_as(kind, at + entry, &parts, code)
}
/// A program that wants whatever has this path. If it runs by itself, it says so.
fn wants(path: &[u8]) -> Vec<u8> {
    let says = [call(SYS_WRITE, [1, DATA, 5]), call(SYS_EXIT_GROUP, [0])];
    let mut pages = code(&says);
    let len = pages.len();
    pages.resize(PAGE, 0);
    pages.extend(b"alone");
    pages.extend(path);
    let named = Segment {
        kind: SegmentKind::INTERPRETER,
        ..segment(0, R, 2 * PAGE + 5, path.len(), path.len())
    };
    let parts = [
        segment(HEAD, R, 0, PAGE, PAGE),
        segment(CODE, RX, PAGE, len, PAGE),
        segment(DATA, RW, 2 * PAGE, 5, PAGE),
        named,
    ];
    file_as(FileKind::FIXED, CODE, &parts, &pages)
}
/// What a program finds on its stack, if all of it fits into a page.
#[derive(Debug, PartialEq, Eq)]
struct Found {
    args: Vec<String>,
    env: Vec<String>,
    /// By the key's number.
    aux: BTreeMap<u64, u64>,
    started_as: String,
}
impl Found {
    fn aux(&self, key: AuxKey) -> u64 {
        self.aux[&key.0]
    }
}
fn found(page: &[u8], who: &str) -> Found {
    let shown = page.escape_ascii();
    assert_eq!(page.len(), PAGE, "{who} shows no stack: {shown}");
    let mut words = Cursor::new(page);
    let words: Vec<u64> = (0..PAGE / 8).map(|_| words.take().unwrap()).collect();
    let text = |at: u64| {
        let from = Cursor::starting(page, (at - LAST_PAGE) as usize);
        let text = from.unwrap().text().expect("it ends");
        String::from(text.to_str().unwrap())
    };
    // `AT_PHENT` is the vector's second entry, and `AT_PHNUM` the third.
    let second = words.windows(3).position(|some| some[..] == [4, 56, 5]);
    let vector = second.expect("an auxiliary vector") - 2;
    let entries = words[vector..].chunks(2).take_while(|entry| entry[0] != 0);
    let aux: BTreeMap<u64, u64> = entries.map(|entry| (entry[0], entry[1])).collect();
    let mut before = words[..vector].iter().rev().copied();
    assert_eq!(before.next(), Some(0), "the environment's end");
    let mut env: Vec<_> = before
        .by_ref()
        .take_while(|at| *at != 0)
        .map(text)
        .collect();
    env.reverse();
    let mut args: Vec<_> = before
        .by_ref()
        .take_while(|at| *at >= LAST_PAGE)
        .map(text)
        .collect();
    args.reverse();
    Found {
        args,
        env,
        started_as: text(aux[&AuxKey::EXECFN.0]),
        aux,
    }
}

const NOBODY: About = About {
    user: Uid(0),
    group: Gid(0),
    mode: Mode(0o644),
    modified: WallTime(0),
};
const RUNS: About = About {
    mode: Mode(0o755),
    ..NOBODY
};
fn at(path: &str) -> TreePath {
    TreePath::new(path).expect("a path")
}
/// A tree of files, each with its rights.
fn tree(files: &[(&str, About, &[u8])]) -> Packer<'static> {
    let mut packer = Packer::new();
    for (path, about, bytes) in files {
        if let Some((folder @ "/deep", _)) = path.rsplit_once('/') {
            packer.folder(&at(folder), RUNS).expect("a folder")
        }
        let file = packer.file(&at(path), *about, Contents::Here(bytes.to_vec()));
        file.expect("it's new")
    }
    packer
}
/// Two ways to start something: a launch, and a program that becomes it.
fn both_ways(path: &str, args: &[&str], env: &[&str]) -> [LinuxLaunch; 2] {
    let strings = |all: &[&str]| -> Vec<CString> {
        let all = all.iter().map(|one| CString::new(*one).expect("no zeros"));
        all.collect()
    };
    let path_text = CString::new(path).expect("no zeros");
    let (all_args, all_env) = (strings(args), strings(env));
    let all_args: Vec<&CStr> = all_args.iter().map(CString::as_c_str).collect();
    let all_env: Vec<&CStr> = all_env.iter().map(CString::as_c_str).collect();
    let first = First {
        path: &path_text,
        folder: c"/",
        features: Features::default(),
        root: RootIs::ReadOnly,
        mounts: MountList::default(),
    };
    [
        linux_first(&first, &all_args, &all_env, &[]),
        linux_files(
            Features::default(),
            &[File::unnamed(&becomes(path, args, env))],
        ),
    ]
}
/// A program that becomes another one. If that fails, it ends well all the same.
fn becomes(path: &str, args: &[&str], env: &[&str]) -> Vec<u8> {
    let mut texts = Texts::default();
    let path = texts.at(path);
    let mut lists = [args, env].map(|all| {
        let mut all: Vec<u64> = all.iter().map(|one| texts.at(one).into()).collect();
        all.push(0);
        all
    });
    let mut data = texts.0;
    let [args, env] = lists.each_mut().map(|list| {
        data.resize(data.len().next_multiple_of(8), 0);
        let there = DATA + data.len() as u32;
        list.iter().for_each(|word| data.extend(bytes_of(word)));
        there
    });
    file(&[call(SYS_EXECVE, [path, args, env])], &data)
}

/// The arguments that whoever runs a script gets: the interpreter, what else is in the first line, the script, and the caller's
/// without the first. `AT_EXECFN` is the script.
#[test]
fn a_script_is_run_by_another_file() {
    alone("chain::tests::a_script_is_run_by_another_file", || {
        let shows = interpreter(FileKind::MOVABLE, 0, PAGE, &shows(&[]));
        let wants = wants(b"/shows\0");
        let nested: Vec<_> = (1..=5)
            .map(|nth| match nth {
                1 => (String::from("/deep/1"), String::from("#!/shows\n")),
                _ => (
                    format!("/deep/{nth}"),
                    format!("#!/deep/{} {nth}\n", nth - 1),
                ),
            })
            .collect();
        let mut files: Vec<(&str, About, &[u8])> = vec![
            ("/shows", RUNS, &shows),
            ("/wants", RUNS, &wants),
            ("/plain", RUNS, b"#!/shows\n"),
            ("/argument", RUNS, b"#! \t /shows one  two\t \nmore\n"),
            ("/relative", RUNS, b"#!shows\n"),
            ("/to_a_dynamic_one", RUNS, b"#!/wants x\n"),
        ];
        files.extend(
            nested
                .iter()
                .map(|(path, line)| (&path[..], RUNS, line.as_bytes())),
        );
        let image = || {
            let mut image = tree(&files);
            image.link(&at("/link"), RUNS, b"plain").expect("it's new");
            image
        };
        let deep = [
            "/shows", "/deep/1", "2", "/deep/2", "3", "/deep/3", "4", "/deep/4", "5", "/deep/5",
        ];
        let mut host = boot_on(1);
        let mut job = 0;
        for (path, front) in [
            ("/plain", &["/shows", "/plain"][..]),
            ("/argument", &["/shows", "one  two", "/argument"]),
            ("/relative", &["shows", "/relative"]),
            ("/link", &["/shows", "/link"]),
            ("/to_a_dynamic_one", &["/wants", "x", "/to_a_dynamic_one"]),
            ("/deep/5", &deep),
        ] {
            for args in [&["zero", "more", ""][..], &["zero"], &[]] {
                let want = [front, args.get(1..).unwrap_or_default()].concat();
                for what in both_ways(path, args, &["ONE=1"]) {
                    job += 1;
                    let (said, _) = runs_in(&mut host, image(), job, &what);
                    let found = found(&said, path);
                    assert_eq!(found.args, want, "{path} with {args:?}");
                    assert_eq!(found.env, ["ONE=1"], "{path} with {args:?}");
                    assert_eq!(found.started_as, path);
                }
            }
        }
        stop(host)
    })
}

/// Its thread is called by the path that somebody has run: a script by its own, and a program that an interpreter loads too. An `execve`
/// that fails changes nothing.
///
/// Linux 6.12 does the same. In `carrick-linux-abi`, `a_program_is_called_by_its_path` asks it.
#[test]
fn a_new_program_has_a_name_of_its_own() {
    let says = |at: u32| {
        [
            call(SYS_PRCTL, [16, at]),
            call(SYS_WRITE, [1, at, ThreadName::LONGEST as u32 + 1]),
        ]
    };
    let mut texts = Texts::default();
    let own = texts.at("called by itself");
    // Nobody gets far with the first. Of the second it's known what it would be called, and then its interpreter lies on it.
    let [nothing, in_the_way, next] =
        ["/nothing", "/in_the_way", "/names"].map(|path| texts.at(path));
    let renamed = file(
        &[
            &[
                call(SYS_PRCTL, [15, own]),
                call(SYS_EXECVE, [nothing, 0, 0]),
                call(SYS_EXECVE, [in_the_way, 0, 0]),
            ][..],
            &says(DATA + 100),
            &[call(SYS_EXECVE, [next, 0, 0])],
        ]
        .concat(),
        &texts.0,
    );
    let in_the_way = wants(b"/on_it\0");
    let on_it = interpreter(FileKind::FIXED, CODE, PAGE, &[]);
    let tells = file(&says(DATA), &[]);
    // It writes to the last page of its stack, because it has none of its own.
    let loads = [
        far(SYS_PRCTL, 16, LAST_PAGE, [0; 2]),
        far(SYS_WRITE, 1, LAST_PAGE, [16, 0]),
        call(SYS_EXIT_GROUP, [0]),
    ];
    let loads = interpreter(FileKind::MOVABLE, 0, PAGE, &code(&loads));
    let wants = wants(b"/loads\0");
    alone("chain::tests::a_new_program_has_a_name_of_its_own", || {
        let image = || {
            let mut image = tree(&[
                ("/names", RUNS, &tells),
                ("/in_the_way", RUNS, &in_the_way),
                ("/on_it", RUNS, &on_it),
                ("/more than sixteen letters", RUNS, &tells),
                ("/deep/names", RUNS, &tells),
                ("/loads", RUNS, &loads),
                ("/wants", RUNS, &wants),
                ("/script", RUNS, b"#!/names\n"),
                ("/deep/outer", RUNS, b"#!/script x\n"),
                ("/renamed", RUNS, &renamed),
            ]);
            image.link(&at("/link"), RUNS, b"script").expect("it's new");
            image
        };
        let mut host = boot_on(1);
        let mut job = 0;
        for (path, is) in [
            ("/names", &["names"][..]),
            ("/more than sixteen letters", &["more than sixte"]),
            ("//deep/./names", &["names"]),
            ("/wants", &["wants"]),
            ("/script", &["script"]),
            ("/deep/outer", &["outer"]),
            ("/link", &["link"]),
            ("/renamed", &["called by itsel", "names"]),
        ] {
            for what in both_ways(path, &["zero"], &[]) {
                job += 1;
                let (said, _) = runs_in(&mut host, image(), job, &what);
                assert_eq!(names(&said), is, "what {path} is called");
            }
        }
        stop(host)
    })
}

/// What `execve` says to each, and the program that asks goes on. Whoever looks for one of these files needs the right to run
/// it, and it's the first mistake on the way that counts.
///
/// Linux 6.12 says the same. In `carrick-linux-abi`, `an_interpreter_is_named_as_on_linux`, `what_an_interpreter_may_be`,
/// `a_first_line_is_read_as_on_linux` and `scripts_can_run_each_other` ask it.
#[test]
fn a_mistake_on_the_way_leaves_the_old_program() {
    let good = interpreter(FileKind::MOVABLE, 0, PAGE, &shows(&[]));
    let mut other_cpu = good.clone();
    // The machine is behind the 16 bytes that every ELF file begins with, and its kind.
    other_cpu[18] ^= 1;
    let long_script = [&b"#!/good\n"[..], &[b'#'; 100]].concat();
    let programs = [
        ("/wants_nothing", &b"/there_is/nothing\0"[..]),
        ("/wants_a_folder", b"/deep\0"),
        ("/wants_nobodys", b"/nobodys\0"),
        ("/wants_the_empty_path", b"\0\0"),
        ("/wants_no_end", b"/good"),
        ("/wants_empty", b"/empty\0"),
        ("/wants_63_bytes", b"/63_bytes\0"),
        ("/wants_text", b"/text\0"),
        ("/wants_a_script", b"/plain\0"),
        ("/wants_a_long_script", b"/long_script\0"),
        ("/wants_other_cpu", b"/other_cpu\0"),
        ("/wants_one_there", b"/on_the_program\0"),
        ("/wants_one_far_off", b"/far_off\0"),
    ]
    .map(|(name, path)| (name, wants(path)));
    let nobody_wants = wants(b"/there_is/nothing\0");
    let on_the_program = interpreter(FileKind::FIXED, CODE, PAGE, &shows(&[]));
    let far_off = starts_at(1 << 30, FileKind::MOVABLE, 0, PAGE, &shows(&[]));
    // Each runs the one before it. The first of these runs a program, and the first of the others wants one that isn't there.
    let nested: Vec<_> = [("", "/good"), ("lost_", "/there_is/nothing")]
        .into_iter()
        .flat_map(|(name, last)| {
            (1..=7).map(move |nth| match nth {
                1 => (format!("/deep/{name}1"), format!("#!{last}\n")),
                _ => (
                    format!("/deep/{name}{nth}"),
                    format!("#!/deep/{name}{}\n", nth - 1),
                ),
            })
        })
        .collect();
    let mut files: Vec<(&str, About, &[u8])> = vec![
        ("/good", RUNS, &good),
        ("/on_the_program", RUNS, &on_the_program),
        ("/far_off", RUNS, &far_off),
        ("/nobodys", NOBODY, &good),
        ("/empty", RUNS, b""),
        ("/63_bytes", RUNS, &good[..63]),
        ("/text", RUNS, &[b'x'; 64]),
        ("/other_cpu", RUNS, &other_cpu),
        ("/long_script", RUNS, &long_script),
        ("/plain", RUNS, b"#!/good\n"),
        ("/to_nothing", RUNS, b"#!/there_is/nothing\n"),
        ("/carriage_return", RUNS, b"#!/good\r\n"),
        ("/to_a_folder", RUNS, b"#!/deep\n"),
        ("/to_nobodys", RUNS, b"#!/nobodys\n"),
        ("/to_text", RUNS, b"#!/text\n"),
        ("/to_itself", RUNS, b"#!/to_itself\n"),
        ("/only_marks", RUNS, b"#!"),
        ("/only_a_line", RUNS, b"#!\n"),
        ("/to_a_dynamic_one", RUNS, b"#!/wants_nothing\n"),
        ("/nobodys_script", NOBODY, b"#!/there_is/nothing\n"),
        ("/nobodys_program", NOBODY, &nobody_wants),
        ("/to_nobodys_script", RUNS, b"#!/nobodys_script\n"),
        ("/to_nobodys_program", RUNS, b"#!/nobodys_program\n"),
    ];
    files.extend(
        programs
            .iter()
            .map(|(name, bytes)| (*name, RUNS, &bytes[..])),
    );
    files.extend(
        nested
            .iter()
            .map(|(path, line)| (&path[..], RUNS, line.as_bytes())),
    );
    let rows = [
        ("/wants_nothing", Errno::ENOENT),
        ("/wants_a_folder", Errno::EACCES),
        ("/wants_nobodys", Errno::EACCES),
        ("/wants_the_empty_path", Errno::EACCES),
        ("/wants_no_end", Errno::ENOEXEC),
        ("/wants_empty", Errno::EIO),
        ("/wants_63_bytes", Errno::EIO),
        ("/wants_text", Errno::ELIBBAD),
        ("/wants_a_script", Errno::EIO),
        ("/wants_a_long_script", Errno::ELIBBAD),
        ("/wants_other_cpu", Errno::ELIBBAD),
        // Linux runs both: `docs/linux.md`. The second one dies there at its first step.
        ("/wants_one_there", Errno::ENOEXEC),
        ("/wants_one_far_off", Errno::ENOEXEC),
        ("/to_nothing", Errno::ENOENT),
        ("/carriage_return", Errno::ENOENT),
        ("/to_a_folder", Errno::EACCES),
        ("/to_nobodys", Errno::EACCES),
        ("/to_text", Errno::ENOEXEC),
        ("/to_itself", Errno::ELOOP),
        ("/only_marks", Errno::EACCES),
        ("/only_a_line", Errno::ENOEXEC),
        ("/deep/6", Errno::ELOOP),
        ("/deep/7", Errno::ELOOP),
        // Of the sixth somebody still looks for the interpreter, and of the seventh nobody does.
        ("/deep/lost_6", Errno::ENOENT),
        ("/deep/lost_7", Errno::ELOOP),
        ("/to_a_dynamic_one", Errno::ENOENT),
        // Two mistakes, and the first on the way counts.
        ("/nobodys_script", Errno::EACCES),
        ("/nobodys_program", Errno::EACCES),
        ("/to_nobodys_script", Errno::EACCES),
        ("/to_nobodys_program", Errno::EACCES),
    ];
    alone(
        "chain::tests::a_mistake_on_the_way_leaves_the_old_program",
        move || {
            let mut texts = Texts::default();
            let mut steps: Vec<_> = rows
                .iter()
                .map(|(path, _)| call(SYS_EXECVE, [texts.at(path), 0, 0]))
                .collect();
            steps.push(call(SYS_WRITE, [1, DATA, texts.0.len() as u32]));
            let old = linux_files(
                Features::default(),
                &[File::unnamed(&file(&steps, &texts.0))],
            );
            let mut host = boot_on(1);
            let (said, answers) = runs_in(&mut host, tree(&files), 1, &old);
            for ((path, want), answer) in rows.iter().zip(&answers) {
                assert_eq!(*answer, no(*want), "{path}, which is {want:?}")
            }
            assert_eq!(answers.len(), rows.len() + 1);
            assert_eq!(said, texts.0, "its own memory");
            stop(host)
        },
    )
}

/// A path without a `/` in front begins where the caller is, and not in the root or where the script is. That goes for a script's
/// interpreter as for a program's.
///
/// Linux says the same: `a_relative_interpreter_is_where_the_caller_is` in `carrick-linux-abi`.
#[test]
fn a_relative_interpreter_is_where_the_caller_is() {
    /// It says so many bytes.
    fn says(len: u32) -> Vec<u8> {
        let steps = [
            far(SYS_WRITE, 1, LAST_PAGE, [len, 0]),
            call(SYS_EXIT_GROUP, [0]),
        ];
        interpreter(FileKind::MOVABLE, 0, PAGE, &code(&steps))
    }
    let (roots, deep, wants) = (says(1), says(2), wants(b"who\0"));
    alone(
        "chain::tests::a_relative_interpreter_is_where_the_caller_is",
        move || {
            let image = || {
                tree(&[
                    ("/who", RUNS, &roots),
                    ("/deep/who", RUNS, &deep),
                    ("/deep/script", RUNS, b"#!who\n"),
                    ("/deep/program", RUNS, &wants),
                ])
            };
            let mut host = boot_on(1);
            let mut job = 0;
            for (folder, len) in [(c"/", 1), (c"/deep", 2)] {
                for (name, path) in [("script", c"/deep/script"), ("program", c"/deep/program")] {
                    let features = Features::default();
                    let first = First {
                        path,
                        folder,
                        features,
                        root: RootIs::ReadOnly,
                        mounts: MountList::default(),
                    };
                    let launch = linux_first(&first, &[c"zero"], &[], &[]);
                    let mut texts = Texts::default();
                    let [to, path] = [folder, path].map(|one| texts.at(one.to_str().unwrap()));
                    let steps = [call(SYS_CHDIR, [to]), call(SYS_EXECVE, [path, 0, 0])];
                    let execve = linux_files(features, &[File::unnamed(&file(&steps, &texts.0))]);
                    for (how, what) in [("a launch", launch), ("an execve", execve)] {
                        job += 1;
                        let (said, _) = runs_in(&mut host, image(), job, &what);
                        let folder = folder.to_str().unwrap();
                        assert_eq!(said.len(), len, "{how} of a {name} in {folder}")
                    }
                }
            }
            stop(host)
        },
    )
}

/// An interpreter is put where there is room, and begins. It hears where the program is, and what is behind the program is the
/// program's heap.
///
/// What it hears is as on Linux: `an_interpreter_hears_of_the_program` in `carrick-linux-abi` asks that.
#[test]
fn an_interpreter_gets_its_base() {
    alone("chain::tests::an_interpreter_gets_its_base", || {
        const PRIVATE_ZEROS: u32 = 0x22;
        let steps = [
            call(SYS_BRK, [0]),
            maps(0, PAGE as u32, 3, PRIVATE_ZEROS, 0, 0),
        ];
        let shows = shows(&steps);
        let program = wants(b"/ld\0");
        let mut host = boot_on(1);
        let mut job = 0;
        const LARGE: usize = 1 << 21;
        for (name, kind, its_place, align) in [
            ("one that goes anywhere", FileKind::MOVABLE, 0, PAGE),
            (
                "one that says something else than 0",
                FileKind::MOVABLE,
                0x1_0000,
                PAGE,
            ),
            ("one that wants 2 MiB", FileKind::MOVABLE, 0, LARGE),
            ("one with a place", FileKind::FIXED, 0x70_0000, PAGE),
        ] {
            // Miri needs minutes for each.
            if cfg!(miri) && job > 0 {
                break;
            }
            let ld = interpreter(kind, its_place, align, &shows);
            let image = || tree(&[("/ld", RUNS, &ld), ("/wants", RUNS, &program)]);
            for what in both_ways("/wants", &["zero"], &[]) {
                job += 1;
                let (said, answers) = runs_in(&mut host, image(), job, &what);
                let found = found(&said, name);
                assert_eq!(found.args, ["zero"], "{name}");
                assert_eq!(
                    found.aux(AuxKey::ENTRY),
                    u64::from(CODE),
                    "{name}: the program's"
                );
                let head = u64::from(HEAD) + 64;
                assert_eq!(found.aux(AuxKey::PHDR), head, "{name}: the program's");
                assert_eq!(found.aux(AuxKey::PHNUM), 4, "{name}: the program's");
                let base = found.aux(AuxKey::BASE);
                let [.., heap, mapped, _] = answers[..] else {
                    panic!("{name}: {answers:?}")
                };
                assert_eq!(heap, i64::from(DATA) + PAGE as i64, "{name}: its heap");
                // The next one that says no address is right below it. One that wants more than a page has room above it too.
                let lowest = base + u64::from(its_place);
                let below = mapped as u64 + PAGE as u64;
                assert!(base.is_multiple_of(align as u64), "{name}: {base:#x}");
                assert_eq!(base == 0, kind == FileKind::FIXED, "{name}: {base:#x}");
                if kind == FileKind::MOVABLE && align == PAGE {
                    assert_eq!(below, lowest, "{name}: where it is")
                }
            }
        }
        stop(host)
    })
}

/// Whoever loads a program counts for the limits like the program itself. A process that may have all but the interpreter's last page
/// gets ENOMEM and goes on. With that page the new program begins.
#[test]
fn an_interpreter_counts_for_the_limits() {
    alone("chain::tests::an_interpreter_counts_for_the_limits", || {
        /// `wants` has 3 pages, its interpreter 2, and a short stack counts 33.
        const ALL: u32 = 3 + 2 + 33;
        const ADDRESSES: u32 = 9;
        let program = wants(b"/ld\0");
        let ld = interpreter(FileKind::MOVABLE, 0, PAGE, &shows(&[]));
        let mut data = b"/wants\0\0".to_vec();
        let [less, enough] = [ALL - 1, ALL].map(|pages| {
            let there = DATA + data.len() as u32;
            let [soft, hard] = [u64::from(pages) * PAGE as u64, u64::MAX];
            data.extend([bytes_of(&soft), bytes_of(&hard)].concat());
            there
        });
        let may_have = |limit| call(SYS_PRLIMIT64, [0, ADDRESSES, limit, 0]);
        let becomes = call(SYS_EXECVE, [DATA, 0, 0]);
        let steps = [may_have(less), becomes, may_have(enough), becomes];
        let first = linux_files(Features::default(), &[File::unnamed(&file(&steps, &data))]);
        let mut host = boot_on(1);
        let image = tree(&[("/ld", RUNS, &ld), ("/wants", RUNS, &program)]);
        let (said, answers) = runs_in(&mut host, image, 1, &first);
        let refused = [0, no(Errno::ENOMEM), 0];
        assert_eq!(answers[..3], refused, "while a page is missing");
        assert_eq!(said.len(), PAGE, "what the interpreter shows: {answers:?}");
        stop(host)
    })
}

/// It dies at its first step, and until then all is well: a launch succeeds, and so does an `execve`.
///
/// Linux says the same: `what_an_interpreter_may_be` in `carrick-linux-abi`.
#[test]
fn an_interpreter_may_start_where_it_has_no_code() {
    alone(
        "chain::tests::an_interpreter_may_start_where_it_has_no_code",
        || {
            const BEHIND: u32 = 2 * PAGE as u32;
            const ITS_PLACE: u32 = 0x70_0000;
            let program = wants(b"/ld\0");
            let mut host = boot_on(1);
            let mut job = 0;
            for (name, entry, kind, its_place) in [
                ("at its head", 0, FileKind::MOVABLE, 0),
                ("at its head, with a place", 0, FileKind::FIXED, ITS_PLACE),
                ("behind its code", BEHIND, FileKind::MOVABLE, 0),
                (
                    "behind its code, with a place",
                    BEHIND,
                    FileKind::FIXED,
                    ITS_PLACE,
                ),
            ] {
                let ld = starts_at(entry, kind, its_place, PAGE, &shows(&[]));
                let image = || tree(&[("/ld", RUNS, &ld), ("/wants", RUNS, &program)]);
                // The first of them makes no call at all, and the second one an `execve`.
                let ways = both_ways("/wants", &["zero"], &[]);
                for (what, calls) in ways.iter().zip([&[][..], &[0]]) {
                    job += 1;
                    let (said, answers, end) = ends_with(&mut host, job, |host| {
                        launch_linux_in(host, image(), job, [0, 1, 0], what)
                    });
                    let dies = News::Ended(End {
                        how: How::Faulted,
                        code: Signal::SIGSEGV.get().into(),
                    });
                    assert_eq!(
                        (&said[..], &answers[..], end),
                        (&b""[..], calls, dies),
                        "{name}"
                    )
                }
            }
            stop(host)
        },
    )
}

/// A script's own strings count against the limit that its caller has set, just as the caller's do. What the first argument took
/// is free again. Nobody looks for the interpreter before that.
///
/// `a_scripts_strings_count_too` in `carrick-linux-abi` asks Linux for the same numbers.
#[test]
fn a_scripts_strings_count_too() {
    alone("chain::tests::a_scripts_strings_count_too", || {
        const STACK: u32 = 3;
        /// The least that a program can set. Below 512 KiB it's always 128 KiB of strings.
        const MOST: usize = 128 << 10;
        let mut host = boot_on(1);
        let says = file(&[call(SYS_WRITE, [1, DATA, 3])], b"new");
        for (job, (script, line, then)) in (1..).zip([
            ("/plain", &b"#!/says\n"[..], 0),
            ("/argument", b"#!/says with an argument\n", 0),
            ("/to_nothing", b"#!/nothing\n", no(Errno::ENOENT)),
        ]) {
            let line_has = line.len() - "#!\n".len() + 1;
            let mut texts = Texts::default();
            let (path, zero) = (texts.at(script), texts.at("zero"));
            let caller_has = 2 * size_of::<u64>() + script.len() + 1 + "zero".len() + 1;
            let script_adds = script.len() + 1 + line_has - ("zero".len() + 1);
            // With its zero.
            let fits = MOST - caller_has - script_adds;
            let over = texts.at(&"x".repeat(fits));
            let old = texts.at("old");
            let mut data = texts.0;
            data.resize(data.len().next_multiple_of(8), 0);
            let mut put = |words: &[u64]| {
                let there = DATA + data.len() as u32;
                words.iter().for_each(|word| data.extend(bytes_of(word)));
                there
            };
            let limit = put(&[256 << 10, u64::MAX]);
            let too_many = put(&[zero.into(), over.into(), 0]);
            let enough = put(&[zero.into(), u64::from(over) + 1, 0]);
            let steps = [
                call(SYS_PRLIMIT64, [0, STACK, limit, 0]),
                call(SYS_EXECVE, [path, too_many, 0]),
                call(SYS_WRITE, [1, old, 3]),
                call(SYS_EXECVE, [path, enough, 0]),
            ];
            let caller = linux_files(Features::default(), &[File::unnamed(&file(&steps, &data))]);
            let image = tree(&[("/says", RUNS, &says), (script, RUNS, line)]);
            let (said, answers) = runs_in(&mut host, image, job, &caller);
            let first = [0, no(Errno::E2BIG), 3, then];
            if then == 0 {
                assert_eq!(answers, [&first[..], &[3]].concat(), "{script}");
                assert_eq!(said, b"oldnew", "{script}");
            } else {
                assert_eq!(answers, first, "{script}");
                assert_eq!(said, b"old", "{script}");
            }
        }
        stop(host)
    })
}

/// A command as Docker takes it: a path, or a name that is looked for in `PATH`. It begins in the folder that the launch names.
#[test]
fn a_container_begins_where_it_says() {
    let image = || {
        let show = file(&[far(SYS_WRITE, 1, LAST_PAGE, [PAGE as u32, 0])], &[]);
        // It says where it is.
        let here = file(
            &[call(SYS_GETCWD, [DATA, 100]), call(SYS_WRITE, [1, DATA, 6])],
            &[],
        );
        let mut packer = tree(&[("/deep/show", RUNS, &show), ("/deep/here", RUNS, &here)]);
        for folder in ["/one", "/two", "/three"] {
            packer.folder(&at(folder), RUNS).expect("it's new")
        }
        for (path, about, bytes) in [
            ("/one/both", NOBODY, &here),
            ("/two/both", RUNS, &show),
            ("/three/both", RUNS, &here),
            ("/one/nobodys", NOBODY, &here),
            ("/two/bad", RUNS, &vec![b'x'; 100]),
            (
                "/two/far_off",
                RUNS,
                &starts_at(1 << 30, FileKind::MOVABLE, 0, PAGE, &shows(&[])),
            ),
            ("/two/wants_far_off", RUNS, &wants(b"/two/far_off\0")),
        ] {
            let file = packer.file(&at(path), about, Contents::Here(bytes.clone()));
            file.expect("it's new")
        }
        packer.folder(&at("/two/folder"), RUNS).expect("it's new");
        packer
    };
    let launch = |path: &CStr, folder: &CStr, env: &[&CStr]| {
        let first = First {
            path,
            folder,
            features: Features::default(),
            root: RootIs::ReadOnly,
            mounts: MountList::default(),
        };
        linux_first(&first, &[c"zero", c"one"], env, &[])
    };
    alone(
        "chain::tests::a_container_begins_where_it_says",
        move || {
            let all = c"PATH=/nowhere:/one:/deep/show:/two:/three";
            let mut host = boot_on(1);
            let mut job = 0;
            for (name, folder, env, started_as) in [
                (c"/two/both", c"/", &[all][..], "/two/both"),
                (c"both", c"/", &[all], "/two/both"),
                (
                    c"both",
                    c"/",
                    &[c"PATHS=/three", all, c"PATH=/three"],
                    "/two/both",
                ),
                // An empty one is the folder where it begins, and so is a path without a slash at its beginning.
                (c"both", c"/two", &[c"PATH=/one::/three"], "both"),
                (c"both", c"/", &[c"PATH=two"], "two/both"),
                (c"both", c"/", &[c"PATH=/two/"], "/two/both"),
                (c"./both", c"/two", &[], "./both"),
            ] {
                job += 1;
                let (said, _) = runs_in(&mut host, image(), job, &launch(name, folder, env));
                let name = format!("{name:?} in {folder:?} with {env:?}");
                let found = found(&said, &name);
                assert_eq!(found.started_as, started_as, "{name}");
                // The arguments stay as they were given.
                assert_eq!(found.args, ["zero", "one"], "{name}");
            }
            for (folder, is) in [(c"/deep", &b"/deep\0"[..]), (c"/", b"/\0\0\0\0\0")] {
                job += 1;
                let what = launch(c"/deep/here", folder, &[]);
                let (said, _) = runs_in(&mut host, image(), job, &what);
                assert_eq!(said, is, "it begins in {folder:?}");
            }
            for (name, folder, env, why) in [
                (c"/nothing", c"/", &[all][..], StartError::NotFound),
                (c"/deep/show/x", c"/", &[all], StartError::NotFound),
                (c"nothing", c"/", &[all], StartError::NotFound),
                (c"nobodys", c"/", &[all], StartError::NotFound),
                (c"folder", c"/", &[all], StartError::NotFound),
                (c"both", c"/", &[], StartError::NotFound),
                (c"both", c"/", &[c"PATH="], StartError::NotFound),
                (c"/two/both", c"/nowhere", &[], StartError::NotFound),
                (c"/two/both", c"/deep/show", &[], StartError::NotFound),
                (c"/two/both", c"two", &[], StartError::BadProgram),
                (c"/one/nobodys", c"/", &[], StartError::BadProgram),
                // There is memory enough. The file is wrong.
                (c"/two/wants_far_off", c"/", &[], StartError::BadProgram),
                // It's there, and may be run. That it is no program is the end of the search.
                (c"bad", c"/", &[all], StartError::BadProgram),
                (c"", c"/", &[all], StartError::BadProgram),
            ] {
                job += 1;
                let what = launch(name, folder, env);
                let got = refused(&mut host, job, |host: &mut Host| {
                    launch_linux_in(host, image(), job, [0; 3], &what)
                });
                assert_eq!(got, why, "{name:?} in {folder:?} with {env:?}");
            }
            // The kernel is as good as before.
            answers_of(&mut host, 1000, |host| {
                launch_linux_in(
                    host,
                    image(),
                    1000,
                    [0, 1, 0],
                    &launch(c"/deep/here", c"/", &[]),
                )
            });
            stop(host)
        },
    )
}

/// A file whose bytes aren't in the image, though the image says so. Whoever runs it hears EIO, wherever on the way it is, and
/// goes on.
#[test]
fn a_damaged_file_leaves_the_old_program() {
    alone(
        "chain::tests::a_damaged_file_leaves_the_old_program",
        || {
            // Nothing else in the image is so long.
            const LEN: usize = 3 * PAGE + 1234;
            let mut ld = interpreter(FileKind::MOVABLE, 0, PAGE, &shows(&[]));
            ld.resize(LEN, 0);
            let wants = wants(b"/ld\0");
            let mut texts = Texts::default();
            let asks =
                ["/ld", "/script", "/wants"].map(|path| call(SYS_EXECVE, [texts.at(path), 0, 0]));
            let says = call(SYS_WRITE, [1, DATA, texts.0.len() as u32]);
            let old = file(&[&asks[..], &[says]].concat(), &texts.0);
            let first = linux_files(Features::default(), &[File::unnamed(&old)]);
            let image = tree(&[
                ("/old", RUNS, &old),
                ("/ld", RUNS, &ld),
                ("/script", RUNS, b"#!/ld\n"),
                ("/wants", RUNS, &wants),
            ]);
            let mut host = boot_on(1);
            let there = damaged(&mut host, image, &first, LEN as u64);
            let eio = no(Errno::EIO);
            let (said, answers) = answers_of(&mut host, 1, |host| {
                let payload = &first.payload;
                launch_in(host, LINUX, Some(&there), 1, [0, 1, 0], payload)
            });
            assert_eq!(answers, [eio, eio, eio, texts.0.len() as i64]);
            assert_eq!(said, texts.0, "its own memory");
            stop(host)
        },
    )
}
